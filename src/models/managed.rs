use super::DbError;
use crate::{schema::managed_users as accounts, storage::DbConnection};
use diesel::prelude::*;
use diesel::BoolExpressionMethods;
use serde::Serialize;
use sha2::{Digest, Sha256};
use uuid::Uuid;

#[derive(Clone, Copy, PartialEq, Default)]
pub enum UserMode {
    #[default]
    Local,
    Hybrid,
    Directory,
}

impl UserMode {
    pub fn from_env() -> Result<Self, &'static str> {
        match std::env::var("USER_MODE").as_deref() {
            Ok("local") | Err(std::env::VarError::NotPresent) => Ok(Self::Local),
            Ok("hybrid") => Ok(Self::Hybrid),
            Ok("directory") => Ok(Self::Directory),
            _ => Err("Invalid USER_MODE"),
        }
    }
}

pub fn digest(value: &str) -> String {
    format!("{:x}", Sha256::digest(value.as_bytes()))
}

// Keep a stable owner identifier independent of the revocable bearer token.
pub fn owner(id: &str) -> String {
    format!("managed:{id}")
}

#[derive(Serialize, Queryable)]
pub struct Account {
    pub id: String,
    pub name: String,
    pub enabled: bool,
    pub username: Option<String>,
}

impl Account {
    pub fn list(conn: &mut DbConnection) -> Result<Vec<Self>, DbError> {
        Ok(accounts::table
            .select((
                accounts::id,
                accounts::name,
                accounts::enabled.and(accounts::in_group),
                accounts::username,
            ))
            .order(accounts::name.asc())
            .load(conn)?)
    }

    pub fn authenticate(conn: &mut DbConnection, token: &str) -> Result<Option<Self>, DbError> {
        Ok(accounts::table
            .filter(accounts::token_hash.eq(digest(token)))
            .filter(accounts::enabled.eq(true))
            .filter(accounts::in_group.eq(true))
            .select((
                accounts::id,
                accounts::name,
                accounts::enabled.and(accounts::in_group),
                accounts::username,
            ))
            .first(conn)
            .optional()?)
    }

    pub fn create(conn: &mut DbConnection, name: String) -> Result<String, DbError> {
        let token = Uuid::new_v4().to_string();
        diesel::insert_into(accounts::table)
            .values((
                accounts::id.eq(Uuid::new_v4().to_string()),
                accounts::name.eq(name),
                accounts::token_hash.eq(digest(&token)),
                accounts::enabled.eq(true),
            ))
            .execute(conn)?;
        Ok(token)
    }

    pub fn rotate(conn: &mut DbConnection, id: String) -> Result<Option<String>, DbError> {
        let token = Uuid::new_v4().to_string();
        let count = diesel::update(
            accounts::table
                .find(id)
                .filter(accounts::enabled.eq(true))
                .filter(accounts::in_group.eq(true)),
        )
        .set(accounts::token_hash.eq(digest(&token)))
        .execute(conn)?;
        Ok((count == 1).then_some(token))
    }

    pub fn set_enabled(
        conn: &mut DbConnection,
        id: String,
        enabled: bool,
    ) -> Result<bool, DbError> {
        Ok(diesel::update(
            accounts::table
                .find(id)
                .filter(accounts::external_id.is_null()),
        )
        .set(accounts::enabled.eq(enabled))
        .execute(conn)?
            == 1)
    }
}
