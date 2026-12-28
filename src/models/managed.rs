use super::{qr::QrKey, DbError};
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
    pub fn allows(self, directory: bool) -> bool {
        matches!(self, Self::Hybrid) || (self == Self::Directory) == directory
    }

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
    pub has_box: bool,
}

impl Account {
    pub fn list(conn: &mut DbConnection) -> Result<Vec<Self>, DbError> {
        Ok(accounts::table
            .select((
                accounts::id,
                accounts::name,
                accounts::enabled.and(accounts::in_group),
                accounts::username,
                accounts::token_box.is_not_null(),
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
                accounts::token_box.is_not_null(),
            ))
            .first(conn)
            .optional()?)
    }

    pub fn create(
        conn: &mut DbConnection,
        name: String,
        key: Option<&QrKey>,
    ) -> Result<String, DbError> {
        let token = Uuid::new_v4().to_string();
        let id = Uuid::new_v4().to_string();
        let sealed = key.map(|k| k.seal(&id, &token)).transpose()?;
        diesel::insert_into(accounts::table)
            .values((
                accounts::id.eq(id),
                accounts::token_box.eq(sealed),
                accounts::name.eq(name),
                accounts::token_hash.eq(digest(&token)),
                accounts::enabled.eq(true),
            ))
            .execute(conn)?;
        Ok(token)
    }

    pub fn rotate(
        conn: &mut DbConnection,
        id: String,
        key: Option<&QrKey>,
    ) -> Result<Option<String>, DbError> {
        let token = Uuid::new_v4().to_string();
        let sealed = key.map(|k| k.seal(&id, &token)).transpose()?;
        let count = diesel::update(
            accounts::table
                .find(id)
                .filter(accounts::enabled.eq(true))
                .filter(accounts::in_group.eq(true)),
        )
        .set((
            accounts::token_hash.eq(digest(&token)),
            accounts::token_box.eq(sealed),
        ))
        .execute(conn)?;
        Ok((count == 1).then_some(token))
    }

    /// Backfill hash-only accounts only after successful authentication.
    /// A concurrent rotation, suspension or deprovisioning must win.
    pub fn remember(
        &self,
        conn: &mut DbConnection,
        key: &QrKey,
        token: &str,
    ) -> Result<(), DbError> {
        if self.has_box {
            return Ok(());
        }
        let row = accounts::table
            .find(&self.id)
            .filter(accounts::enabled.eq(true))
            .filter(accounts::in_group.eq(true))
            .filter(accounts::token_hash.eq(digest(token)))
            .filter(accounts::token_box.is_null());
        diesel::update(row)
            .set(accounts::token_box.eq(key.seal(&self.id, token)?))
            .execute(conn)?;
        Ok(())
    }

    pub fn pairing_token(
        conn: &mut DbConnection,
        key: &QrKey,
        id: &str,
        mode: UserMode,
    ) -> Result<Option<String>, DbError> {
        let row = accounts::table
            .find(id)
            .filter(accounts::enabled.eq(true))
            .filter(accounts::in_group.eq(true))
            .select((
                accounts::token_hash,
                accounts::token_box,
                accounts::username,
            ))
            .first::<(String, Option<Vec<u8>>, Option<String>)>(conn)
            .optional()?;
        let Some((hash, Some(bytes), username)) = row else {
            return Ok(None);
        };
        if !mode.allows(username.is_some()) {
            return Ok(None);
        }
        Ok(key.open(id, &bytes).filter(|token| digest(token) == hash))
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
