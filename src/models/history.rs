use super::{config::Config, DbError};
use crate::{
    schema::{config_history as history, configs},
    storage::DbConnection,
};
use chrono::{NaiveDateTime, Utc};
use diesel::prelude::*;
use serde::Serialize;

pub const RETENTION: i32 = 30;

#[derive(Clone, Copy, PartialEq)]
pub enum Document {
    Config,
    Settings,
}

impl Document {
    pub fn name(self) -> &'static str {
        match self {
            Self::Config => "config",
            Self::Settings => "settings",
        }
    }

    pub fn revision(self, current: &Config) -> i32 {
        match self {
            Self::Config => current.revision,
            Self::Settings => current.settings_revision,
        }
    }

    fn content(self, current: &Config) -> &str {
        match self {
            Self::Config => &current.content,
            Self::Settings => &current.flutabby,
        }
    }
}

#[derive(Queryable, Serialize)]
pub struct Backup {
    pub revision: i32,
    pub saved_at: NaiveDateTime,
}

impl Backup {
    pub fn list(conn: &mut DbConnection, id: i32, doc: Document) -> Result<Vec<Self>, DbError> {
        Ok(history::table
            .filter(history::config_id.eq(id))
            .filter(history::kind.eq(doc.name()))
            .order(history::revision.desc())
            .select((history::revision, history::saved_at))
            .load(conn)?)
    }

    pub fn read(
        conn: &mut DbConnection,
        id: i32,
        doc: Document,
        rev: i32,
    ) -> Result<Option<String>, DbError> {
        Ok(history::table
            .find((id, doc.name(), rev))
            .select(history::content)
            .first(conn)
            .optional()?)
    }
}

/// The revision predicate is part of the UPDATE itself. Even an unversioned
/// client cannot replace a row changed between the server's read and write.
/// The update, backup and retention sweep commit together or roll back together.
pub fn replace(
    conn: &mut DbConnection,
    current: Config,
    doc: Document,
    value: &str,
) -> Result<Option<Config>, DbError> {
    let rev = doc.revision(&current);
    let id = current.id;
    let now = Utc::now().naive_utc();
    conn.transaction::<_, DbError, _>(|conn| {
        let row = configs::table.find(id);
        let count = match doc {
            Document::Config => diesel::update(row.filter(configs::revision.eq(rev)))
                .set((
                    configs::content.eq(value),
                    configs::revision.eq(rev + 1),
                    configs::modified_at.eq(now),
                ))
                .execute(conn)?,
            Document::Settings => diesel::update(row.filter(configs::settings_revision.eq(rev)))
                .set((
                    configs::flutabby.eq(value),
                    configs::settings_revision.eq(rev + 1),
                ))
                .execute(conn)?,
        };
        if count == 0 {
            return Ok(None);
        }
        diesel::insert_into(history::table)
            .values((
                history::config_id.eq(id),
                history::kind.eq(doc.name()),
                history::revision.eq(rev),
                history::saved_at.eq(now),
                history::content.eq(doc.content(&current)),
            ))
            .execute(conn)?;
        if rev > RETENTION {
            diesel::delete(
                history::table
                    .filter(history::config_id.eq(id))
                    .filter(history::kind.eq(doc.name()))
                    .filter(history::revision.le(rev - RETENTION)),
            )
            .execute(conn)?;
        }
        Ok(Some(configs::table.find(id).first(conn)?))
    })
}
