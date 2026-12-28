extern crate diesel;
use std::error::Error;

#[cfg(feature = "mysql")]
use diesel::mysql::Mysql;
use diesel::prelude::*;
#[cfg(feature = "sqlite")]
use diesel::sqlite::Sqlite;

extern crate diesel_migrations;
use diesel::r2d2::{ConnectionManager, Pool};
use diesel_migrations::{embed_migrations, EmbeddedMigrations, MigrationHarness};
use log::info;

use crate::app_config::MappedAppConfig;
use crate::env;
use crate::error;

#[cfg(feature = "mysql")]
const MYSQL_MIGRATIONS: EmbeddedMigrations = embed_migrations!("./migrations");
#[cfg(feature = "sqlite")]
const SQLITE_MIGRATIONS: EmbeddedMigrations = embed_migrations!("./migrations_sqlite");

#[derive(diesel::MultiConnection)]
pub enum DbConnection {
    #[cfg(feature = "mysql")]
    Mysql(diesel::MysqlConnection),
    #[cfg(feature = "sqlite")]
    Sqlite(diesel::SqliteConnection),
}

pub type DbPool = Pool<ConnectionManager<DbConnection>>;

#[cfg(feature = "sqlite")]
#[derive(Debug)]
struct SqliteTimeout;

#[cfg(feature = "sqlite")]
impl diesel::r2d2::CustomizeConnection<DbConnection, diesel::r2d2::Error> for SqliteTimeout {
    fn on_acquire(&self, conn: &mut DbConnection) -> Result<(), diesel::r2d2::Error> {
        use diesel::connection::SimpleConnection;
        match conn {
            DbConnection::Sqlite(connection) => connection
                .batch_execute("PRAGMA busy_timeout = 5000;")
                .map_err(diesel::r2d2::Error::QueryError),
            #[cfg(feature = "mysql")]
            DbConnection::Mysql(_) => Ok(()),
        }
    }
}

#[derive(Clone)]
pub struct Storage {
    url: String,
}

impl Storage {
    pub fn new() -> Self {
        let database_url =
            env::var(env::ENV_DATABASE_URL).unwrap_or("mysql://tabby:tabby@db/tabby".to_string());
        Storage { url: database_url }
    }

    pub fn url(&self) -> &String {
        &self.url
    }

    pub fn init(&self) -> Result<(), error::StorageError> {
        let mut conn = establish_connection(self.url().as_str())?;

        // RUN PENDING MIGRATIONS
        match conn {
            #[cfg(feature = "mysql")]
            DbConnection::Mysql(ref mut conn) => {
                run_mysql_migrations(conn)?;
            }
            #[cfg(feature = "sqlite")]
            DbConnection::Sqlite(ref mut conn) => {
                run_sqlite_migrations(conn)?;
            }
        }

        Ok(())
    }

    pub fn cleanup(&self, app_config: &MappedAppConfig) -> Result<(), error::StorageError> {
        let mut conn = establish_connection(self.url().as_str())?;

        use crate::schema::configs::dsl::*;

        // Disabled accounts still own their data. OAuth accounts are stored
        // in the database even when this build has no login providers.
        let mut owners: Vec<String> = app_config.users.keys().cloned().collect();
        owners.extend(
            crate::schema::users::table
                .select(crate::schema::users::token)
                .load::<String>(&mut conn)?,
        );
        owners.extend(
            crate::models::managed::Account::list(&mut conn)
                .map_err(error::StorageError::Db)?
                .iter()
                .map(|account| crate::models::managed::owner(&account.id)),
        );
        diesel::delete(configs.filter(user.ne_all(owners))).execute(&mut conn)?;

        Ok(())
    }

    pub fn pool(&self) -> Result<DbPool, error::StorageError> {
        let builder = Pool::builder();
        #[cfg(feature = "sqlite")]
        let builder = builder.connection_customizer(Box::new(SqliteTimeout));
        let pool = builder.build(ConnectionManager::new(self.url().clone()))?;

        Ok(pool)
    }
}

#[cfg(feature = "mysql")]
fn run_mysql_migrations(
    connection: &mut impl MigrationHarness<Mysql>,
) -> Result<(), Box<dyn Error + Send + Sync + 'static>> {
    if connection.has_pending_migration(MYSQL_MIGRATIONS)? {
        info!("Running pending migrations.");
        connection.run_pending_migrations(MYSQL_MIGRATIONS)?;
    }

    Ok(())
}

#[cfg(feature = "sqlite")]
fn run_sqlite_migrations(
    connection: &mut impl MigrationHarness<Sqlite>,
) -> Result<(), Box<dyn Error + Send + Sync + 'static>> {
    if connection.has_pending_migration(SQLITE_MIGRATIONS)? {
        info!("Running pending migrations.");
        connection.run_pending_migrations(SQLITE_MIGRATIONS)?;
    }

    Ok(())
}

pub fn establish_connection(url: &str) -> Result<DbConnection, diesel::ConnectionError> {
    #[cfg(feature = "mysql")]
    if url.starts_with("mysql://") {
        return Ok(DbConnection::Mysql(MysqlConnection::establish(url)?));
    }

    #[cfg(feature = "sqlite")]
    if url.starts_with("sqlite://") {
        return Ok(DbConnection::Sqlite(SqliteConnection::establish(url)?));
    }

    DbConnection::establish(url)
}

#[cfg(all(test, feature = "sqlite"))]
pub fn test_pool() -> DbPool {
    let pool = Pool::builder()
        .max_size(1)
        .build(ConnectionManager::<DbConnection>::new(":memory:"))
        .unwrap();
    match &mut *pool.get().unwrap() {
        DbConnection::Sqlite(c) => run_sqlite_migrations(c).unwrap(),
        #[cfg(feature = "mysql")]
        DbConnection::Mysql(_) => unreachable!(),
    }
    pool
}
