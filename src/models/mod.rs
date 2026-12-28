pub type DbError = Box<dyn std::error::Error + Send + Sync>;

pub mod config;
pub mod history;
pub mod managed;
pub mod qr;
pub mod user;
