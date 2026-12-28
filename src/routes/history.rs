use crate::{
    auth::Principal,
    models::{
        config::{Config, ConfigWithoutUserAndContent},
        history::{self, Backup, Document},
        DbError,
    },
    schema::configs,
    storage::DbPool,
};
use actix_web::{error, get, http::header, post, put, web, Error, HttpRequest, HttpResponse};
use diesel::prelude::*;
use serde::Deserialize;
use serde_json::json;

pub fn etag(config: &Config, doc: Document) -> String {
    format!("\"{}-{}-{}\"", doc.name(), config.id, doc.revision(config))
}

pub fn check(
    req: &HttpRequest,
    config: &Config,
    doc: Document,
    required: bool,
) -> Result<(), Error> {
    let Some(tag) = req.headers().get(header::IF_MATCH) else {
        return if required {
            Err(error::ErrorPreconditionRequired(
                "Read the current revision first",
            ))
        } else {
            Ok(())
        };
    };
    if tag.as_bytes() != etag(config, doc).as_bytes() {
        return Err(error::ErrorPreconditionFailed(
            "Revision changed. Reload before saving.",
        ));
    }
    Ok(())
}

pub fn storage_error(_: DbError) -> Error {
    error::ErrorInternalServerError("Storage unavailable")
}

async fn load(pool: web::Data<DbPool>, id: i32, owner: Option<String>) -> Result<Config, Error> {
    web::block(move || -> Result<_, DbError> {
        let mut conn = pool.get()?;
        match owner {
            Some(owner) => Config::get_config_by_id_and_user(&mut conn, id, &owner),
            None => Ok(configs::table
                .find(id)
                .first::<Config>(&mut conn)
                .optional()?),
        }
    })
    .await?
    .map_err(storage_error)?
    .ok_or_else(|| error::ErrorNotFound("Configuration not found"))
}

pub enum Change {
    Save(String),
    Restore(i32),
}

pub async fn write(
    pool: web::Data<DbPool>,
    owner: Option<String>,
    id: i32,
    doc: Document,
    req: HttpRequest,
    change: Change,
) -> Result<HttpResponse, Error> {
    let current = load(pool.clone(), id, owner).await?;
    // Only the original Tabby PATCH may omit If-Match.
    check(
        &req,
        &current,
        doc,
        doc == Document::Settings || matches!(change, Change::Restore(_)),
    )?;
    let result = web::block(move || -> Result<_, DbError> {
        let mut conn = pool.get()?;
        let content = match change {
            Change::Save(content) => content,
            Change::Restore(rev) => {
                let Some(content) = Backup::read(&mut conn, id, doc, rev)? else {
                    return Ok(None);
                };
                content
            }
        };
        Ok(Some(history::replace(&mut conn, current, doc, &content)?))
    })
    .await?
    .map_err(storage_error)?;
    let saved = result
        .ok_or_else(|| error::ErrorNotFound("Backup not found"))?
        .ok_or_else(|| error::ErrorPreconditionFailed("Revision changed. Reload before saving."))?;
    let mut response = HttpResponse::Ok();
    response.insert_header((header::ETAG, etag(&saved, doc)));
    Ok(match doc {
        Document::Config => response.json(ConfigWithoutUserAndContent::from(saved)),
        Document::Settings => response.json(json!({"revision":saved.settings_revision})),
    })
}

#[derive(Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Preferences {
    #[serde(skip_serializing_if = "Option::is_none")]
    language: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    default_theme_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    terminal_font_scale: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    terminal_quick_keys: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    show_new_terminal_button: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    show_recent_connections: Option<bool>,
}

impl Preferences {
    fn validate(&self) -> bool {
        let valid_id = |s: &str| {
            !s.is_empty()
                && s.len() <= 64
                && s.bytes()
                    .all(|c| c.is_ascii_alphanumeric() || b"-_.".contains(&c))
        };
        self.language
            .as_deref()
            .is_none_or(|v| matches!(v, "en" | "sk"))
            && self.default_theme_id.as_deref().is_none_or(valid_id)
            && self
                .terminal_font_scale
                .is_none_or(|v| (0.5..=3.0).contains(&v))
            && self.terminal_quick_keys.as_ref().is_none_or(|keys| {
                keys.len() <= 64
                    && keys.iter().all(|v| {
                        !v.is_empty() && v.len() <= 16 && v.bytes().all(|c| c.is_ascii_graphic())
                    })
            })
    }
}

#[get("/configs/{id}/flutabby")]
async fn settings(
    user: web::ReqData<Principal>,
    pool: web::Data<DbPool>,
    path: web::Path<i32>,
) -> Result<HttpResponse, Error> {
    let row = load(pool, path.into_inner(), Some(user.into_inner().owner)).await?;
    Ok(HttpResponse::Ok()
        .insert_header((header::ETAG, etag(&row, Document::Settings)))
        .content_type("application/json")
        .body(row.flutabby))
}

#[put("/configs/{id}/flutabby")]
async fn save_settings(
    user: web::ReqData<Principal>,
    pool: web::Data<DbPool>,
    path: web::Path<i32>,
    req: HttpRequest,
    json: web::Json<Preferences>,
) -> Result<HttpResponse, Error> {
    if !json.validate() {
        return Err(error::ErrorBadRequest("Invalid preference value"));
    }
    let content = serde_json::to_string(&json.into_inner()).map_err(error::ErrorBadRequest)?;
    write(
        pool,
        Some(user.into_inner().owner),
        path.into_inner(),
        Document::Settings,
        req,
        Change::Save(content),
    )
    .await
}

fn document(kind: &str) -> Result<Document, Error> {
    match kind {
        "config" => Ok(Document::Config),
        "settings" => Ok(Document::Settings),
        _ => Err(error::ErrorNotFound("Unknown history")),
    }
}

// This scope is mounted only behind the administrator middleware. Its responses
// contain metadata only, even when the source document is unencrypted.
#[get("/configs/{id}/history/{kind}")]
async fn backups(
    pool: web::Data<DbPool>,
    path: web::Path<(i32, String)>,
) -> Result<HttpResponse, Error> {
    let (id, kind) = path.into_inner();
    let doc = document(&kind)?;
    let current = load(pool.clone(), id, None).await?;
    let versions = web::block(move || {
        let mut conn = pool.get()?;
        Backup::list(&mut conn, id, doc)
    })
    .await?
    .map_err(storage_error)?;
    Ok(HttpResponse::Ok().json(json!({
        "etag":etag(&current, doc), "revision":doc.revision(&current), "backups":versions
    })))
}

#[post("/configs/{id}/history/{kind}/{revision}/restore")]
async fn restore(
    pool: web::Data<DbPool>,
    path: web::Path<(i32, String, i32)>,
    req: HttpRequest,
) -> Result<HttpResponse, Error> {
    let (id, kind, rev) = path.into_inner();
    write(pool, None, id, document(&kind)?, req, Change::Restore(rev)).await
}

pub fn admin_config(cfg: &mut web::ServiceConfig) {
    cfg.service(backups).service(restore);
}

pub fn settings_config(cfg: &mut web::ServiceConfig) {
    cfg.service(settings).service(save_settings);
}
