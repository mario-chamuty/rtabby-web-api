use super::history::{admin_config, storage_error};
use crate::{
    app_config::MappedAppConfig,
    env,
    models::{
        history::RETENTION,
        managed::{digest, owner, Account, UserMode},
        qr::QrKey,
        DbError,
    },
    schema::{configs, users},
    storage::DbPool,
};
use actix_web::{
    dev::ServiceRequest, error, get, middleware::DefaultHeaders, post, web, Error, HttpRequest,
    HttpResponse,
};
use actix_web_httpauth::{extractors::bearer::BearerAuth, middleware::HttpAuthentication};
use diesel::prelude::*;
use serde::Deserialize;
use serde_json::json;
use std::collections::HashMap;
use subtle::ConstantTimeEq;

#[derive(Clone)]
pub enum Admin {
    Local(String),
    Proxy {
        secret: String,
        group: String,
        origin: String,
    },
}

pub fn secret(name: &str) -> Result<String, &'static str> {
    let value = env::var(name).map_err(|_| "Missing required credential")?;
    if value.len() < 32
        || !value
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"-._~".contains(&c))
    {
        return Err("Use a random token with 32 or more URL-safe characters");
    }
    Ok(digest(&value))
}

impl Admin {
    pub fn from_env() -> Result<Option<Self>, &'static str> {
        match env::var("ADMIN_MODE").as_deref() {
            Ok("local") => Ok(Some(Self::Local(secret(env::ENV_ADMIN_TOKEN)?))),
            Ok("proxy") => {
                let group = env::var("ADMIN_GROUP").map_err(|_| "Set ADMIN_GROUP")?;
                let origin = env::var("ADMIN_ORIGIN").map_err(|_| "Set ADMIN_ORIGIN")?;
                if group.trim().is_empty() || group.contains('|') || !origin.starts_with("https://")
                {
                    return Err("Set a nonempty admin group and HTTPS origin");
                }
                Ok(Some(Self::Proxy {
                    secret: secret("ADMIN_PROXY_TOKEN")?,
                    group,
                    origin,
                }))
            }
            Ok("off") | Err(env::VarError::NotPresent) => Ok(None),
            _ => Err("Invalid ADMIN_MODE"),
        }
    }

    fn accepts(&self, req: &ServiceRequest, auth: Option<&BearerAuth>) -> bool {
        let header = |key: &str| {
            req.headers()
                .get(key)
                .and_then(|h| h.to_str().ok())
                .unwrap_or("")
        };
        let same = |expected: &str, value: &str| {
            bool::from(expected.as_bytes().ct_eq(digest(value).as_bytes()))
        };
        match self {
            Self::Local(token) => auth.is_some_and(|auth| same(token, auth.token())),
            Self::Proxy {
                secret,
                group,
                origin,
            } => {
                let mutation = req.method() != actix_web::http::Method::GET;
                same(secret, header("x-rtabby-proxy-token"))
                    && !header("x-authentik-username").trim().is_empty()
                    && header("x-authentik-groups")
                        .split('|')
                        .any(|value| value == group)
                    && header("x-rtabby-request") == "admin"
                    && (!mutation || header("origin") == origin)
            }
        }
    }
}

async fn validate(
    req: ServiceRequest,
    auth: Option<BearerAuth>,
) -> Result<ServiceRequest, (Error, ServiceRequest)> {
    if req
        .app_data::<web::Data<Admin>>()
        .is_some_and(|admin| admin.accepts(&req, auth.as_ref()))
    {
        Ok(req)
    } else {
        Err((
            error::ErrorUnauthorized("Administrator access required"),
            req,
        ))
    }
}

fn pixels(token: &str) -> Result<Vec<bool>, Error> {
    // Encode the UUID locally. No callback URL, server credentials or external QR service.
    let qr = qrcode::QrCode::new(token.as_bytes())
        .map_err(|_| error::ErrorInternalServerError("QR encoding failed"))?;
    let pixels: Vec<bool> = qr
        .to_colors()
        .iter()
        .map(|color| *color == qrcode::Color::Dark)
        .collect();
    Ok(pixels)
}

fn issue(token: String, reusable: bool) -> Result<serde_json::Value, Error> {
    Ok(json!({"token":token,"qr":pixels(&token)?,"reusable":reusable}))
}

// A domain-separated reference keeps the original credential out of URLs,
// logs and list responses, even when two users have the same display name.
fn yaml_ref(token: &str) -> String {
    format!("yaml-{}", digest(&format!("rtabby-yaml:{token}")))
}

#[post("/users/{id}/qr")]
async fn show_qr(
    req: HttpRequest,
    pool: web::Data<DbPool>,
    config: web::Data<MappedAppConfig>,
    mode: web::Data<UserMode>,
    key: Option<web::Data<QrKey>>,
    path: web::Path<String>,
) -> Result<HttpResponse, Error> {
    let id = path.into_inner();
    let token = if id.starts_with("yaml-") {
        if **mode == UserMode::Directory {
            return Err(error::ErrorForbidden("Directory only"));
        }
        config
            .users
            .keys()
            .find(|token| yaml_ref(token) == id)
            .cloned()
    } else {
        let Some(key) = key else {
            return Err(error::ErrorNotFound("QR unavailable"));
        };
        let account = id.clone();
        web::block(move || -> Result<_, DbError> {
            let mut conn = pool.get()?;
            Account::pairing_token(&mut conn, &key, &account, **mode)
        })
        .await?
        .map_err(storage_error)?
    }
    .ok_or_else(|| error::ErrorNotFound("QR unavailable"))?;
    let qr = pixels(&token)?;
    let admin = match req.app_data::<web::Data<Admin>>().map(web::Data::get_ref) {
        Some(Admin::Proxy { .. }) => req
            .headers()
            .get("x-authentik-username")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("proxy"),
        _ => "local",
    };
    log::info!("Pairing QR displayed by {:?} for account {:?}", admin, id);
    Ok(HttpResponse::Ok().json(json!({"qr":qr})))
}

#[get("/overview")]
async fn overview(
    pool: web::Data<DbPool>,
    config: web::Data<MappedAppConfig>,
    mode: web::Data<UserMode>,
    key: Option<web::Data<QrKey>>,
) -> Result<HttpResponse, Error> {
    let data = web::block(move || -> Result<_, DbError> {
        let mut conn = pool.get()?;
        // Never serialize the map keys. Legacy owners are bearer tokens.
        let mut directory = HashMap::new();
        for (key, user) in &config.users {
            let qr=(**mode!=UserMode::Directory).then(||yaml_ref(key));
            directory.insert(key.clone(), json!({"name":user.name, "source":"YAML","qrRef":qr}));
        }
        for (key, name, platform) in users::table.select((users::token, users::name, users::platform))
            .load::<(String,String,String)>(&mut conn)? {
            directory.insert(key, json!({"name":name, "source":platform}));
        }
        for account in Account::list(&mut conn)? {
            let eligible=key.is_some() && account.enabled && mode.allows(account.username.is_some());
            let qr=(eligible && account.has_box).then_some(&account.id);
            directory.insert(owner(&account.id), json!({"name":account.name, "source":if account.username.is_some() {"Directory"} else {"Managed"}, "username":account.username,
                "id":account.id, "enabled":account.enabled,"qrRef":qr,"qrPending":eligible && !account.has_box}));
        }
        let rows = configs::table.select((configs::id, configs::name, configs::user, configs::revision,
            configs::settings_revision, configs::modified_at))
            .order(configs::modified_at.desc())
            .load::<(i32,String,Option<String>,i32,i32,chrono::NaiveDateTime)>(&mut conn)?;
        let mut documents = Vec::new();
        let mut counts = HashMap::new();
        for (id,name,key,rev,prefs,modified) in rows {
            let account = key.as_ref().and_then(|k| directory.get(k));
            if let Some(key) = key { *counts.entry(key).or_insert(0) += 1; }
            documents.push(json!({"id":id, "name":name, "owner":account.map(|a| &a["name"]),
                "revision":rev, "settings_revision":prefs, "modified_at":modified}));
        }
        let mut accounts = Vec::new();
        for (key, mut account) in directory {
            account["configs"] = json!(counts.get(&key).copied().unwrap_or(0));
            accounts.push(account);
        }
        Ok(json!({"local":**mode != UserMode::Directory, "configs":documents, "users":accounts, "retention":RETENTION, "version":env!("CARGO_PKG_VERSION")}))
    }).await?.map_err(storage_error)?;
    Ok(HttpResponse::Ok().json(data))
}

#[derive(Deserialize)]
struct NewAccount {
    name: String,
}

#[post("/users")]
async fn create(
    mode: web::Data<UserMode>,
    pool: web::Data<DbPool>,
    input: web::Json<NewAccount>,
    key: Option<web::Data<QrKey>>,
) -> Result<HttpResponse, Error> {
    if **mode == UserMode::Directory {
        return Err(error::ErrorForbidden("Directory only"));
    }
    let name = input.name.trim().to_owned();
    if name.is_empty() || name.chars().count() > 100 || name.chars().any(char::is_control) {
        return Err(error::ErrorBadRequest("Enter a name of 1–100 characters"));
    }
    let reusable = key.is_some();
    let token = web::block(move || {
        let mut conn = pool.get()?;
        Account::create(&mut conn, name, key.as_ref().map(web::Data::get_ref))
    })
    .await?
    .map_err(storage_error)?;
    Ok(HttpResponse::Created().json(issue(token, reusable)?))
}

#[post("/users/{id}/rotate")]
async fn rotate(
    pool: web::Data<DbPool>,
    path: web::Path<String>,
    key: Option<web::Data<QrKey>>,
) -> Result<HttpResponse, Error> {
    let reusable = key.is_some();
    let token = web::block(move || {
        let mut conn = pool.get()?;
        Account::rotate(
            &mut conn,
            path.into_inner(),
            key.as_ref().map(web::Data::get_ref),
        )
    })
    .await?
    .map_err(storage_error)?
    .ok_or_else(|| error::ErrorNotFound("Unknown account"))?;
    Ok(HttpResponse::Ok().json(issue(token, reusable)?))
}

#[derive(Deserialize)]
struct Access {
    enabled: bool,
}

#[post("/users/{id}/access")]
async fn access(
    pool: web::Data<DbPool>,
    path: web::Path<String>,
    input: web::Json<Access>,
) -> Result<HttpResponse, Error> {
    let found = web::block(move || {
        let mut conn = pool.get()?;
        Account::set_enabled(&mut conn, path.into_inner(), input.enabled)
    })
    .await?
    .map_err(storage_error)?;
    if !found {
        return Err(error::ErrorNotFound("Unknown account"));
    }
    Ok(HttpResponse::NoContent().finish())
}

pub fn configure(cfg: &mut web::ServiceConfig, admin: Admin) {
    let proxy = matches!(admin, Admin::Proxy { .. });
    cfg.service(web::scope("/admin")
        .route("/mode",web::get().to(move || async move {HttpResponse::Ok().json(json!({"proxy":proxy}))}))
        .wrap(DefaultHeaders::new()
            .add(("Cache-Control","no-store"))
            .add(("X-Content-Type-Options","nosniff"))
            .add(("Referrer-Policy","no-referrer"))
            .add(("Content-Security-Policy","default-src 'self'; frame-ancestors 'none'; form-action 'none'; base-uri 'none'; object-src 'none'")))
        .route("", web::get().to(|| async { web::Redirect::to("/admin/") }))
        .route("/", web::get().to(|| async { HttpResponse::Ok().content_type("text/html; charset=utf-8").body(include_str!("../../web/admin/index.html")) }))
        .route("/icon.svg",web::get().to(|| async {HttpResponse::Ok().content_type("image/svg+xml").body(include_str!("../../web/static/favicon.svg"))}))
        .route("/admin.js",web::get().to(||async{HttpResponse::Ok().content_type("text/javascript; charset=utf-8").body(include_str!("../../web/admin/admin.js"))}))
        .route("/admin.css",web::get().to(||async{HttpResponse::Ok().content_type("text/css").body(include_str!("../../web/admin/admin.css"))}))
        .service(web::scope("/api")
            .app_data(web::Data::new(admin))
            .wrap(HttpAuthentication::with_fn(validate))
            .service(overview).service(show_qr).service(create).service(rotate).service(access)
            .configure(admin_config)));
}
