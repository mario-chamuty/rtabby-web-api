use super::history::{check, etag, write};
use crate::auth::Principal;
use crate::models::history::Document;
use actix_web::HttpRequest;
use actix_web::{delete, get, patch, post, web, Error, HttpResponse};

use crate::storage::DbPool;

use crate::models::config::{Config, ConfigWithoutUser, NewConfig, UpdateConfig};

#[get("/configs")]
async fn show_configs(
    auth: web::ReqData<Principal>,
    pool: web::Data<DbPool>,
) -> Result<HttpResponse, Error> {
    let token = auth.into_inner().owner;

    let mtoken = token.clone();
    let mpool = pool.clone();
    let configs = web::block(move || {
        let mut conn = mpool.get()?;
        Config::get_all_config_by_user(&mut conn, &mtoken)
    })
    .await?
    .map_err(|_| actix_web::error::ErrorInternalServerError("Storage unavailable"))?;

    Ok(HttpResponse::Ok().json(configs))
}

#[post("/configs")] // create a new config
async fn new_config(
    auth: web::ReqData<Principal>,
    pool: web::Data<DbPool>,
    json: web::Json<NewConfig>,
) -> Result<HttpResponse, Error> {
    let token = auth.into_inner().owner;
    let new_user_config = json.into_inner().into_new_user_config_with_user(token);

    web::block(move || {
        let mut conn = pool.get()?;
        Config::insert_new_user_config(&mut conn, new_user_config)
    })
    .await?
    .map_err(|_| actix_web::error::ErrorInternalServerError("Storage unavailable"))?;

    Ok(HttpResponse::Ok().finish())
}

#[get("/configs/{id}")]
async fn get_config(
    auth: web::ReqData<Principal>,
    pool: web::Data<DbPool>,
    path: web::Path<i32>,
) -> Result<HttpResponse, Error> {
    let token = auth.into_inner().owner;
    let id = path.into_inner();

    let result = web::block(move || {
        let mut conn = pool.get()?;
        Config::get_config_by_id_and_user(&mut conn, id, &token)
    })
    .await?
    .map_err(|_| actix_web::error::ErrorInternalServerError("Storage unavailable"))?;

    match result {
        Some(config) => Ok(HttpResponse::Ok()
            .insert_header(("ETag", etag(&config, Document::Config)))
            .json(Into::<ConfigWithoutUser>::into(config))),
        None => Ok(HttpResponse::Unauthorized().finish()),
    }
}

#[patch("/configs/{id}")]
async fn update_config(
    auth: web::ReqData<Principal>,
    pool: web::Data<DbPool>,
    path: web::Path<i32>,
    req: HttpRequest,
    json: web::Json<UpdateConfig>,
) -> Result<HttpResponse, Error> {
    write(
        pool,
        Some(auth.into_inner().owner),
        path.into_inner(),
        Document::Config,
        req,
        super::history::Change::Save(json.into_inner().content),
    )
    .await
}

#[delete("/configs/{id}")]
async fn delete_config(
    req: HttpRequest,
    auth: web::ReqData<Principal>,
    pool: web::Data<DbPool>,
    path: web::Path<i32>,
) -> Result<HttpResponse, Error> {
    let token = auth.into_inner().owner;
    let id = path.into_inner();

    let t = token.clone();
    let p = pool.clone();
    let config = web::block(move || {
        let mut conn = p.get()?;
        Config::get_config_by_id_and_user(&mut conn, id, &t)
    })
    .await?
    .map_err(|_| actix_web::error::ErrorInternalServerError("Storage unavailable"))?;

    if config.is_none() {
        return Ok(HttpResponse::Unauthorized().finish());
    }

    let config = config.unwrap();
    check(&req, &config, Document::Config, false)?;
    let removed = web::block(move || {
        // delete config
        let mut conn = pool.get()?;
        Config::delete_config(&mut conn, config)
    })
    .await?
    .map_err(|_| actix_web::error::ErrorInternalServerError("Storage unavailable"))?;

    if !removed {
        return Ok(HttpResponse::PreconditionFailed().finish());
    }
    Ok(HttpResponse::Ok().finish())
}

pub fn config_route_config(cfg: &mut web::ServiceConfig) {
    cfg.service(show_configs)
        .service(new_config)
        .service(get_config)
        .service(update_config)
        .service(delete_config);
}
