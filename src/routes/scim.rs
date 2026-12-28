//! Authentik SCIM 2.0 subset. A single sync group is independent of admin
//! authorization. Directory writes never address YAML, OAuth or local users.
use super::{admin::secret, history::storage_error};
use crate::{
    models::{
        managed::{digest, UserMode},
        DbError,
    },
    schema::managed_users as users,
    storage::{DbConnection, DbPool},
};
use actix_web::{delete, dev::ServiceRequest, error, get, post, put, web, Error, HttpResponse};
use actix_web_httpauth::{extractors::bearer::BearerAuth, middleware::HttpAuthentication};
use diesel::prelude::*;
use serde::Deserialize;
use serde_json::{json, Value};
use subtle::ConstantTimeEq;
use uuid::Uuid;

#[derive(Clone)]
pub struct Provisioner {
    token: String,
    group: String,
}

impl Provisioner {
    pub fn from_env(mode: UserMode) -> Result<Option<Self>, &'static str> {
        if mode == UserMode::Local {
            return Ok(None);
        }
        let group = std::env::var("SCIM_GROUP").map_err(|_| "SCIM_GROUP required")?;
        if group.trim().is_empty() {
            return Err("Empty SCIM_GROUP");
        }
        Ok(Some(Self {
            token: secret("SCIM_TOKEN")?,
            group,
        }))
    }
}

async fn validate(
    req: ServiceRequest,
    auth: BearerAuth,
) -> Result<ServiceRequest, (Error, ServiceRequest)> {
    let candidate = digest(auth.token());
    if req
        .app_data::<web::Data<Provisioner>>()
        .is_some_and(|p| bool::from(p.token.as_bytes().ct_eq(candidate.as_bytes())))
    {
        Ok(req)
    } else {
        Err((error::ErrorUnauthorized("Invalid provisioning token"), req))
    }
}

fn response(status: actix_web::http::StatusCode, body: Value) -> HttpResponse {
    HttpResponse::build(status)
        .content_type("application/scim+json")
        .body(body.to_string())
}

#[get("/ServiceProviderConfig")]
async fn capabilities() -> HttpResponse {
    response(
        actix_web::http::StatusCode::OK,
        json!({
            "schemas":["urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"],
            "patch":{"supported":false},"bulk":{"supported":false,"maxOperations":0,"maxPayloadSize":0},
            "filter":{"supported":true,"maxResults":200},"changePassword":{"supported":false},
            "sort":{"supported":false},"etag":{"supported":false},
            "authenticationSchemes":[{"type":"oauthbearertoken","name":"Bearer","description":"Dedicated provisioning token"}]
        }),
    )
}

#[derive(Queryable)]
struct User {
    id: String,
    name: String,
    username: Option<String>,
    external: Option<String>,
    active: bool,
}

impl User {
    fn resource(self) -> Value {
        json!({"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"id":self.id,
              "userName":self.username,"displayName":self.name,"active":self.active,"externalId":self.external})
    }
}

fn user_rows(conn: &mut DbConnection) -> Result<Vec<User>, DbError> {
    Ok(users::table
        .filter(users::external_id.is_not_null())
        .order(users::id)
        .select((
            users::id,
            users::name,
            users::username,
            users::external_id,
            users::enabled,
        ))
        .load(conn)?)
}

fn group_row(conn: &mut DbConnection, name: &str) -> Result<Value, DbError> {
    let members = users::table
        .filter(users::external_id.is_not_null())
        .filter(users::in_group.eq(true))
        .select(users::id)
        .load::<String>(conn)?
        .into_iter()
        .map(|id| json!({"value":id}))
        .collect::<Vec<_>>();
    Ok(
        json!({"schemas":["urn:ietf:params:scim:schemas:core:2.0:Group"],"id":"sync","displayName":name,"members":members}),
    )
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Query {
    start_index: Option<usize>,
    count: Option<usize>,
    filter: Option<String>,
}

#[get("/{resource:Users|Groups}")]
async fn list(
    pool: web::Data<DbPool>,
    provider: web::Data<Provisioner>,
    path: web::Path<String>,
    query: web::Query<Query>,
) -> Result<HttpResponse, Error> {
    let groups = path.into_inner() == "Groups";
    let mut rows = web::block(move || -> Result<_, DbError> {
        let mut conn = pool.get()?;
        if groups {
            return Ok(vec![group_row(&mut conn, &provider.group)?]);
        }
        Ok(user_rows(&mut conn)?
            .into_iter()
            .map(User::resource)
            .collect())
    })
    .await?
    .map_err(storage_error)?;
    if let Some(filter) = query.filter.as_deref() {
        let (key, value) = filter
            .split_once(" eq ")
            .ok_or_else(|| error::ErrorBadRequest("Unsupported filter"))?;
        if !matches!(key, "userName" | "displayName" | "externalId" | "id") {
            return Err(error::ErrorBadRequest("Unsupported filter"));
        }
        let expected: String = serde_json::from_str(value)
            .map_err(|_| error::ErrorBadRequest("Expected quoted value"))?;
        rows.retain(|v| v[key] == expected);
    }
    let start = query.start_index.unwrap_or(1).max(1);
    let total = rows.len();
    let page: Vec<_> = rows
        .into_iter()
        .skip(start - 1)
        .take(query.count.unwrap_or(100).min(200))
        .collect();
    Ok(response(
        actix_web::http::StatusCode::OK,
        json!({
            "schemas":["urn:ietf:params:scim:api:messages:2.0:ListResponse"],
            "totalResults":total,"startIndex":start,"itemsPerPage":page.len(),"Resources":page
        }),
    ))
}

#[get("/{resource:Users|Groups}/{id}")]
async fn fetch(
    pool: web::Data<DbPool>,
    provider: web::Data<Provisioner>,
    path: web::Path<(String, String)>,
) -> Result<HttpResponse, Error> {
    let (resource, id) = path.into_inner();
    let row = web::block(move || -> Result<_, DbError> {
        let mut conn = pool.get()?;
        if resource == "Groups" {
            return Ok(if id == "sync" {
                Some(group_row(&mut conn, &provider.group)?)
            } else {
                None
            });
        }
        Ok(user_rows(&mut conn)?
            .into_iter()
            .find(|u| u.id == id)
            .map(User::resource))
    })
    .await?
    .map_err(storage_error)?
    .ok_or_else(|| error::ErrorNotFound("Unknown resource"))?;
    Ok(response(actix_web::http::StatusCode::OK, row))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Identity {
    external_id: String,
    user_name: String,
    display_name: Option<String>,
    active: Option<bool>,
}

fn revoked() -> String {
    digest(&Uuid::new_v4().to_string())
}

async fn save_user(
    pool: web::Data<DbPool>,
    value: Identity,
    path: Option<String>,
) -> Result<HttpResponse, Error> {
    let Identity {
        external_id,
        user_name,
        display_name,
        active,
    } = value;
    let active = active.unwrap_or(true);
    let name = display_name
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| user_name.clone());
    if [&name, &external_id, &user_name]
        .iter()
        .any(|s| s.trim().is_empty() || s.chars().any(char::is_control))
        || name.chars().count() > 100
        || user_name.len() > 191
        || external_id.len() > 191
    {
        return Err(error::ErrorBadRequest("Invalid identity"));
    }
    let creating = path.is_none();
    let saved = web::block(move || -> Result<_, DbError> {
        let mut conn = pool.get()?;
        conn.transaction::<_, DbError, _>(|conn| {
            let existing = users::table
                .filter(users::external_id.eq(&external_id))
                .select(users::id)
                .first::<String>(conn)
                .optional()?;
            if path.is_some() && existing != path {
                return Ok(None);
            }
            let id = if let Some(id) = existing {
                let row = users::table.find(&id);
                diesel::update(row)
                    .set((
                        users::enabled.eq(active),
                        users::username.eq(&user_name),
                        users::name.eq(&name),
                    ))
                    .execute(conn)?;
                if !active {
                    diesel::update(row)
                        .set((
                            users::token_hash.eq(revoked()),
                            users::token_box.eq(None::<Vec<u8>>),
                        ))
                        .execute(conn)?;
                }
                id
            } else {
                let id = Uuid::new_v4().to_string();
                diesel::insert_into(users::table)
                    .values((
                        users::id.eq(&id),
                        users::name.eq(&name),
                        users::username.eq(&user_name),
                        users::external_id.eq(&external_id),
                        users::enabled.eq(active),
                        users::in_group.eq(false),
                        users::token_hash.eq(revoked()),
                    ))
                    .execute(conn)?;
                id
            };
            Ok(Some(
                User {
                    id,
                    name,
                    username: Some(user_name),
                    external: Some(external_id),
                    active,
                }
                .resource(),
            ))
        })
    })
    .await?
    .map_err(|e| match e.downcast_ref::<diesel::result::Error>() {
        Some(diesel::result::Error::DatabaseError(
            diesel::result::DatabaseErrorKind::UniqueViolation,
            _,
        )) => error::ErrorConflict("Username already provisioned"),
        _ => storage_error(e),
    })?
    .ok_or_else(|| error::ErrorNotFound("Unknown user"))?;
    Ok(response(
        if creating {
            actix_web::http::StatusCode::CREATED
        } else {
            actix_web::http::StatusCode::OK
        },
        saved,
    ))
}

#[post("/Users")]
async fn create(
    pool: web::Data<DbPool>,
    value: web::Json<Identity>,
) -> Result<HttpResponse, Error> {
    save_user(pool, value.into_inner(), None).await
}

#[put("/Users/{id}")]
async fn update(
    pool: web::Data<DbPool>,
    value: web::Json<Identity>,
    path: web::Path<String>,
) -> Result<HttpResponse, Error> {
    save_user(pool, value.into_inner(), Some(path.into_inner())).await
}

#[delete("/Users/{id}")]
async fn disable(pool: web::Data<DbPool>, path: web::Path<String>) -> Result<HttpResponse, Error> {
    let changed = web::block(move || -> Result<_, DbError> {
        let mut conn = pool.get()?;
        Ok(diesel::update(
            users::table
                .find(path.into_inner())
                .filter(users::external_id.is_not_null()),
        )
        .set((
            users::enabled.eq(false),
            users::in_group.eq(false),
            users::token_box.eq(None::<Vec<u8>>),
            users::token_hash.eq(revoked()),
        ))
        .execute(&mut conn)?)
    })
    .await?
    .map_err(storage_error)?;
    if changed == 0 {
        return Err(error::ErrorNotFound("Unknown user"));
    }
    Ok(HttpResponse::NoContent().finish())
}

#[derive(Deserialize)]
struct Member {
    value: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Group {
    display_name: String,
    #[serde(default)]
    members: Vec<Member>,
}

async fn membership(
    pool: web::Data<DbPool>,
    provider: web::Data<Provisioner>,
    value: Group,
) -> Result<Value, Error> {
    if value.display_name != provider.group {
        return Err(error::ErrorForbidden("Group not permitted"));
    }
    let ids = value
        .members
        .into_iter()
        .map(|m| m.value)
        .collect::<Vec<_>>();
    web::block(move || -> Result<_, DbError> {
        let mut conn = pool.get()?;
        conn.transaction(|conn| {
            let removed = users::table
                .filter(users::external_id.is_not_null())
                .filter(users::in_group.eq(true))
                .filter(users::id.ne_all(&ids))
                .select(users::id)
                .load::<String>(conn)?;
            for id in removed {
                diesel::update(users::table.find(id))
                    .set((
                        users::in_group.eq(false),
                        users::token_hash.eq(revoked()),
                        users::token_box.eq(None::<Vec<u8>>),
                    ))
                    .execute(conn)?;
            }
            diesel::update(
                users::table
                    .filter(users::external_id.is_not_null())
                    .filter(users::id.eq_any(&ids)),
            )
            .set(users::in_group.eq(true))
            .execute(conn)?;
            group_row(conn, &provider.group)
        })
    })
    .await?
    .map_err(storage_error)
}

#[post("/Groups")]
async fn create_group(
    pool: web::Data<DbPool>,
    p: web::Data<Provisioner>,
    g: web::Json<Group>,
) -> Result<HttpResponse, Error> {
    Ok(response(
        actix_web::http::StatusCode::CREATED,
        membership(pool, p, g.into_inner()).await?,
    ))
}

#[put("/Groups/sync")]
async fn update_group(
    pool: web::Data<DbPool>,
    p: web::Data<Provisioner>,
    g: web::Json<Group>,
) -> Result<HttpResponse, Error> {
    Ok(response(
        actix_web::http::StatusCode::OK,
        membership(pool, p, g.into_inner()).await?,
    ))
}

#[delete("/Groups/sync")]
async fn clear_group(
    pool: web::Data<DbPool>,
    p: web::Data<Provisioner>,
) -> Result<HttpResponse, Error> {
    let display_name = p.group.clone();
    membership(
        pool,
        p,
        Group {
            display_name,
            members: vec![],
        },
    )
    .await?;
    Ok(HttpResponse::NoContent().finish())
}

pub fn configure(cfg: &mut web::ServiceConfig, provider: Provisioner) {
    cfg.service(
        web::scope("/scim/v2")
            .app_data(web::Data::new(provider))
            .wrap(actix_web::middleware::DefaultHeaders::new().add(("Cache-Control", "no-store")))
            .wrap(HttpAuthentication::bearer(validate))
            .service(capabilities)
            .service(create)
            .service(update)
            .service(disable)
            .service(create_group)
            .service(update_group)
            .service(clear_group)
            .service(list)
            .service(fetch),
    );
}

#[cfg(all(test, feature = "sqlite"))]
mod tests {
    use super::*;
    use crate::{models::managed::Account, storage::test_pool};
    use actix_web::{test, App};

    #[actix_web::test]
    async fn leaving_sync_group_revokes_token_permanently() {
        let key = Uuid::new_v4().to_string();
        let provider = Provisioner {
            token: digest(&key),
            group: "members".into(),
        };
        let pool = test_pool();
        let app = test::init_service(
            App::new()
                .app_data(web::Data::new(pool.clone()))
                .configure(|cfg| configure(cfg, provider)),
        )
        .await;
        let auth = ("Authorization", format!("Bearer {key}"));
        let create_request = test::TestRequest::post()
            .uri("/scim/v2/Users")
            .insert_header(auth.clone())
            .set_json(json!({"externalId":"42","userName":"test","active":true}))
            .to_request();
        let result: Value = test::call_and_read_body_json(&app, create_request).await;
        let id = result["id"].as_str().unwrap();
        let qr = crate::models::qr::QrKey::temporary();
        let mut token = None;
        assert!(Account::rotate(&mut pool.get().unwrap(), id.into(), None)
            .unwrap()
            .is_none());
        for members in [json!([{"value":id}]), json!([]), json!([{"value":id}])] {
            let group = test::TestRequest::put()
                .uri("/scim/v2/Groups/sync")
                .insert_header(auth.clone())
                .set_json(json!({"displayName":"members","members":members}))
                .to_request();
            assert!(test::call_service(&app, group).await.status().is_success());
            let mut conn = pool.get().unwrap();
            if token.is_none() {
                token = Account::rotate(&mut conn, id.into(), Some(&qr)).unwrap();
                assert!(
                    Account::pairing_token(&mut conn, &qr, id, UserMode::Hybrid).unwrap() == token
                );
                assert!(Account::authenticate(&mut conn, token.as_deref().unwrap())
                    .unwrap()
                    .is_some());
            } else {
                assert!(Account::authenticate(&mut conn, token.as_deref().unwrap())
                    .unwrap()
                    .is_none());
                assert!(Account::pairing_token(&mut conn, &qr, id, UserMode::Hybrid)
                    .unwrap()
                    .is_none());
            }
        }
    }
}
