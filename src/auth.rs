use crate::{
    app_config::MappedAppConfig,
    models::{
        managed::{owner, Account},
        DbError,
    },
    storage::DbPool,
};
use actix_web::{
    dev::ServiceRequest,
    error::{ErrorInternalServerError, ErrorUnauthorized},
    web, Error, HttpMessage,
};
use actix_web_httpauth::extractors::bearer::BearerAuth;

#[derive(Clone)]
pub struct Principal {
    pub owner: String,
    pub name: String,
}

pub async fn bearer_auth_validator(
    req: ServiceRequest,
    credentials: BearerAuth,
) -> Result<ServiceRequest, (Error, ServiceRequest)> {
    use crate::models::managed::UserMode;
    let mode = req
        .app_data::<web::Data<UserMode>>()
        .map(|m| *m.get_ref())
        .unwrap_or_default();
    let token = credentials.token().to_owned();
    let principal = if let Some(user) = req
        .app_data::<web::Data<MappedAppConfig>>()
        .filter(|_| mode != UserMode::Directory)
        .and_then(|cfg| cfg.users.get(&token))
    {
        Some(Principal {
            owner: token,
            name: user.name.clone(),
        })
    } else {
        let Some(pool) = req.app_data::<web::Data<DbPool>>().cloned() else {
            return Err((ErrorInternalServerError("Storage unavailable"), req));
        };
        let key = req
            .app_data::<web::Data<crate::models::qr::QrKey>>()
            .cloned();
        let result = web::block(move || -> Result<_, DbError> {
            let mut conn = pool.get()?;
            if let Some(account) = Account::authenticate(&mut conn, &token)? {
                if !mode.allows(account.username.is_some()) {
                    return Ok(None);
                }
                if let Some(key) = key {
                    if account.remember(&mut conn, &key, &token).is_err() {
                        log::warn!("Unable to store pairing code for an authenticated account");
                    }
                }
                return Ok(Some(Principal {
                    owner: owner(&account.id),
                    name: account.name,
                }));
            }
            if mode == UserMode::Directory {
                return Ok(None);
            }
            #[cfg(feature = "third-party-login")]
            if let Some(user) = crate::login::models::User::get_user_by_token(&mut conn, &token)? {
                return Ok(Some(Principal {
                    owner: token,
                    name: user.name,
                }));
            }
            Ok(None)
        })
        .await;
        match result {
            Ok(Ok(user)) => user,
            _ => return Err((ErrorInternalServerError("Authentication unavailable"), req)),
        }
    };
    if let Some(principal) = principal {
        req.extensions_mut().insert(principal);
        Ok(req)
    } else {
        Err((ErrorUnauthorized("Invalid authentication token"), req))
    }
}
