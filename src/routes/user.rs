use crate::{auth::Principal, models::user::UserWithoutToken};
use actix_web::{get, web, HttpResponse};

#[get("/user")]
async fn get_user(user: web::ReqData<Principal>) -> HttpResponse {
    HttpResponse::Ok().json(UserWithoutToken {
        name: user.into_inner().name,
    })
}

pub fn user_route_config(cfg: &mut web::ServiceConfig) {
    cfg.service(get_user);
}
