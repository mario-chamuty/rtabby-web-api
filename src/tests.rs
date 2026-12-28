use super::*;
use actix_web::{
    http::{Method, StatusCode},
    test,
};
use models::managed::{digest, UserMode};
use routes::admin::Admin;
use serde_json::{json, Value};

#[actix_web::test]
async fn scoped_admin_and_conditional_writes() {
    let key = uuid::Uuid::new_v4().to_string();
    let app = test::init_service(
        App::new()
            .app_data(web::Data::new(storage::test_pool()))
            .app_data(web::Data::new(MappedAppConfig::default()))
            .app_data(web::Data::new(UserMode::Hybrid))
            .configure(api_v1_config)
            .configure(|cfg| routes::admin::configure(cfg, Admin::Local(digest(&key)))),
    )
    .await;
    let request = |method, uri: &str, token: &str| {
        test::TestRequest::default()
            .method(method)
            .uri(uri)
            .insert_header(("Authorization", format!("Bearer {token}")))
    };
    let issued: Value = test::call_and_read_body_json(
        &app,
        request(Method::POST, "/admin/api/users", &key)
            .set_json(json!({"name":"Test"}))
            .to_request(),
    )
    .await;
    let token = issued["token"].as_str().unwrap();
    assert_eq!(
        test::call_service(
            &app,
            request(Method::GET, "/admin/api/overview", token).to_request()
        )
        .await
        .status(),
        StatusCode::UNAUTHORIZED
    );
    let create = request(Method::POST, "/api/1/configs", token)
        .set_json(json!({"name":"Demo"}))
        .to_request();
    assert!(test::call_service(&app, create).await.status().is_success());
    let url = "/api/1/configs/1";
    let initial = test::call_service(&app, request(Method::GET, url, token).to_request()).await;
    let tag = initial.headers().get("etag").unwrap();
    for status in [StatusCode::OK, StatusCode::PRECONDITION_FAILED] {
        let edit = request(Method::PATCH, url, token)
            .insert_header(("If-Match", tag.clone()))
            .set_json(json!({"content":"demo"}))
            .to_request();
        assert_eq!(test::call_service(&app, edit).await.status(), status);
    }
    let history: Value = test::call_and_read_body_json(
        &app,
        request(Method::GET, "/admin/api/configs/1/history/config", &key).to_request(),
    )
    .await;
    assert_eq!(history["backups"][0]["revision"], 1);
    assert!(!history.to_string().contains(token));
}

#[actix_web::test]
async fn proxy_requires_exact_group_and_origin() {
    let key = uuid::Uuid::new_v4().to_string();
    let admin = Admin::Proxy {
        secret: digest(&key),
        group: "admins".into(),
        origin: "https://admin.example".into(),
    };
    let app = test::init_service(
        App::new()
            .app_data(web::Data::new(storage::test_pool()))
            .app_data(web::Data::new(UserMode::Hybrid))
            .configure(|cfg| routes::admin::configure(cfg, admin)),
    )
    .await;
    for (stamp, groups, origin, expected) in [
        ("", "admins", "https://admin.example", 401),
        (&key, "not-admins", "https://admin.example", 401),
        (&key, "admins", "https://other.example", 401),
        (&key, "members|admins", "https://admin.example", 201),
    ] {
        let req = test::TestRequest::post()
            .uri("/admin/api/users")
            .insert_header(("X-Authentik-Username", "operator"))
            .insert_header(("X-Authentik-Groups", groups))
            .insert_header(("X-Rtabby-Proxy-Token", stamp))
            .insert_header(("X-Rtabby-Request", "admin"))
            .insert_header(("Origin", origin))
            .set_json(json!({"name":"Demo"}))
            .to_request();
        assert_eq!(
            test::call_service(&app, req).await.status().as_u16(),
            expected
        );
    }
}
