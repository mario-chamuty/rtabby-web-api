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

#[actix_web::test]
async fn pairing_is_admin_only_and_preserves_existing_tokens() {
    use models::{managed::Account, qr::QrKey, user::LocalUser};
    let pool = storage::test_pool();
    let key = uuid::Uuid::new_v4().to_string();
    let yaml = uuid::Uuid::new_v4().to_string();
    let old = Account::create(&mut pool.get().unwrap(), "Existing".into(), None).unwrap();
    let config = MappedAppConfig::from(AppConfig {
        users: vec![LocalUser {
            name: "File user".into(),
            token: yaml.clone(),
        }],
    });
    let app = test::init_service(
        App::new()
            .app_data(web::Data::new(pool.clone()))
            .app_data(web::Data::new(QrKey::temporary()))
            .app_data(web::Data::new(config))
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
            .to_request()
    };
    let overview = || request(Method::GET, "/admin/api/overview", &key);
    let list: Value = test::call_and_read_body_json(&app, overview()).await;
    assert!(!list.to_string().contains(&yaml) && !list.to_string().contains(&old));
    assert!(list["users"]
        .as_array()
        .unwrap()
        .iter()
        .any(|u| u["qrPending"] == true));
    for token in [&old, &yaml] {
        let auth = request(Method::GET, "/api/1/user", token);
        assert!(test::call_service(&app, auth).await.status().is_success());
    }
    let list: Value = test::call_and_read_body_json(&app, overview()).await;
    for user in list["users"].as_array().unwrap() {
        let token = if user["source"] == "YAML" {
            &yaml
        } else {
            &old
        };
        let uri = format!("/admin/api/users/{}/qr", user["qrRef"].as_str().unwrap());
        assert_eq!(
            test::call_service(&app, request(Method::POST, &uri, token))
                .await
                .status(),
            StatusCode::UNAUTHORIZED
        );
        let expected: Vec<bool> = qrcode::QrCode::new(token.as_bytes())
            .unwrap()
            .to_colors()
            .iter()
            .map(|v| *v == qrcode::Color::Dark)
            .collect();
        for _ in 0..2 {
            let response = test::call_service(&app, request(Method::POST, &uri, &key)).await;
            assert_eq!(response.headers().get("cache-control").unwrap(), "no-store");
            let body: Value = test::read_body_json(response).await;
            assert!(body == json!({"qr":expected}));
        }
        let auth = request(Method::GET, "/api/1/user", token);
        assert!(test::call_service(&app, auth).await.status().is_success());
        if let Some(id) = user["id"].as_str() {
            Account::set_enabled(&mut pool.get().unwrap(), id.into(), false).unwrap();
            assert_eq!(
                test::call_service(&app, request(Method::POST, &uri, &key))
                    .await
                    .status(),
                StatusCode::NOT_FOUND
            );
        }
    }
}
