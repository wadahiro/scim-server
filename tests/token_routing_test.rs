//! Token routing: under a `bearer_routing` tenant each bearer token has its
//! own data.

use axum::{http::StatusCode, middleware, Router};
use axum_test::{TestResponse, TestServer};
use http::{HeaderName, HeaderValue};
use scim_server::backend::database::DatabaseBackendConfig;
use scim_server::backend::{BackendFactory, DatabaseType, ScimBackend};
use scim_server::config::AppConfig;
use serde_json::{json, Value};
use std::sync::Arc;

const BASE: &str = "/routed/scim/v2";

fn config(yaml_tenants: &str) -> AppConfig {
    let yaml = format!(
        "server: {{host: 127.0.0.1, port: 3000}}\n\
         backend: {{type: database, database: {{type: sqlite, url: ':memory:'}}}}\n\
         tenants:\n{}",
        yaml_tenants
    );
    let config: AppConfig = serde_yaml::from_str(&yaml).expect("test YAML must parse");
    config.validate().expect("test config must be valid");
    config
}

fn default_tenants() -> &'static str {
    r#"
  - id: 1
    path: "/scim/v2"
    auth: {type: bearer, token: static-token}
  - id: 2
    path: "/routed/scim/v2"
    auth: {type: bearer_routing, routing: {accept_any_token: true}}
    compatibility: {meta_datetime_format: epoch}
    custom_endpoints:
      - path: "/routed-health"
        response: "ok"
        content_type: "text/plain"
  - id: 3
    path: "/other/scim/v2"
    auth: {type: bearer_routing, routing: {accept_any_token: true, max_tenants: 1}}
"#
}

async fn sqlite(path: &str) -> Arc<dyn ScimBackend> {
    let backend = BackendFactory::create(&DatabaseBackendConfig {
        database_type: DatabaseType::SQLite,
        connection_path: path.to_string(),
        max_connections: 1,
        connection_timeout: 30,
        options: Default::default(),
    })
    .await
    .unwrap();
    backend.init_token_routing().await.unwrap();
    backend.init_tenant(1).await.unwrap();
    backend
}

fn server(config: AppConfig, backend: Arc<dyn ScimBackend>) -> TestServer {
    let config = Arc::new(config);
    let app: Router = scim_server::app::build_router(&config)
        .layer(middleware::from_fn_with_state(
            scim_server::auth::AuthState::new(config.clone(), backend.clone()),
            scim_server::auth::auth_middleware,
        ))
        .with_state((backend, config));
    TestServer::new(app).unwrap()
}

async fn memory_server() -> TestServer {
    server(config(default_tenants()), sqlite(":memory:").await)
}

fn bearer(token: &str) -> (HeaderName, HeaderValue) {
    (
        HeaderName::from_static("authorization"),
        HeaderValue::from_str(&format!("Bearer {}", token)).unwrap(),
    )
}

async fn create_user(server: &TestServer, base: &str, token: &str, name: &str) -> TestResponse {
    let (header, value) = bearer(token);
    server
        .post(&format!("{}/Users", base))
        .add_header(header, value)
        .json(&json!({
            "schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
            "userName": name
        }))
        .await
}

async fn get(server: &TestServer, path: &str, token: &str) -> TestResponse {
    let (header, value) = bearer(token);
    server.get(path).add_header(header, value).await
}

/// `meta_datetime_format: epoch` renders milliseconds as a digit string.
fn is_epoch(value: &Value) -> bool {
    value.as_str().is_some_and(|s| s.parse::<i64>().is_ok())
}

fn id_of(response: &TestResponse) -> String {
    response.assert_status(StatusCode::CREATED);
    response.json::<Value>()["id"].as_str().unwrap().to_string()
}

#[tokio::test]
async fn each_token_sees_only_its_own_data() {
    let server = memory_server().await;
    let id = id_of(&create_user(&server, BASE, "token-a", "alice").await);
    let path = format!("{}/Users/{}", BASE, id);

    get(&server, &path, "token-a").await.assert_status_ok();
    get(&server, &path, "token-b")
        .await
        .assert_status(StatusCode::NOT_FOUND);
    // The same token under another routing tenant is a different data set.
    get(&server, &format!("/other/scim/v2/Users/{}", id), "token-a")
        .await
        .assert_status(StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn data_survives_a_restart() {
    let file = std::env::temp_dir().join(format!("scim-routing-{}.db", uuid::Uuid::new_v4()));
    let file = file.to_str().unwrap();

    let first = server(config(default_tenants()), sqlite(file).await);
    let id = id_of(&create_user(&first, "/other/scim/v2", "token-a", "alice").await);
    drop(first);

    let second = server(config(default_tenants()), sqlite(file).await);
    get(&second, &format!("/other/scim/v2/Users/{}", id), "token-a")
        .await
        .assert_status_ok();
    // The limit counts recorded tenants, not those seen by this process.
    get(&second, "/other/scim/v2/Users", "token-b")
        .await
        .assert_status(StatusCode::TOO_MANY_REQUESTS);

    std::fs::remove_file(file).ok();
}

#[tokio::test]
async fn limit_rejects_only_new_tokens() {
    let server = memory_server().await;
    let users = "/other/scim/v2/Users";

    get(&server, users, "token-a").await.assert_status_ok();
    let rejected = get(&server, users, "token-b").await;
    rejected.assert_status(StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(rejected.json::<Value>()["status"], "429");
    get(&server, users, "token-a").await.assert_status_ok();
}

#[tokio::test]
async fn requests_that_reach_no_scim_route_create_no_tenant() {
    let server = memory_server().await;

    get(&server, "/other/scim/v2/Unknown", "token-a")
        .await
        .assert_status(StatusCode::NOT_FOUND);
    server
        .get("/other/scim/v2/Users")
        .await
        .assert_status(StatusCode::UNAUTHORIZED);
    for header in ["Bearer ", "Basic dXNlcjpwYXNz", "Bearer a b"] {
        server
            .get("/other/scim/v2/Users")
            .add_header(
                HeaderName::from_static("authorization"),
                HeaderValue::from_static(header),
            )
            .await
            .assert_status(StatusCode::UNAUTHORIZED);
    }

    // The single slot is still free.
    get(&server, "/other/scim/v2/Users", "token-b")
        .await
        .assert_status_ok();
}

#[tokio::test]
async fn static_tenant_is_unchanged() {
    let server = memory_server().await;

    create_user(&server, "/scim/v2", "static-token", "alice")
        .await
        .assert_status(StatusCode::CREATED);
    get(&server, "/scim/v2/Users", "other-token")
        .await
        .assert_status(StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn accept_any_token_also_accepts_a_static_tenants_token() {
    let server = memory_server().await;
    let id = id_of(&create_user(&server, "/scim/v2", "static-token", "alice").await);

    let routed = get(&server, &format!("{}/Users", BASE), "static-token").await;
    routed.assert_status_ok();
    assert_eq!(routed.json::<Value>()["totalResults"], 0);
    get(&server, &format!("{}/Users/{}", BASE, id), "static-token")
        .await
        .assert_status(StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn routing_tenant_settings_apply_to_every_token() {
    let server = memory_server().await;

    let created = create_user(&server, BASE, "token-a", "alice").await;
    let id = id_of(&created);
    assert!(is_epoch(&created.json::<Value>()["meta"]["created"]));
    let read = get(&server, &format!("{}/Users/{}", BASE, id), "token-a").await;
    assert!(is_epoch(&read.json::<Value>()["meta"]["created"]));
    let list = get(&server, &format!("{}/Users", BASE), "token-a").await;
    assert!(is_epoch(
        &list.json::<Value>()["Resources"][0]["meta"]["created"]
    ));

    let provider = get(
        &server,
        &format!("{}/ServiceProviderConfig", BASE),
        "token-a",
    )
    .await;
    assert_eq!(
        provider.json::<Value>()["authenticationSchemes"][0]["type"],
        "oauthbearertoken"
    );

    get(&server, "/routed-health", "token-z")
        .await
        .assert_status_ok();
}

#[tokio::test]
async fn concurrent_first_requests_share_one_tenant() {
    let server = memory_server().await;
    let users = "/other/scim/v2/Users";

    let responses = tokio::join!(
        get(&server, users, "token-a"),
        get(&server, users, "token-a"),
        get(&server, users, "token-a"),
        get(&server, users, "token-a"),
    );
    for response in [responses.0, responses.1, responses.2, responses.3] {
        response.assert_status_ok();
    }
}

#[cfg(feature = "postgresql")]
#[tokio::test]
async fn postgres_allocates_and_persists_routed_tenants() {
    use testcontainers::runners::AsyncRunner;

    let container = testcontainers_modules::postgres::Postgres::default()
        .start()
        .await
        .expect("Failed to start postgres container");
    let url = format!(
        "postgresql://postgres:postgres@127.0.0.1:{}/postgres",
        container.get_host_port_ipv4(5432).await.unwrap()
    );
    let start = || async {
        let backend = BackendFactory::create(&DatabaseBackendConfig::postgres(url.clone()))
            .await
            .unwrap();
        backend.init_token_routing().await.unwrap();
        server(config(default_tenants()), backend)
    };

    let first = start().await;
    let id = id_of(&create_user(&first, "/other/scim/v2", "token-a", "alice").await);

    let second = start().await;
    let path = format!("/other/scim/v2/Users/{}", id);
    get(&second, &path, "token-a").await.assert_status_ok();
    get(&second, &path, "token-b")
        .await
        .assert_status(StatusCode::TOO_MANY_REQUESTS);
    get(&second, &format!("{}/Users/{}", BASE, id), "token-a")
        .await
        .assert_status(StatusCode::NOT_FOUND);
}

#[test]
fn invalid_routing_configurations_are_rejected() {
    let routing = "  - {id: 2, path: /scim/v2, auth: {type: bearer_routing, routing: {accept_any_token: true}}}\n";
    for (name, tenants) in [
        (
            "static path inside a routing path",
            format!("{routing}  - {{id: 1, path: /scim/v2/x, auth: {{type: unauthenticated}}}}\n"),
        ),
        (
            "static path containing a routing path",
            format!("{routing}  - {{id: 1, path: /scim, auth: {{type: unauthenticated}}}}\n"),
        ),
        (
            "reserved id",
            format!("{routing}  - {{id: 1000000000, path: /x, auth: {{type: unauthenticated}}}}\n"),
        ),
        (
            "fixed token on a routing tenant",
            "  - {id: 2, path: /a, auth: {type: bearer_routing, token: t}}\n".to_string(),
        ),
        (
            "routing options on another type",
            "  - {id: 2, path: /a, auth: {type: bearer, token: t, routing: {}}}\n".to_string(),
        ),
        (
            "neither tenants nor accept_any_token",
            "  - {id: 2, path: /a, auth: {type: bearer_routing}}\n".to_string(),
        ),
        (
            "both tenants and accept_any_token",
            "  - {id: 2, path: /a, auth: {type: bearer_routing, routing: {tenants: [{name: a, tokens: [t]}], accept_any_token: true}}}\n".to_string(),
        ),
        (
            "empty tenant list",
            "  - {id: 2, path: /a, auth: {type: bearer_routing, routing: {tenants: []}}}\n".to_string(),
        ),
        (
            "tenant without tokens",
            "  - {id: 2, path: /a, auth: {type: bearer_routing, routing: {tenants: [{name: a, tokens: []}]}}}\n".to_string(),
        ),
        (
            "invalid name",
            "  - {id: 2, path: /a, auth: {type: bearer_routing, routing: {tenants: [{name: A b, tokens: [t]}]}}}\n".to_string(),
        ),
        (
            "duplicate name",
            "  - {id: 2, path: /a, auth: {type: bearer_routing, routing: {tenants: [{name: a, tokens: [t]}, {name: a, tokens: [u]}]}}}\n".to_string(),
        ),
        (
            "token listed twice under a name",
            "  - {id: 2, path: /a, auth: {type: bearer_routing, routing: {tenants: [{name: a, tokens: [t, t]}]}}}\n".to_string(),
        ),
        (
            "token listed under two names",
            "  - {id: 2, path: /a, auth: {type: bearer_routing, routing: {tenants: [{name: a, tokens: [t]}, {name: b, tokens: [t]}]}}}\n".to_string(),
        ),
        (
            "unroutable token",
            "  - {id: 2, path: /a, auth: {type: bearer_routing, routing: {tenants: [{name: a, tokens: ['a b']}]}}}\n".to_string(),
        ),
        (
            "limit with tenants",
            "  - {id: 2, path: /a, auth: {type: bearer_routing, routing: {tenants: [{name: a, tokens: [t]}], max_tenants: 1}}}\n".to_string(),
        ),
        (
            "static token in a tenant",
            "  - {id: 2, path: /a, auth: {type: bearer_routing, routing: {tenants: [{name: a, tokens: [t]}]}}}\n  - {id: 1, path: /b, auth: {type: bearer, token: t}}\n".to_string(),
        ),
        (
            "routing as an endpoint override",
            "  - {id: 2, path: /a, auth: {type: unauthenticated}, custom_endpoints: [{path: /h, response: ok, auth: {type: bearer_routing}}]}\n"
                .to_string(),
        ),
    ] {
        let yaml = format!(
            "server: {{host: 127.0.0.1, port: 3000}}\n\
             backend: {{type: database, database: {{type: sqlite, url: ':memory:'}}}}\n\
             tenants:\n{tenants}"
        );
        let config: AppConfig = serde_yaml::from_str(&yaml).unwrap();
        assert!(config.validate().is_err(), "{name} must be rejected");
    }
}

#[tokio::test]
async fn groups_of_a_routed_tenant_use_its_settings_and_path() {
    let server = memory_server().await;
    let user_id = id_of(&create_user(&server, BASE, "token-a", "alice").await);
    let (header, value) = bearer("token-a");
    let created = server
        .post(&format!("{}/Groups", BASE))
        .add_header(header, value)
        .json(&json!({
            "schemas": ["urn:ietf:params:scim:schemas:core:2.0:Group"],
            "displayName": "admins",
            "members": [{"value": user_id}]
        }))
        .await;
    let path = format!("{}/Groups/{}", BASE, id_of(&created));

    let group = get(&server, &path, "token-a").await.json::<Value>();
    assert!(is_epoch(&group["meta"]["created"]));
    let member_ref = group["members"][0]["$ref"].as_str().unwrap();
    assert!(
        member_ref.ends_with(&format!("{}/Users/{}", BASE, user_id)),
        "{member_ref}"
    );
    get(&server, &path, "token-b")
        .await
        .assert_status(StatusCode::NOT_FOUND);
}

/// A config with one routing tenant that lists `tenants`.
fn named(tenants: &str) -> AppConfig {
    config(&format!(
        "  - {{id: 2, path: /routed/scim/v2, auth: {{type: bearer_routing, routing: {{tenants: [{tenants}]}}}}}}\n"
    ))
}

#[tokio::test]
async fn data_follows_the_name_across_a_token_rotation() {
    let file = std::env::temp_dir().join(format!("scim-named-{}.db", uuid::Uuid::new_v4()));
    let file = file.to_str().unwrap();
    let users = format!("{}/Users", BASE);

    let before = server(named("{name: a, tokens: [old]}"), sqlite(file).await);
    let user = format!(
        "{}/{}",
        users,
        id_of(&create_user(&before, BASE, "old", "alice").await)
    );
    get(&before, &users, "new")
        .await
        .assert_status(StatusCode::UNAUTHORIZED);
    drop(before);

    let overlap = server(named("{name: a, tokens: [old, new]}"), sqlite(file).await);
    get(&overlap, &user, "old").await.assert_status_ok();
    get(&overlap, &user, "new").await.assert_status_ok();
    drop(overlap);

    let after = server(
        named("{name: a, tokens: [new]}, {name: b, tokens: [other]}"),
        sqlite(file).await,
    );
    get(&after, &user, "new").await.assert_status_ok();
    get(&after, &user, "old")
        .await
        .assert_status(StatusCode::UNAUTHORIZED);
    get(&after, &user, "other")
        .await
        .assert_status(StatusCode::NOT_FOUND);

    std::fs::remove_file(file).ok();
}

#[tokio::test]
async fn named_tenants_record_neither_tokens_nor_hashes() {
    let file = std::env::temp_dir().join(format!("scim-stored-{}.db", uuid::Uuid::new_v4()));
    let file = file.to_str().unwrap();

    let server = server(
        named("{name: a, tokens: [secret-token]}"),
        sqlite(file).await,
    );
    get(&server, &format!("{}/Users", BASE), "secret-token")
        .await
        .assert_status_ok();

    let pool = sqlx::SqlitePool::connect(&format!("sqlite:{}", file))
        .await
        .unwrap();
    let keys: Vec<String> = sqlx::query_scalar("SELECT tenant_key FROM scim_routed_tenants")
        .fetch_all(&pool)
        .await
        .unwrap();
    assert_eq!(keys, ["name:a"]);

    std::fs::remove_file(file).ok();
}

/// Leaving named mode must not leave `accept_any_token` with a full tenant.
#[tokio::test]
async fn named_tenants_do_not_count_toward_the_limit() {
    let file = std::env::temp_dir().join(format!("scim-limit-{}.db", uuid::Uuid::new_v4()));
    let file = file.to_str().unwrap();
    let users = format!("{}/Users", BASE);

    let first = server(named("{name: a, tokens: [t]}"), sqlite(file).await);
    get(&first, &users, "t").await.assert_status_ok();
    drop(first);

    let any = config(
        "  - {id: 2, path: /routed/scim/v2, auth: {type: bearer_routing, routing: {accept_any_token: true, max_tenants: 1}}}\n",
    );
    let second = server(any, sqlite(file).await);
    get(&second, &users, "t").await.assert_status_ok();

    std::fs::remove_file(file).ok();
}

#[test]
fn a_bare_token_list_is_not_accepted() {
    let yaml = "type: bearer_routing\nrouting: {tokens: [t]}";
    assert!(serde_yaml::from_str::<scim_server::config::AuthConfig>(yaml).is_err());
}
