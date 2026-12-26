use salvo::prelude::*;
use salvo::test::TestClient;
use serde_json::json;

#[tokio::test]
async fn mfa_short_and_legacy_routes_require_authentication() {
    casdog::config::AppConfig::load().expect("test configuration must load");
    let service = Service::new(casdog::routes::create_router());
    for path in [
        "setup",
        "verify",
        "enable",
        "setup/initiate",
        "setup/verify",
        "setup/enable",
    ] {
        let response = TestClient::post(format!("http://localhost/api/mfa/{path}"))
            .json(&json!({}))
            .send(&service)
            .await;
        assert_eq!(
            response.status_code,
            Some(StatusCode::UNAUTHORIZED),
            "{path}"
        );
    }
}

#[test]
fn no_dynamic_schema_discovery_or_parallel_crud() {
    let source = include_str!("../src/handlers/casdoor_compat.rs");
    assert!(!source.contains("information_schema"));
    for name in [
        "legacy_add",
        "legacy_delete",
        "legacy_update",
        "legacy_list",
    ] {
        assert!(!source.contains(name));
    }
}
