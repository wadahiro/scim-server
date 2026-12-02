//! Regression tests for the attribute names that reach SQL as text.
//!
//! `sortBy` (RFC 7644 §3.4.3) and the attribute name in a `filter`
//! expression (§3.4.2.2) are interpolated into the statement -- SQL has no
//! bind-parameter slot for a JSON path in `ORDER BY` or on the left of a
//! comparison. Before this was validated, an attribute name carrying SQL
//! punctuation reached the database's parser, which the server surfaced as a
//! 500 from a failed statement.
//!
//! These tests assert the boundary a client actually touches: a name that is
//! not an attribute name is refused with 400 before any SQL is built, and the
//! names the schemas really use keep working. They are deliberately written
//! against the HTTP surface rather than the validator (which has its own unit
//! tests in `src/backend/database/attr_path.rs`), because the point is that no
//! request path reaches SQL with an unchecked name.

use axum_test::TestServer;
use http::StatusCode;

mod common;

/// Attribute names that are not `ALPHA *(nameChar)` per RFC 7643 §2.1. Each
/// contains one character that would otherwise be interpolated verbatim into
/// the statement text.
const REJECTED: &[&str] = &[
    "nick'name",
    "nick\"name",
    "nick name",
    "nick(name",
    "nick)name",
    "nick,name",
    "nick;name",
    "1nickname",
    "nick/*name",
];

async fn server() -> TestServer {
    let app = common::setup_test_app(common::create_test_app_config())
        .await
        .unwrap();
    let server = TestServer::new(app).unwrap();
    let payload = common::create_test_user_json("sortprobe", "Sort", "Probe");
    let created = server.post("/tenant-a/scim/v2/Users").json(&payload).await;
    assert_eq!(created.status_code(), StatusCode::CREATED);
    server
}

#[tokio::test]
async fn invalid_sort_by_is_refused_not_executed() {
    let server = server().await;
    for name in REJECTED {
        let response = server
            .get("/tenant-a/scim/v2/Users")
            .add_query_param("sortBy", *name)
            .await;
        assert_eq!(
            response.status_code(),
            StatusCode::BAD_REQUEST,
            "sortBy={name:?} must be refused, got {}",
            response.status_code()
        );
        let body: serde_json::Value = response.json();
        assert_eq!(
            body["scimType"], "invalidValue",
            "sortBy={name:?} should report scimType invalidValue, got {body}"
        );
    }
}

#[tokio::test]
async fn invalid_filter_attribute_is_refused_not_executed() {
    let server = server().await;
    for name in REJECTED {
        let response = server
            .get("/tenant-a/scim/v2/Users")
            .add_query_param("filter", format!("{name} eq \"x\""))
            .await;
        assert_eq!(
            response.status_code(),
            StatusCode::BAD_REQUEST,
            "filter on {name:?} must be refused, got {}",
            response.status_code()
        );
    }
}

/// The names the core schemas define must still sort, including a JSON
/// attribute (which takes the interpolating branch) and a nested path.
#[tokio::test]
async fn valid_sort_by_still_works() {
    let server = server().await;
    // `displayName` is deliberately absent: on the Users endpoint the sort
    // special-casing maps it to a `display_name` column that only the groups
    // table has, so `/Users?sortBy=displayName` answers 500 on main as well.
    // That is a separate defect from the one this file covers -- it is a
    // wrong column, not an unchecked name -- so it is named here rather than
    // silently fixed or silently asserted.
    for name in [
        "userName",
        "id",
        "externalId",
        "meta.created",
        "nickName",
        "name.givenName",
    ] {
        let response = server
            .get("/tenant-a/scim/v2/Users")
            .add_query_param("sortBy", name)
            .await;
        assert_eq!(
            response.status_code(),
            StatusCode::OK,
            "sortBy={name} must keep working, got {} {}",
            response.status_code(),
            response.text()
        );
    }
}

#[tokio::test]
async fn valid_filter_attribute_still_works() {
    let server = server().await;
    for filter in [
        "userName eq \"sortprobe\"",
        "name.givenName eq \"Sort\"",
        "nickName pr",
    ] {
        let response = server
            .get("/tenant-a/scim/v2/Users")
            .add_query_param("filter", filter)
            .await;
        assert_eq!(
            response.status_code(),
            StatusCode::OK,
            "filter={filter:?} must keep working, got {} {}",
            response.status_code(),
            response.text()
        );
    }
}
