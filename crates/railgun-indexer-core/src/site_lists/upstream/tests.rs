use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::extract::{Query, State};
use axum::http::Uri;
use axum::routing::get;

use super::*;
use crate::site_lists::SiteListAdapter;

const COMMITS_ROUTE: &str = "/api/repos/MetaMask/eth-phishing-detect/commits";
const HEAD_COMMIT: &str = "1111111111111111111111111111111111111111";
const FILE_COMMIT: &str = "2222222222222222222222222222222222222222";
const FILE: &[u8] = br#"{"blacklist":["a.example"],"whitelist":[]}"#;

/// Paths of the raw file requests the mock received.
type RawRequests = Arc<Mutex<Vec<String>>>;

#[tokio::test]
async fn pinned_commit_of_the_file_downloads_nothing() {
    let raw_requests = RawRequests::default();
    let app = Router::new()
        .route(COMMITS_ROUTE, get(commits))
        .route("/raw/{*path}", get(raw_file))
        .with_state(raw_requests.clone());
    let reader = reader(&spawn(app).await, Duration::from_secs(5));

    // The branch head is newer, but it did not touch the file.
    let unchanged = reader
        .check(&provider(), Some(FILE_COMMIT))
        .await
        .expect("unchanged check");
    assert_eq!(
        unchanged,
        SiteListUpstreamCheck::Unchanged {
            commit: FILE_COMMIT.to_owned()
        }
    );
    assert!(raw_requests.lock().expect("raw requests").is_empty());

    let changed = reader
        .check(&provider(), None)
        .await
        .expect("changed check");
    assert_eq!(
        changed,
        SiteListUpstreamCheck::Changed {
            commit: FILE_COMMIT.to_owned(),
            file: FILE.to_vec()
        }
    );
    assert_eq!(
        *raw_requests.lock().expect("raw requests"),
        [format!(
            "/raw/MetaMask/eth-phishing-detect/{FILE_COMMIT}/src/config.json"
        )]
    );
}

#[tokio::test]
async fn slow_upstream_fails_the_check_at_the_timeout() {
    let app = Router::new().route(
        COMMITS_ROUTE,
        get(|| async {
            tokio::time::sleep(Duration::from_secs(30)).await;
            "[]"
        }),
    );
    let reader = reader(&spawn(app).await, Duration::from_millis(200));

    let error = reader
        .check(&provider(), None)
        .await
        .expect_err("timed out check");

    assert!(
        matches!(&error, SiteListUpstreamError::Request(source) if source.is_timeout()),
        "{error:?}"
    );
}

#[tokio::test]
async fn unusable_commit_responses_fail_the_check() {
    for status in [
        StatusCode::FORBIDDEN,
        StatusCode::TOO_MANY_REQUESTS,
        StatusCode::INTERNAL_SERVER_ERROR,
    ] {
        let error = check_answered(status, "[]").await;
        assert!(
            matches!(error, SiteListUpstreamError::Status(actual) if actual == status),
            "{error:?}"
        );
    }
    let oversized = " ".repeat(COMMITS_RESPONSE_MAX_BYTES + 1);
    let error = check_answered(StatusCode::OK, &oversized).await;
    assert!(
        matches!(error, SiteListUpstreamError::TooLarge { .. }),
        "{error:?}"
    );
    let error = check_answered(StatusCode::OK, "[]").await;
    assert!(
        matches!(error, SiteListUpstreamError::NoCommit),
        "{error:?}"
    );
    let error = check_answered(StatusCode::OK, "{").await;
    assert!(matches!(error, SiteListUpstreamError::Json(_)), "{error:?}");
}

/// Answers like GitHub: filtered by path, the latest commit on the branch that changed it.
async fn commits(Query(query): Query<HashMap<String, String>>) -> String {
    if query.get("sha").map(String::as_str) != Some("main") {
        return "[]".to_owned();
    }
    let sha = if query.get("path").map(String::as_str) == Some("src/config.json") {
        FILE_COMMIT
    } else {
        HEAD_COMMIT
    };
    format!(r#"[{{"sha":"{sha}"}}]"#)
}

async fn raw_file(State(requests): State<RawRequests>, uri: Uri) -> &'static [u8] {
    requests
        .lock()
        .expect("raw requests")
        .push(uri.path().to_owned());
    FILE
}

/// Runs one check against a commit query that answers `status` and `body`.
async fn check_answered(status: StatusCode, body: &str) -> SiteListUpstreamError {
    let body = body.to_owned();
    let app = Router::new().route(COMMITS_ROUTE, get(move || async move { (status, body) }));
    reader(&spawn(app).await, Duration::from_secs(5))
        .check(&provider(), None)
        .await
        .expect_err("failed check")
}

async fn spawn(app: Router) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind mock upstream");
    let url = format!(
        "http://{}",
        listener.local_addr().expect("mock upstream address")
    );
    tokio::spawn(async move {
        axum::serve(listener, app)
            .await
            .expect("serve mock upstream");
    });
    url
}

fn reader(base_url: &str, request_timeout: Duration) -> SiteListUpstreamReader {
    SiteListUpstreamReader::new(
        &format!("{base_url}/api"),
        &format!("{base_url}/raw"),
        request_timeout,
    )
    .expect("upstream reader")
}

fn provider() -> SiteListProviderConfig {
    SiteListProviderConfig {
        id: "metamask-eth-phishing-detect".to_owned(),
        name: "MetaMask".to_owned(),
        kind: "phishing-hosts".to_owned(),
        adapter: SiteListAdapter::EthPhishingDetect,
        repository: "https://github.com/MetaMask/eth-phishing-detect".to_owned(),
        branch: "main".to_owned(),
        path: "src/config.json".to_owned(),
        license_id: "DBAD-1.2".to_owned(),
        license_url: "https://github.com/MetaMask/eth-phishing-detect/blob/main/LICENSE".to_owned(),
    }
}
