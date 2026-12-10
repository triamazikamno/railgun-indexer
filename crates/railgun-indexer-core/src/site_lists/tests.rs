use super::*;
use crate::manifest::decode_phishing_hosts_snapshot;

const UPSTREAM: &str = r#"{
    "version": 2,
    "tolerance": 1,
    "fuzzylist": ["metamask.io"],
    "whitelist": ["zeta.example", "alpha.example", "zeta.example"],
    "blacklist": ["sites.google.com/view/example", "b.example", "B.example", "a.example", "b.example"],
    "added": {"ignored": true}
}"#;

#[test]
fn eth_phishing_detect_snapshot_is_a_sorted_verbatim_copy() {
    let encoded = SiteListAdapter::EthPhishingDetect
        .convert(UPSTREAM.as_bytes())
        .expect("convert upstream file");

    let snapshot = decode_phishing_hosts_snapshot(&encoded.bytes).expect("decode snapshot");
    assert_eq!(
        snapshot.encoding_version,
        PHISHING_HOSTS_SNAPSHOT_ENCODING_VERSION
    );
    assert_eq!(
        snapshot.blocked,
        [
            "B.example",
            "a.example",
            "b.example",
            "sites.google.com/view/example"
        ]
    );
    assert_eq!(snapshot.allowed, ["alpha.example", "zeta.example"]);
    // The snapshot JSON holds only these keys, so no fuzzy list or tolerance.
    let decoded: serde_json::Map<String, serde_json::Value> =
        serde_json::from_slice(&zstd::decode_all(encoded.bytes.as_slice()).expect("decompress"))
            .expect("snapshot JSON");
    let mut keys = decoded.keys().map(String::as_str).collect::<Vec<_>>();
    keys.sort_unstable();
    assert_eq!(keys, ["allowed", "blocked", "encoding_version"]);

    let reordered = br#"{"whitelist":["alpha.example","zeta.example"],"blacklist":["b.example","a.example","sites.google.com/view/example","B.example"]}"#;
    let again = SiteListAdapter::EthPhishingDetect
        .convert(reordered)
        .expect("convert reordered upstream file");
    assert_eq!(again, encoded);
}

#[test]
fn eth_phishing_detect_lists_that_are_not_lists_of_strings_fail_the_conversion() {
    for upstream in [
        r#"{"whitelist": []}"#,
        r#"{"blacklist": ["a.example", 1], "whitelist": []}"#,
        r#"{"blacklist": "a.example", "whitelist": []}"#,
        r#"{"blacklist": [], "whitelist": [null]}"#,
        "not json",
    ] {
        let error = SiteListAdapter::EthPhishingDetect
            .convert(upstream.as_bytes())
            .expect_err("malformed upstream file");
        assert!(
            matches!(error, SiteListConversionError::Upstream(_)),
            "{upstream}: {error:?}"
        );
    }
}
