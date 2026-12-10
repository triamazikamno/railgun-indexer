//! Upstream site lists: reading a provider's file at a named commit and converting it into the
//! shared snapshot.

mod upstream;

pub use upstream::{SiteListUpstreamCheck, SiteListUpstreamError, SiteListUpstreamReader};

use serde::Deserialize;
use thiserror::Error;

use crate::manifest::{
    EncodedSiteListSnapshot, PHISHING_HOSTS_SNAPSHOT_ENCODING_VERSION, PhishingHostsSnapshot,
    SITE_LIST_KIND_PHISHING_HOSTS, SiteListsError, encode_phishing_hosts_snapshot,
};

const GITHUB_REPOSITORY_PREFIX: &str = "https://github.com/";

/// The upstream file format of a provider.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SiteListAdapter {
    /// `src/config.json` of `MetaMask/eth-phishing-detect`.
    EthPhishingDetect,
}

impl SiteListAdapter {
    /// The list kind of the snapshots this adapter produces.
    #[must_use]
    pub const fn kind(self) -> &'static str {
        match self {
            Self::EthPhishingDetect => SITE_LIST_KIND_PHISHING_HOSTS,
        }
    }

    /// The encoding version of the snapshots this adapter produces.
    #[must_use]
    pub const fn encoding_version(self) -> u16 {
        match self {
            Self::EthPhishingDetect => PHISHING_HOSTS_SNAPSHOT_ENCODING_VERSION,
        }
    }

    /// Converts one upstream file into its encoded snapshot. Files with the same entries give
    /// identical bytes.
    pub fn convert(self, file: &[u8]) -> Result<EncodedSiteListSnapshot, SiteListConversionError> {
        match self {
            Self::EthPhishingDetect => convert_eth_phishing_detect(file),
        }
    }
}

/// The lists a snapshot copies from `eth-phishing-detect`. The fuzzy list, tolerance, version and
/// any other field are ignored.
#[derive(Deserialize)]
struct EthPhishingDetectConfig {
    blacklist: Vec<String>,
    whitelist: Vec<String>,
}

/// Copies entries verbatim; the encoder removes duplicates and sorts each list bytewise.
fn convert_eth_phishing_detect(
    file: &[u8],
) -> Result<EncodedSiteListSnapshot, SiteListConversionError> {
    let config: EthPhishingDetectConfig =
        serde_json::from_slice(file).map_err(SiteListConversionError::Upstream)?;
    Ok(encode_phishing_hosts_snapshot(&PhishingHostsSnapshot {
        encoding_version: PHISHING_HOSTS_SNAPSHOT_ENCODING_VERSION,
        blocked: config.blacklist,
        allowed: config.whitelist,
    })?)
}

/// Owner and repository name of exactly `https://github.com/<owner>/<repo>`.
pub(crate) fn github_repository(url: &str) -> Option<(&str, &str)> {
    let (owner, name) = url
        .strip_prefix(GITHUB_REPOSITORY_PREFIX)?
        .split_once('/')?;
    (is_github_name(owner) && is_github_name(name)).then_some((owner, name))
}

fn is_github_name(name: &str) -> bool {
    !matches!(name, "" | "." | "..")
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
}

#[derive(Debug, Error)]
pub enum SiteListConversionError {
    #[error("upstream file is not JSON with `blacklist` and `whitelist` lists of strings")]
    Upstream(#[source] serde_json::Error),
    #[error("site list snapshot encoding failed")]
    Snapshot(#[from] SiteListsError),
}

#[cfg(test)]
mod tests;
