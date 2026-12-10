use std::time::Duration;

use reqwest::header::ACCEPT;
use reqwest::{Client, RequestBuilder, StatusCode, Url};
use serde::Deserialize;
use thiserror::Error;

use super::github_repository;
use crate::config::SiteListProviderConfig;
use crate::manifest::SiteListUpstream;

const GITHUB_API_BASE_URL: &str = "https://api.github.com";
const GITHUB_RAW_BASE_URL: &str = "https://raw.githubusercontent.com";
const GITHUB_API_ACCEPT: &str = "application/vnd.github+json";
/// GitHub rejects requests without a user agent.
const USER_AGENT: &str = "railgun-indexer-site-lists/0.1";
const REQUEST_TIMEOUT: Duration = Duration::from_secs(60);
const COMMITS_RESPONSE_MAX_BYTES: usize = 1024 * 1024;
/// The upstream file also holds what a snapshot leaves out, such as a fuzzy list.
const FILE_MAX_BYTES: usize = 64 * 1024 * 1024;

/// Reads a provider's file at the latest commit that changed it, with unauthenticated requests
/// bounded in time and size.
#[derive(Debug, Clone)]
pub struct SiteListUpstreamReader {
    client: Client,
    api_base_url: Url,
    raw_base_url: Url,
}

/// A successful upstream check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SiteListUpstreamCheck {
    /// The pinned commit is still the latest that changed the file, so nothing was downloaded.
    Unchanged { commit: String },
    /// The file at the latest commit that changed it.
    Changed { commit: String, file: Vec<u8> },
}

#[derive(Deserialize)]
struct CommitSummary {
    sha: String,
}

impl SiteListUpstreamReader {
    /// Reads from GitHub's API and raw file host.
    pub fn github() -> Result<Self, SiteListUpstreamError> {
        Self::new(GITHUB_API_BASE_URL, GITHUB_RAW_BASE_URL, REQUEST_TIMEOUT)
    }

    /// `request_timeout` bounds each request from connecting until its body is read.
    pub fn new(
        api_base_url: &str,
        raw_base_url: &str,
        request_timeout: Duration,
    ) -> Result<Self, SiteListUpstreamError> {
        let parse = |url: &str| {
            Url::parse(url).map_err(|_| SiteListUpstreamError::InvalidBaseUrl(url.to_owned()))
        };
        Ok(Self {
            client: Client::builder()
                .user_agent(USER_AGENT)
                .timeout(request_timeout)
                .build()?,
            api_base_url: parse(api_base_url)?,
            raw_base_url: parse(raw_base_url)?,
        })
    }

    /// Finds the latest commit on the provider's branch that changed its file, and downloads the
    /// file at exactly that commit unless it is `pinned_commit`, whose snapshot is still pinned.
    pub async fn check(
        &self,
        provider: &SiteListProviderConfig,
        pinned_commit: Option<&str>,
    ) -> Result<SiteListUpstreamCheck, SiteListUpstreamError> {
        let commit = self.latest_commit(provider).await?;
        if pinned_commit == Some(commit.as_str()) {
            return Ok(SiteListUpstreamCheck::Unchanged { commit });
        }
        let upstream = SiteListUpstream {
            repository: provider.repository.clone(),
            path: provider.path.clone(),
            commit,
        };
        let file = self.read_file(&upstream).await?;
        Ok(SiteListUpstreamCheck::Changed {
            commit: upstream.commit,
            file,
        })
    }

    /// The upstream file at exactly the named commit, as a manifest entry names it.
    pub async fn read_file(
        &self,
        upstream: &SiteListUpstream,
    ) -> Result<Vec<u8>, SiteListUpstreamError> {
        let (owner, name) = parse_repository(&upstream.repository)?;
        let mut url = self.raw_base_url.clone();
        url.path_segments_mut()
            .map_err(|()| SiteListUpstreamError::InvalidBaseUrl(self.raw_base_url.to_string()))?
            .pop_if_empty()
            .extend([owner, name, upstream.commit.as_str()])
            .extend(upstream.path.split('/'));
        read_bounded(self.client.get(url), FILE_MAX_BYTES).await
    }

    async fn latest_commit(
        &self,
        provider: &SiteListProviderConfig,
    ) -> Result<String, SiteListUpstreamError> {
        let (owner, name) = parse_repository(&provider.repository)?;
        let mut url = self.api_base_url.clone();
        url.path_segments_mut()
            .map_err(|()| SiteListUpstreamError::InvalidBaseUrl(self.api_base_url.to_string()))?
            .pop_if_empty()
            .extend(["repos", owner, name, "commits"]);
        url.query_pairs_mut()
            .append_pair("sha", &provider.branch)
            .append_pair("path", &provider.path)
            .append_pair("per_page", "1");
        let body = read_bounded(
            self.client.get(url).header(ACCEPT, GITHUB_API_ACCEPT),
            COMMITS_RESPONSE_MAX_BYTES,
        )
        .await?;
        let commits: Vec<CommitSummary> = serde_json::from_slice(&body)?;
        let sha = commits
            .into_iter()
            .next()
            .ok_or(SiteListUpstreamError::NoCommit)?
            .sha;
        // The id goes into the manifest and the file URL.
        if sha.is_empty() || !sha.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err(SiteListUpstreamError::InvalidCommit);
        }
        Ok(sha)
    }
}

fn parse_repository(repository: &str) -> Result<(&str, &str), SiteListUpstreamError> {
    github_repository(repository)
        .ok_or_else(|| SiteListUpstreamError::InvalidRepository(repository.to_owned()))
}

/// Abandons the body once it exceeds `max_bytes`.
async fn read_bounded(
    request: RequestBuilder,
    max_bytes: usize,
) -> Result<Vec<u8>, SiteListUpstreamError> {
    let mut response = request.send().await?;
    let status = response.status();
    if !status.is_success() {
        return Err(SiteListUpstreamError::Status(status));
    }
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        if body.len() + chunk.len() > max_bytes {
            return Err(SiteListUpstreamError::TooLarge { max_bytes });
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

#[derive(Debug, Error)]
pub enum SiteListUpstreamError {
    #[error("site list upstream base URL {0} cannot hold a path")]
    InvalidBaseUrl(String),
    #[error("site list repository {0} is not a https://github.com/<owner>/<repo> URL")]
    InvalidRepository(String),
    #[error("site list upstream request failed")]
    Request(#[from] reqwest::Error),
    #[error("site list upstream answered with HTTP status {0}")]
    Status(StatusCode),
    #[error("site list upstream response exceeds {max_bytes} bytes")]
    TooLarge { max_bytes: usize },
    #[error("site list upstream commit list is not valid JSON")]
    Json(#[from] serde_json::Error),
    #[error("site list upstream names no commit that changed the file")]
    NoCommit,
    #[error("site list upstream commit id is not hexadecimal")]
    InvalidCommit,
}

#[cfg(test)]
mod tests;
