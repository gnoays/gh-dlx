//! Invoking the `gh` CLI.
//!
//! Authentication, GHES, and proxy settings are delegated to `gh`.
//! stdin is not inherited (so stdio traffic is never consumed); stdout is captured or discarded.
//! stderr from `gh` is inherited directly so users see its error messages.

use std::ffi::OsString;
use std::path::Path;
use std::process::{Command, Stdio};

use crate::cli::Spec;

pub struct Release {
    pub tag: String,
    pub assets: Vec<Asset>,
}

pub struct Asset {
    pub name: String,
    /// e.g. `sha256:5d5a...`; may be absent on older releases
    pub digest: Option<String>,
}

fn gh() -> Command {
    let exe = std::env::var_os("GH_PATH")
        .filter(|p| !p.is_empty())
        .unwrap_or_else(|| OsString::from("gh"));
    let mut cmd = Command::new(exe);
    cmd.env("GH_NO_UPDATE_NOTIFIER", "1")
        .env("GH_PROMPT_DISABLED", "1")
        .stdin(Stdio::null())
        .stderr(Stdio::inherit());
    cmd
}

pub fn view_release(spec: &Spec, tag: Option<&str>) -> Result<Release, String> {
    let mut cmd = gh();
    cmd.args([
        "release",
        "view",
        "--repo",
        &spec.repo_slug(),
        "--json",
        "tagName,assets",
    ]);
    // Pass the tag after `--` so a tag starting with `-` is not parsed as a flag
    if let Some(t) = tag {
        cmd.args(["--", t]);
    }
    let out = cmd
        .stdout(Stdio::piped())
        .output()
        .map_err(|e| format!("failed to run gh (is gh installed?): {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "failed to fetch release metadata for {}",
            describe(spec, tag)
        ));
    }
    parse_release(&out.stdout)
}

fn describe(spec: &Spec, tag: Option<&str>) -> String {
    match tag {
        Some(t) => format!("{}@{t}", spec.repo_slug()),
        None => format!("{} (latest)", spec.repo_slug()),
    }
}

pub fn parse_release(json: &[u8]) -> Result<Release, String> {
    let v: serde_json::Value =
        serde_json::from_slice(json).map_err(|e| format!("failed to parse gh output: {e}"))?;
    let tag = v["tagName"]
        .as_str()
        .ok_or("missing tagName in gh output")?
        .to_string();
    let assets = v["assets"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|x| {
                    Some(Asset {
                        name: x["name"].as_str()?.to_string(),
                        digest: x["digest"]
                            .as_str()
                            .filter(|d| !d.is_empty())
                            .map(String::from),
                    })
                })
                .collect()
        })
        .unwrap_or_default();
    Ok(Release { tag, assets })
}

pub struct ReleaseInfo {
    pub tag: String,
    /// `YYYY-MM-DD`, or empty if unpublished
    pub published: String,
    pub prerelease: bool,
    pub assets: Vec<String>,
}

pub fn list_releases(spec: &Spec, limit: usize) -> Result<Vec<ReleaseInfo>, String> {
    let path = format!("repos/{}/releases?per_page={limit}", spec.repo_slug());
    let res = gh()
        .args(["api", "-X", "GET", &path])
        .stdout(Stdio::piped())
        .output()
        .map_err(|e| format!("failed to run gh (is gh installed?): {e}"))?;
    if !res.status.success() {
        return Err(format!("failed to list releases for {}", spec.repo_slug()));
    }
    parse_releases(&res.stdout)
}

pub fn latest_tag(spec: &Spec) -> Option<String> {
    let res = gh()
        .args([
            "api",
            &format!("repos/{}/releases/latest", spec.repo_slug()),
        ])
        .stdout(Stdio::piped())
        // Suppress gh stderr because repositories without a latest release return 404
        .stderr(Stdio::null())
        .output()
        .ok()?;
    let v: serde_json::Value = serde_json::from_slice(&res.stdout).ok()?;
    res.status
        .success()
        .then(|| v["tag_name"].as_str().map(String::from))
        .flatten()
}

pub fn parse_releases(json: &[u8]) -> Result<Vec<ReleaseInfo>, String> {
    let v: serde_json::Value =
        serde_json::from_slice(json).map_err(|e| format!("failed to parse gh output: {e}"))?;
    let arr = v.as_array().ok_or("gh output is not a list of releases")?;
    Ok(arr
        .iter()
        .filter(|r| !r["draft"].as_bool().unwrap_or(false))
        .filter_map(|r| {
            Some(ReleaseInfo {
                tag: r["tag_name"].as_str()?.to_string(),
                published: r["published_at"]
                    .as_str()
                    .and_then(|d| d.get(..10))
                    .unwrap_or("")
                    .to_string(),
                prerelease: r["prerelease"].as_bool().unwrap_or(false),
                assets: r["assets"]
                    .as_array()
                    .map(|a| {
                        a.iter()
                            .filter_map(|x| x["name"].as_str().map(String::from))
                            .collect()
                    })
                    .unwrap_or_default(),
            })
        })
        .collect())
}

/// Escapes glob metacharacters (`*`, `?`, `[`) for `gh release download --pattern`.
fn escape_glob(asset: &str) -> String {
    asset
        .chars()
        .map(|c| {
            if "*?[".contains(c) {
                format!("[{c}]")
            } else {
                c.to_string()
            }
        })
        .collect()
}

pub fn download(spec: &Spec, tag: &str, asset: &str, dir: &Path) -> Result<(), String> {
    let pattern = escape_glob(asset);
    let status = gh()
        .args([
            "release",
            "download",
            "--repo",
            &spec.repo_slug(),
            "--pattern",
            &pattern,
            "--dir",
        ])
        .arg(dir)
        // The tag comes from the release; pass it after `--` so one starting with `-` is not parsed as a flag
        .args(["--", tag])
        .stdout(Stdio::null())
        .status()
        .map_err(|e| format!("failed to run gh: {e}"))?;
    if !status.success() {
        return Err(format!("failed to download {asset}"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_gh_json() {
        let r = parse_release(
            br#"{"tagName":"v1","assets":[
                {"name":"a-linux-amd64","digest":"sha256:ab"},
                {"name":"b","digest":""},
                {"name":"c"}]}"#,
        )
        .unwrap();
        assert_eq!(r.tag, "v1");
        assert_eq!(r.assets.len(), 3);
        assert_eq!(r.assets[0].digest.as_deref(), Some("sha256:ab"));
        assert!(r.assets[1].digest.is_none() && r.assets[2].digest.is_none());
    }

    #[test]
    fn parses_release_list() {
        let r = parse_releases(
            br#"[
                {"tag_name":"v2","published_at":"2026-12-01T10:00:00Z","prerelease":true,"draft":false,"assets":[{"name":"a"}]},
                {"tag_name":"v3-draft","published_at":null,"prerelease":false,"draft":true,"assets":[]},
                {"tag_name":"v1","published_at":"2026-11-01T10:00:00Z","prerelease":false,"draft":false,"assets":[]}
            ]"#,
        )
        .unwrap();
        assert_eq!(
            r.iter().map(|x| x.tag.as_str()).collect::<Vec<_>>(),
            ["v2", "v1"]
        );
        assert_eq!(
            (r[0].published.as_str(), r[0].prerelease, r[0].assets.len()),
            ("2026-12-01", true, 1)
        );
        assert!(parse_releases(b"{}").is_err());
    }

    #[test]
    fn no_assets_is_ok() {
        assert!(
            parse_release(br#"{"tagName":"v1","assets":[]}"#)
                .unwrap()
                .assets
                .is_empty()
        );
        assert!(parse_release(br#"{"assets":[]}"#).is_err());
    }

    #[test]
    fn escapes_glob_metacharacters() {
        assert_eq!(
            escape_glob("tool-linux-amd64.tar.gz"),
            "tool-linux-amd64.tar.gz"
        );
        assert_eq!(escape_glob("a*b?c[1]d"), "a[*]b[?]c[[]1]d");
    }
}
