//! SHA-256 checksum verification.
//!
//! Checksum sources are checked in priority order, using the first one found:
//! 1. GitHub release asset digest (`sha256:...`)
//! 2. Sidecar checksum file in the same release (`<asset>.sha256` / `<asset>.sha256sum`)
//! 3. Checksum list file in the same release (`SHA256SUMS`, `*_SHA256SUMS`, `SHASUMS256.txt`, `checksums.txt`,
//!    `*_checksums.txt`, etc.), in `sha256sum` format or the BSD tag format `SHA256 (<name>) = <hash>`
//!
//! Files are fetched in priority order and scanning stops once an entry for the asset is found.
//!
//! Only SHA-256 is supported. Other digests (such as `md5:`), `SHA512SUMS`, and signatures are ignored.

use std::fs;
use std::io::Read;
use std::path::Path;

use sha2::{Digest, Sha256};

use crate::gh::Asset;

#[derive(Debug, PartialEq, Eq)]
pub enum Source {
    /// 64 lowercase hex characters
    Digest(String),
    /// Priority-ordered candidate checksum files
    Files(Vec<String>),
    None,
}

/// Persisted in the first line of `.verified`
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verified {
    Digest,
    File,
    Unsigned,
}

impl Verified {
    pub fn as_str(self) -> &'static str {
        match self {
            Verified::Digest => "digest",
            Verified::File => "file",
            Verified::Unsigned => "unsigned",
        }
    }

    pub fn parse(s: &str) -> Verified {
        match s.trim() {
            "digest" => Verified::Digest,
            "file" => Verified::File,
            // Treat unknown or empty values as unverified
            _ => Verified::Unsigned,
        }
    }
}

pub fn source(asset: &str, assets: &[Asset]) -> Source {
    if let Some(hex) = assets
        .iter()
        .find(|a| a.name == asset)
        .and_then(|a| a.digest.as_deref())
        .and_then(|d| d.strip_prefix("sha256:"))
        .filter(|h| is_sha256(h))
    {
        return Source::Digest(hex.to_ascii_lowercase());
    }
    // `.sha256` before `.sha256sum`, whatever the case of the extension
    let mut files: Vec<String> = assets
        .iter()
        .filter(|a| is_sidecar(&a.name, asset))
        .map(|a| a.name.clone())
        .collect();
    files.sort_by_key(|f| f.len());
    files.extend(
        assets
            .iter()
            .filter(|a| a.name != asset && is_list(&a.name))
            .map(|a| a.name.clone()),
    );
    if files.is_empty() {
        Source::None
    } else {
        Source::Files(files)
    }
}

pub fn is_list(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    [
        "sha256sums",
        "sha256sums.txt",
        "sha256sum.txt",
        "shasums256.txt",
        "checksums.txt",
    ]
    .iter()
    .any(|l| {
        n.strip_suffix(l)
            .is_some_and(|p| p.is_empty() || p.ends_with(['_', '-', '.']))
    }) || (n.starts_with("checksums-") && n.ends_with(".txt"))
}

pub fn is_sidecar(name: &str, asset: &str) -> bool {
    name.strip_prefix(asset).is_some_and(|rest| {
        rest.eq_ignore_ascii_case(".sha256") || rest.eq_ignore_ascii_case(".sha256sum")
    })
}

fn is_sha256(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Parses a `sha256sum`-style line (`<hash>  <name>` or `<hash> *<name>`) or a BSD tag line
/// (`SHA256 (<name>) = <hash>`, also OpenSSL's `SHA2-256(<name>)= <hash>`) into `(name, hash)`
fn parse_line(line: &str) -> Option<(&str, &str)> {
    let line = line.trim();
    if let Some(rest) = line
        .strip_prefix("SHA256")
        .or_else(|| line.strip_prefix("SHA2-256"))
    {
        let (name, hash) = rest.trim_start().strip_prefix('(')?.rsplit_once(')')?;
        return Some((name, hash.trim_start().strip_prefix('=')?.trim()));
    }
    let (hash, name) = line.trim().split_once(char::is_whitespace)?;
    let name = name.trim_start();
    Some((name.strip_prefix('*').unwrap_or(name), hash))
}

fn base_name(name: &str) -> &str {
    name.rsplit(['/', '\\']).next().unwrap_or(name)
}

/// For sidecar `.sha256` files, a single bare hash line is also accepted.
pub fn find_in(text: &str, asset: &str, sidecar: bool) -> Option<String> {
    let mut lines = text.lines().map(str::trim).filter(|l| !l.is_empty());
    if sidecar {
        let all: Vec<&str> = lines.clone().collect();
        if let [only] = all[..]
            && is_sha256(only)
        {
            return Some(only.to_ascii_lowercase());
        }
    }
    lines.find_map(|l| {
        let (name, hash) = parse_line(l)?;
        (base_name(name) == asset && is_sha256(hash)).then(|| hash.to_ascii_lowercase())
    })
}

pub fn read_file(path: &Path, file: &str, asset: &str) -> Result<Option<String>, String> {
    let bytes = fs::read(path).map_err(|e| format!("failed to read {file}: {e}"))?;
    Ok(find_in(
        &String::from_utf8_lossy(&bytes),
        asset,
        is_sidecar(file, asset),
    ))
}

pub fn verify(path: &Path, expected: &str, asset: &str) -> Result<(), String> {
    let mut file =
        fs::File::open(path).map_err(|e| format!("failed to open {}: {e}", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|e| format!("failed to read {}: {e}", path.display()))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let actual: String = hasher
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    if !actual.eq_ignore_ascii_case(expected) {
        return Err(format!(
            "checksum mismatch for {asset} (file may be tampered or corrupted)\n  expected: {expected}\n  actual:   {actual}"
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const H: &str = "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824";
    const H2: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

    fn assets(v: &[(&str, Option<&str>)]) -> Vec<Asset> {
        v.iter()
            .map(|(n, d)| Asset {
                name: n.to_string(),
                digest: d.map(String::from),
            })
            .collect()
    }

    #[test]
    fn digest_comes_first() {
        let d = format!("sha256:{}", H.to_uppercase());
        let a = assets(&[("t.tar.gz", Some(&d)), ("checksums.txt", None)]);
        assert_eq!(source("t.tar.gz", &a), Source::Digest(H.into()));
    }

    #[test]
    fn other_digests_do_not_count() {
        let a = assets(&[("t.tar.gz", Some("md5:abc")), ("x", Some("sha256:short"))]);
        assert_eq!(source("t.tar.gz", &a), Source::None);
        assert_eq!(source("x", &a), Source::None);
    }

    #[test]
    fn sidecar_then_lists() {
        let a = assets(&[
            ("tool_checksums.txt", None),
            ("t.tar.gz", None),
            ("t.tar.gz.sha256", None),
            ("SHA256SUMS", None),
            ("SHA512SUMS", None),
            ("t.tar.gz.sig", None),
        ]);
        let want = vec![
            "t.tar.gz.sha256".to_string(),
            "tool_checksums.txt".into(),
            "SHA256SUMS".into(),
        ];
        assert_eq!(source("t.tar.gz", &a), Source::Files(want));
    }

    #[test]
    fn sidecar_extension_case() {
        let a = assets(&[
            ("t.zip", None),
            ("t.zip.SHA256SUM", None),
            ("t.zip.SHA256", None),
            ("T.zip.sha256", None),
        ]);
        assert_eq!(
            source("t.zip", &a),
            Source::Files(vec!["t.zip.SHA256".into(), "t.zip.SHA256SUM".into()])
        );
        assert!(is_sidecar("t.zip.Sha256", "t.zip"));
    }

    #[test]
    fn bsd_tag_lines() {
        let text = format!("SHA256 (other.zip) = {H2}\nSHA256 (t (1).tar.gz) = {H}\n");
        assert_eq!(find_in(&text, "t (1).tar.gz", false).as_deref(), Some(H));
        let openssl = format!("SHA2-256(t.tar.gz)= {H}\n");
        assert_eq!(find_in(&openssl, "t.tar.gz", false).as_deref(), Some(H));
        let sha512 = format!("SHA512 (t.tar.gz) = {H}\n");
        assert!(find_in(&sha512, "t.tar.gz", false).is_none());
    }

    #[test]
    fn list_names() {
        for n in [
            "SHA256SUMS",
            "sha256sums.txt",
            "sha256sum.txt",
            "Checksums.txt",
            "gh_2.63.0_checksums.txt",
            "tool-1.0-checksums.txt",
            "checksums-1.0.txt",
            "SHASUMS256.txt",
            "terraform_1.9.0_SHA256SUMS",
            "tool-1.0-sha256sums.txt",
        ] {
            assert!(is_list(n), "{n}");
        }
        for n in [
            "SHA512SUMS",
            "checksums.txt.sig",
            "checksums",
            "notes.txt",
            "mychecksums.txt",
            "SHASUMS256.txt.asc",
        ] {
            assert!(!is_list(n), "{n}");
        }
    }

    #[test]
    fn line_formats() {
        let text = format!("# comment\n{H2}  other.zip\n{H} *dist/t.tar.gz\nbroken line\n");
        assert_eq!(find_in(&text, "t.tar.gz", false).as_deref(), Some(H));
        assert_eq!(
            find_in(&format!("{H} t.tar.gz\n"), "t.tar.gz", false).as_deref(),
            Some(H)
        );
        // Exact filename match only; reject truncated hashes
        assert!(find_in(&format!("{H}  t.tar.gz.sig\n"), "t.tar.gz", false).is_none());
        assert!(find_in("abcd  t.tar.gz\n", "t.tar.gz", false).is_none());
        // Sidecar .sha256 files may contain only a bare hash
        assert_eq!(
            find_in(&format!("{H}\n"), "t.tar.gz", true).as_deref(),
            Some(H)
        );
        assert!(find_in(&format!("{H}\n"), "t.tar.gz", false).is_none());
    }

    #[test]
    fn reads_downloaded_files() {
        let d = crate::cache::test_dir("sum-files");
        fs::write(d.path().join("b.txt"), format!("{H}  t\n{H2}  u\n")).unwrap();
        fs::write(d.path().join("t.sha256"), format!("{H}\n")).unwrap();
        assert_eq!(
            read_file(&d.path().join("b.txt"), "b.txt", "u")
                .unwrap()
                .as_deref(),
            Some(H2)
        );
        assert_eq!(
            read_file(&d.path().join("t.sha256"), "t.sha256", "t")
                .unwrap()
                .as_deref(),
            Some(H)
        );
        assert_eq!(
            read_file(&d.path().join("b.txt"), "b.txt", "zzz").unwrap(),
            None
        );
        assert!(read_file(&d.path().join("none"), "none", "t").is_err());
    }

    #[test]
    fn verify_file() {
        let d = crate::cache::test_dir("sum-verify");
        let f = d.path().join("f");
        fs::write(&f, b"hello").unwrap();
        assert!(verify(&f, H, "f").is_ok());
        assert!(verify(&f, &H.to_uppercase(), "f").is_ok());
        fs::write(&f, b"tampered").unwrap();
        assert!(
            verify(&f, H, "f")
                .unwrap_err()
                .contains("checksum mismatch")
        );
    }

    #[test]
    fn verified_roundtrip() {
        for v in [Verified::Digest, Verified::File, Verified::Unsigned] {
            assert_eq!(Verified::parse(v.as_str()), v);
        }
        assert_eq!(Verified::parse(""), Verified::Unsigned);
    }
}
