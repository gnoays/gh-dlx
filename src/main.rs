//! gh dlx: fetch, cache, and execute GitHub release binaries using `gh` authentication.
//!
//! stdout belongs to the target executable (e.g. a stdio server), so all of this
//! program's own messages go to stderr (except `--help`, `--version`, `--prefetch`,
//! `--dry-run`, and subcommand output).

mod asset;
mod cache;
mod checksum;
mod cli;
mod exec;
mod gh;
mod platform;
mod unpack;

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, SystemTime};

use asset::{Os, Selection, Want};
use cache::{Cache, Cached, LATEST_TTL, Variant};
use checksum::{Source, Verified};
use cli::{Command, PruneArgs, RunArgs, TagsArgs};

fn main() -> ExitCode {
    let result = match cli::parse(std::env::args_os().skip(1)) {
        Ok(Command::Help) => {
            println!("{}", cli::USAGE);
            return ExitCode::SUCCESS;
        }
        Ok(Command::Version) => {
            println!("gh dlx {}", env!("CARGO_PKG_VERSION"));
            return ExitCode::SUCCESS;
        }
        Ok(Command::Licenses) => {
            print!(
                "{}",
                include_str!(concat!(env!("OUT_DIR"), "/licenses.txt"))
            );
            return ExitCode::SUCCESS;
        }
        Ok(Command::Run(args)) if args.dry_run => dry_run(&args),
        Ok(Command::Run(args)) => match resolve(&args) {
            Ok(exe) if args.prefetch => {
                println!("{}", exe.display());
                Ok(())
            }
            Ok(exe) => return exec::run(&exe, &args.args),
            Err(e) => Err(e),
        },
        Ok(Command::Tags(args)) => tags(&args),
        Ok(Command::Prune(args)) => prune(&args),
        Err(e) => {
            eprintln!("gh dlx: {e}\n\n{}", cli::USAGE);
            return ExitCode::from(2);
        }
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            if !e.is_empty() {
                eprintln!("gh dlx: {e}");
            }
            ExitCode::FAILURE
        }
    }
}

enum Found {
    Cached {
        tag: String,
        how: &'static str,
        cached: Cached,
    },
    Release {
        how: &'static str,
        release: gh::Release,
    },
}

/// When `record` is false (dry run), the `latest` cache entry is not updated.
fn find(args: &RunArgs, cache: &Cache, variant: &Variant, record: bool) -> Result<Found, String> {
    let spec = &args.spec;

    let (tag, how) = match &spec.tag {
        Some(t) => (Some(t.clone()), "specified"),
        None => match cache.latest() {
            Some((t, age)) if age < LATEST_TTL || args.offline => {
                if let Some(cached) = cache.lookup(&t, variant) {
                    return Ok(Found::Cached {
                        tag: t,
                        how: "latest, from cache",
                        cached,
                    });
                }
                if args.offline {
                    return Err(format!(
                        "{}@{t} is not in cache (--offline)",
                        spec.repo_slug()
                    ));
                }
                // `latest` is not cached for this variant; re-query latest so a failed release cannot pin us for 24h
                (None, "latest, queried GitHub")
            }
            _ => (None, "latest, queried GitHub"),
        },
    };
    if let Some(t) = &tag
        && let Some(cached) = cache.lookup(t, variant)
    {
        return Ok(Found::Cached {
            tag: t.clone(),
            how,
            cached,
        });
    }

    if args.offline {
        return Err(match &tag {
            Some(t) => format!("{}@{t} is not in cache (--offline)", spec.repo_slug()),
            None => format!("{} is not in cache (--offline)", spec.repo_slug()),
        });
    }

    let release = match gh::view_release(spec, tag.as_deref()) {
        Ok(r) => r,
        Err(e) => {
            // Fall back to the previously cached latest tag if checking GitHub fails
            if spec.tag.is_none()
                && let Some((t, _)) = cache.latest()
                && let Some(cached) = cache.lookup(&t, variant)
            {
                eprintln!("gh dlx: warning: {e}; using cached {t}");
                return Ok(Found::Cached {
                    tag: t,
                    how: "latest check failed, using cached tag",
                    cached,
                });
            }
            return Err(e);
        }
    };
    // Only record `latest` once the release is actually cached (in `resolve` after `store`, or here on cache hit)
    if tag.is_none()
        && let Some(cached) = cache.lookup(&release.tag, variant)
    {
        if record {
            cache.set_latest(&release.tag);
        }
        return Ok(Found::Cached {
            tag: release.tag,
            how,
            cached,
        });
    }
    Ok(Found::Release { how, release })
}

fn unsigned_cache_error(label: &str) -> String {
    format!("cached {label} was not verified; pass --allow-unsigned to run it anyway")
}

fn verified_cached(cached: Cached, allow_unsigned: bool, label: &str) -> Result<PathBuf, String> {
    if cached.verified == Verified::Unsigned && !allow_unsigned {
        return Err(unsigned_cache_error(label));
    }
    Ok(cached.path)
}

fn no_source_error(label: &str, asset: &str, files: &[String]) -> String {
    let looked = if files.is_empty() {
        String::new()
    } else {
        format!(" (checked: {})", files.join(", "))
    };
    format!(
        "no checksum available for {asset} in {label}{looked}; pass --allow-unsigned to run without verification"
    )
}

fn host_os(host: Option<&asset::Host>) -> Os {
    host.map(|h| h.os).unwrap_or(if cfg!(windows) {
        Os::Windows
    } else {
        Os::Linux
    })
}

fn resolve(args: &RunArgs) -> Result<PathBuf, String> {
    let spec = &args.spec;
    let bin = args.bin.as_deref();
    let variant = Variant {
        bin,
        asset: args.asset.as_deref(),
    };
    let cache = Cache::new(&cache::root()?, spec);

    let release = match find(args, &cache, &variant, true)? {
        Found::Cached { tag, cached, .. } => {
            let path = verified_cached(
                cached,
                args.allow_unsigned,
                &format!("{}@{tag}", spec.repo_slug()),
            )?;
            cache.touch_used(&tag, &variant);
            return Ok(path);
        }
        Found::Release { release, .. } => release,
    };

    let names: Vec<String> = release.assets.iter().map(|a| a.name.clone()).collect();
    let host = platform::host();
    let label = format!("{}@{}", spec.repo_slug(), release.tag);
    let plan = platform::choose(
        &names,
        &spec.repo,
        bin,
        args.asset.as_deref(),
        host.as_ref(),
        &label,
    )?;
    if let Some(note) = &plan.note {
        eprintln!("gh dlx: note: {note}");
    }
    let source = checksum::source(plan.asset, &release.assets);
    if source == Source::None && !args.allow_unsigned {
        return Err(no_source_error(&label, plan.asset, &[]));
    }

    // Avoid concurrent downloads of the same version; reuse the cached file if another process finished while we waited
    let _lock = cache.lock(&release.tag, &variant, &label)?;
    if let Some(cached) = cache.lookup(&release.tag, &variant) {
        let path = verified_cached(cached, args.allow_unsigned, &label)?;
        if spec.tag.is_none() {
            cache.set_latest(&release.tag);
        }
        return Ok(path);
    }

    let tmp = cache.temp_dir(&release.tag, &variant)?;
    // Fetch small checksum files first so we can fail early before downloading the binary if the entry is missing
    let expected = match &source {
        Source::Digest(hex) => Some((hex.clone(), Verified::Digest)),
        Source::Files(files) => {
            let sums = tmp.path().join("sums");
            std::fs::create_dir_all(&sums)
                .map_err(|e| format!("failed to create {}: {e}", sums.display()))?;
            let mut found = None;
            for f in files {
                gh::download(spec, &release.tag, f, &sums)?;
                found = checksum::read_file(&sums.join(f), f, plan.asset)?;
                if found.is_some() {
                    break;
                }
            }
            match found {
                Some(hex) => Some((hex, Verified::File)),
                None if args.allow_unsigned => None,
                None => return Err(no_source_error(&label, plan.asset, files)),
            }
        }
        Source::None => None,
    };

    eprintln!("gh dlx: fetching {} from {label}...", plan.asset);
    gh::download(spec, &release.tag, plan.asset, tmp.path())?;
    let downloaded = tmp.path().join(plan.asset);
    if !downloaded.is_file() {
        return Err(format!("downloaded asset {} was not found", plan.asset));
    }
    let verified = match &expected {
        Some((hex, how)) => {
            checksum::verify(&downloaded, hex, plan.asset)?;
            *how
        }
        None => {
            eprintln!(
                "gh dlx: warning: running {} without checksum verification (--allow-unsigned)",
                plan.asset
            );
            Verified::Unsigned
        }
    };

    let os = host_os(host.as_ref());
    let program = platform::unpack(
        tmp.path(),
        &plan,
        Want {
            tool: &spec.repo,
            bin,
        },
        os,
    )?;
    let stored = cache.store(&tmp, &release.tag, &variant, &program, verified)?;
    if spec.tag.is_none() {
        cache.set_latest(&release.tag);
    }
    Ok(stored)
}

/// Uses the same exit code as a real run (1 if selection or verification would fail).
fn dry_run(args: &RunArgs) -> Result<(), String> {
    let spec = &args.spec;
    let bin = args.bin.as_deref();
    let variant = Variant {
        bin,
        asset: args.asset.as_deref(),
    };
    let cache = Cache::new(&cache::root()?, spec);
    let mut lines: Vec<(&str, String)> = Vec::new();
    let mut fails = None;

    match find(args, &cache, &variant, false)? {
        Found::Cached { tag, how, cached } => {
            let label = format!("{}@{tag}", spec.repo_slug());
            lines.push(("Tag", format!("{tag} ({how})")));
            lines.push(("Reason", "already cached; skipping selection".into()));
            let check = match cached.verified {
                Verified::Digest => "verified via GitHub digest on download".into(),
                Verified::File => "verified via release checksum file on download".into(),
                Verified::Unsigned if args.allow_unsigned => {
                    "unverified (allowed by --allow-unsigned)".into()
                }
                Verified::Unsigned => {
                    fails = Some(unsigned_cache_error(&label));
                    "unverified (would fail without --allow-unsigned)".to_string()
                }
            };
            lines.push(("Verify", check));
            lines.push(("Program", cached.path.display().to_string()));
            lines.push(("Cache", "hit (no download)".into()));
        }
        Found::Release { how, release } => {
            let names: Vec<String> = release.assets.iter().map(|a| a.name.clone()).collect();
            let host = platform::host();
            let label = format!("{}@{}", spec.repo_slug(), release.tag);
            let plan = platform::choose(
                &names,
                &spec.repo,
                bin,
                args.asset.as_deref(),
                host.as_ref(),
                &label,
            )?;
            lines.push(("Tag", format!("{} ({how})", release.tag)));
            lines.push(("Asset", plan.asset.to_string()));
            lines.push(("Reason", plan.why.to_string()));
            if let Some(note) = &plan.note {
                lines.push(("Note", note.clone()));
            }
            let check = match checksum::source(plan.asset, &release.assets) {
                Source::Digest(hex) => format!("GitHub digest (sha256:{}...)", &hex[..12]),
                Source::Files(files) => format!("{} (checked on download)", files.join(", ")),
                Source::None if args.allow_unsigned => "none (allowed by --allow-unsigned)".into(),
                Source::None => {
                    fails = Some(no_source_error(&label, plan.asset, &[]));
                    "none (would fail without --allow-unsigned)".into()
                }
            };
            lines.push(("Verify", check));
            let os = host_os(host.as_ref());
            lines.push((
                "Program",
                platform::expected_program(
                    &plan,
                    Want {
                        tool: &spec.repo,
                        bin,
                    },
                    os,
                ),
            ));
            lines.push((
                "Cache",
                format!(
                    "miss (path: {})",
                    cache.place(&release.tag, &variant).display()
                ),
            ));
        }
    }
    lines.push(("Args", show_args(&args.args)));

    let width = lines.iter().map(|(k, _)| k.len()).max().unwrap_or(0);
    for (k, v) in &lines {
        println!("{k:width$}: {v}");
    }
    match fails {
        Some(e) => Err(e),
        None => Ok(()),
    }
}

fn show_args(args: &[OsString]) -> String {
    if args.is_empty() {
        return "(none)".into();
    }
    args.iter()
        .map(|a| {
            let s = a.to_string_lossy();
            if s.is_empty() || s.contains(char::is_whitespace) {
                format!("'{s}'")
            } else {
                s.into_owned()
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

fn tags(args: &TagsArgs) -> Result<(), String> {
    let spec = &args.spec;
    let root = cache::root()?;
    let mut rows: Vec<[String; 3]> = Vec::new();

    let releases = gh::list_releases(spec, args.limit)?;
    if releases.is_empty() {
        return Err(format!("no releases found in {}", spec.repo_slug()));
    }
    let latest = gh::latest_tag(spec);
    let host = platform::host();
    let want = Want {
        tool: &spec.repo,
        bin: args.bin.as_deref(),
    };
    for r in releases {
        let mut marks = Vec::new();
        if latest.as_deref() == Some(r.tag.as_str()) {
            marks.push("latest");
        }
        if r.prerelease {
            marks.push("prerelease");
        }
        if cache::has_tag(&root, spec, &r.tag) {
            marks.push("cached");
        }
        if let Some(h) = host.as_ref() {
            match asset::select(r.assets.iter().map(String::as_str), h, want) {
                Selection::Found(_) => {}
                Selection::Ambiguous(_) => marks.push("multiple matching assets"),
                Selection::NotFound(_) => marks.push("no matching asset"),
            }
        } else {
            marks.push("no matching asset");
        }
        rows.push([r.tag, r.published, marks.join(", ")]);
    }

    let width = |i: usize| rows.iter().map(|r| r[i].chars().count()).max().unwrap_or(0);
    let (w0, w1) = (width(0), width(1));
    for r in &rows {
        let line = format!("{:w0$}  {:w1$}  {}", r[0], r[1], r[2]);
        println!("{}", line.trim_end());
    }
    Ok(())
}

fn prune(args: &PruneArgs) -> Result<(), String> {
    let root = cache::root()?;
    let older_than = Duration::from_secs(args.older_than.saturating_mul(24 * 60 * 60));
    let out = cache::prune(&root, older_than, args.dry_run, SystemTime::now());
    let show = |d: &Path| d.strip_prefix(&root).unwrap_or(d).display().to_string();
    let verb = if args.dry_run {
        "would remove"
    } else {
        "removed"
    };
    for d in &out.removed {
        println!("{verb}: {}", show(d));
    }
    for d in &out.busy {
        eprintln!("gh dlx: skipped {} (download in progress)", show(d));
    }
    for (d, err) in &out.failed {
        eprintln!(
            "gh dlx: failed to remove {} (may be in use): {err}",
            show(d)
        );
    }
    let n = out.removed.len();
    let entries = if n == 1 { "entry" } else { "entries" };
    if args.dry_run {
        println!("would remove {n} {entries} (--dry-run)");
    } else {
        println!("removed {n} {entries}");
    }
    if out.failed.is_empty() {
        Ok(())
    } else {
        Err(String::new())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::Spec;

    fn run_args(tag: Option<&str>, offline: bool) -> RunArgs {
        RunArgs {
            spec: Spec {
                owner: "o".into(),
                repo: "r".into(),
                tag: tag.map(String::from),
            },
            bin: None,
            asset: None,
            prefetch: false,
            dry_run: false,
            offline,
            allow_unsigned: false,
            args: Vec::new(),
        }
    }

    fn seed_cache(cache: &Cache, tag: &str, verified: Verified) -> PathBuf {
        let def = Variant::default();
        let tmp = cache.temp_dir(tag, &def).unwrap();
        let bin = tmp.path().join("r");
        std::fs::write(&bin, b"bin").unwrap();
        cache.store(&tmp, tag, &def, &bin, verified).unwrap()
    }

    #[test]
    fn show_args_formats_empty_plain_and_quoted() {
        assert_eq!(show_args(&[]), "(none)");
        let args = [
            OsString::from("--flag"),
            "hello world".into(),
            "".into(),
            "plain".into(),
        ];
        assert_eq!(show_args(&args), "--flag 'hello world' '' plain");
    }

    #[test]
    fn error_messages_format_sources() {
        assert!(unsigned_cache_error("o/r@v1").contains("--allow-unsigned"));
        let plain = no_source_error("o/r@v1", "tool.tar.gz", &[]);
        assert!(plain.contains("tool.tar.gz") && !plain.contains("checked:"));
        let with_files = no_source_error("o/r@v1", "tool.tar.gz", &["checksums.txt".into()]);
        assert!(with_files.contains("checked: checksums.txt"));
    }

    #[test]
    fn verified_cached_enforces_allow_unsigned() {
        let p = PathBuf::from("bin");
        assert_eq!(
            verified_cached(
                Cached {
                    path: p.clone(),
                    verified: Verified::Digest
                },
                false,
                "o/r@v1"
            )
            .unwrap(),
            p
        );
        assert!(
            verified_cached(
                Cached {
                    path: p.clone(),
                    verified: Verified::Unsigned
                },
                false,
                "o/r@v1"
            )
            .is_err()
        );
        assert_eq!(
            verified_cached(
                Cached {
                    path: p.clone(),
                    verified: Verified::Unsigned
                },
                true,
                "o/r@v1"
            )
            .unwrap(),
            p
        );
    }

    #[test]
    fn find_hits_cache_and_respects_offline() {
        let root = cache::test_dir("main-find");
        let args = run_args(Some("v1"), false);
        let cache = Cache::new(root.path(), &args.spec);
        let def = Variant::default();
        let cached_path = seed_cache(&cache, "v1", Verified::Digest);

        match find(&args, &cache, &def, true).unwrap() {
            Found::Cached { tag, cached, .. } => {
                assert_eq!(tag, "v1");
                assert_eq!(cached.path, cached_path);
            }
            Found::Release { .. } => panic!("expected cache hit"),
        }

        cache.set_latest("v1");
        let latest_args = run_args(None, false);
        match find(&latest_args, &cache, &def, true).unwrap() {
            Found::Cached { tag, .. } => assert_eq!(tag, "v1"),
            Found::Release { .. } => panic!("expected latest cache hit"),
        }

        // Expired `latest` still resolves from cache under `--offline`
        std::fs::write(root.path().join("o").join("r").join("latest"), "v1\n1\n").unwrap();
        let offline_latest = run_args(None, true);
        match find(&offline_latest, &cache, &def, true).unwrap() {
            Found::Cached { tag, .. } => assert_eq!(tag, "v1"),
            Found::Release { .. } => panic!("expected offline latest cache hit"),
        }

        let miss_tag = run_args(Some("v2"), true);
        assert!(
            find(&miss_tag, &cache, &def, true)
                .err()
                .unwrap()
                .contains("--offline")
        );
        std::fs::remove_file(root.path().join("o").join("r").join("latest")).unwrap();
        assert!(
            find(&offline_latest, &cache, &def, true)
                .err()
                .unwrap()
                .contains("--offline")
        );
    }
}
