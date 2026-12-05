//! Command-line argument parsing.
//!
//! Flags for `dlx` may only appear before `OWNER/REPO[@TAG]`.
//! Everything after is forwarded unchanged to the target executable.

use std::ffi::OsString;

pub const USAGE: &str = "\
Fetch, cache, and execute GitHub release binaries using gh authentication.

Flags must appear before OWNER/REPO. Everything after is passed to the executable.

USAGE
  gh dlx [flags] OWNER/REPO[@TAG] [args...]
  gh dlx tags [--limit N] [--bin name] OWNER/REPO
  gh dlx cache prune [--older-than days] [--dry-run]
  gh dlx licenses

AVAILABLE COMMANDS
  tags:         List available release tags (default 30)
  cache prune:  Remove unused cached entries (default 30 days)
  licenses:     Show licenses of gh dlx and bundled third-party software

FLAGS
      --allow-unsigned   Run even if no checksum is available
      --asset file       Specify the release asset name explicitly
  -b, --bin name         Specify the executable name (default: repository name)
      --dry-run          Print what would be fetched and run without executing
      --offline          Use cached binaries only without network access
      --prefetch         Fetch and cache the binary, then print its path
  -h, --help             Show help for command
  -V, --version          Show version

EXAMPLES
  $ gh dlx OWNER/tool@v1.0.0 arg1
  $ gh dlx --bin subtool OWNER/tool@v1.0.0
  $ gh dlx --dry-run OWNER/tool@v1.0.0
  $ gh dlx tags OWNER/tool
  $ gh dlx cache prune --older-than 14";

#[derive(Debug, PartialEq, Eq)]
pub enum Command {
    Help,
    Version,
    Licenses,
    Run(RunArgs),
    Tags(TagsArgs),
    Prune(PruneArgs),
}

#[derive(Debug, PartialEq, Eq)]
pub struct TagsArgs {
    pub spec: Spec,
    pub limit: usize,
    pub bin: Option<String>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct PruneArgs {
    /// Days
    pub older_than: u64,
    pub dry_run: bool,
}

#[derive(Debug, PartialEq, Eq)]
pub struct RunArgs {
    pub spec: Spec,
    pub bin: Option<String>,
    pub asset: Option<String>,
    pub prefetch: bool,
    pub dry_run: bool,
    pub offline: bool,
    pub allow_unsigned: bool,
    pub args: Vec<OsString>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Spec {
    pub owner: String,
    pub repo: String,
    pub tag: Option<String>,
}

impl Spec {
    pub fn repo_slug(&self) -> String {
        format!("{}/{}", self.owner, self.repo)
    }
}

pub fn parse(args: impl IntoIterator<Item = OsString>) -> Result<Command, String> {
    let args: Vec<OsString> = args.into_iter().collect();
    // Subcommand names contain no `/`, so they cannot collide with `OWNER/REPO`
    match args.first().and_then(|a| a.to_str()) {
        Some("tags") => return parse_tags(args.into_iter().skip(1)),
        Some("licenses") => {
            return match args.get(1).and_then(|a| a.to_str()) {
                None => Ok(Command::Licenses),
                Some("-h") | Some("--help") => Ok(Command::Help),
                Some(a) => Err(format!("unexpected argument after `licenses`: {a}")),
            };
        }
        Some("cache") => {
            return match args.get(1).and_then(|a| a.to_str()) {
                Some("prune") => parse_prune(args.into_iter().skip(2)),
                Some("-h") | Some("--help") => Ok(Command::Help),
                _ => Err("expected `prune` after `cache`".into()),
            };
        }
        _ => {}
    }
    parse_run(args)
}

fn parse_run(args: Vec<OsString>) -> Result<Command, String> {
    use lexopt::prelude::*;

    let mut parser = lexopt::Parser::from_args(args);
    let mut bin = None;
    let mut asset = None;
    let mut prefetch = false;
    let mut dry_run = false;
    let mut offline = false;
    let mut allow_unsigned = false;

    while let Some(arg) = parser.next().map_err(|e| e.to_string())? {
        match arg {
            Short('h') | Long("help") => return Ok(Command::Help),
            Short('V') | Long("version") => return Ok(Command::Version),
            Long("prefetch") => prefetch = true,
            Long("dry-run") => dry_run = true,
            Long("offline") => offline = true,
            Long("allow-unsigned") => allow_unsigned = true,
            Short('b') | Long("bin") => {
                let v = parser.value().map_err(|_| "--bin requires a name")?;
                bin = Some(bin_name(v)?);
            }
            Long("asset") => {
                let v = parser.value().map_err(|_| "--asset requires a file name")?;
                asset = Some(asset_name(v)?);
            }
            // First positional argument is OWNER/REPO[@TAG]; forward all remaining arguments as-is
            Value(v) => {
                if dry_run && prefetch {
                    return Err("--dry-run and --prefetch cannot be used together".into());
                }
                let s = v.string().map_err(|e| e.to_string())?;
                let args = parser.raw_args().map_err(|e| e.to_string())?.collect();
                return Ok(Command::Run(RunArgs {
                    spec: parse_spec(&s)?,
                    bin,
                    asset,
                    prefetch,
                    dry_run,
                    offline,
                    allow_unsigned,
                    args,
                }));
            }
            _ => return Err(arg.unexpected().to_string()),
        }
    }
    Err("OWNER/REPO is required".into())
}

fn parse_tags(args: impl IntoIterator<Item = OsString>) -> Result<Command, String> {
    use lexopt::prelude::*;

    let mut parser = lexopt::Parser::from_args(args);
    let mut limit = 30;
    let mut bin = None;
    let mut spec = None;
    while let Some(arg) = parser.next().map_err(|e| e.to_string())? {
        match arg {
            Short('h') | Long("help") => return Ok(Command::Help),
            Long("limit") => {
                let v = parser.value().map_err(|_| "--limit requires a count")?;
                limit = v
                    .to_str()
                    .and_then(|s| s.parse::<usize>().ok())
                    .filter(|n| (1..=100).contains(n))
                    .ok_or("--limit must be a number between 1 and 100")?;
            }
            Short('b') | Long("bin") => {
                let v = parser.value().map_err(|_| "--bin requires a name")?;
                bin = Some(bin_name(v)?);
            }
            Value(v) if spec.is_none() => {
                spec = Some(repo_only(&v.string().map_err(|e| e.to_string())?, "tags")?)
            }
            _ => return Err(arg.unexpected().to_string()),
        }
    }
    let spec = spec.ok_or("tags requires OWNER/REPO")?;
    Ok(Command::Tags(TagsArgs { spec, limit, bin }))
}

fn parse_prune(args: impl IntoIterator<Item = OsString>) -> Result<Command, String> {
    use lexopt::prelude::*;

    let mut parser = lexopt::Parser::from_args(args);
    let mut out = PruneArgs {
        older_than: 30,
        dry_run: false,
    };
    while let Some(arg) = parser.next().map_err(|e| e.to_string())? {
        match arg {
            Short('h') | Long("help") => return Ok(Command::Help),
            Long("older-than") => {
                let v = parser
                    .value()
                    .map_err(|_| "--older-than requires a number of days")?;
                out.older_than = v
                    .to_str()
                    .and_then(|s| s.parse().ok())
                    .ok_or("--older-than must be a number of days")?;
            }
            Long("dry-run") => out.dry_run = true,
            _ => return Err(arg.unexpected().to_string()),
        }
    }
    Ok(Command::Prune(out))
}

fn repo_only(s: &str, cmd: &str) -> Result<Spec, String> {
    let spec = parse_spec(s)?;
    if spec.tag.is_some() {
        return Err(format!("{cmd} expects OWNER/REPO without @TAG"));
    }
    Ok(spec)
}

/// Validates OWNER, REPO, and `--bin` names (also used as cache directory names, so leading `.` and `/` are rejected)
fn valid_name(x: &str) -> bool {
    !x.is_empty()
        && !x.starts_with('.')
        && x.chars()
            .all(|c| c.is_ascii_alphanumeric() || "-_.".contains(c))
}

/// Validates `--bin`. Rejects leading `-` so a following flag like `--bin --offline` is not misread as a name
fn bin_name(v: OsString) -> Result<String, String> {
    match v.into_string() {
        Ok(s) if s.starts_with('-') || s.is_empty() => Err("--bin requires a name".into()),
        Ok(s) if valid_name(&s) => Ok(s),
        _ => Err("--bin contains invalid characters".into()),
    }
}

/// Validates `--asset`. Rejects leading `.` (reserved for cache metadata), path separators, and control characters
fn asset_name(v: OsString) -> Result<String, String> {
    match v.into_string() {
        Ok(s) if s.starts_with('-') || s.is_empty() => Err("--asset requires a file name".into()),
        Ok(s)
            if !s.starts_with('.')
                && !s.contains(['/', '\\'])
                && !s.chars().any(char::is_control) =>
        {
            Ok(s)
        }
        _ => Err("--asset contains invalid characters".into()),
    }
}

pub fn parse_spec(s: &str) -> Result<Spec, String> {
    let bad = || format!("expected OWNER/REPO[@TAG]: {s}");
    let (repo_part, tag) = match s.split_once('@') {
        Some((r, t)) if !t.is_empty() => (r, Some(t.to_string())),
        Some(_) => return Err(bad()),
        None => (s, None),
    };
    let (owner, repo) = repo_part.split_once('/').ok_or_else(bad)?;
    // GitHub allows repos like `.github`, but leading `.` is reserved for cache metadata
    if valid_name(owner) && repo.starts_with('.') && valid_name(repo.trim_start_matches('.')) {
        return Err(format!(
            "repositories whose name starts with `.` are not supported: {s}"
        ));
    }
    if !valid_name(owner) || !valid_name(repo) {
        return Err(bad());
    }
    if let Some(t) = &tag {
        // Tags containing `/` (e.g. `tool/v1.2.0`) are allowed and encoded in the cache path
        if t.chars().any(|c| c.is_control() || c.is_whitespace()) {
            return Err(format!("invalid characters in tag: {t}"));
        }
    }
    Ok(Spec {
        owner: owner.into(),
        repo: repo.into(),
        tag,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(args: &[&str]) -> Result<Command, String> {
        parse(args.iter().map(OsString::from))
    }

    fn run(args: &[&str]) -> RunArgs {
        match p(args).unwrap() {
            Command::Run(r) => r,
            c => panic!("{c:?}"),
        }
    }

    #[test]
    fn spec_with_and_without_tag() {
        let s = parse_spec("o/r@v1.2.0").unwrap();
        assert_eq!(
            (s.owner.as_str(), s.repo.as_str(), s.tag.as_deref()),
            ("o", "r", Some("v1.2.0"))
        );
        assert_eq!(parse_spec("o/r").unwrap().tag, None);
        assert_eq!(
            parse_spec("o/r@foo-cli/v1.2.0").unwrap().tag.as_deref(),
            Some("foo-cli/v1.2.0")
        );
    }

    #[test]
    fn bin_must_be_a_plain_name() {
        for b in ["..", ".", ".hidden", "a/b", "_x/../.."] {
            assert!(p(&["--bin", b, "o/r"]).is_err(), "{b}");
        }
    }

    #[test]
    fn bad_specs() {
        for s in [
            "o", "o/", "/r", "o/r@", "o/r/x", "../r", ".o/r", "o/.r", "o/r@a b",
        ] {
            assert!(parse_spec(s).is_err(), "{s}");
        }
        assert!(
            parse_spec("o/.github")
                .unwrap_err()
                .contains("not supported")
        );
        assert!(
            parse_spec("o/..")
                .unwrap_err()
                .starts_with("expected OWNER/REPO")
        );
    }

    #[test]
    fn args_after_spec_go_to_program() {
        let r = run(&["--bin", "foo-cli", "o/r@v1", "--bin", "x", "--help"]);
        assert_eq!(r.bin.as_deref(), Some("foo-cli"));
        assert_eq!(
            r.args,
            vec![OsString::from("--bin"), "x".into(), "--help".into()]
        );
    }

    #[test]
    fn options() {
        let r = run(&["--bin=x", "--offline", "--prefetch", "o/r"]);
        assert_eq!(r.bin.as_deref(), Some("x"));
        assert!(r.offline && r.prefetch);
        assert!(r.args.is_empty());
    }

    #[test]
    fn asset_option() {
        let r = run(&["--asset", "tool 1.0 (linux).tar.gz", "-b", "x", "o/r"]);
        assert_eq!(r.asset.as_deref(), Some("tool 1.0 (linux).tar.gz"));
        assert_eq!(
            run(&["--asset=a.zip", "o/r"]).asset.as_deref(),
            Some("a.zip")
        );
        for bad in [
            &["--asset", "a/b", "o/r"][..],
            &["--asset", "..", "o/r"],
            &["--asset", ".verified", "o/r"],
            &["--asset", "--offline", "o/r"],
            &["--asset"],
        ] {
            assert!(p(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn short_bin_forms() {
        for args in [
            &["-bx", "o/r"][..],
            &["-b=x", "o/r"],
            &["-b", "x", "o/r"],
            &["--bin", "x", "o/r"],
        ] {
            assert_eq!(run(args).bin.as_deref(), Some("x"), "{args:?}");
        }
    }

    #[test]
    fn double_dash_before_spec() {
        // After `--`, options are not parsed, so arguments starting with `-` pass through to the program
        let r = run(&["--offline", "--", "o/r", "--", "-x"]);
        assert!(r.offline);
        assert_eq!(r.spec.repo, "r");
        assert_eq!(r.args, vec![OsString::from("--"), "-x".into()]);
    }

    #[test]
    fn verification_and_dry_run_options() {
        let r = run(&["--allow-unsigned", "--dry-run", "o/r@v1", "x"]);
        assert!(r.allow_unsigned && r.dry_run && !r.prefetch);
        assert!(
            p(&["--dry-run", "--prefetch", "o/r"])
                .unwrap_err()
                .contains("cannot be used together")
        );
    }

    #[test]
    fn tags_command() {
        assert_eq!(
            p(&["tags", "o/r"]).unwrap(),
            Command::Tags(TagsArgs {
                spec: parse_spec("o/r").unwrap(),
                limit: 30,
                bin: None
            })
        );
        let Command::Tags(t) = p(&["tags", "--limit", "5", "-b", "x", "o/r"]).unwrap() else {
            panic!()
        };
        assert_eq!((t.limit, t.bin.as_deref()), (5, Some("x")));
        assert!(p(&["tags", "--offline", "o/r"]).is_err());
        for bad in [
            &["tags"][..],
            &["tags", "o/r@v1"],
            &["tags", "--limit", "0", "o/r"],
            &["tags", "o/r", "extra"],
        ] {
            assert!(p(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn prune_command() {
        assert_eq!(
            p(&["cache", "prune"]).unwrap(),
            Command::Prune(PruneArgs {
                older_than: 30,
                dry_run: false
            })
        );
        let Command::Prune(a) = p(&["cache", "prune", "--older-than", "7", "--dry-run"]).unwrap()
        else {
            panic!()
        };
        assert_eq!((a.older_than, a.dry_run), (7, true));
        assert!(p(&["cache"]).is_err());
        assert!(p(&["cache", "list"]).is_err());
        assert!(p(&["cache", "prune", "--older-than", "7d"]).is_err());
        assert!(p(&["cache", "prune", "o/r"]).is_err());
    }

    #[test]
    fn subcommand_words_are_not_repos() {
        // `tags` in the OWNER/REPO position is an invalid spec, not a subcommand
        assert!(p(&["--offline", "tags", "o/r"]).is_err());
    }

    #[test]
    fn errors_and_meta() {
        assert!(p(&[]).is_err());
        assert!(p(&["--bin"]).is_err());
        assert!(p(&["--bin", "--offline", "o/r"]).is_err());
        assert!(p(&["--nope", "o/r"]).is_err());
        assert_eq!(p(&["-h"]).unwrap(), Command::Help);
        assert_eq!(p(&["tags", "--help"]).unwrap(), Command::Help);
        assert_eq!(p(&["cache", "--help"]).unwrap(), Command::Help);
        assert_eq!(p(&["cache", "prune", "-h"]).unwrap(), Command::Help);
        assert_eq!(p(&["--version", "o/r"]).unwrap(), Command::Version);
        assert_eq!(p(&["licenses"]).unwrap(), Command::Licenses);
        assert_eq!(p(&["licenses", "-h"]).unwrap(), Command::Help);
        assert!(p(&["licenses", "x"]).is_err());
    }
}
