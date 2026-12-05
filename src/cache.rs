//! Cache management.
//!
//! Layout: `<root>/<owner>/<repo>/tags/<encoded-tag>/<key>/<filename>`
//! - Tags live under `tags/` with `/` etc. percent-encoded so they cannot collide with the `latest` file.
//! - `key` is [`Variant::dir_name`] (combination of `--bin` and `--asset`), since they may select different files for the same tag.
//! - Stored files are the extracted executables ready to run.
//! - Once placed, files are never overwritten in place (running `.exe` files cannot be overwritten on Windows).
//! - Files are written to a temp directory in the same parent and renamed into place atomically so concurrent runs never observe a partial file.
//!
//! Latest-release tracking: `<root>/<owner>/<repo>/latest` (line 1: tag, line 2: checked UNIX timestamp).
//!
//! Alongside the executable, the key directory holds dot-prefixed metadata files:
//! - `.verified`: line 1 is the verification method ([`Verified`])
//! - `.used`: last-used timestamp (mtime), touched at most once per day on cache hits
//! - `.lock`: advisory file lock held during downloads (and by `cache prune` while deleting) to avoid duplicate fetches
//! - `.lock.pid`: PID of the process holding `.lock`, shown to waiting processes

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::checksum::Verified;
use crate::cli::Spec;

const USED_INTERVAL: Duration = Duration::from_secs(24 * 60 * 60);
const LOCK_WAIT: Duration = Duration::from_secs(10 * 60);
pub const LATEST_TTL: Duration = Duration::from_secs(24 * 60 * 60);

const TMP_PREFIX: &str = ".tmp-";
const HOSTS: &str = ".hosts";

/// `GH_HOST` (which `gh` talks to), unless it is github.com
fn gh_host() -> Option<String> {
    let h = std::env::var("GH_HOST").ok()?.trim().to_ascii_lowercase();
    (!h.is_empty() && h != "github.com").then_some(h)
}

pub fn root() -> Result<PathBuf, String> {
    if let Some(d) = std::env::var_os("GH_DLX_CACHE_DIR").filter(|d| !d.is_empty()) {
        return Ok(PathBuf::from(d));
    }
    let env_dir = |k: &str| {
        std::env::var_os(k)
            .filter(|d| !d.is_empty())
            .map(PathBuf::from)
    };
    let base = if cfg!(windows) {
        env_dir("LOCALAPPDATA")
    } else if cfg!(target_os = "macos") {
        env_dir("HOME").map(|h| h.join("Library").join("Caches"))
    } else {
        // The XDG spec says a relative path is invalid and must be ignored
        env_dir("XDG_CACHE_HOME")
            .filter(|d| d.is_absolute())
            .or_else(|| env_dir("HOME").map(|h| h.join(".cache")))
    };
    base.map(|b| b.join("gh-dlx"))
        .ok_or_else(|| "cannot determine cache directory (set GH_DLX_CACHE_DIR)".into())
}

pub struct Cache {
    repo_dir: PathBuf,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct Variant<'a> {
    pub bin: Option<&'a str>,
    pub asset: Option<&'a str>,
}

impl Variant<'_> {
    /// `--bin` cannot contain `@` and encoded asset names contain no `@`, so variants never collide.
    pub fn dir_name(&self) -> String {
        match (self.asset, self.bin) {
            (None, None) => "@default".into(),
            (None, Some(b)) => b.into(),
            (Some(a), b) => format!(
                "@asset-{}{}",
                encode_tag(a),
                b.map(|b| format!("@{b}")).unwrap_or_default()
            ),
        }
    }
}

impl Cache {
    pub fn new(root: &Path, spec: &Spec) -> Self {
        Self::on_host(root, gh_host().as_deref(), spec)
    }

    /// Releases from hosts other than github.com (`GH_HOST`) live under `.hosts/<host>/`,
    /// a name no GitHub owner can take, so the same `OWNER/REPO` on two hosts never shares an entry.
    fn on_host(root: &Path, host: Option<&str>, spec: &Spec) -> Self {
        let base = match host {
            Some(h) => root.join(HOSTS).join(encode_tag(h)),
            None => root.to_path_buf(),
        };
        Cache {
            repo_dir: base.join(&spec.owner).join(&spec.repo),
        }
    }

    fn key_dir(&self, tag: &str, v: &Variant) -> PathBuf {
        self.repo_dir
            .join("tags")
            .join(encode_tag(tag))
            .join(v.dir_name())
    }

    pub fn place(&self, tag: &str, v: &Variant) -> PathBuf {
        self.key_dir(tag, v)
    }

    pub fn lookup(&self, tag: &str, v: &Variant) -> Option<Cached> {
        let dir = self.key_dir(tag, v);
        let path = program_in(&dir)?;
        let verified =
            Verified::parse(&fs::read_to_string(dir.join(".verified")).unwrap_or_default());
        Some(Cached { path, verified })
    }

    pub fn touch_used(&self, tag: &str, v: &Variant) {
        let used = self.key_dir(tag, v).join(".used");
        let fresh = fs::metadata(&used)
            .and_then(|m| m.modified())
            .is_ok_and(|t| t.elapsed().is_ok_and(|e| e < USED_INTERVAL));
        if !fresh {
            let _ = fs::File::create(&used).and_then(|f| f.set_modified(SystemTime::now()));
        }
    }

    /// On filesystems without locking support, logs a warning and returns `Ok(None)`
    /// (atomic rename still keeps cached files intact).
    pub fn lock(&self, tag: &str, v: &Variant, label: &str) -> Result<Option<Lock>, String> {
        let dir = self.key_dir(tag, v);
        let path = dir.join(".lock");
        let pid_path = dir.join(".lock.pid");
        let start = Instant::now();
        let mut told = false;
        let file = 'retry: loop {
            fs::create_dir_all(&dir)
                .map_err(|e| format!("failed to create {}: {e}", dir.display()))?;
            let file = match open_lock(&path) {
                Ok(f) => f,
                // `cache prune` may remove the directory between the two calls
                Err(e) if e.kind() == io::ErrorKind::NotFound && start.elapsed() < LOCK_WAIT => {
                    continue;
                }
                Err(e) => return Err(format!("failed to open {}: {e}", path.display())),
            };
            loop {
                match file.try_lock() {
                    // `cache prune` may have deleted `.lock` while we waited; then lock the new one
                    Ok(()) if still_at(&file, &path) => break 'retry file,
                    Ok(()) => continue 'retry,
                    Err(fs::TryLockError::WouldBlock) => {
                        if !told {
                            // Read PID from a separate file because Windows mandatory locks block reading `.lock` itself
                            let pid = fs::read_to_string(&pid_path).unwrap_or_default();
                            let pid = pid.trim();
                            let who = if pid.is_empty() {
                                String::new()
                            } else {
                                format!(" (PID {pid})")
                            };
                            eprintln!(
                                "gh dlx: another gh dlx{who} is fetching {label}; waiting..."
                            );
                            told = true;
                        }
                        if start.elapsed() > LOCK_WAIT {
                            return Err(format!(
                                "timed out waiting for lock on {label} ({}); terminate the other gh dlx process if it is stuck",
                                path.display()
                            ));
                        }
                        std::thread::sleep(Duration::from_millis(200));
                    }
                    Err(fs::TryLockError::Error(e)) => {
                        eprintln!(
                            "gh dlx: warning: file locking unavailable; continuing without lock ({e})"
                        );
                        return Ok(None);
                    }
                }
            }
        };
        let _ = fs::write(&pid_path, format!("{}", std::process::id()));
        Ok(Some(Lock {
            _file: file,
            pid_path,
        }))
    }

    pub fn temp_dir(&self, tag: &str, v: &Variant) -> Result<TempDir, String> {
        let dir = self.key_dir(tag, v);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let tmp = dir.join(format!("{TMP_PREFIX}{}-{nanos}", std::process::id()));
        fs::create_dir_all(&tmp).map_err(|e| format!("failed to create {}: {e}", tmp.display()))?;
        Ok(TempDir(tmp))
    }

    /// Writes `.verified` before moving the executable so any cached executable always has a marker.
    pub fn store(
        &self,
        tmp: &TempDir,
        tag: &str,
        v: &Variant,
        program: &Path,
        verified: Verified,
    ) -> Result<PathBuf, String> {
        let name = match program.file_name() {
            Some(n) if program.starts_with(&tmp.0) && program.is_file() => n,
            _ => {
                return Err(format!(
                    "unpacked executable {} was not found",
                    program.display()
                ));
            }
        };
        make_executable(program)?;

        let dir = self.key_dir(tag, v);
        let dest = dir.join(name);
        if dest.is_file() {
            // Another concurrent process placed it first (when locking was unavailable)
            return Ok(dest);
        }
        let marker = tmp.0.join(".verified");
        fs::write(&marker, verified.as_str())
            .and_then(|_| fs::rename(&marker, dir.join(".verified")))
            .map_err(|e| {
                format!(
                    "failed to write verification marker in {}: {e}",
                    dir.display()
                )
            })?;
        match fs::rename(program, &dest) {
            Ok(()) => Ok(dest),
            Err(_) if dest.is_file() => Ok(dest),
            Err(e) => Err(format!(
                "failed to place executable at {}: {e}",
                dest.display()
            )),
        }
    }

    pub fn latest(&self) -> Option<(String, Duration)> {
        let s = fs::read_to_string(self.repo_dir.join("latest")).ok()?;
        let mut lines = s.lines();
        let tag = lines.next()?.trim().to_string();
        let checked: u64 = lines.next()?.trim().parse().ok()?;
        let now = SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs();
        (!tag.is_empty()).then(|| (tag, Duration::from_secs(now.saturating_sub(checked))))
    }

    pub fn set_latest(&self, tag: &str) {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let path = self.repo_dir.join("latest");
        let tmp = self
            .repo_dir
            .join(format!("{TMP_PREFIX}latest-{}", std::process::id()));
        // Ignore write errors; the next run will simply check again
        let _ = fs::create_dir_all(&self.repo_dir)
            .and_then(|_| fs::write(&tmp, format!("{tag}\n{now}\n")))
            .and_then(|_| fs::rename(&tmp, &path));
        let _ = fs::remove_file(&tmp);
    }
}

pub fn has_tag(root: &Path, spec: &Spec, tag: &str) -> bool {
    let dir = root
        .join(&spec.owner)
        .join(&spec.repo)
        .join("tags")
        .join(encode_tag(tag));
    sub_dirs(&dir).any(|k| program_in(&k).is_some())
}

#[derive(Debug)]
pub struct Entry {
    pub dir: PathBuf,
    pub used: SystemTime,
}

#[derive(Debug, Default)]
pub struct Pruned {
    pub removed: Vec<PathBuf>,
    /// Skipped because a download is in progress
    pub busy: Vec<PathBuf>,
    /// Failed to delete (e.g. executable currently running on Windows)
    pub failed: Vec<(PathBuf, String)>,
}

pub fn prune(root: &Path, older_than: Duration, dry_run: bool, now: SystemTime) -> Pruned {
    let mut out = Pruned::default();
    // Directories without an executable (leftover from a crashed download) get `UNIX_EPOCH` and are pruned
    let stale = |used: SystemTime| now.duration_since(used).is_ok_and(|d| d > older_than);
    for e in entries(root) {
        if !stale(e.used) {
            continue;
        }
        if dry_run {
            if is_busy(&e.dir) {
                out.busy.push(e.dir);
            } else {
                out.removed.push(e.dir);
            }
            continue;
        }
        match remove_entry(&e.dir, stale) {
            Removal::Removed => out.removed.push(e.dir),
            Removal::Skipped => {}
            Removal::Busy => out.busy.push(e.dir),
            Removal::Failed(err) => out.failed.push((e.dir, err)),
        }
    }
    out
}

fn is_busy(dir: &Path) -> bool {
    let Ok(f) = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(dir.join(".lock"))
    else {
        return false;
    };
    matches!(f.try_lock(), Err(fs::TryLockError::WouldBlock))
}

#[derive(Debug, PartialEq)]
enum Removal {
    Removed,
    Busy,
    /// Gone, replaced, or used again since it was listed
    Skipped,
    Failed(String),
}

/// Deletes a cache entry while holding its lock, so a download cannot start in the middle of the deletion.
/// The executable goes first: if it cannot be deleted (running on Windows), `.verified` and the rest stay intact.
/// Staleness is checked again under the lock: the entry may have been stored or used after it was listed.
fn remove_entry(dir: &Path, stale: impl Fn(SystemTime) -> bool) -> Removal {
    let lock_path = dir.join(".lock");
    let lock = match open_lock(&lock_path) {
        Ok(f) => f,
        // Already deleted (e.g. by another `cache prune`)
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Removal::Skipped,
        Err(e) => return Removal::Failed(e.to_string()),
    };
    match lock.try_lock() {
        Ok(()) => {}
        Err(fs::TryLockError::WouldBlock) => return Removal::Busy,
        Err(fs::TryLockError::Error(e)) => return Removal::Failed(e.to_string()),
    }
    // Another prune may have deleted the entry and a download recreated it under a new `.lock`
    if !still_at(&lock, &lock_path) || !stale(last_used(dir)) {
        return Removal::Skipped;
    }
    let mut items: Vec<PathBuf> = match fs::read_dir(dir) {
        Ok(rd) => rd
            .filter_map(Result::ok)
            .map(|e| e.path())
            .filter(|p| *p != lock_path)
            .collect(),
        Err(e) => return Removal::Failed(e.to_string()),
    };
    items.sort_by_key(|p| {
        p.file_name()
            .is_some_and(|n| n.to_string_lossy().starts_with('.'))
    });
    for p in &items {
        let r = if fs::symlink_metadata(p).is_ok_and(|m| m.is_dir()) {
            fs::remove_dir_all(p)
        } else {
            fs::remove_file(p)
        };
        if let Err(e) = r {
            return Removal::Failed(format!("{}: {e}", p.display()));
        }
    }
    // Unix: unlink while still locked; waiters notice `.lock` was replaced and lock the new one (see `still_at`).
    // Windows: `.lock` cannot be deleted while any handle is open (see `open_lock`), so release it first;
    // if another process opens it in the meantime, the deletion fails and the directory is left to that process.
    #[cfg(unix)]
    let _ = fs::remove_file(&lock_path);
    drop(lock);
    #[cfg(not(unix))]
    let _ = fs::remove_file(&lock_path);
    let _ = fs::remove_dir(dir);
    Removal::Removed
}

/// Opens `.lock`. On Windows it is opened without delete sharing, so it cannot be deleted while any process has it open.
fn open_lock(path: &Path) -> io::Result<fs::File> {
    let mut opts = fs::OpenOptions::new();
    opts.create(true).truncate(false).read(true).write(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_SHARE_READ: u32 = 1;
        const FILE_SHARE_WRITE: u32 = 2;
        opts.share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE);
    }
    opts.open(path)
}

/// Whether the locked `file` is still the one at `path` (`cache prune` may have deleted it while we waited)
#[cfg(unix)]
fn still_at(file: &fs::File, path: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    match (file.metadata(), fs::metadata(path)) {
        (Ok(a), Ok(b)) => a.dev() == b.dev() && a.ino() == b.ino(),
        _ => false,
    }
}

/// On Windows `.lock` cannot be deleted while open (see [`open_lock`]), so the locked file is always current
#[cfg(not(unix))]
fn still_at(_: &fs::File, _: &Path) -> bool {
    true
}

fn entries(root: &Path) -> Vec<Entry> {
    let mut hosts = vec![root.to_path_buf()];
    hosts.extend(sub_dirs(&root.join(HOSTS)));
    let owners = hosts
        .into_iter()
        .flat_map(|h| sub_dirs(&h).collect::<Vec<_>>());
    let repos = owners.flat_map(|o| sub_dirs(&o).collect::<Vec<_>>());
    let keys = repos.flat_map(|r| {
        sub_dirs(&r.join("tags"))
            .flat_map(|t| sub_dirs(&t).collect::<Vec<_>>())
            .collect::<Vec<_>>()
    });
    keys.map(|dir| Entry {
        used: last_used(&dir),
        dir,
    })
    .collect()
}

/// `.used`, else the executable's mtime, else `UNIX_EPOCH` (no executable)
fn last_used(dir: &Path) -> SystemTime {
    let modified = |p: &Path| fs::metadata(p).and_then(|m| m.modified()).ok();
    modified(&dir.join(".used"))
        .or_else(|| program_in(dir).and_then(|p| modified(&p)))
        .unwrap_or(UNIX_EPOCH)
}

fn sub_dirs(dir: &Path) -> impl Iterator<Item = PathBuf> {
    fs::read_dir(dir)
        .into_iter()
        .flatten()
        .filter_map(Result::ok)
        .filter(|e| !e.file_name().to_string_lossy().starts_with('.'))
        .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
        .map(|e| e.path())
}

#[derive(Debug, PartialEq, Eq)]
pub struct Cached {
    pub path: PathBuf,
    pub verified: Verified,
}

pub struct Lock {
    _file: fs::File,
    pid_path: PathBuf,
}

impl Drop for Lock {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.pid_path);
    }
}

fn program_in(dir: &Path) -> Option<PathBuf> {
    fs::read_dir(dir)
        .ok()?
        .filter_map(Result::ok)
        .filter(|e| !e.file_name().to_string_lossy().starts_with('.'))
        .filter(|e| e.file_type().map(|t| t.is_file()).unwrap_or(false))
        .map(|e| e.path())
        .next()
}

/// Encodes a tag into a single directory name.
/// Percent-encodes everything except ASCII alphanumerics, `-`, `_`, and non-leading `.`
/// so tags containing `/` or leading `.` map to a single path component.
fn encode_tag(tag: &str) -> String {
    let mut out = String::new();
    for (i, b) in tag.bytes().enumerate() {
        if b.is_ascii_alphanumeric() || b"-_".contains(&b) || (b == b'.' && i > 0) {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

pub struct TempDir(PathBuf);

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

impl TempDir {
    pub fn path(&self) -> &Path {
        &self.0
    }
}

#[cfg(test)]
pub fn test_dir(name: &str) -> TempDir {
    let dir = std::env::temp_dir().join(format!("gh-dlx-test-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    TempDir(dir)
}

#[cfg(unix)]
fn make_executable(path: &Path) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).map_err(|e| {
        format!(
            "failed to set executable permission on {}: {e}",
            path.display()
        )
    })
}

#[cfg(not(unix))]
fn make_executable(_path: &Path) -> Result<(), String> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec() -> Spec {
        Spec {
            owner: "o".into(),
            repo: "r".into(),
            tag: None,
        }
    }

    #[test]
    fn store_and_lookup() {
        let root = test_dir("cache-store");
        let c = Cache::new(root.path(), &spec());
        let def = Variant::default();
        assert!(c.lookup("v1", &def).is_none());

        let tmp = c.temp_dir("v1", &def).unwrap();
        let program = tmp.path().join("r-linux-amd64");
        fs::write(&program, b"hello").unwrap();
        let p = c.store(&tmp, "v1", &def, &program, Verified::File).unwrap();
        drop(tmp);

        let hit = c.lookup("v1", &def).unwrap();
        assert_eq!((hit.path, hit.verified), (p.clone(), Verified::File));
        assert!(
            c.lookup(
                "v1",
                &Variant {
                    bin: Some("other"),
                    asset: None
                }
            )
            .is_none()
        );
        // Temporary directory is cleaned up; only the executable and `.verified` remain
        let mut left: Vec<String> = fs::read_dir(p.parent().unwrap())
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        left.sort();
        assert_eq!(left, [".verified", "r-linux-amd64"]);
    }

    #[test]
    fn variants_do_not_collide() {
        let names: Vec<String> = [
            Variant::default(),
            Variant {
                bin: Some("b"),
                asset: None,
            },
            Variant {
                bin: None,
                asset: Some("b"),
            },
            Variant {
                bin: Some("b"),
                asset: Some("b"),
            },
            Variant {
                bin: None,
                asset: Some("../x y@z"),
            },
        ]
        .iter()
        .map(Variant::dir_name)
        .collect();
        assert_eq!(
            names,
            [
                "@default",
                "b",
                "@asset-b",
                "@asset-b@b",
                "@asset-%2E.%2Fx%20y%40z"
            ]
        );
    }

    #[test]
    fn tag_named_latest_and_slash_tags() {
        let root = test_dir("cache-tags");
        let c = Cache::new(root.path(), &spec());
        c.set_latest("latest");
        for tag in ["latest", "foo-cli/v1.2.0", "..", ".tmp-x"] {
            let def = Variant::default();
            let tmp = c.temp_dir(tag, &def).unwrap();
            let program = tmp.path().join("r-linux-amd64");
            fs::write(&program, b"x").unwrap();
            let p = c
                .store(&tmp, tag, &def, &program, Verified::Digest)
                .unwrap();
            assert!(
                p.starts_with(root.path().join("o").join("r").join("tags")),
                "{tag}: {}",
                p.display()
            );
            assert_eq!(c.lookup(tag, &def).map(|h| h.path), Some(p));
            assert!(has_tag(root.path(), &spec(), tag));
        }
        assert_eq!(c.latest().unwrap().0, "latest");
    }

    /// Places a dummy executable for `tag` and backdates `.used` by `days` days
    fn put(c: &Cache, tag: &str, v: &Variant, days: u64) -> PathBuf {
        let tmp = c.temp_dir(tag, v).unwrap();
        let program = tmp.path().join("r");
        fs::write(&program, b"x").unwrap();
        let p = c.store(&tmp, tag, v, &program, Verified::Digest).unwrap();
        c.touch_used(tag, v);
        let t = SystemTime::now() - Duration::from_secs(days * 24 * 60 * 60);
        fs::File::options()
            .write(true)
            .open(p.parent().unwrap().join(".used"))
            .unwrap()
            .set_modified(t)
            .unwrap();
        p
    }

    #[test]
    fn missing_marker_means_unsigned() {
        let root = test_dir("cache-marker");
        let c = Cache::new(root.path(), &spec());
        let def = Variant::default();
        let p = put(&c, "v1", &def, 0);
        fs::remove_file(p.parent().unwrap().join(".verified")).unwrap();
        assert_eq!(c.lookup("v1", &def).unwrap().verified, Verified::Unsigned);
    }

    #[test]
    fn hosts_have_separate_entries_and_are_pruned() {
        let root = test_dir("cache-hosts");
        let def = Variant::default();
        let (dotcom, ghes) = (
            Cache::on_host(root.path(), None, &spec()),
            Cache::on_host(root.path(), Some("ghe.example.com:8443"), &spec()),
        );
        put(&ghes, "v1", &def, 0);
        assert!(ghes.lookup("v1", &def).is_some());
        assert!(dotcom.lookup("v1", &def).is_none());
        let later = SystemTime::now() + Duration::from_secs(100 * 24 * 60 * 60);
        assert_eq!(
            prune(root.path(), Duration::from_secs(1), false, later)
                .removed
                .len(),
            1
        );
        assert!(ghes.lookup("v1", &def).is_none());
    }

    #[test]
    fn prune_by_age() {
        let root = test_dir("cache-prune");
        let c = Cache::new(root.path(), &spec());
        let def = Variant::default();
        let bin = Variant {
            bin: Some("b"),
            asset: None,
        };
        put(&c, "old", &def, 40);
        put(&c, "new", &bin, 1);
        // Leftover from a crashed download (no executable present)
        fs::create_dir_all(c.key_dir("crashed", &def).join(".tmp-1-2")).unwrap();
        c.set_latest("new");
        let now = SystemTime::now();
        let days = |d: u64| Duration::from_secs(d * 24 * 60 * 60);
        let tags = |p: &Pruned| {
            let mut v: Vec<String> = p
                .removed
                .iter()
                .map(|d| {
                    d.parent()
                        .unwrap()
                        .file_name()
                        .unwrap()
                        .to_string_lossy()
                        .into()
                })
                .collect();
            v.sort();
            v
        };

        let dry = prune(root.path(), days(30), true, now);
        assert_eq!(tags(&dry), ["crashed", "old"]);
        assert!(c.lookup("old", &def).is_some());

        let done = prune(root.path(), days(30), false, now);
        assert_eq!(tags(&done), ["crashed", "old"]);
        assert!(c.lookup("old", &def).is_none() && !c.key_dir("crashed", &def).exists());
        assert_eq!(
            c.lookup("new", &bin).map(|h| h.verified),
            Some(Verified::Digest)
        );
        assert_eq!(c.latest().unwrap().0, "new");

        assert_eq!(
            tags(&prune(root.path(), Duration::ZERO, false, now)),
            ["new"]
        );
    }

    #[test]
    fn lock_waits_and_prune_skips_busy() {
        let root = test_dir("cache-lock");
        let c = Cache::new(root.path(), &spec());
        let def = Variant::default();
        put(&c, "v1", &def, 40);
        let held = c.lock("v1", &def, "o/r@v1").unwrap();
        assert!(held.is_some());
        let pid_file = c.key_dir("v1", &def).join(".lock.pid");
        assert_eq!(
            fs::read_to_string(&pid_file).unwrap(),
            std::process::id().to_string()
        );
        let out = prune(root.path(), Duration::ZERO, false, SystemTime::now());
        assert_eq!((out.removed.len(), out.busy.len()), (0, 1));

        // A second process waits until the lock is released before acquiring it
        let c2 = Cache::new(root.path(), &spec());
        let waiter = std::thread::spawn(move || {
            c2.lock("v1", &Variant::default(), "o/r@v1")
                .unwrap()
                .is_some()
        });
        std::thread::sleep(Duration::from_millis(300));
        assert!(!waiter.is_finished());
        drop(held);
        assert!(waiter.join().unwrap());
        assert!(!pid_file.exists());
    }

    #[test]
    fn prune_removes_the_whole_entry_and_lock_still_works() {
        let root = test_dir("cache-prune-lock");
        let c = Cache::new(root.path(), &spec());
        let def = Variant::default();
        put(&c, "v1", &def, 40);
        drop(c.lock("v1", &def, "o/r@v1").unwrap());
        let out = prune(root.path(), Duration::ZERO, false, SystemTime::now());
        assert_eq!(
            (out.removed.len(), out.busy.len(), out.failed.len()),
            (1, 0, 0)
        );
        assert!(!c.key_dir("v1", &def).exists());
        assert!(c.lock("v1", &def, "o/r@v1").unwrap().is_some());
    }

    #[test]
    fn prune_rechecks_age_under_the_lock() {
        let root = test_dir("cache-prune-recheck");
        let c = Cache::new(root.path(), &spec());
        let def = Variant::default();
        put(&c, "v1", &def, 40);
        let dir = c.key_dir("v1", &def);
        let older = Duration::from_secs(30 * 86400);
        let stale = |u: SystemTime| SystemTime::now().duration_since(u).is_ok_and(|d| d > older);
        // Listed as stale, then used before its turn came: kept
        c.touch_used("v1", &def);
        assert_eq!(remove_entry(&dir, stale), Removal::Skipped);
        assert!(c.lookup("v1", &def).is_some());
        // Already gone
        assert_eq!(
            remove_entry(&root.path().join("missing"), stale),
            Removal::Skipped
        );
    }

    #[cfg(unix)]
    #[test]
    fn replaced_lock_file_is_detected() {
        let root = test_dir("cache-still-at");
        let path = root.path().join(".lock");
        let f = open_lock(&path).unwrap();
        assert!(still_at(&f, &path));
        fs::remove_file(&path).unwrap();
        assert!(!still_at(&f, &path));
        let _new = open_lock(&path).unwrap();
        assert!(!still_at(&f, &path));
    }

    #[cfg(windows)]
    #[test]
    fn prune_keeps_verified_when_the_program_cannot_be_deleted() {
        use std::os::windows::fs::OpenOptionsExt;
        let root = test_dir("cache-prune-running");
        let c = Cache::new(root.path(), &spec());
        let def = Variant::default();
        let program = put(&c, "v1", &def, 40);
        // Like a running executable: open without delete sharing
        let running = fs::OpenOptions::new()
            .read(true)
            .share_mode(1)
            .open(&program)
            .unwrap();
        let out = prune(root.path(), Duration::ZERO, false, SystemTime::now());
        assert_eq!((out.removed.len(), out.failed.len()), (0, 1));
        assert!(matches!(
            c.lookup("v1", &def).unwrap().verified,
            Verified::Digest
        ));
        drop(running);
    }

    #[test]
    fn latest_roundtrip() {
        let root = test_dir("cache-latest");
        let c = Cache::new(root.path(), &spec());
        assert!(c.latest().is_none());
        c.set_latest("v2");
        let (tag, age) = c.latest().unwrap();
        assert_eq!(tag, "v2");
        assert!(age < LATEST_TTL);
    }
}
