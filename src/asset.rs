//! Selects a release asset for the current machine by parsing asset filenames.
//!
//! Supported naming conventions:
//! - `<name>-<GOOS>-<GOARCH>[.exe]` (custom, `go build`, `gh-extension-precompile`)
//! - GoReleaser defaults (`tool_1.0.0_linux_amd64.tar.gz`, `tool_Darwin_x86_64.tar.gz`, `all` for universal)
//! - Rust target triples and `cargo-dist` (`tool-x86_64-unknown-linux-musl.tar.gz`, `.tar.xz`, `.zip`)
//!
//! Supported hosts match `gh dlx` itself: windows / linux / darwin × amd64 / arm64.
//! Other OS/CPU tokens are treated as unknown and skipped as unreadable.
//! When selection is ambiguous or no match exists, fail instead of guessing and ask for `--asset`.

use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Os {
    Linux,
    Darwin,
    Windows,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Arch {
    Amd64,
    Arm64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Libc {
    Gnu,
    Musl,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WinAbi {
    Msvc,
    Gnu,
}

impl fmt::Display for Os {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Os::Linux => "linux",
            Os::Darwin => "darwin",
            Os::Windows => "windows",
        })
    }
}

impl fmt::Display for Arch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Arch::Amd64 => "amd64",
            Arch::Arm64 => "arm64",
        })
    }
}

impl fmt::Display for Libc {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Libc::Gnu => "gnu",
            Libc::Musl => "musl",
        })
    }
}

// ---- Format (extensions) ----

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    Raw,
    TarGz,
    TarXz,
    Zip,
}

/// Matched longest-first so `.tar.gz` beats `.gz`
const FORMATS: &[(&str, Format)] = &[
    (".tar.gz", Format::TarGz),
    (".tgz", Format::TarGz),
    (".tar.xz", Format::TarXz),
    (".txz", Format::TarXz),
    (".zip", Format::Zip),
];

/// Unsupported archive/compression formats, excluded so they are not mistaken for raw binaries
/// (`.tar.bz2` matches `.bz2`, `.tar.zst` matches `.zst`)
const UNSUPPORTED: &[&str] = &[
    ".tar", ".gz", ".xz", ".bz2", ".tbz", ".tbz2", ".zst", ".tzst", ".7z",
];

/// Non-executable extensions that may still contain OS/CPU words (checksums, signatures, SBOMs,
/// packages, installers published alongside binaries by GoReleaser / cargo-dist).
/// Files without OS/CPU words (like `checksums.txt`) are already excluded as unreadable.
const NOT_PROGRAM: &[&str] = &[
    ".sha256",
    ".sha256sum",
    ".sha512",
    ".sha512sum",
    ".md5",
    ".sig",
    ".asc",
    ".pem",
    ".sigstore",
    ".proof",
    ".intoto.jsonl",
    ".sbom",
    ".spdx",
    ".json",
    ".txt",
    ".md",
    ".yml",
    ".yaml",
    ".rb",
    ".deb",
    ".rpm",
    ".apk",
    ".msi",
    ".dmg",
    ".pkg",
    ".flatpak",
    ".snap",
    ".bsdiff",
    ".sh",
    ".ps1",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unusable {
    NotProgram(&'static str),
    Unsupported(&'static str),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Classified<'a> {
    pub format: Format,
    /// Filename with archive extension and `.exe` stripped
    pub stem: &'a str,
    pub exe: bool,
}

pub fn classify(name: &str) -> Result<Classified<'_>, Unusable> {
    let lower = name.to_ascii_lowercase();
    if let Some(ext) = NOT_PROGRAM.iter().find(|e| lower.ends_with(*e)) {
        return Err(Unusable::NotProgram(ext));
    }
    let (format, rest) = match FORMATS.iter().find(|(ext, _)| lower.ends_with(ext)) {
        Some(&(ext, f)) => (f, &name[..name.len() - ext.len()]),
        None => match UNSUPPORTED.iter().find(|e| lower.ends_with(*e)) {
            Some(ext) => return Err(Unusable::Unsupported(ext)),
            None => (Format::Raw, name),
        },
    };
    let (stem, exe) = match rest.len().checked_sub(4) {
        Some(i) if rest.is_char_boundary(i) && rest[i..].eq_ignore_ascii_case(".exe") => {
            (&rest[..i], true)
        }
        _ => (rest, false),
    };
    Ok(Classified { format, stem, exe })
}

// ---- Tokenizing ----

/// Lowercases and splits on separators; rejoins `x86` + `64*` back into `x86_64*` (e.g. `x86-64-v3`, `x86_64v3`)
fn words(s: &str) -> Vec<String> {
    words_with_sep(s).into_iter().map(|(w, _)| w).collect()
}

/// Like [`words`], but also returns the separator that follows each word (`None` at the end)
fn words_with_sep(s: &str) -> Vec<(String, Option<char>)> {
    let lower = s.to_ascii_lowercase();
    let mut raw: Vec<(&str, Option<char>)> = Vec::new();
    let mut start = 0;
    for (i, c) in lower.char_indices() {
        if matches!(c, '-' | '_' | '.' | ' ') {
            if i > start {
                raw.push((&lower[start..i], Some(c)));
            }
            start = i + 1;
        }
    }
    if start < lower.len() {
        raw.push((&lower[start..], None));
    }
    let mut out = Vec::with_capacity(raw.len());
    let mut i = 0;
    while i < raw.len() {
        match raw.get(i + 1) {
            Some(&(next, sep)) if raw[i].0 == "x86" && next.starts_with("64") => {
                out.push((format!("x86_{next}"), sep));
                i += 2;
            }
            _ => {
                out.push((raw[i].0.to_string(), raw[i].1));
                i += 1;
            }
        }
    }
    out
}

fn os_word(w: &str) -> Option<Os> {
    match w {
        "linux" => Some(Os::Linux),
        // `apple` comes from Rust triples (`aarch64-apple-darwin`)
        "darwin" | "macos" | "osx" | "apple" => Some(Os::Darwin),
        "windows" | "win" => Some(Os::Windows),
        _ => None,
    }
}

/// Parses a CPU token. The bool is true for newer amd64 microarchitecture levels (GoReleaser goamd64 v2–v4, Apple x86_64h).
fn arch_word(w: &str) -> Option<(Arch, bool)> {
    match w {
        "amd64" | "x86_64" | "x64" | "amd64v1" | "x86_64v1" => Some((Arch::Amd64, false)),
        "amd64v2" | "amd64v3" | "amd64v4" | "x86_64v2" | "x86_64v3" | "x86_64v4" | "x86_64h" => {
            Some((Arch::Amd64, true))
        }
        "arm64" | "aarch64" => Some((Arch::Arm64, false)),
        _ => None,
    }
}

fn libc_word(w: &str) -> Option<Libc> {
    match w {
        "musl" => Some(Libc::Musl),
        "gnu" | "glibc" => Some(Libc::Gnu),
        _ => None,
    }
}

fn win_abi_word(w: &str) -> Option<WinAbi> {
    match w {
        "msvc" => Some(WinAbi::Msvc),
        "gnu" | "gnullvm" => Some(WinAbi::Gnu),
        _ => None,
    }
}

/// macOS universal binary (GoReleaser uses `all`)
fn is_universal(w: &str) -> bool {
    matches!(w, "universal" | "all")
}

/// Tokens after the tool name that disqualify an asset: checksum lists, installers, sources, debug info,
/// and other OS triples containing Linux/Apple tokens (`aarch64-apple-ios`, `aarch64-linux-android`).
fn is_excluded(w: &str) -> bool {
    matches!(
        w,
        "checksums"
            | "checksum"
            | "sha256sums"
            | "sha512sums"
            | "installer"
            | "setup"
            | "source"
            | "src"
            | "debug"
            | "symbols"
            | "sbom"
            | "ios"
            | "android"
    )
}

/// Returns true for version-like tokens (`v1`, `14`, `2rc1`, `10beta2`), excluding names like `1password` or `2fa`
fn is_version(w: &str) -> bool {
    let w = w.strip_prefix('v').unwrap_or(w);
    let digits = w.len() - w.trim_start_matches(|c: char| c.is_ascii_digit()).len();
    if digits == 0 {
        return false;
    }
    let rest = &w[digits..];
    let tail = rest.trim_start_matches(|c: char| c.is_ascii_alphabetic());
    if tail.len() == rest.len() {
        return rest.is_empty();
    }
    !tail.is_empty() && tail.bytes().all(|b| b.is_ascii_digit())
}

fn ends_tool_part(w: &str) -> bool {
    os_word(w).is_some()
        || arch_word(w).is_some()
        || libc_word(w).is_some()
        || win_abi_word(w).is_some()
        || is_universal(w)
        || matches!(w, "unknown" | "pc")
        || is_version(w)
}

/// Checks whether the asset's tool prefix `file` matches `wanted` (repository name or `--bin`),
/// ignoring separator and case differences. Looking for `gh-tool` also matches `tool`
/// (some gh extensions publish `tool_...`), but not vice versa.
fn same_tool(wanted: &str, file: &str) -> bool {
    let mut file = words(file);
    // `eza.exe_x86_64-pc-windows-gnu.zip` names the tool with its Windows extension
    if file.len() > 1 && file.last().is_some_and(|w| w == "exe") {
        file.pop();
    }
    let (wanted, file) = (words(wanted).join("-"), file.join("-"));
    file == wanted || wanted.strip_prefix("gh-") == Some(file.as_str())
}

/// Known tool-name prefixes (repository name and `--bin`). Leading tokens matching a tool name
/// are skipped when scanning for OS/CPU tokens (so `mac` in `mac-cli-linux-amd64` or `arm` in `arm-tool-...` is ignored).
#[derive(Debug, Default)]
struct ToolNames(Vec<Vec<String>>);

impl ToolNames {
    fn new<'s>(names: impl IntoIterator<Item = &'s str>) -> Self {
        let mut v = Vec::new();
        for w in names.into_iter().map(words).filter(|w| !w.is_empty()) {
            if w[0] == "gh" && w.len() > 1 {
                v.push(w[1..].to_vec());
            }
            v.push(w);
        }
        // Match longer prefixes first (`gh-tool` before `tool`)
        v.sort_by_key(|t| std::cmp::Reverse(t.len()));
        v.dedup();
        ToolNames(v)
    }

    fn prefix_len(&self, words: &[String]) -> usize {
        self.0
            .iter()
            .find(|t| words.len() > t.len() && words.starts_with(t))
            .map_or(0, Vec::len)
    }
}

// ---- Asset filename parsing ----

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArchSpec {
    One(Arch),
    Universal,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AssetName<'a> {
    pub name: &'a str,
    pub format: Format,
    pub exe: bool,
    pub os: Os,
    pub arch: ArchSpec,
    pub libc: Option<Libc>,
    pub win_abi: Option<WinAbi>,
    /// Tool-name prefix before version/OS tokens (e.g. `hugo-extended` for `hugo_extended_0.139.0_...`)
    pub tool: String,
    /// Words after the tool part other than versions; among equally ranked assets the plainest
    /// wins (`bun-linux-x64.zip` over `bun-linux-x64-baseline.zip` and `bun-linux-x64-profile.zip`)
    pub extra: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Unreadable {
    Unusable(Unusable),
    Excluded(String),
    NewerCpu(String),
    NoOs,
    ManyOs,
    NoArch,
    ManyArch,
}

impl fmt::Display for Unreadable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Unreadable::Unusable(Unusable::NotProgram(ext)) => {
                write!(f, "{ext} is not an executable")
            }
            Unreadable::Unusable(Unusable::Unsupported(ext)) => {
                write!(f, "unsupported archive format {ext}")
            }
            Unreadable::Excluded(w) => write!(f, "excluded token `{w}`"),
            Unreadable::NewerCpu(w) => write!(f, "`{w}` targets a newer CPU level"),
            Unreadable::NoOs => {
                f.write_str("could not determine OS (expected linux, darwin, or windows)")
            }
            Unreadable::ManyOs => f.write_str("multiple OS tokens found"),
            Unreadable::NoArch => {
                f.write_str("could not determine CPU architecture (expected amd64 or arm64)")
            }
            Unreadable::ManyArch => f.write_str("multiple CPU architecture tokens found"),
        }
    }
}

impl<'a> AssetName<'a> {
    fn parse(name: &'a str, tools: &ToolNames) -> Result<Self, Unreadable> {
        let c = classify(name).map_err(Unreadable::Unusable)?;
        let (all, seps): (Vec<String>, Vec<Option<char>>) =
            words_with_sep(c.stem).into_iter().unzip();
        let prefix = tools.prefix_len(&all);
        let words = &all[prefix..];
        let seps = &seps[prefix..];

        if let Some(w) = words.iter().find(|w| is_excluded(w)) {
            return Err(Unreadable::Excluded(w.clone()));
        }

        let mut oses: Vec<Os> = words.iter().filter_map(|w| os_word(w)).collect();
        oses.dedup();
        let os = match oses[..] {
            [] => return Err(Unreadable::NoOs),
            [os] => os,
            _ => return Err(Unreadable::ManyOs),
        };

        let mut arches = Vec::new();
        for (i, w) in words.iter().enumerate() {
            let Some((arch, newer)) = arch_word(w) else {
                continue;
            };
            // Level suffix may be a separate token like `amd64_v3` or `x86-64-v3` (`v1` is baseline amd64).
            // `vN.` followed by a number is a version (`amd64-v2.1.0`), but `amd64_v3_1.2.3` is level v3 plus a version
            let next_newer = arch == Arch::Amd64
                && words
                    .get(i + 1)
                    .is_some_and(|n| matches!(n.as_str(), "v2" | "v3" | "v4"))
                && !(seps[i + 1] == Some('.')
                    && words
                        .get(i + 2)
                        .is_some_and(|n| n.starts_with(|c: char| c.is_ascii_digit())));
            if newer || next_newer {
                return Err(Unreadable::NewerCpu(w.clone()));
            }
            arches.push(arch);
        }
        arches.dedup();
        let arch = match arches[..] {
            [arch] => ArchSpec::One(arch),
            [] if os == Os::Darwin && words.iter().any(|w| is_universal(w)) => ArchSpec::Universal,
            [] => return Err(Unreadable::NoArch),
            _ => return Err(Unreadable::ManyArch),
        };

        let libc = if os == Os::Linux {
            words.iter().find_map(|w| libc_word(w))
        } else {
            None
        };
        let win_abi = if os == Os::Windows {
            words.iter().find_map(|w| win_abi_word(w))
        } else {
            None
        };
        let own = words.iter().take_while(|w| !ends_tool_part(w)).count();
        let tool: Vec<&str> = all[..prefix]
            .iter()
            .chain(&words[..own])
            .map(String::as_str)
            .collect();
        let extra = words[own..]
            .iter()
            .map(|w| {
                if w == "osx" {
                    2
                } else {
                    usize::from(!is_version(w))
                }
            })
            .sum();
        Ok(AssetName {
            name,
            format: c.format,
            exe: c.exe,
            os,
            arch,
            libc,
            win_abi,
            tool: tool.join("-"),
            extra,
        })
    }
}

// ---- Host detection ----

/// True if `loader` resolves to a dynamic linker that is not musl's (`ld-musl-*.so.1`)
fn is_glibc_loader(loader: &std::path::Path) -> bool {
    std::fs::canonicalize(loader).is_ok_and(|p| !p.to_string_lossy().contains("musl"))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Host {
    pub os: Os,
    pub arch: Arch,
    /// `Musl` means glibc is absent, so glibc builds are excluded
    pub libc: Option<Libc>,
    pub emulates_amd64: bool,
}

impl Host {
    #[cfg(test)]
    pub fn new(os: Os, arch: Arch) -> Self {
        Host {
            os,
            arch,
            libc: None,
            emulates_amd64: false,
        }
    }

    pub fn detect() -> Option<Self> {
        let os = match std::env::consts::OS {
            "linux" => Os::Linux,
            "macos" => Os::Darwin,
            "windows" => Os::Windows,
            _ => return None,
        };
        let arch = match std::env::consts::ARCH {
            "x86_64" => Arch::Amd64,
            "aarch64" => Arch::Arm64,
            _ => return None,
        };
        let exists = |p: &str| std::path::Path::new(p).exists();
        // Check for the glibc dynamic linker; if absent (e.g. Alpine, NixOS), restrict to static musl builds.
        // Alpine's libc6-compat/gcompat put a link to the musl loader at the glibc path, which does not count
        let libc = (os == Os::Linux).then(|| {
            let loader = match arch {
                Arch::Amd64 => "/lib64/ld-linux-x86-64.so.2",
                Arch::Arm64 => "/lib/ld-linux-aarch64.so.1",
            };
            if is_glibc_loader(std::path::Path::new(loader)) {
                Libc::Gnu
            } else {
                Libc::Musl
            }
        });
        // Windows 11 on ARM supports x64 emulation; macOS requires Rosetta 2 to be installed
        let emulates_amd64 = arch == Arch::Arm64
            && match os {
                Os::Darwin => exists("/Library/Apple/usr/libexec/oah/libRosettaRuntime"),
                Os::Windows => true,
                Os::Linux => false,
            };
        Some(Host {
            os,
            arch,
            libc,
            emulates_amd64,
        })
    }

    pub fn describe(&self) -> String {
        match self.libc {
            Some(l) => format!("{}/{} ({l})", self.os, self.arch),
            None => format!("{}/{}", self.os, self.arch),
        }
    }
}

// ---- Ranking ----

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Fit {
    Native,
    Universal,
    Emulated,
}

/// Derived `Ord` compares fields in declaration order (lower is better)
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Rank {
    fit: Fit,
    /// Linux: static musl -> unspecified -> glibc
    libc: u8,
    /// Windows: msvc -> unspecified -> gnu
    win_abi: u8,
    /// Raw -> archives (Unix prefers tar.gz, tar.xz, zip; Windows prefers zip first)
    format: u8,
}

fn rank(a: &AssetName, host: &Host) -> Option<Rank> {
    if a.os != host.os {
        return None;
    }
    // `.exe` is only for Windows, and raw binaries on Windows must have `.exe`
    let exe_ok = if host.os == Os::Windows {
        a.exe || a.format != Format::Raw
    } else {
        !a.exe
    };
    if !exe_ok {
        return None;
    }
    let fit = match a.arch {
        ArchSpec::One(arch) if arch == host.arch => Fit::Native,
        ArchSpec::Universal => Fit::Universal,
        ArchSpec::One(Arch::Amd64) if host.emulates_amd64 => Fit::Emulated,
        ArchSpec::One(_) => return None,
    };
    let libc = match (a.libc, host.libc) {
        (Some(Libc::Gnu), Some(Libc::Musl)) => return None,
        (Some(Libc::Musl), _) => 0,
        (None, _) => 1,
        (Some(Libc::Gnu), _) => 2,
    };
    let win_abi = match a.win_abi {
        Some(WinAbi::Msvc) => 0,
        None => 1,
        Some(WinAbi::Gnu) => 2,
    };
    let format = match (a.format, host.os) {
        (Format::Raw, _) => 0,
        (Format::Zip, Os::Windows) => 1,
        (Format::TarGz, _) => 2,
        (Format::TarXz, _) => 3,
        (Format::Zip, _) => 4,
    };
    Some(Rank {
        fit,
        libc,
        win_abi,
        format,
    })
}

// ---- Selection ----

#[derive(Debug, Clone, Copy)]
pub struct Want<'a> {
    pub tool: &'a str,
    pub bin: Option<&'a str>,
}

impl<'a> Want<'a> {
    /// Names to look up in archives: only `bin` if set, otherwise `tool` and `tool` without leading `gh-`
    pub fn file_names(&self) -> Vec<&'a str> {
        if let Some(bin) = self.bin {
            return vec![bin];
        }
        let short = self
            .tool
            .get(..3)
            .filter(|p| p.eq_ignore_ascii_case("gh-"))
            .map(|_| &self.tool[3..]);
        [self.tool].into_iter().chain(short).collect()
    }
}

#[derive(Debug)]
pub enum Selection<'a> {
    Found(Choice<'a>),
    NotFound(Vec<Rejected<'a>>),
    Ambiguous(Vec<AssetName<'a>>),
}

#[derive(Debug)]
pub struct Choice<'a> {
    pub asset: AssetName<'a>,
    pub fit: Fit,
}

#[derive(Debug)]
pub struct Rejected<'a> {
    pub name: &'a str,
    pub reason: Reason,
}

#[derive(Debug)]
pub enum Reason {
    Unreadable(Unreadable),
    OtherMachine,
    OtherTool,
}

impl fmt::Display for Reason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Reason::Unreadable(u) => u.fmt(f),
            Reason::OtherMachine => f.write_str("for another platform"),
            Reason::OtherTool => f.write_str("name does not match"),
        }
    }
}

/// Pipeline: parse -> rank -> filter by `--bin` -> keep best rank -> disambiguate by tool name.
pub fn select<'a>(
    names: impl IntoIterator<Item = &'a str>,
    host: &Host,
    want: Want,
) -> Selection<'a> {
    let tools = ToolNames::new([want.tool].into_iter().chain(want.bin));
    let mut rejected = Vec::new();
    let mut ranked: Vec<(AssetName, Rank)> = Vec::new();
    // Whether the release has an asset of the repository's own tool (or an unnamed one) for any platform
    let mut has_own = false;
    for name in names {
        match AssetName::parse(name, &tools) {
            Err(u) => rejected.push(Rejected {
                name,
                reason: Reason::Unreadable(u),
            }),
            Ok(asset) => {
                has_own |= asset.tool.is_empty() || same_tool(want.tool, &asset.tool);
                match rank(&asset, host) {
                    Some(r) => ranked.push((asset, r)),
                    None => rejected.push(Rejected {
                        name,
                        reason: Reason::OtherMachine,
                    }),
                }
            }
        }
    }

    // If `--bin` is set, prefer assets named after it; otherwise fall back to repo-named (or unnamed) archives containing `--bin`
    let mut wanted = want.tool;
    if let Some(bin) = want.bin {
        let exact = ranked.iter().any(|(a, _)| same_tool(bin, &a.tool));
        if exact {
            wanted = bin;
        }
        let (keep, drop): (Vec<_>, Vec<_>) = ranked.into_iter().partition(|(a, _)| {
            if exact {
                same_tool(bin, &a.tool)
            } else {
                // Without assets named after the repository (`gh_*` in cli/cli), any archive may hold `--bin`
                a.format != Format::Raw
                    && (!has_own || a.tool.is_empty() || same_tool(want.tool, &a.tool))
            }
        });
        rejected.extend(drop.into_iter().map(|(a, _)| Rejected {
            name: a.name,
            reason: Reason::OtherTool,
        }));
        ranked = keep;
    } else if has_own {
        // Prefer the repository's own assets over other tools in the same release, even if those rank better
        // (e.g. `foo_linux_amd64.tar.gz` over a raw `foo-agent-linux-amd64`). If the repository's tool exists
        // only for other platforms, another tool that happens to fit this host is not picked either.
        let (keep, drop): (Vec<_>, Vec<_>) = ranked
            .into_iter()
            .partition(|(a, _)| a.tool.is_empty() || same_tool(want.tool, &a.tool));
        rejected.extend(drop.into_iter().map(|(a, _)| Rejected {
            name: a.name,
            reason: Reason::OtherTool,
        }));
        ranked = keep;
    }

    let Some(best) = ranked.iter().map(|(_, r)| *r).min() else {
        return Selection::NotFound(rejected);
    };
    let mut top: Vec<AssetName> = ranked
        .into_iter()
        .filter(|(_, r)| *r == best)
        .map(|(a, _)| a)
        .collect();
    // If multiple remain, prefer assets whose tool prefix matches the requested name or is empty (e.g. `hugo` over `hugo_extended`)
    if top.len() > 1 {
        let named: Vec<_> = top
            .iter()
            .filter(|a| a.tool.is_empty() || same_tool(wanted, &a.tool))
            .cloned()
            .collect();
        if !named.is_empty() {
            top = named;
        }
    }
    if let Some(plainest) = top.iter().map(|a| a.extra).min() {
        top.retain(|a| a.extra == plainest);
    }
    if top.len() > 1 {
        return Selection::Ambiguous(top);
    }
    Selection::Found(Choice {
        asset: top.remove(0),
        fit: best.fit,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse<'a>(name: &'a str, tool: &str) -> Result<AssetName<'a>, Unreadable> {
        AssetName::parse(name, &ToolNames::new([tool]))
    }

    fn linux() -> Host {
        Host {
            libc: Some(Libc::Gnu),
            ..Host::new(Os::Linux, Arch::Amd64)
        }
    }
    fn alpine_arm() -> Host {
        Host {
            libc: Some(Libc::Musl),
            ..Host::new(Os::Linux, Arch::Arm64)
        }
    }
    fn mac_arm() -> Host {
        Host {
            emulates_amd64: true,
            ..Host::new(Os::Darwin, Arch::Arm64)
        }
    }
    fn win() -> Host {
        Host::new(Os::Windows, Arch::Amd64)
    }
    fn win_arm() -> Host {
        Host {
            emulates_amd64: true,
            ..Host::new(Os::Windows, Arch::Arm64)
        }
    }

    #[test]
    fn plainest_name_breaks_ties() {
        let n = [
            "t-linux-x64-baseline.zip",
            "t-linux-x64.zip",
            "t-linux-x64-profile.zip",
        ];
        assert_eq!(pick(&n, &linux(), "t", None), "t-linux-x64.zip");
        // Versions do not count as extra words
        let n = ["t_1.0_linux_amd64.tar.gz", "t_linux_amd64_debugsym.tar.gz"];
        assert_eq!(pick(&n, &linux(), "t", None), "t_1.0_linux_amd64.tar.gz");
        let mac = Host::new(Os::Darwin, Arch::Amd64);
        assert_eq!(
            pick(&["t-osx-amd64", "t-macos-amd64"], &mac, "t", None),
            "t-macos-amd64"
        );
        assert_eq!(pick(&["t-osx-amd64"], &mac, "t", None), "t-osx-amd64");
    }

    #[test]
    fn bin_searches_other_archives_without_repo_named_assets() {
        let n = [
            "bundle_1.0_linux_amd64.tar.gz",
            "bundle_1.0_darwin_amd64.tar.gz",
        ];
        assert_eq!(
            pick(&n, &linux(), "my-tools", Some("bar")),
            "bundle_1.0_linux_amd64.tar.gz"
        );
        // With the repository's own archive, other tools are still dropped
        let n = ["my-tools_linux_amd64.tar.gz", "bundle_linux_amd64.tar.gz"];
        assert_eq!(
            pick(&n, &linux(), "my-tools", Some("bar")),
            "my-tools_linux_amd64.tar.gz"
        );
    }

    #[cfg(unix)]
    #[test]
    fn musl_loader_behind_glibc_path_is_not_glibc() {
        let d = crate::cache::test_dir("asset-loader");
        let musl = d.path().join("ld-musl-x86_64.so.1");
        let glibc = d.path().join("ld-2.39.so");
        std::fs::write(&musl, "").unwrap();
        std::fs::write(&glibc, "").unwrap();
        let compat = d.path().join("ld-linux-x86-64.so.2");
        std::os::unix::fs::symlink(&musl, &compat).unwrap();
        assert!(!is_glibc_loader(&compat));
        let real = d.path().join("ld-linux-aarch64.so.1");
        std::os::unix::fs::symlink(&glibc, &real).unwrap();
        assert!(is_glibc_loader(&real));
        assert!(!is_glibc_loader(&d.path().join("missing")));
    }

    /// Hosts used by `testdata/releases.txt`
    fn table_host(name: &str) -> Host {
        let (os, arch, libc, emulates_amd64) = match name {
            "linux-x64" => (Os::Linux, Arch::Amd64, Some(Libc::Gnu), false),
            "linux-arm64" => (Os::Linux, Arch::Arm64, Some(Libc::Gnu), false),
            "musl-x64" => (Os::Linux, Arch::Amd64, Some(Libc::Musl), false),
            "musl-arm64" => (Os::Linux, Arch::Arm64, Some(Libc::Musl), false),
            "mac-x64" => (Os::Darwin, Arch::Amd64, None, false),
            "mac-arm64" => (Os::Darwin, Arch::Arm64, None, true),
            "win-x64" => (Os::Windows, Arch::Amd64, None, false),
            "win-arm64" => (Os::Windows, Arch::Arm64, None, true),
            _ => panic!("unknown host {name}"),
        };
        Host {
            os,
            arch,
            libc,
            emulates_amd64,
        }
    }

    /// Picks from real release asset lists for every host. Set `GH_DLX_PRINT_TABLE=1` to print the actual picks.
    #[test]
    fn real_releases() {
        const HOSTS: [&str; 8] = [
            "linux-x64",
            "linux-arm64",
            "musl-x64",
            "musl-arm64",
            "mac-x64",
            "mac-arm64",
            "win-x64",
            "win-arm64",
        ];
        let text = include_str!("../testdata/releases.txt");
        let print = std::env::var_os("GH_DLX_PRINT_TABLE").is_some();
        let mut failures = Vec::new();
        for block in text.split("\n== ").skip(1) {
            let mut lines = block.lines().map(str::trim).filter(|l| !l.is_empty());
            let header = lines.next().unwrap();
            let repo = header.split(['/', ' ']).nth(1).unwrap();
            let (expect, names): (Vec<&str>, Vec<&str>) = lines.partition(|l| l.starts_with("> "));
            if print {
                println!("== {header}");
            }
            for host in HOSTS {
                let got = pick(&names, &table_host(host), repo, None);
                if print {
                    println!("> {host} {got}");
                }
                let want = expect
                    .iter()
                    .find_map(|l| l[2..].strip_prefix(host)?.strip_prefix(' '));
                match want {
                    Some(w) if w == got => {}
                    _ => failures.push(format!(
                        "{header} {host}: expected {}, got {got}",
                        want.unwrap_or("(none)")
                    )),
                }
            }
        }
        assert!(
            failures.is_empty(),
            "{} mismatches:\n{}",
            failures.len(),
            failures.join("\n")
        );
    }

    /// Returns the picked filename, `?a|b` if ambiguous, or `-` if not found
    fn pick(names: &[&str], host: &Host, tool: &str, bin: Option<&str>) -> String {
        match select(names.iter().copied(), host, Want { tool, bin }) {
            Selection::Found(c) => c.asset.name.to_string(),
            Selection::Ambiguous(v) => format!(
                "?{}",
                v.iter().map(|a| a.name).collect::<Vec<_>>().join("|")
            ),
            Selection::NotFound(_) => "-".into(),
        }
    }

    const PLAIN: &[&str] = &[
        "foo-cli-windows-amd64.exe",
        "foo-cli-windows-arm64.exe",
        "foo-cli-linux-amd64",
        "foo-cli-linux-arm64",
        "foo-cli-darwin-arm64",
        "foo-cli-darwin-amd64",
        "checksums.txt",
    ];

    #[test]
    fn plain_go_names() {
        let p = |h: &Host| pick(PLAIN, h, "my-tools", Some("foo-cli"));
        assert_eq!(p(&linux()), "foo-cli-linux-amd64");
        assert_eq!(p(&alpine_arm()), "foo-cli-linux-arm64");
        assert_eq!(p(&mac_arm()), "foo-cli-darwin-arm64");
        assert_eq!(p(&win()), "foo-cli-windows-amd64.exe");
        assert_eq!(p(&win_arm()), "foo-cli-windows-arm64.exe");
    }

    #[test]
    fn gh_extension_precompile() {
        let names = [
            "gh-dash-darwin-amd64",
            "gh-dash-linux-386",
            "gh-dash-linux-arm",
            "gh-dash-linux-amd64",
            "gh-dash-windows-amd64.exe",
            "gh-dash-freebsd-amd64",
            "gh-dash-android-arm64",
        ];
        assert_eq!(
            pick(&names, &linux(), "gh-dash", None),
            "gh-dash-linux-amd64"
        );
        // Fall back to emulated amd64 when no arm64 build exists
        assert_eq!(
            pick(&names, &mac_arm(), "gh-dash", None),
            "gh-dash-darwin-amd64"
        );
        assert_eq!(
            pick(&names, &win_arm(), "gh-dash", None),
            "gh-dash-windows-amd64.exe"
        );
        assert_eq!(pick(&names, &alpine_arm(), "gh-dash", None), "-");
        // Assets without the `gh-` prefix (`dash_...`) also match
        assert_eq!(
            pick(&["dash_1.0_linux_amd64.tar.gz"], &linux(), "gh-dash", None),
            "dash_1.0_linux_amd64.tar.gz"
        );
    }

    #[test]
    fn goreleaser_defaults() {
        let names = [
            "tool_1.2.0_linux_amd64.tar.gz",
            "tool_1.2.0_linux_amd64v3.tar.gz",
            "tool_1.2.0_linux_arm64.tar.gz",
            "tool_1.2.0_linux_armv7.tar.gz",
            "tool_1.2.0_windows_amd64.zip",
            "tool_1.2.0_darwin_all.tar.gz",
            "tool_1.2.0_linux_amd64.deb",
            "tool_1.2.0_checksums.txt",
            "tool_1.2.0_linux_amd64.tar.gz.sbom.json",
        ];
        assert_eq!(
            pick(&names, &linux(), "tool", None),
            "tool_1.2.0_linux_amd64.tar.gz"
        );
        assert_eq!(
            pick(&names, &mac_arm(), "tool", None),
            "tool_1.2.0_darwin_all.tar.gz"
        );
        assert_eq!(
            pick(&names, &win(), "tool", None),
            "tool_1.2.0_windows_amd64.zip"
        );
        // Apple Silicon: a native arm64 build beats universal, which beats Rosetta (amd64)
        let darwin = [
            "t_darwin_amd64.tar.gz",
            "t_darwin_all.tar.gz",
            "t_darwin_arm64.tar.gz",
        ];
        assert_eq!(
            pick(&darwin, &mac_arm(), "t", None),
            "t_darwin_arm64.tar.gz"
        );
        assert_eq!(
            pick(&darwin[..2], &mac_arm(), "t", None),
            "t_darwin_all.tar.gz"
        );
        // Default template from `goreleaser init`
        let names = [
            "tool_Linux_x86_64.tar.gz",
            "tool_Linux_arm64.tar.gz",
            "tool_Darwin_x86_64.tar.gz",
            "tool_Windows_x86_64.zip",
        ];
        assert_eq!(
            pick(&names, &linux(), "tool", None),
            "tool_Linux_x86_64.tar.gz"
        );
        assert_eq!(
            pick(&names, &mac_arm(), "tool", None),
            "tool_Darwin_x86_64.tar.gz"
        );
    }

    #[test]
    fn rust_triples_and_cargo_dist() {
        let names = [
            "rg-14.1.0-x86_64-unknown-linux-musl.tar.gz",
            "rg-14.1.0-x86_64-unknown-linux-gnu.tar.gz",
            "rg-14.1.0-aarch64-unknown-linux-gnu.tar.gz",
            "rg-14.1.0-aarch64-apple-darwin.tar.gz",
            "rg-14.1.0-x86_64-pc-windows-msvc.zip",
            "rg-14.1.0-x86_64-pc-windows-gnu.zip",
            "rg-14.1.0-i686-pc-windows-msvc.zip",
            "rg-14.1.0-armv7-unknown-linux-musleabihf.tar.gz",
            "rg-14.1.0-aarch64-apple-ios.tar.gz",
            "rg-14.1.0-aarch64-linux-android.tar.gz",
            "rg-14.1.0-x86_64-unknown-linux-musl.tar.gz.sha256",
        ];
        assert_eq!(
            pick(&names, &linux(), "ripgrep", None),
            "rg-14.1.0-x86_64-unknown-linux-musl.tar.gz"
        );
        assert_eq!(
            pick(&names, &mac_arm(), "ripgrep", None),
            "rg-14.1.0-aarch64-apple-darwin.tar.gz"
        );
        assert_eq!(
            pick(&names, &win(), "ripgrep", None),
            "rg-14.1.0-x86_64-pc-windows-msvc.zip"
        );
        // `glibc` is a glibc marker too
        let alpine = Host {
            libc: Some(Libc::Musl),
            ..Host::new(Os::Linux, Arch::Amd64)
        };
        assert_eq!(
            pick(
                &["tool-linux-amd64-glibc.tar.gz", "tool-linux-amd64.tar.gz"],
                &alpine,
                "tool",
                None
            ),
            "tool-linux-amd64.tar.gz"
        );
        assert_eq!(
            pick(
                &["tool-linux-amd64-glibc.tar.gz", "tool-linux-amd64.tar.gz"],
                &linux(),
                "tool",
                None
            ),
            "tool-linux-amd64.tar.gz"
        );
        // Do not pick glibc builds on hosts without glibc
        assert_eq!(pick(&names, &alpine_arm(), "ripgrep", None), "-");
        let dist = [
            "tool-x86_64-unknown-linux-gnu.tar.xz",
            "tool-aarch64-apple-darwin.tar.xz",
            "tool-x86_64-pc-windows-msvc.zip",
            "tool-installer.sh",
            "tool-x86_64-pc-windows-msvc.msi",
            "dist-manifest.json",
        ];
        assert_eq!(
            pick(&dist, &linux(), "tool", None),
            "tool-x86_64-unknown-linux-gnu.tar.xz"
        );
        assert_eq!(
            pick(&dist, &win(), "tool", None),
            "tool-x86_64-pc-windows-msvc.zip"
        );
    }

    #[test]
    fn formats_and_exe() {
        // Prefer raw over archives; Windows prefers zip over tar.gz
        assert_eq!(
            pick(
                &["t-linux-amd64.tar.gz", "t-linux-amd64"],
                &linux(),
                "t",
                None
            ),
            "t-linux-amd64"
        );
        assert_eq!(
            pick(
                &["t-windows-amd64.tar.gz", "t-windows-amd64.zip"],
                &win(),
                "t",
                None
            ),
            "t-windows-amd64.zip"
        );
        assert_eq!(
            pick(
                &["t-linux-amd64.zip", "t-linux-amd64.tar.gz"],
                &linux(),
                "t",
                None
            ),
            "t-linux-amd64.tar.gz"
        );
        // Raw Windows binaries require `.exe`; non-Windows rejects `.exe`
        assert_eq!(pick(&["t-windows-amd64"], &win(), "t", None), "-");
        assert_eq!(pick(&["t-linux-amd64.exe"], &linux(), "t", None), "-");
        // Exclude unsupported archive formats
        assert_eq!(
            pick(
                &["t-linux-amd64.tar.bz2", "t-linux-amd64.gz"],
                &linux(),
                "t",
                None
            ),
            "-"
        );
    }

    #[test]
    fn newer_amd64_is_not_picked() {
        for n in [
            "t_linux_amd64v3.tar.gz",
            "t-linux-x86-64-v3",
            "t_linux_amd64_v2",
            "t-x86_64h-apple-darwin.tar.gz",
        ] {
            assert!(matches!(parse(n, "t"), Err(Unreadable::NewerCpu(_))), "{n}");
        }
        assert_eq!(
            parse("t_linux_x86_64v1.tar.gz", "t").unwrap().arch,
            ArchSpec::One(Arch::Amd64)
        );
        for n in [
            "t-linux-amd64-v2.1.0.tar.gz",
            "t-linux-x86-64-v3.0.1.tar.gz",
            "t-linux-amd64-v4.2.tar.gz",
        ] {
            assert_eq!(
                parse(n, "t").unwrap().arch,
                ArchSpec::One(Arch::Amd64),
                "{n}"
            );
        }
        for n in [
            "t_linux_amd64_v3_1.2.3.tar.gz",
            "t-linux-amd64-v3-20260101.tar.gz",
            "t-linux-x86-64-v3_1.0.tar.gz",
            "t-linux-amd64-v3.tar.gz",
        ] {
            assert!(matches!(parse(n, "t"), Err(Unreadable::NewerCpu(_))), "{n}");
        }
        assert_eq!(
            pick(&["t_linux_amd64v3", "t_linux_amd64"], &linux(), "t", None),
            "t_linux_amd64"
        );
    }

    #[test]
    fn bin_selects_among_tools() {
        let names = ["foo-cli-linux-amd64", "bar-mcp-linux-amd64"];
        assert_eq!(
            pick(&names, &linux(), "my-tools", Some("bar-mcp")),
            "bar-mcp-linux-amd64"
        );
        assert_eq!(
            pick(&names, &linux(), "my-tools", None),
            "?foo-cli-linux-amd64|bar-mcp-linux-amd64"
        );
        assert_eq!(pick(&names, &linux(), "my-tools", Some("x")), "-");
        // When no asset matches `--bin` directly, fall back to a repo-named archive
        let names = ["suite_1.0_linux_amd64.tar.gz"];
        assert_eq!(
            pick(&names, &linux(), "suite", Some("suite-server")),
            "suite_1.0_linux_amd64.tar.gz"
        );
        // `--bin gh-tool` matches `tool_...`, but `--bin tool` does not match `gh-tool-...`
        assert_eq!(
            pick(&["tool-linux-amd64"], &linux(), "gh-tool", Some("gh-tool")),
            "tool-linux-amd64"
        );
        assert_eq!(
            pick(&["gh-tool-linux-amd64"], &linux(), "gh-tool", Some("tool")),
            "-"
        );
        assert!(
            same_tool("gh-tool", "GH_Tool")
                && same_tool("gh-tool", "tool")
                && !same_tool("tool", "gh-tool")
        );
    }

    #[test]
    fn prefers_the_tool_name() {
        let names = [
            "hugo_0.139.0_linux-amd64.tar.gz",
            "hugo_extended_0.139.0_linux-amd64.tar.gz",
        ];
        assert_eq!(
            pick(&names, &linux(), "hugo", None),
            "hugo_0.139.0_linux-amd64.tar.gz"
        );
        assert_eq!(
            pick(&names, &linux(), "hugo", Some("hugo-extended")),
            "hugo_extended_0.139.0_linux-amd64.tar.gz"
        );
        // The repository's own asset wins even if another tool's asset ranks better (raw, musl)
        assert_eq!(
            pick(
                &["foo_linux_amd64.tar.gz", "foo-agent-linux-amd64"],
                &linux(),
                "foo",
                None
            ),
            "foo_linux_amd64.tar.gz"
        );
        let alpine = Host {
            libc: Some(Libc::Musl),
            ..Host::new(Os::Linux, Arch::Amd64)
        };
        assert_eq!(
            pick(
                &[
                    "hugo_0.139.0_linux-amd64.tar.gz",
                    "hugo_extended_0.139.0_linux-amd64-musl.tar.gz"
                ],
                &alpine,
                "hugo",
                None
            ),
            "hugo_0.139.0_linux-amd64.tar.gz"
        );
        // Releases whose assets are not named after the repository still work
        assert_eq!(
            pick(&["gh_2.0_linux_amd64.tar.gz"], &linux(), "cli", None),
            "gh_2.0_linux_amd64.tar.gz"
        );
        // If the repository's own tool exists only for other platforms, another tool is not picked instead
        assert_eq!(
            pick(
                &["foo-linux-amd64.tar.gz", "foo-agent-windows-amd64.exe"],
                &win(),
                "foo",
                None
            ),
            "-"
        );
        let alpine = Host {
            libc: Some(Libc::Musl),
            ..Host::new(Os::Linux, Arch::Amd64)
        };
        assert_eq!(
            pick(
                &[
                    "foo-linux-amd64-gnu.tar.gz",
                    "foo-agent-linux-amd64-musl.tar.gz"
                ],
                &alpine,
                "foo",
                None
            ),
            "-"
        );
        // With `--bin` and no asset named after it, an archive named after the repository is not dropped
        assert_eq!(
            pick(
                &["suite_1.0_linux_amd64.tar.gz", "linux_amd64.tar.gz"],
                &linux(),
                "suite",
                Some("subtool")
            ),
            "?suite_1.0_linux_amd64.tar.gz|linux_amd64.tar.gz"
        );
        assert_eq!(
            pick(
                &[
                    "suite_1.0_linux_amd64.tar.gz",
                    "other_1.0_linux_amd64.tar.gz"
                ],
                &linux(),
                "suite",
                Some("subtool")
            ),
            "suite_1.0_linux_amd64.tar.gz"
        );
    }

    #[test]
    fn tool_name_prefix_is_not_searched() {
        assert_eq!(
            parse("mac-cli-linux-amd64", "mac-cli").unwrap().os,
            Os::Linux
        );
        assert_eq!(
            parse("arm64-tool-linux-amd64", "arm64-tool").unwrap().arch,
            ArchSpec::One(Arch::Amd64)
        );
        assert_eq!(
            parse("linux-exporter-0.1.0-darwin-arm64.tar.gz", "linux-exporter")
                .unwrap()
                .os,
            Os::Darwin
        );
        assert_eq!(
            parse("1password-cli-linux-amd64", "other").unwrap().tool,
            "1password-cli"
        );
        assert_eq!(parse("linux-amd64", "gh-tool").unwrap().tool, "");
    }

    #[test]
    fn unreadable() {
        assert_eq!(parse("t-linux.zip", "t"), Err(Unreadable::NoArch));
        assert_eq!(parse("t_1.2.3.zip", "t"), Err(Unreadable::NoOs));
        assert_eq!(parse("t-freebsd-amd64", "t"), Err(Unreadable::NoOs));
        assert_eq!(parse("t-linux-riscv64", "t"), Err(Unreadable::NoArch));
        assert_eq!(parse("t-linux-darwin-amd64", "t"), Err(Unreadable::ManyOs));
        assert_eq!(parse("t-linux-amd64-arm64", "t"), Err(Unreadable::ManyArch));
        assert_eq!(
            parse("t-linux-amd64-debug.tar.gz", "t"),
            Err(Unreadable::Excluded("debug".into()))
        );
        assert_eq!(
            parse("SHA256SUMS", "t"),
            Err(Unreadable::Excluded("sha256sums".into()))
        );
        assert_eq!(
            parse("t_linux_amd64.deb", "t"),
            Err(Unreadable::Unusable(Unusable::NotProgram(".deb")))
        );
    }

    #[test]
    fn classify_formats() {
        let f = |n| classify(n).map(|c| c.format);
        assert_eq!(f("t.TGZ"), Ok(Format::TarGz));
        assert_eq!(f("t.tar.xz"), Ok(Format::TarXz));
        assert_eq!(f("t.zip"), Ok(Format::Zip));
        assert_eq!(f("node_exporter-1.8.2.linux-amd64"), Ok(Format::Raw));
        assert_eq!(f("t.tar.zst"), Err(Unusable::Unsupported(".zst")));
        assert_eq!(f("t.tar.gz.sha256"), Err(Unusable::NotProgram(".sha256")));
        let c = classify("t-windows-amd64.exe.zip").unwrap();
        assert_eq!((c.stem, c.exe), ("t-windows-amd64", true));
    }

    #[test]
    fn versions() {
        for v in ["v1", "14", "0", "2rc1", "v10beta2"] {
            assert!(is_version(v), "{v}");
        }
        for v in [
            "linux",
            "x64",
            "amd64",
            "v",
            "",
            "1password",
            "2fa",
            "64bit",
        ] {
            assert!(!is_version(v), "{v}");
        }
    }

    #[test]
    fn file_names_in_archives() {
        assert_eq!(
            Want {
                tool: "gh-dash",
                bin: None
            }
            .file_names(),
            ["gh-dash", "dash"]
        );
        assert_eq!(
            Want {
                tool: "repo",
                bin: Some("b")
            }
            .file_names(),
            ["b"]
        );
    }

    #[test]
    fn detects_this_machine() {
        if let Some(h) = Host::detect() {
            assert_eq!(h.libc.is_some(), h.os == Os::Linux);
        }
    }
}
