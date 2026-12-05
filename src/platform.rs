//! Selects and unpacks a release asset for the current machine.
//! Core logic lives in [`crate::asset`] and [`crate::unpack`]; this module wires them together.

use std::fs;
use std::path::{Path, PathBuf};

use crate::asset::{
    self, Arch, ArchSpec, Fit, Format, Host, Os, Reason, Rejected, Selection, Unreadable, Unusable,
    Want,
};
use crate::unpack::UnpackError;

pub fn host() -> Option<Host> {
    Host::detect()
}

#[derive(Debug)]
pub struct Plan<'a> {
    pub asset: &'a str,
    pub format: Format,
    pub note: Option<String>,
    pub why: &'static str,
}

pub fn choose<'a>(
    names: &'a [String],
    repo: &str,
    bin: Option<&str>,
    explicit: Option<&str>,
    host: Option<&Host>,
    release: &str,
) -> Result<Plan<'a>, String> {
    if let Some(want) = explicit {
        let asset = names.iter().find(|n| *n == want).ok_or_else(|| {
            format!(
                "{want} not found in {release}\n  release assets: {}",
                list(names)
            )
        })?;
        // Bypass filename heuristics for explicit `--asset`; treat even checksum-like names as raw binaries
        let format = match asset::classify(asset) {
            Ok(c) => c.format,
            Err(Unusable::Unsupported(ext)) => {
                return Err(format!("{asset} has unsupported archive format {ext}"));
            }
            Err(Unusable::NotProgram(_)) => Format::Raw,
        };
        return Ok(Plan {
            asset,
            format,
            note: None,
            why: "specified via --asset",
        });
    }

    let Some(host) = host else {
        return Err(format!(
            "unsupported host platform ({}/{}); specify an asset with --asset",
            std::env::consts::OS,
            std::env::consts::ARCH
        ));
    };
    match asset::select(
        names.iter().map(String::as_str),
        host,
        Want { tool: repo, bin },
    ) {
        Selection::Found(c) => Ok(Plan {
            asset: c.asset.name,
            format: c.asset.format,
            note: (c.fit == Fit::Emulated).then(|| emulation_note(host, c.asset.arch)),
            why: why(c.fit),
        }),
        Selection::Ambiguous(v) => Err(format!(
            "multiple assets match this machine ({}); select one with --asset\n  candidates: {}",
            host.describe(),
            v.iter().map(|a| a.name).collect::<Vec<_>>().join(", ")
        )),
        Selection::NotFound(rejected) => Err(not_found(release, host, bin, &rejected)),
    }
}

fn why(fit: Fit) -> &'static str {
    match fit {
        Fit::Native => "native build for this machine",
        Fit::Universal => "universal binary (arm64 + amd64)",
        Fit::Emulated => "no native build; using emulation",
    }
}

pub fn expected_program(plan: &Plan, want: Want, os: Os) -> String {
    let exe = |n: &str| {
        if os == Os::Windows && !n.to_ascii_lowercase().ends_with(".exe") {
            format!("{n}.exe")
        } else {
            n.to_string()
        }
    };
    match plan.format {
        Format::Raw => exe(plan.asset),
        _ => format!(
            "{} (located inside archive; unknown until downloaded)",
            exe(want.bin.unwrap_or(want.tool))
        ),
    }
}

fn emulation_note(host: &Host, arch: ArchSpec) -> String {
    let guest = match arch {
        ArchSpec::One(arch) => arch,
        ArchSpec::Universal => Arch::Amd64,
    };
    let how = match host.os {
        Os::Darwin => "Rosetta 2",
        Os::Windows => "Windows x64 emulation",
        _ => "emulation",
    };
    format!(
        "no {0} asset available; running {guest} build via {how}",
        host.arch
    )
}

fn not_found(release: &str, host: &Host, bin: Option<&str>, rejected: &[Rejected]) -> String {
    let target = match bin {
        Some(b) => format!("matching asset for {b} on {}", host.describe()),
        None => format!("matching asset for {}", host.describe()),
    };
    let mut lines = vec![format!("no {target} found in {release}")];
    let mut skipped = 0;
    for r in rejected {
        match &r.reason {
            Reason::Unreadable(
                Unreadable::Unusable(Unusable::NotProgram(_)) | Unreadable::Excluded(_),
            ) => skipped += 1,
            reason => lines.push(format!("  {}: {reason}", r.name)),
        }
    }
    if skipped > 0 {
        lines.push(format!("  ({skipped} other non-executable files skipped)"));
    }
    if rejected.is_empty() {
        lines.push("  release has no assets".into());
    }
    lines.push("use --asset to specify an asset explicitly".into());
    lines.join("\n")
}

fn list(names: &[String]) -> String {
    if names.is_empty() {
        "(none)".into()
    } else {
        names.join(", ")
    }
}

pub fn unpack(dir: &Path, plan: &Plan, want: Want, os: Os) -> Result<PathBuf, String> {
    let src = dir.join(plan.asset);
    if plan.format == Format::Raw {
        return with_exe_suffix(src, os);
    }
    let out = dir.join("out");
    fs::create_dir_all(&out).map_err(|e| format!("failed to create {}: {e}", out.display()))?;
    let tmp = out.join(".unpacking");
    let member = crate::unpack::unpack(&src, plan.format, want, os, &tmp).map_err(|e| match e {
        UnpackError::Ambiguous(_) => format!("{}: {e}; select one with --bin", plan.asset),
        UnpackError::NoProgram(ref members) => {
            format!("{}: {e}\n  contents: {}", plan.asset, members.join(", "))
        }
        e => format!("{}: {e}", plan.asset),
    })?;
    let name = member.rsplit('/').next().unwrap_or(&member).to_string();
    let name = if is_plain_file_name(&name) {
        name
    } else {
        want.bin.unwrap_or(want.tool).to_string()
    };
    let dest = out.join(name);
    fs::rename(&tmp, &dest)
        .map_err(|e| format!("failed to move executable to {}: {e}", dest.display()))?;
    with_exe_suffix(dest, os)
}

fn is_plain_file_name(name: &str) -> bool {
    !name.is_empty()
        && !name.starts_with('.')
        && !name.contains(['/', '\\', ':'])
        && !name.chars().any(char::is_control)
}

/// Ensures `.exe` suffix on Windows so the binary can be executed
fn with_exe_suffix(path: PathBuf, os: Os) -> Result<PathBuf, String> {
    let has_exe = path
        .extension()
        .is_some_and(|e| e.eq_ignore_ascii_case("exe"));
    if os != Os::Windows || has_exe {
        return Ok(path);
    }
    let mut renamed = path.clone().into_os_string();
    renamed.push(".exe");
    let renamed = PathBuf::from(renamed);
    fs::rename(&path, &renamed)
        .map_err(|e| format!("failed to append .exe to {}: {e}", path.display()))?;
    Ok(renamed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::asset::Libc;

    fn names(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    fn linux() -> Host {
        Host {
            libc: Some(Libc::Gnu),
            ..Host::new(Os::Linux, Arch::Amd64)
        }
    }

    #[test]
    fn picks_by_name_rules() {
        let a = names(&[
            "foo-cli-windows-amd64.exe",
            "foo-cli-linux-amd64",
            "bar-mcp-linux-amd64",
            "checksums.txt",
        ]);
        let p = choose(
            &a,
            "my-tools",
            Some("foo-cli"),
            None,
            Some(&linux()),
            "o/r@v1",
        )
        .unwrap();
        assert_eq!((p.asset, p.format), ("foo-cli-linux-amd64", Format::Raw));
    }

    #[test]
    fn explains_the_choice() {
        let a = names(&[
            "tool-linux-amd64.tar.gz",
            "tool-linux-musl-amd64.tar.gz",
            "tool-darwin-arm64.tar.gz",
            "checksums.txt",
        ]);
        let p = choose(&a, "tool", None, None, Some(&linux()), "o/tool@v1").unwrap();
        assert_eq!(p.asset, "tool-linux-musl-amd64.tar.gz");
        assert_eq!(p.why, "native build for this machine");
        let want = Want {
            tool: "tool",
            bin: None,
        };
        assert!(expected_program(&p, want, Os::Linux).starts_with("tool (located inside archive"));
        let raw = Plan {
            asset: "tool-windows-amd64",
            format: Format::Raw,
            note: None,
            why: "",
        };
        assert_eq!(
            expected_program(&raw, want, Os::Windows),
            "tool-windows-amd64.exe"
        );
    }

    #[test]
    fn explicit_asset_is_used_as_is() {
        let a = names(&["x.tar.gz", "y"]);
        let p = choose(&a, "r", None, Some("x.tar.gz"), None, "o/r@v1").unwrap();
        assert_eq!(p.format, Format::TarGz);
        assert!(
            choose(&a, "r", None, Some("z"), None, "o/r@v1")
                .unwrap_err()
                .contains("z not found")
        );
        let a = names(&["x.tar.zst"]);
        assert!(
            choose(&a, "r", None, Some("x.tar.zst"), None, "o/r@v1")
                .unwrap_err()
                .contains("unsupported")
        );
    }

    #[test]
    fn not_found_explains_each_file() {
        let a = names(&[
            "tool-darwin-arm64.tar.gz",
            "tool-linux-amd64.deb",
            "checksums.txt",
        ]);
        let e = choose(&a, "tool", None, None, Some(&linux()), "o/tool@v1").unwrap_err();
        assert!(
            e.contains("tool-darwin-arm64.tar.gz: for another platform"),
            "{e}"
        );
        assert!(e.contains("2 other"), "{e}");
        assert!(e.contains("--asset"), "{e}");
    }

    #[test]
    fn newer_amd64_builds_are_not_picked() {
        let a = names(&["tool_linux_amd64v3.tar.gz", "tool_linux_amd64.tar.gz"]);
        assert_eq!(
            choose(&a, "tool", None, None, Some(&linux()), "o/tool@v1")
                .unwrap()
                .asset,
            "tool_linux_amd64.tar.gz"
        );
        let a = names(&["tool_linux_amd64v3.tar.gz"]);
        assert!(
            choose(&a, "tool", None, None, Some(&linux()), "o/tool@v1")
                .unwrap_err()
                .contains("--asset")
        );
    }

    #[test]
    fn emulation_is_noted() {
        let host = Host {
            emulates_amd64: true,
            ..Host::new(Os::Darwin, Arch::Arm64)
        };
        let a = names(&["tool_darwin_amd64.tar.gz", "tool_linux_amd64.tar.gz"]);
        let p = choose(&a, "tool", None, None, Some(&host), "o/tool@v1").unwrap();
        assert!(p.note.unwrap().contains("Rosetta 2"));
    }

    #[test]
    fn ambiguous_suggests_asset() {
        let a = names(&["a-linux-amd64", "b-linux-amd64"]);
        let e = choose(&a, "repo", None, None, Some(&linux()), "o/repo@v1").unwrap_err();
        assert!(e.contains("--asset"), "{e}");
    }

    #[test]
    fn unpacks_archives_and_keeps_raw() {
        let dir = crate::cache::test_dir("platform-unpack");
        let dir = dir.path();
        let want = Want {
            tool: "tool",
            bin: None,
        };
        fs::write(dir.join("tool-linux-amd64"), b"raw").unwrap();
        let raw = Plan {
            asset: "tool-linux-amd64",
            format: Format::Raw,
            note: None,
            why: "",
        };
        assert_eq!(
            unpack(dir, &raw, want, Os::Linux).unwrap(),
            dir.join("tool-linux-amd64")
        );
        fs::write(dir.join("tool-windows-amd64"), b"raw").unwrap();
        let raw = Plan {
            asset: "tool-windows-amd64",
            format: Format::Raw,
            note: None,
            why: "",
        };
        assert_eq!(
            unpack(dir, &raw, want, Os::Windows).unwrap(),
            dir.join("tool-windows-amd64.exe")
        );

        use std::io::Write;
        let mut b = tar::Builder::new(Vec::new());
        let mut h = tar::Header::new_gnu();
        h.set_size(3);
        h.set_mode(0o755);
        h.set_cksum();
        b.append_data(&mut h, "tool-1.0/tool", &b"bin"[..]).unwrap();
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        gz.write_all(&b.into_inner().unwrap()).unwrap();
        fs::write(dir.join("tool-linux-amd64.tar.gz"), gz.finish().unwrap()).unwrap();
        let plan = Plan {
            asset: "tool-linux-amd64.tar.gz",
            format: Format::TarGz,
            note: None,
            why: "",
        };
        let p = unpack(dir, &plan, want, Os::Linux).unwrap();
        assert_eq!(p, dir.join("out").join("tool"));
        assert_eq!(fs::read(p).unwrap(), b"bin");
    }

    #[test]
    fn plain_file_names() {
        assert!(is_plain_file_name("rg"));
        for bad in ["", ".hidden", "a/b", "..", "c:x"] {
            assert!(!is_plain_file_name(bad), "{bad}");
        }
    }
}
