//! Extracts the target executable from a downloaded archive.
//!
//! Archives are read in two passes: the first pass lists members and selects one via [`choose_member`],
//! and the second pass writes only that member to the caller-specified destination path.
//!
//! A member is executable if it is `.exe` on Windows, or has an execute bit elsewhere
//! (zip members without Unix permissions count if they have no extension).
//!
//! Selection order inside an archive:
//! 1. An executable with a matching filename (`--bin` if given, otherwise the repository name); the shallowest path wins
//! 2. Otherwise, without `--bin`, the sole executable program if there is only one
//! 3. If the archive has no executable program at all (permissions lost), a non-executable member with a matching filename

use std::fmt;
use std::fs::{self, File};
use std::io::{self, BufReader, Read};
use std::path::Path;

use crate::asset::{Format, Os, Want, classify};

#[derive(Debug)]
pub enum UnpackError {
    Io(io::Error),
    NoProgram(Vec<String>),
    Ambiguous(Vec<String>),
}

impl fmt::Display for UnpackError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            UnpackError::Io(e) => write!(f, "failed to unpack: {e}"),
            UnpackError::NoProgram(_) => f.write_str("no executable found in archive"),
            UnpackError::Ambiguous(v) => write!(
                f,
                "multiple executables found in archive ({})",
                v.join(", ")
            ),
        }
    }
}

impl From<io::Error> for UnpackError {
    fn from(e: io::Error) -> Self {
        UnpackError::Io(e)
    }
}

/// `format` must not be `Raw` (raw binaries are used directly by the caller).
pub fn unpack(
    src: &Path,
    format: Format,
    want: Want,
    os: Os,
    dest: &Path,
) -> Result<String, UnpackError> {
    // Decompress `.tar.xz` to a temporary `.tar` once so we avoid decompressing twice or buffering in memory
    if format != Format::TarXz {
        return pick_and_extract(src, format, want, os, dest);
    }
    let mut plain = dest.as_os_str().to_os_string();
    plain.push(".tar");
    let plain = std::path::PathBuf::from(plain);
    let result = (|| {
        let mut out = io::BufWriter::new(File::create(&plain)?);
        lzma_rs::xz_decompress(&mut open(src)?, &mut out).map_err(io::Error::other)?;
        out.into_inner().map_err(|e| e.into_error())?;
        pick_and_extract(&plain, Format::Raw, want, os, dest)
    })();
    let _ = fs::remove_file(&plain);
    result
}

/// When `format` is `Raw`, reads `src` as an already-decompressed plain tar archive
fn pick_and_extract(
    src: &Path,
    format: Format,
    want: Want,
    os: Os,
    dest: &Path,
) -> Result<String, UnpackError> {
    let members = list(src, format, os)?;
    let chosen = match choose_member(&members, &want.file_names(), os, want.bin.is_some()) {
        MemberChoice::Found(m) => m.path.clone(),
        MemberChoice::NotFound => {
            return Err(UnpackError::NoProgram(
                members.into_iter().map(|m| m.path).collect(),
            ));
        }
        MemberChoice::Ambiguous(v) => {
            return Err(UnpackError::Ambiguous(
                v.into_iter().map(|m| m.path.clone()).collect(),
            ));
        }
    };
    extract(src, format, &chosen, dest)?;
    Ok(chosen)
}

fn open(src: &Path) -> io::Result<BufReader<File>> {
    File::open(src).map(BufReader::new)
}

fn tar_reader(src: &Path, format: Format) -> io::Result<tar::Archive<Box<dyn Read>>> {
    let r: Box<dyn Read> = match format {
        Format::TarGz => Box::new(flate2::bufread::MultiGzDecoder::new(open(src)?)),
        _ => Box::new(open(src)?),
    };
    Ok(tar::Archive::new(r))
}

fn tar_path(entry: &tar::Entry<impl Read>) -> io::Result<String> {
    Ok(entry.path()?.to_string_lossy().replace('\\', "/"))
}

fn list(src: &Path, format: Format, os: Os) -> io::Result<Vec<Member>> {
    let mut out = Vec::new();
    if format == Format::Zip {
        let mut archive = zip::ZipArchive::new(open(src)?).map_err(io::Error::other)?;
        for i in 0..archive.len() {
            let f = archive.by_index_raw(i).map_err(io::Error::other)?;
            if f.is_file() {
                let path = f.name().map_err(io::Error::other)?.replace('\\', "/");
                out.push(Member {
                    executable: runnable(&path, f.unix_mode(), os),
                    path,
                });
            }
        }
    } else {
        for entry in tar_reader(src, format)?.entries()? {
            let entry = entry?;
            if entry.header().entry_type().is_file() {
                let path = tar_path(&entry)?;
                let mode = Some(entry.header().mode().unwrap_or(0));
                out.push(Member {
                    executable: runnable(&path, mode, os),
                    path,
                });
            }
        }
    }
    Ok(out)
}

/// Whether a member can run on `os`. Windows ignores permission bits and needs `.exe`
/// (tar archives made on Unix often store `.exe` as 0644). Elsewhere the execute bit decides;
/// zip files created on Windows lack Unix permissions, so extensionless files count then,
/// except well-known documents such as `LICENSE` or `README`.
fn runnable(path: &str, mode: Option<u32>, os: Os) -> bool {
    let file = path.rsplit('/').next().unwrap_or("");
    match (os, mode) {
        (Os::Windows, _) => file.to_ascii_lowercase().ends_with(".exe"),
        (_, Some(m)) => m & 0o111 != 0,
        (_, None) => !file.contains('.') && !is_document(file),
    }
}

/// `LICENSE`, `LICENSE-MIT`, `README`, `COPYING` and similar
fn is_document(file: &str) -> bool {
    const DOCS: &[&str] = &[
        "license",
        "licence",
        "copying",
        "readme",
        "changelog",
        "changes",
        "history",
        "notice",
        "authors",
        "contributors",
        "contributing",
    ];
    let lower = file.to_ascii_lowercase();
    DOCS.iter().any(|d| {
        lower
            .strip_prefix(d)
            .is_some_and(|r| r.is_empty() || r.starts_with(['-', '_']))
    })
}

fn extract(src: &Path, format: Format, member: &str, dest: &Path) -> io::Result<()> {
    if format == Format::Zip {
        let mut archive = zip::ZipArchive::new(open(src)?).map_err(io::Error::other)?;
        // Find the member by its raw header first: decoding other members could fail (encrypted, unsupported method)
        let found = (0..archive.len()).find(|&i| {
            archive.by_index_raw(i).is_ok_and(|f| {
                f.is_file() && f.name().is_ok_and(|n| n.replace('\\', "/") == member)
            })
        });
        let Some(i) = found else {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("{member} not found in archive"),
            ));
        };
        let mut f = archive.by_index(i).map_err(io::Error::other)?;
        io::copy(&mut f, &mut File::create(dest)?)?;
        return Ok(());
    }
    for entry in tar_reader(src, format)?.entries()? {
        let mut entry = entry?;
        if entry.header().entry_type().is_file() && tar_path(&entry)? == member {
            io::copy(&mut entry, &mut File::create(dest)?)?;
            return Ok(());
        }
    }
    Err(io::Error::new(
        io::ErrorKind::NotFound,
        format!("{member} not found in archive"),
    ))
}

// ---- Member selection ----

#[derive(Debug, Clone, PartialEq, Eq)]
struct Member {
    path: String,
    executable: bool,
}

impl Member {
    fn file_name(&self) -> &str {
        self.path.rsplit('/').next().unwrap_or("")
    }

    fn depth(&self) -> usize {
        self.path.trim_start_matches("./").matches('/').count()
    }

    fn is_named(&self, name: &str, os: Os) -> bool {
        let file = self.file_name();
        match os {
            Os::Windows => classify(file)
                .is_ok_and(|c| c.format == Format::Raw && c.stem.eq_ignore_ascii_case(name)),
            _ => file == name,
        }
    }

    fn is_program(&self) -> bool {
        self.executable && classify(self.file_name()).is_ok_and(|c| c.format == Format::Raw)
    }
}

#[derive(Debug, PartialEq, Eq)]
enum MemberChoice<'m> {
    Found(&'m Member),
    NotFound,
    Ambiguous(Vec<&'m Member>),
}

/// With `exact` (`--bin`), only a member named `names` is accepted (no fallback to the sole executable)
fn choose_member<'m>(
    members: &'m [Member],
    names: &[&str],
    os: Os,
    exact: bool,
) -> MemberChoice<'m> {
    // Executables first, so `bin/tool-cli` beats a `completions/tool` script
    if let Some(c) = named(members, names, os, true) {
        return c;
    }
    let mut programs: Vec<&Member> = members.iter().filter(|m| m.is_program()).collect();
    if !exact && !programs.is_empty() {
        return if programs.len() == 1 {
            MemberChoice::Found(programs.remove(0))
        } else {
            MemberChoice::Ambiguous(programs)
        };
    }
    if programs.is_empty()
        && let Some(c) = named(members, names, os, false)
    {
        return c;
    }
    MemberChoice::NotFound
}

/// The shallowest members named after the first name in `names` that has any (with the given `executable`)
fn named<'m>(
    members: &'m [Member],
    names: &[&str],
    os: Os,
    executable: bool,
) -> Option<MemberChoice<'m>> {
    names.iter().filter(|n| !n.is_empty()).find_map(|name| {
        let found: Vec<&Member> = members
            .iter()
            .filter(|m| m.executable == executable && m.is_named(name, os))
            .collect();
        let min = found.iter().map(|m| m.depth()).min()?;
        let mut top: Vec<&Member> = found.into_iter().filter(|m| m.depth() == min).collect();
        Some(if top.len() == 1 {
            MemberChoice::Found(top.remove(0))
        } else {
            MemberChoice::Ambiguous(top)
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn want(tool: &str) -> Want<'_> {
        Want { tool, bin: None }
    }

    fn tmp(name: &str) -> crate::cache::TempDir {
        crate::cache::test_dir(&format!("unpack-{name}"))
    }

    fn tar_bytes(files: &[(&str, &[u8], u32)]) -> Vec<u8> {
        let mut b = tar::Builder::new(Vec::new());
        for &(path, data, mode) in files {
            let mut h = tar::Header::new_gnu();
            h.set_size(data.len() as u64);
            h.set_mode(mode);
            h.set_cksum();
            b.append_data(&mut h, path, data).unwrap();
        }
        b.into_inner().unwrap()
    }

    fn m(path: &str, x: bool) -> Member {
        Member {
            path: path.into(),
            executable: x,
        }
    }

    #[test]
    fn tar_gz_picks_the_program() {
        let dir = tmp("targz");
        let tar = tar_bytes(&[
            ("rg/README.md", b"readme", 0o644),
            ("rg/rg", b"#!bin", 0o755),
        ]);
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        gz.write_all(&tar).unwrap();
        let src = dir.path().join("a.tar.gz");
        fs::write(&src, gz.finish().unwrap()).unwrap();
        let dest = dir.path().join("out");
        assert_eq!(
            unpack(&src, Format::TarGz, want("rg"), Os::Linux, &dest).unwrap(),
            "rg/rg"
        );
        assert_eq!(fs::read(&dest).unwrap(), b"#!bin");
    }

    #[test]
    fn tar_xz_is_decompressed_once_and_cleaned_up() {
        let dir = tmp("tarxz");
        let tar = tar_bytes(&[("t-x86_64-unknown-linux-gnu/t", b"elf", 0o755)]);
        let mut xz = Vec::new();
        lzma_rs::xz_compress(&mut io::Cursor::new(tar), &mut xz).unwrap();
        let src = dir.path().join("a.tar.xz");
        fs::write(&src, xz).unwrap();
        let dest = dir.path().join("out.tar");
        assert_eq!(
            unpack(&src, Format::TarXz, want("t"), Os::Linux, &dest).unwrap(),
            "t-x86_64-unknown-linux-gnu/t"
        );
        assert_eq!(fs::read(&dest).unwrap(), b"elf");
        assert!(!dir.path().join("out.tar.tar").exists());
    }

    #[test]
    fn zip_without_unix_mode() {
        let dir = tmp("zip");
        let mut w = zip::ZipWriter::new(io::Cursor::new(Vec::new()));
        let opts = zip::write::SimpleFileOptions::default();
        w.start_file("tool.exe", opts).unwrap();
        w.write_all(b"MZ").unwrap();
        w.start_file("LICENSE.txt", opts).unwrap();
        w.write_all(b"text").unwrap();
        let src = dir.path().join("a.zip");
        fs::write(&src, w.finish().unwrap().into_inner()).unwrap();
        let dest = dir.path().join("out.exe");
        assert_eq!(
            unpack(&src, Format::Zip, want("other"), Os::Windows, &dest).unwrap(),
            "tool.exe"
        );
        assert_eq!(fs::read(&dest).unwrap(), b"MZ");
    }

    #[test]
    fn zip_with_backslash_paths() {
        let dir = tmp("zip-backslash");
        let mut w = zip::ZipWriter::new(io::Cursor::new(Vec::new()));
        let opts = zip::write::SimpleFileOptions::default();
        w.start_file("bin\\tool.exe", opts).unwrap();
        w.write_all(b"MZ").unwrap();
        let src = dir.path().join("a.zip");
        fs::write(&src, w.finish().unwrap().into_inner()).unwrap();
        let dest = dir.path().join("out.exe");
        assert_eq!(
            unpack(&src, Format::Zip, want("tool"), Os::Windows, &dest).unwrap(),
            "bin/tool.exe"
        );
        assert_eq!(fs::read(&dest).unwrap(), b"MZ");
    }

    #[test]
    fn dotdot_member_writes_only_to_dest() {
        let dir = tmp("dotdot");
        let sub = dir.path().join("sub");
        fs::create_dir_all(&sub).unwrap();
        let mut w = zip::ZipWriter::new(io::Cursor::new(Vec::new()));
        let opts = zip::write::SimpleFileOptions::default();
        w.start_file("../tool", opts).unwrap();
        w.write_all(b"bin").unwrap();
        let src = sub.join("a.zip");
        fs::write(&src, w.finish().unwrap().into_inner()).unwrap();
        let dest = sub.join("out");
        assert_eq!(
            unpack(&src, Format::Zip, want("tool"), Os::Linux, &dest).unwrap(),
            "../tool"
        );
        assert_eq!(fs::read(&dest).unwrap(), b"bin");
        assert!(!dir.path().join("tool").exists());
    }

    #[test]
    fn no_program_lists_members() {
        let dir = tmp("none");
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        gz.write_all(&tar_bytes(&[("docs/a.md", b"x", 0o644)]))
            .unwrap();
        let src = dir.path().join("a.tar.gz");
        fs::write(&src, gz.finish().unwrap()).unwrap();
        let e = unpack(
            &src,
            Format::TarGz,
            want("x"),
            Os::Linux,
            &dir.path().join("o"),
        )
        .unwrap_err();
        assert!(matches!(e, UnpackError::NoProgram(v) if v == ["docs/a.md"]));
    }

    #[test]
    fn runnable_rule() {
        assert!(runnable("bin/tool", Some(0o100755), Os::Linux));
        assert!(!runnable("bin/tool", Some(0o100644), Os::Linux));
        assert!(runnable("bin/tool", None, Os::Linux));
        assert!(!runnable("README.md", None, Os::Linux));
        // Zips without Unix modes: well-known documents are not programs
        for doc in [
            "LICENSE",
            "x/LICENSE-MIT",
            "COPYING",
            "README",
            "Changelog",
            "NOTICE",
        ] {
            assert!(!runnable(doc, None, Os::Linux), "{doc}");
        }
        assert!(runnable("licensee", None, Os::Linux));
        assert!(!runnable("tool.exe", None, Os::Linux));
        // Windows: `.exe` regardless of permission bits; extensionless files (LICENSE) never
        assert!(runnable("x/tool.EXE", Some(0o100644), Os::Windows));
        assert!(!runnable("LICENSE", None, Os::Windows));
        assert!(!runnable("bin/tool", Some(0o100755), Os::Windows));
    }

    #[test]
    fn by_name_then_single_program() {
        let ms = [
            m("rg-14/README.md", false),
            m("rg-14/complete/rg.bash", false),
            m("rg-14/rg", true),
        ];
        assert_eq!(
            choose_member(&ms, &["rg"], Os::Linux, false),
            MemberChoice::Found(&ms[2])
        );
        assert_eq!(
            choose_member(&ms, &["ripgrep"], Os::Linux, false),
            MemberChoice::Found(&ms[2])
        );
        let ms = [m("Tool.EXE", true), m("LICENSE", false)];
        assert_eq!(
            choose_member(&ms, &["tool"], Os::Windows, false),
            MemberChoice::Found(&ms[0])
        );
    }

    #[test]
    fn shallow_wins_and_scripts_are_not_programs() {
        let ms = [
            m("a/b/tool", true),
            m("a/tool", true),
            m("a/install.sh", true),
        ];
        assert_eq!(
            choose_member(&ms, &["tool"], Os::Linux, false),
            MemberChoice::Found(&ms[1])
        );
        let ms = [m("./tool", true), m("./x/tool", true)];
        assert_eq!(
            choose_member(&ms, &["tool"], Os::Linux, false),
            MemberChoice::Found(&ms[0])
        );
        let ms = [m("hugo", true), m("hugo-server", true)];
        assert!(
            matches!(choose_member(&ms, &["x"], Os::Linux, false), MemberChoice::Ambiguous(v) if v.len() == 2)
        );
        assert_eq!(
            choose_member(&[m("install.sh", true)], &["x"], Os::Linux, false),
            MemberChoice::NotFound
        );
    }

    #[test]
    fn executables_win_among_name_matches() {
        let ms = [m("completions/tool", false), m("usr/bin/tool", true)];
        assert_eq!(
            choose_member(&ms, &["tool"], Os::Linux, false),
            MemberChoice::Found(&ms[1])
        );
        let ms = [m("tool", false), m("tool.exe", true)];
        assert_eq!(
            choose_member(&ms, &["tool"], Os::Windows, false),
            MemberChoice::Found(&ms[1])
        );
    }

    #[test]
    fn name_matches_without_exec_bit_lose_to_programs() {
        let ms = [m("share/completions/foo", false), m("bin/foo-cli", true)];
        assert_eq!(
            choose_member(&ms, &["foo"], Os::Linux, false),
            MemberChoice::Found(&ms[1])
        );
        let ms = [m("completions/gh-foo", false), m("bin/foo", true)];
        assert_eq!(
            choose_member(&ms, &["gh-foo", "foo"], Os::Linux, false),
            MemberChoice::Found(&ms[1])
        );
        let ms = [
            m("completions/foo", false),
            m("bin/a", true),
            m("bin/b", true),
        ];
        assert!(
            matches!(choose_member(&ms, &["foo"], Os::Linux, false), MemberChoice::Ambiguous(v) if v.len() == 2)
        );
        // If permissions were lost entirely, the name still finds it
        let ms = [m("README.md", false), m("foo", false)];
        assert_eq!(
            choose_member(&ms, &["foo"], Os::Linux, false),
            MemberChoice::Found(&ms[1])
        );
        assert_eq!(
            choose_member(&ms, &["foo"], Os::Linux, true),
            MemberChoice::Found(&ms[1])
        );
    }

    #[test]
    fn windows_tar_exe_without_exec_bit() {
        let dir = tmp("win-tar");
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        gz.write_all(&tar_bytes(&[
            ("bin/rg", b"#!sh", 0o755),
            ("bin/rg.exe", b"MZ", 0o644),
        ]))
        .unwrap();
        let src = dir.path().join("a.tar.gz");
        fs::write(&src, gz.finish().unwrap()).unwrap();
        let dest = dir.path().join("out.exe");
        assert_eq!(
            unpack(&src, Format::TarGz, want("ripgrep"), Os::Windows, &dest).unwrap(),
            "bin/rg.exe"
        );
        assert_eq!(fs::read(&dest).unwrap(), b"MZ");
    }

    /// Zip as written by Windows tools: no Unix permissions in the central directory
    fn dos_zip(files: &[(&str, &[u8])], encrypt_first: bool) -> Vec<u8> {
        let mut w = zip::ZipWriter::new(io::Cursor::new(Vec::new()));
        let opts = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Stored);
        for (name, data) in files {
            w.start_file(*name, opts).unwrap();
            w.write_all(data).unwrap();
        }
        let mut b = w.finish().unwrap().into_inner();
        let mut first = true;
        let mut pos = 0;
        while let Some(off) = b[pos..]
            .windows(4)
            .position(|x| x == [0x50, 0x4b, 0x01, 0x02])
        {
            let cd = pos + off;
            b[cd + 5] = 0; // made by: MS-DOS
            b[cd + 38..cd + 42].fill(0); // external attributes
            if encrypt_first && first {
                b[cd + 8] |= 1;
                b[6] |= 1;
            }
            first = false;
            pos = cd + 4;
        }
        b
    }

    #[test]
    fn windows_zip_license_is_not_a_program() {
        let dir = tmp("dos-zip");
        let src = dir.path().join("a.zip");
        fs::write(
            &src,
            dos_zip(&[("rg.exe", b"MZ"), ("LICENSE", b"text")], false),
        )
        .unwrap();
        let dest = dir.path().join("out.exe");
        assert_eq!(
            unpack(&src, Format::Zip, want("ripgrep"), Os::Windows, &dest).unwrap(),
            "rg.exe"
        );
    }

    #[test]
    fn zip_skips_undecodable_members_before_the_target() {
        let dir = tmp("zip-enc");
        let src = dir.path().join("a.zip");
        fs::write(
            &src,
            dos_zip(&[("README.md", b"readme"), ("tool.exe", b"MZ")], true),
        )
        .unwrap();
        let dest = dir.path().join("out.exe");
        assert_eq!(
            unpack(&src, Format::Zip, want("tool"), Os::Windows, &dest).unwrap(),
            "tool.exe"
        );
        assert_eq!(fs::read(&dest).unwrap(), b"MZ");
    }

    #[test]
    fn bin_requires_an_exact_match() {
        let ms = [m("tool", true), m("othertool", true)];
        assert_eq!(
            choose_member(&ms, &["subtool"], Os::Linux, true),
            MemberChoice::NotFound
        );
        let ms = [m("only", true)];
        assert_eq!(
            choose_member(&ms, &["subtool"], Os::Linux, true),
            MemberChoice::NotFound
        );
        assert_eq!(
            choose_member(&ms, &["only"], Os::Linux, true),
            MemberChoice::Found(&ms[0])
        );
    }
}
