# gh dlx

[![ci](https://github.com/gnoays/gh-dlx/actions/workflows/ci.yml/badge.svg)](https://github.com/gnoays/gh-dlx/actions/workflows/ci.yml)
[![release](https://img.shields.io/github/v/release/gnoays/gh-dlx)](https://github.com/gnoays/gh-dlx/releases/latest)
[![license](https://img.shields.io/github/license/gnoays/gh-dlx)](#license)
[![gh extension](https://img.shields.io/badge/gh-extension-blue?logo=github)](https://cli.github.com/manual/gh_extension)

A `gh` extension that fetches, caches, and executes GitHub release binaries using your existing `gh` authentication. Supports private repositories.

## Install

```sh
gh extension install gnoays/gh-dlx
```

## Usage

```sh
gh dlx [flags] OWNER/REPO[@TAG] [args...]
gh dlx tags [--limit N] [--bin name] OWNER/REPO
gh dlx cache prune [--older-than days] [--dry-run]
```

Flags for `dlx` must appear before `OWNER/REPO`. Everything after is passed directly to the executable. Run `gh dlx --help` for details.

```sh
gh dlx OWNER/tool@v1.0.0 arg1 arg2
gh dlx --bin subtool OWNER/tool@v1.0.0
gh dlx --prefetch OWNER/tool@v1.0.0
gh dlx --dry-run OWNER/tool@v1.0.0
```

## Details

- **Auto-selection**: Picks a matching binary or archive (`.tar.gz`, `.tar.xz`, `.zip`) for your OS and CPU. Use `--asset` if it cannot be determined automatically.
- **Verification**: Verifies SHA-256 checksums before execution. Use `--allow-unsigned` for releases without checksums.
- **Caching**: Stores binaries in the OS cache directory (override with `GH_DLX_CACHE_DIR`) and runs offline once cached.
- **Output**: Writes `dlx` messages to stderr only, leaving stdout untouched for the executed binary.

## License

[MIT](LICENSE). `gh dlx licenses` shows it together with the licenses of the crates built into release builds.
