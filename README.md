# SubDNS

**Fast, resumable DNS subdomain discovery with reply-aware accuracy.**

```text
+--------------------+
|   SubDNS  v1.0     |
+--------------------+
```

SubDNS generates candidates from a wordlist, a pattern, or an exhaustive alphabet and asks DNS for each name. It records confirmed names, distinguishes proved negative answers from inconclusive failures, retries transient errors, and checkpoints long exhaustive runs. With no resolver configuration, it discovers and checks the domain's delegated authoritative servers, then falls back to checked recursive resolvers if direct authority is unavailable.

| Platform | Portable build | Optional accelerated build |
|---|---|---|
| Windows | Rust UDP backend | — |
| Linux | Rust UDP backend | `io_uring`, AF_XDP, eBPF via `build.sh` |
| macOS | Rust UDP backend | — |

The accelerated paths depend on Linux kernel features, libraries, permissions, and compatible network hardware. `--backend auto` uses a path that the current build can open; it does not promise that an accelerated path is faster on every host.

## Download

Get prebuilt portable binaries from the [latest release](https://github.com/walidfaour/subdns/releases/latest).

| Platform | Release file |
|---|---|
| Windows x64 | [Direct `.exe`](https://github.com/walidfaour/subdns/releases/download/v1.0.0/subdns-v1.0.0-windows-x86_64.exe) or [ZIP with both programs](https://github.com/walidfaour/subdns/releases/download/v1.0.0/subdns-v1.0.0-windows-x86_64.zip) |
| Linux x64 | [`.tar.gz`](https://github.com/walidfaour/subdns/releases/download/v1.0.0/subdns-v1.0.0-linux-x86_64.tar.gz) |
| Linux ARM64 | [`.tar.gz`](https://github.com/walidfaour/subdns/releases/download/v1.0.0/subdns-v1.0.0-linux-aarch64.tar.gz) |
| macOS Intel | [`.tar.gz`](https://github.com/walidfaour/subdns/releases/download/v1.0.0/subdns-v1.0.0-macos-x86_64.tar.gz) |
| macOS Apple silicon | [`.tar.gz`](https://github.com/walidfaour/subdns/releases/download/v1.0.0/subdns-v1.0.0-macos-aarch64.tar.gz) |

The direct Windows file runs without extracting a ZIP. You can rename it to `subdns.exe` for the shorter commands below. The archives contain both programs, the README, and the license (`.exe` names on Windows). On Linux or macOS, extract the matching archive and run `./subdns --version`. These releases use the portable UDP backend; the optional Linux accelerated build is described below.

## Build

Install [Rust and Cargo](https://rust-lang.org/learn/get-started/). Rust 1.75 or newer is required. From this folder:

```text
cargo test --all-targets
cargo build --release
```

On Windows, the programs are `target\release\subdns.exe` and `target\release\subdns-resolver-check.exe`. On Linux and macOS, use `target/release/subdns` and `target/release/subdns-resolver-check`. Run `subdns --version` or `subdns --help` to check the installation. The [CI workflow](.github/workflows/portable.yml) builds and tests the portable source on Windows, Linux, and macOS.

The optional Linux accelerated build uses `sh build.sh` after installing its C development dependencies (`libxdp`, `libbpf`, `liburing`, Clang, and an ELF toolchain). It writes `./subdns` and `./subdns-resolver-check`. The ordinary Cargo build does not require these libraries and selects the portable UDP backend.

## Quick start

All options below work on each platform. Substitute `subdns.exe` for `subdns` on Windows, or invoke its path under `target\release`.

```text
# Probe a wordlist of relative labels, one per line.
subdns --domain example.org --words words.txt --output hits.tsv

# Generate exactly three alphanumeric characters and keep a checkpoint.
subdns --domain example.org --mode exhaustive --min-length 3 --max-length 3 --charset alnum --campaign-dir runs/example-org

# A bounded slice of a larger search space.
subdns --domain example.org --mode exhaustive --min-length 6 --max-length 6 --charset alnum --start 0 --count 100000 --campaign-dir runs/example-org-slice

# Pattern tokens: ?a = letters, ?d = digits, ?x = letters and digits.
subdns --domain example.org --mode pattern --pattern api-?d?d --output hits.tsv
```

For Windows PowerShell, after extracting the release ZIP, a complete first command is:

```powershell
.\subdns.exe --domain example.org --mode exhaustive --min-length 3 --max-length 3 --charset alnum --campaign-dir runs\example-org
```

The no-configuration path validates discovered DNS endpoints and adjusts its rate from observed replies. `--rate` sets an initial rate, and `--max-rate` sets the exploration ceiling for a campaign. If you supply `--resolver` or `--resolvers`, SubDNS uses those endpoints instead. `--help` lists all options, including retries, timeouts, response mode, and backend selection. Query rates depend on the target, resolver behavior, and your network; a configured ceiling is not a measured throughput guarantee.

## Accuracy and recovery

* Positive A, CNAME, NODATA, and exact delegated NS names are reported according to the reply parser. A negative requires an appropriate SOA proof. A truncated UDP reply is retried over TCP; empty truncated replies are never counted as hits.
* SERVFAIL, REFUSED, send failures, and timeouts enter a bounded retry path. Exhausted names go to an unresolved TSV and cause a nonzero exit, so incomplete coverage is visible.
* `--campaign-dir` commits only completed chunks. Repeating the same command resumes at the next checkpoint. The campaign pins the executable fingerprint; keep the same build when resuming. Interrupted partial chunks are repeated.
* Run `python3 audit_campaign.py PATH_TO_CAMPAIGN` to check saved counters and checkpoint consistency. The included `test_review_fixes.py` exercises DNS reply and failure paths against local test servers.

## Source and release notes

The Rust scanner, resolver checker, campaign controller, DNS parser, source generators, optional Linux C bindings, tests, and build scripts are in this repository. GitHub's generated source archives contain source files; they do not contain saved live campaigns or compiled executables. SubDNS v1.0 uses its own campaign state format; keep old campaigns with the executable that created them.

See [UPLOAD-GITHUB.md](UPLOAD-GITHUB.md) for browser upload and Windows build steps. SubDNS is licensed under the Apache License 2.0. The `licenses/` directory contains notices for optional third-party Linux libraries, not a license for SubDNS itself.
