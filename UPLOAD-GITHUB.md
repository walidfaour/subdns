# Publish SubDNS with the GitHub website

The source ZIP is a transfer file. GitHub does **not** unpack a ZIP when you upload it to a repository: extract it on your computer, then upload the source files inside.
The ZIP uses a fixed 1980 file date and generic file permissions to avoid exposing local build timestamps or account metadata; that date is intentional.

1. In Windows File Explorer, open **Downloads**. Right-click `subdns-v1.0-source.zip` and choose **Extract All**. Choose a **new empty destination** such as `Downloads\subdns-v1.0-upload`, then open its `subdns-v1.0` folder. You should see `Cargo.toml`, `README.md`, `.gitignore`, and `.github`, with **no `target` folder**. Use this clean extraction for the browser upload; an existing build folder can contain compiled files that should stay off GitHub.
2. Sign in to GitHub. Open your existing repository, or visit [github.com/new](https://github.com/new), name a new repository `subdns`, and choose its visibility. If creating a new one, leave **Add a README** off because the ZIP already has a README. Choose a project license that fits your release; the ZIP does not choose one for you.
3. On the repository page, select **Add file → Upload files**. In File Explorer, open the extracted `subdns-v1.0` folder, press **Ctrl+A**, and drag its **contents** onto GitHub's upload area. Upload the contents, not the ZIP and not the enclosing folder. The archive has fewer than 100 files, and every source file is under GitHub's 25 MiB browser limit.
4. Review the list of files before committing. `README.md`, `Cargo.toml`, `.github/workflows/portable.yml`, Rust `.rs` files, C `.c` files, and `licenses/` should appear at the repository root. Enter a commit message such as `Add SubDNS v1.0 source`, then select **Commit changes** (or **Propose changes** if GitHub routes the upload through a branch).
5. Check the repository's **Actions** tab. The portable workflow should run on Windows, Linux, and macOS. A green build checks compilation and unit tests on those systems; it does not benchmark real DNS targets.

GitHub's [upload documentation](https://docs.github.com/en/repositories/working-with-files/managing-files/adding-a-file-to-a-repository) describes the web upload flow and its 100-file and 25 MiB-per-file limits. The [repository creation guide](https://docs.github.com/en/repositories/creating-and-managing-repositories/creating-a-new-repository) covers visibility and license selection.

## Build on this Windows computer

Open a **new** PowerShell window after installing Rust so its PATH is refreshed. Then run:

```powershell
cd "$HOME\Downloads\subdns-v1.0"
cargo --version
cargo test --all-targets
cargo build --release
.\target\release\subdns.exe --version
.\target\release\subdns.exe --help
```

The Windows executable is `target\release\subdns.exe`; the companion checker is `target\release\subdns-resolver-check.exe`. If PowerShell says `cargo` is unknown, close and reopen it, or run `& "$HOME\.cargo\bin\cargo.exe" build --release` from the project folder.
If you extract a newer source ZIP over a folder that already contains `target`, run `cargo clean` before rebuilding. A fresh extraction does not need this step.

On another Windows computer, install Rust from the [official Rust installer](https://rust-lang.org/learn/get-started/) first. The installer supplies Cargo. The default MSVC toolchain may ask for Visual Studio C++ build tools; follow its prompt. The portable SubDNS build uses standard UDP sockets and does not require Linux's AF_XDP or `io_uring` dependencies.
