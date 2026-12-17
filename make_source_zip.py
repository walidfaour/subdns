"""Package the reviewed SubDNS v1.0 source tree without generated campaign data."""
from pathlib import Path
from sys import argv
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo

ROOT = Path(__file__).resolve().parent
FILES = (
    ".github/workflows/portable.yml", ".gitignore", "Cargo.lock", "Cargo.toml",
    "README.md", "UPLOAD-GITHUB.md", "audit_campaign.py", "auto.rs",
    "build.sh", "campaign.rs", "default-resolvers.txt", "dns.rs",
    "generator.rs", "licenses/libbpf1.copyright",
    "licenses/liburing2.copyright", "licenses/libxdp1.copyright", "main.rs",
    "make_source_zip.py", "package.sh", "pool.rs", "resolver_check.rs",
    "run-auto.sh", "run-xdp-full.sh", "run-xdp.sh", "test_review_fixes.py",
    "uring.rs", "uring_tx.c", "xdp.rs", "xdp_filter.bpf.c", "xdp_full.c",
    "xdp_full.rs", "xdp_tx.c",
)


def main() -> None:
    output = Path(argv[1]) if len(argv) > 1 else ROOT / "subdns-v1.0-source.zip"
    if len(FILES) > 100:
        raise SystemExit("the source package exceeds GitHub's browser file limit")
    with ZipFile(output, "w", compression=ZIP_DEFLATED, compresslevel=9) as archive:
        for name in FILES:
            path = ROOT / name
            if not path.is_file():
                raise SystemExit(f"missing source file: {path}")
            if path.stat().st_size > 25 * 1024 * 1024:
                raise SystemExit(f"file exceeds GitHub's browser limit: {path}")
            # Fixed ZIP headers avoid publishing local file timestamps or modes.
            info = ZipInfo(f"subdns-v1.0/{name}", date_time=(1980, 1, 1, 0, 0, 0))
            info.create_system = 3
            info.external_attr = 0o100644 << 16
            info.compress_type = ZIP_DEFLATED
            archive.writestr(info, path.read_bytes(), compress_type=ZIP_DEFLATED,
                             compresslevel=9)
    print(f"{output}: {len(FILES)} source files, {output.stat().st_size:,} bytes")


if __name__ == "__main__":
    main()
