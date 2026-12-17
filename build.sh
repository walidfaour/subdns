#!/bin/sh
set -eu
cd "$(dirname "$0")"
cc_bin=${CC:-cc}
rustc_bin=${RUSTC:-rustc}
clang_bin=${CLANG_BPF:-clang-18}
include_dir=${DNS_RECON_INCLUDEDIR:-/usr/include}
library_dir=${DNS_RECON_LIBDIR:-/usr/lib/x86_64-linux-gnu}
"$cc_bin" -std=c11 -O3 -Wall -Wextra -Werror -I "$include_dir" -c xdp_tx.c -o xdp_tx.o
"$cc_bin" -std=c11 -O3 -Wall -Wextra -Werror -I "$include_dir" -c xdp_full.c -o xdp_full.o
"$cc_bin" -std=c11 -O3 -Wall -Wextra -Werror -I "$include_dir" -c uring_tx.c -o uring_tx.o
"$clang_bin" -O2 -g -target bpf -I "$include_dir" \
    -I /usr/include/x86_64-linux-gnu -c xdp_filter.bpf.c -o xdp_filter.bpf.o
"$rustc_bin" --edition=2021 -C opt-level=3 --cfg xdp --cfg xdp_full --cfg uring main.rs \
    -C link-arg="$PWD/xdp_tx.o" \
    -C link-arg="$PWD/xdp_full.o" \
    -C link-arg="$PWD/uring_tx.o" \
    -C link-arg="-L$library_dir" \
    -C link-arg=-lxdp -C link-arg=-lbpf -C link-arg=-lelf -C link-arg=-lz -C link-arg=-luring \
    -C link-arg=-Wl,--disable-new-dtags \
    -C 'link-arg=-Wl,-rpath,$ORIGIN/lib' \
    -o "${SUBDNS_OUTPUT:-${DNS_RECON_OUTPUT:-subdns}}"
"$rustc_bin" --edition=2021 -C opt-level=3 resolver_check.rs \
    -o "${SUBDNS_RESOLVER_CHECK_OUTPUT:-${DNS_RESOLVER_CHECK_OUTPUT:-subdns-resolver-check}}"
