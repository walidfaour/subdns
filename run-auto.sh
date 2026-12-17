#!/bin/sh
# Prepare the route details needed if AF_XDP zero-copy is selected.
set -eu
cd "$(dirname "$0")"
DNS_RECON_BACKEND=auto exec sh ./run-xdp.sh "$@"
