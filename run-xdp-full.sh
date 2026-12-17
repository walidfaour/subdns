#!/bin/sh
# Resolve interface and next-hop details, then require full AF_XDP mode.
set -eu
cd "$(dirname "$0")"
DNS_RECON_BACKEND=xdp-full exec sh ./run-xdp.sh "$@"
