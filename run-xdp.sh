#!/bin/sh
# Derive egress interface and link-layer addresses for an IPv4 resolver.
set -eu
cd "$(dirname "$0")"
if [ "$#" -lt 2 ]; then
    echo "Usage: sudo sh ./run-xdp.sh RESOLVER_IP[:PORT] --domain DOMAIN (--words FILE | --mode exhaustive ... | --mode pattern ...) [options]" >&2
    echo "Pool:  sudo sh ./run-xdp.sh --resolvers FILE --domain DOMAIN (--words FILE | --mode exhaustive ... | --mode pattern ...) [options]" >&2
    echo "Legacy: sudo sh ./run-xdp.sh DOMAIN WORDLIST RESOLVER_IP[:PORT] RATE [options]" >&2
    exit 2
fi
if [ "$(id -u)" -ne 0 ]; then
    echo "AF_XDP needs privileges on this host. Run this script as root." >&2
    exit 2
fi
pool_file=
if [ "$1" = "--resolvers" ]; then
    pool_file=$2
    if [ ! -r "$pool_file" ]; then echo "Cannot read resolver pool: $pool_file" >&2; exit 2; fi
    resolver=$(awk '{sub(/#.*/,"");gsub(/^[ \t]+|[ \t]+$/ ,"");if(length($0)){print;exit}}' "$pool_file")
    if [ -z "$resolver" ]; then echo "Resolver pool is empty." >&2; exit 2; fi
    shift 2
    set -- --resolvers "$pool_file" "$@"
else case "$1" in
    *[!0-9.:]*|'')
        if [ "$#" -lt 4 ]; then echo "Legacy syntax needs DOMAIN WORDLIST RESOLVER RATE." >&2; exit 2; fi
        domain=$1; words=$2; resolver=$3; rate=$4
        shift 4
        set -- --domain "$domain" --words "$words" --resolver "$resolver" --rate "$rate" "$@"
        ;;
    *)
        resolver=$1
        shift
        set -- --resolver "$resolver" "$@"
        ;;
esac
fi
resolver_ip=${resolver%%:*}
case "$resolver_ip" in
    *[!0-9.]*|'') echo "This helper requires an IPv4 resolver." >&2; exit 2 ;;
esac
route=$(ip -4 route get "$resolver_ip")
iface=$(printf '%s\n' "$route" | awk '{for(i=1;i<=NF;i++)if($i=="dev"){print $(i+1);exit}}')
next_hop=$(printf '%s\n' "$route" | awk '{for(i=1;i<=NF;i++)if($i=="via"){print $(i+1);exit}}')
if [ -z "$next_hop" ]; then next_hop=$resolver_ip; fi
if [ -z "$iface" ] || [ ! -r "/sys/class/net/$iface/address" ]; then
    echo "Could not identify an egress interface for $resolver_ip." >&2
    exit 2
fi
if [ -n "$pool_file" ]; then
    awk '{sub(/#.*/,"");gsub(/^[ \t]+|[ \t]+$/ ,"");if(length($0))print}' "$pool_file" |
    while IFS= read -r endpoint; do
        ip=${endpoint%%:*}
        case "$ip" in *[!0-9.]*|'') echo "Pool helper requires IPv4 resolvers: $endpoint" >&2; exit 2 ;; esac
        endpoint_route=$(ip -4 route get "$ip")
        endpoint_iface=$(printf '%s\n' "$endpoint_route" | awk '{for(i=1;i<=NF;i++)if($i=="dev"){print $(i+1);exit}}')
        endpoint_hop=$(printf '%s\n' "$endpoint_route" | awk '{for(i=1;i<=NF;i++)if($i=="via"){print $(i+1);exit}}')
        if [ -z "$endpoint_hop" ]; then endpoint_hop=$ip; fi
        if [ "$endpoint_iface" != "$iface" ] || [ "$endpoint_hop" != "$next_hop" ]; then
            echo "Resolver $endpoint uses a different interface or next hop; one AF_XDP route cannot cover this pool." >&2
            exit 2
        fi
    done
fi
source_mac=$(cat "/sys/class/net/$iface/address")
neighbor=$(ip -4 neigh show to "$next_hop" dev "$iface")
next_mac=$(printf '%s\n' "$neighbor" | awk '{for(i=1;i<=NF;i++)if($i=="lladdr"){print $(i+1);exit}}')
if [ -z "$next_mac" ]; then
    ping -n -c 1 -W 1 "$next_hop" >/dev/null 2>&1 || :
    neighbor=$(ip -4 neigh show to "$next_hop" dev "$iface")
    next_mac=$(printf '%s\n' "$neighbor" | awk '{for(i=1;i<=NF;i++)if($i=="lladdr"){print $(i+1);exit}}')
fi
if [ -z "$next_mac" ]; then
    echo "No MAC address is cached for next hop $next_hop on $iface." >&2
    echo "Exchange one ordinary packet with that next hop, then try again." >&2
    exit 2
fi
echo "Network route on $iface, next hop $next_hop ($next_mac)" >&2
backend=${DNS_RECON_BACKEND:-xdp}
exec ./subdns --backend "$backend" "$@" --iface "$iface" \
    --source-mac "$source_mac" --next-hop-mac "$next_mac"
