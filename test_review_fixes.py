"""Regression tests for DNS reply and failure handling through local sockets.

Covers TC -> TCP fallback, rate-limiter TC (no false hits), retry address
choice, REFUSED without AA, the tail stall guard, name-specific campaign
commits, wordlist/resolver-list parsing, dotted labels, ICMP-refused sends and
resolver-check's root-SOA proof. Usage: python3 test_review_fixes.py [step ...]
Set BACKENDS="udp" to skip io_uring. The outage step takes about two minutes.
Set DNS_RECON_BIN and RESOLVER_CHECK_BIN to test nondefault builds.
"""
import hashlib
import itertools
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent
BIN = Path(os.environ.get("SUBDNS_BIN", os.environ.get("DNS_RECON_BIN", ROOT / "subdns")))
RESOLVER_CHECK = Path(os.environ.get(
    "SUBDNS_RESOLVER_CHECK_BIN", os.environ.get(
        "RESOLVER_CHECK_BIN", os.environ.get("DNS_RESOLVER_CHECK_BIN", ROOT / "subdns-resolver-check"))))

SOA_DATA = (b"\x02ns\x07example\x04test\x00"
            b"\x0ahostmaster\x07example\x04test\x00" + bytes(20))
SOA = (b"\x07example\x04test\x00\x00\x06\x00\x01"
       b"\x00\x00\x00\x3c" + len(SOA_DATA).to_bytes(2, "big") + SOA_DATA)
A_REC = b"\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04\x0a\x00\x00\x08"


def qname(packet):
    offset, labels = 12, []
    while packet[offset]:
        size = packet[offset]
        labels.append(packet[offset + 1:offset + 1 + size].decode("ascii"))
        offset += 1 + size
    return ".".join(labels).lower()


def header(packet, flags, an, ns):
    """Echo ID and question; set flags, answer and authority counts."""
    return (packet[:2] + flags.to_bytes(2, "big") + packet[4:6]
            + an.to_bytes(2, "big") + ns.to_bytes(2, "big") + b"\x00\x00"
            + packet[12:])


def aa_bit(packet):
    # Authoritative mode clears RD; answer like an authority (AA=1) then.
    return 0x0400 if not packet[2] & 1 else 0


def nxdomain(packet):
    return header(packet, 0x8183 | aa_bit(packet) | (packet[2] & 1) << 8, 0, 1) + SOA


def positive(packet):
    return header(packet, 0x8180 | aa_bit(packet) | (packet[2] & 1) << 8, 1, 0) + A_REC


def nodata(packet):
    return header(packet, 0x8180 | aa_bit(packet) | (packet[2] & 1) << 8, 0, 1) + SOA


def rcode_only(packet, rcode, aa=False):
    flags = 0x8000 | (0x0400 if aa else 0) | (packet[2] & 1) << 8 | rcode
    return header(packet, flags, 0, 0)


def truncated_empty(packet, rcode=0):
    """What dnsdist TCAction / an RRL 'slip' sends: TC=1, no records."""
    flags = 0x8200 | aa_bit(packet) | (packet[2] & 1) << 8 | rcode
    return header(packet, flags, 0, 0)


def standard(packet, name):
    """Apex and qaapi exist; everything else NXDOMAIN (incl. preflight q* names)."""
    if name == "example.test" or name.startswith("qaapi."):
        return positive(packet)
    return nxdomain(packet)


def preflight_latency():
    print("\n== Campaign preflight accepts answers within the configured timeout")
    def slow_controls(server, packet, name):
        if name == "example.test" or name.startswith("q"):
            time.sleep(1.2)
        return standard(packet, name)
    server = Server(slow_controls)
    try:
        directory = TMP / "preflight-latency"
        res = run_scan(["--domain", "example.test", "--mode", "exhaustive",
                        "--min-length", "1", "--max-length", "1", "--charset", "numeric",
                        "--count", "1", "--resolvers", resolvers("preflight-r.txt", [server]),
                        "--response-mode", "authoritative", "--backend", "udp",
                        "--rate-control", "adaptive", "--rate", "50", "--max-rate", "50",
                        "--min-rate", "10", "--chunk-size", "1", "--max-attempts", "1",
                        "--timeout-ms", "1800", "--campaign-dir", directory], timeout=20)
        check("campaign preflight does not impose a shorter one-second deadline",
              res.returncode == 0 and "campaign target_preflight=1/1" in res.stderr
              and (directory / "campaign.done").exists(),
              f"exit={res.returncode} stderr={res.stderr[-500:]}")
    finally:
        server.close()


def h(text):
    return int(hashlib.sha256(text.encode()).hexdigest(), 16)


class Server:
    def __init__(self, behavior, tcp_behavior=None):
        """tcp_behavior(server, packet, name) -> bytes | None also serves TCP."""
        # A recently closed TCP test socket can occupy the ephemeral port
        # selected for UDP. Bind both protocols before starting either thread.
        for attempt in range(64):
            self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            self.sock.bind(("127.0.0.1", 0))
            port = self.sock.getsockname()[1]
            self.tcp = None
            if tcp_behavior:
                self.tcp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                self.tcp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                try:
                    self.tcp.bind(("127.0.0.1", port))
                except OSError:
                    self.tcp.close()
                    self.sock.close()
                    if attempt == 63:
                        raise
                    continue
            break
        self.sock.settimeout(0.05)
        self.port = port
        self.behavior = behavior
        self.seen = Counter()          # name -> queries received
        self.tcp_seen = Counter()
        self.log = []                  # (time, src_port, id, name, rd)
        self.peers = defaultdict(set)  # name -> set of source ports
        self.lock = threading.Lock()
        self.stop = threading.Event()
        self.thread = threading.Thread(target=self.run, daemon=True)
        self.thread.start()
        if tcp_behavior:
            self.tcp.listen(64)
            self.tcp.settimeout(0.05)
            self.tcp_behavior = tcp_behavior
            threading.Thread(target=self.run_tcp, daemon=True).start()

    def run_tcp(self):
        while not self.stop.is_set():
            try:
                conn, _ = self.tcp.accept()
            except (socket.timeout, OSError):
                continue
            with conn:
                conn.settimeout(1)
                try:
                    size = int.from_bytes(conn.recv(2), "big")
                    packet = b""
                    while len(packet) < size:
                        packet += conn.recv(size - len(packet))
                    name = qname(packet)
                    with self.lock:
                        self.tcp_seen[name] += 1
                    reply = self.tcp_behavior(self, packet, name)
                    if reply is not None:
                        conn.sendall(len(reply).to_bytes(2, "big") + reply)
                except OSError:
                    pass

    def run(self):
        while not self.stop.is_set():
            try:
                packet, peer = self.sock.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                return
            if len(packet) < 17:
                continue
            name = qname(packet)
            with self.lock:
                self.seen[name] += 1
                self.peers[name].add(peer[1])
                self.log.append((time.monotonic(), peer[1],
                                 int.from_bytes(packet[:2], "big"), name, packet[2] & 1))
            reply = self.behavior(self, packet, name)
            if reply is not None:
                try:
                    self.sock.sendto(reply, peer)
                except OSError:
                    pass

    def close(self):
        self.stop.set()
        self.thread.join(timeout=1)
        self.sock.close()
        if self.tcp:
            self.tcp.close()

    @property
    def endpoint(self):
        return f"127.0.0.1:{self.port}"


def run_scan(args, timeout=120, binary=None):
    started = time.monotonic()
    result = subprocess.run([str(binary or BIN)] + [str(a) for a in args],
                            capture_output=True, text=True, timeout=timeout)
    result.elapsed = time.monotonic() - started
    return result


def final_counters(stderr):
    lines = [l for l in stderr.splitlines() if l.startswith("elapsed=")]
    if not lines:
        return {}
    return dict(item.split("=", 1) for item in lines[-1].split() if "=" in item)


TMP = Path(tempfile.mkdtemp(prefix="subdns-review-"))
BACKENDS = os.environ.get("BACKENDS", "udp uring").split()
failures = []


def check(label, condition, detail=""):
    print(f"  [{'PASS' if condition else 'FAIL'}] {label}" + (f" -- {detail}" if detail and not condition else ""))
    if not condition:
        failures.append(label)


def words(name, items):
    path = TMP / name
    path.write_text("\n".join(items) + "\n")
    return path


def resolvers(name, servers):
    path = TMP / name
    path.write_text("".join(s.endpoint + "\n" for s in servers))
    return path


def big_answer(packet, count=40, aa=False):
    flags = 0x8180 | (0x0400 if aa else 0)
    records = b"".join(b"\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04\x0a\x00\x01" + bytes([i])
                       for i in range(count))
    return header(packet, flags, count, 0) + records


def tcp_fallback():
    print("\n== TC reply is completed over TCP (large RRset)")
    def udp(server, packet, name):
        if name == "big.example.test":
            return header(packet, 0x8380 | (0 if packet[2] & 1 == 0 else 0), 0, 0)
        return standard(packet, name)
    def tcp(server, packet, name):
        return big_answer(packet, aa=not packet[2] & 1)
    for backend in BACKENDS:
        for mode in ("recursive", "authoritative"):
            server = Server(udp, tcp)
            out = TMP / "tc-hits.tsv"
            try:
                res = run_scan(["--domain", "example.test", "--words", words("tc.txt", ["www", "big", "none"]),
                                "--resolvers", resolvers("tcr.txt", [server]), "--backend", backend,
                                "--response-mode", mode, "--rate", "100", "--timeout-ms", "1000",
                                "--output", out, "--errors-output", TMP / "tc-err.tsv"])
                c = final_counters(res.stderr)
                hit = [l for l in out.read_text().splitlines() if l.startswith("big.")]
                check(f"pool {backend}/{mode}: big name resolved via TCP with all 40 addresses",
                      res.returncode == 0 and hit and hit[0].count(",") == 39 and c.get("tcp_fallback") == "1",
                      f"exit={res.returncode} hit={hit[:1]} counters={c.get('truncated')}/{c.get('tcp_fallback')}")
            finally:
                server.close()
    server = Server(udp, tcp)
    try:
        res = run_scan(["--domain", "example.test", "--words", words("tc1.txt", ["big"]),
                        "--resolver", server.endpoint, "--backend", "udp", "--rate", "100"])
        check("single-resolver mode: big name resolved via TCP",
              res.returncode == 0 and res.stdout.count(",") == 39, res.stderr[-300:])
    finally:
        server.close()


def rate_limiter():
    print("\n== Rate limiter answers half the UDP queries with empty TC (dnsdist TCAction)")
    counter = itertools.count()
    def udp(server, packet, name):
        return truncated_empty(packet) if next(counter) % 2 else standard(packet, name)
    names = [f"absent{i:03d}" for i in range(200)]
    for backend in BACKENDS:
        server = Server(udp, lambda s, p, n: standard(p, n))
        out = TMP / "rl-hits.tsv"
        try:
            res = run_scan(["--domain", "example.test", "--words", words("rl.txt", names),
                            "--resolvers", resolvers("rlr.txt", [server]), "--backend", backend,
                            "--rate", "400", "--resolver-rate", "400", "--timeout-ms", "500",
                            "--retry-delay-ms", "10", "--max-attempts", "4",
                            "--output", out, "--errors-output", TMP / "rl-err.tsv"])
            c = final_counters(res.stderr)
            check(f"{backend}: no false positives, every name proven NXDOMAIN (TCP answered the TC half)",
                  res.returncode == 0 and out.read_text() == "" and c.get("nxdomain") == "200",
                  f"exit={res.returncode} hits={len(out.read_text().splitlines())} nx={c.get('nxdomain')} tcp={c.get('tcp_fallback')}")
        finally:
            server.close()


def stall():
    print("\n== Stall guard: tail retry is not an outage; a real outage still trips it")
    dropped = itertools.count()
    def tail(server, packet, name):
        if name == "zzstuck.example.test":
            return None
        if server.seen[name] == 1 and next(dropped) < 150:
            return None
        return standard(packet, name)
    server = Server(tail)
    errors = TMP / "stall-unresolved.tsv"
    try:
        res = run_scan(["--domain", "example.test",
                        "--words", words("stall.txt", [f"n{i:03d}" for i in range(300)] + ["zzstuck"]),
                        "--resolvers", resolvers("stallr.txt", [server]), "--backend", "udp",
                        "--rate", "100", "--resolver-rate", "100", "--timeout-ms", "2000",
                        "--retry-delay-ms", "250", "--max-attempts", "4", "--errors-output", errors], timeout=60)
        check("tail name lands in the unresolved TSV instead of a false stall",
              res.returncode == 2 and "1 names remain unresolved" in res.stderr
              and errors.read_text().startswith("zzstuck.example.test\tTIMEOUT\tattempts=4"),
              res.stderr.strip().splitlines()[-1])
    finally:
        server.close()
    # The guard's own scenario: the target stops giving conclusive answers
    # (every packet dropped after 300 answers) while fresh work remains.
    answered = itertools.count()
    server = Server(lambda s, p, n: standard(p, n) if next(answered) < 300 else None)
    try:
        res = run_scan(["--domain", "example.test", "--words", words("outage.txt", [f"o{i:05d}" for i in range(20000)]),
                        "--resolvers", resolvers("outr.txt", [server]), "--sockets-per-resolver", "16",
                        "--backend", "udp", "--rate", "2000", "--resolver-rate", "2000", "--timeout-ms", "200",
                        "--retry-delay-ms", "10", "--max-attempts", "4",
                        "--errors-output", TMP / "outage.tsv"], timeout=200)
        check("mid-range outage still stops with 'no conclusive DNS reply'",
              res.returncode == 2 and "no conclusive DNS reply" in res.stderr, res.stderr.strip().splitlines()[-1])
    finally:
        server.close()


def campaign_run(server, directory, bounded, timeout=60):
    args = [str(BIN), "--domain", "example.test", "--mode", "exhaustive", "--min-length", "1",
            "--max-length", "1", "--charset", "numeric", "--resolvers",
            str(resolvers(f"{directory.name}-r.txt", [server])), "--backend", "udp",
            "--rate-control", "adaptive", "--rate", "100", "--max-rate", "200", "--min-rate", "10",
            "--chunk-size", "10", "--timeout-ms", "200", "--max-attempts", "2",
            "--retry-delay-ms", "10", "--campaign-dir", str(directory)] + (["--count", "10"] if bounded else [])
    started = time.monotonic()
    res = subprocess.run(args, capture_output=True, text=True, timeout=timeout)
    res.elapsed = time.monotonic() - started
    return res


def campaign():
    print("\n== Campaign with one permanently failing name")
    for bounded in (True, False):
        kind = "bounded" if bounded else "unbounded"
        server = Server(lambda s, p, n: rcode_only(p, 2) if n == "5.example.test" else standard(p, n))
        directory = TMP / f"camp-servfail-{kind}"
        try:
            res = campaign_run(server, directory, bounded)
            state = (directory / "campaign.state").read_text()
            unresolved = (directory / "unresolved.tsv").read_text()
            audit = subprocess.run([sys.executable, str(ROOT / "audit_campaign.py"), str(directory)],
                                   capture_output=True, text=True)
            check(f"{kind} SERVFAIL: coverage completes, name reported, audit clean ({res.elapsed:.0f}s)",
                  "next=10\n" in state and "unresolved=1\n" in state
                  and "covered all candidates but 1 remain unresolved" in res.stderr
                  and unresolved.startswith("5.example.test\tRCODE=2") and "issues 0" in audit.stdout
                  and res.elapsed < 40,
                  f"exit={res.returncode} state={state.split()} err={res.stderr.strip().splitlines()[-1]} audit={audit.stdout[-200:]}")
        finally:
            server.close()
    print("\n== Campaign with a name that always times out (bounded run, repeated)")
    server = Server(lambda s, p, n: None if n == "7.example.test" else standard(p, n))
    directory = TMP / "camp-timeout"
    try:
        first = campaign_run(server, directory, True)
        check("first attempt keeps the checkpoint (a lone timeout might be transient)",
              first.returncode == 2 and "still has 1 unresolved" in first.stderr
              and "next=0\n" in (directory / "campaign.state").read_text(), first.stderr[-300:])
        second = campaign_run(server, directory, True)
        check("same name failing again is committed and reported",
              "next=10\n" in (directory / "campaign.state").read_text()
              and "covered all candidates but 1 remain unresolved" in second.stderr, second.stderr[-300:])
    finally:
        server.close()
    print("\n== Campaign path-wide failure still refuses to commit")
    server = Server(lambda s, p, n: standard(p, n) if n == "example.test" or n.startswith("q") else None)
    directory = TMP / "camp-outage"
    try:
        res = campaign_run(server, directory, True)
        check("all candidates failing keeps next=0 and fails the bounded run",
              res.returncode == 2 and "next=0\n" in (directory / "campaign.state").read_text(),
              res.stderr[-300:])
    finally:
        server.close()


def inputs():
    print("\n== Inputs: underscore, BOM, apex, dotted label, ICMP refused, resolver-check")
    server = Server(lambda s, p, n: standard(p, n))
    try:
        path = TMP / "bom.txt"
        path.write_bytes("\ufeffwww\n_dmarc\nexample.test\n*.bad\n".encode())
        res = run_scan(["--domain", "example.test", "--words", path, "--resolver", server.endpoint,
                        "--backend", "udp", "--rate", "100"])
        check("BOM + underscore + apex wordlist scans 3 names and skips 1 with a warning",
              res.returncode == 0 and sorted(server.seen) == ["_dmarc.example.test", "example.test", "www.example.test"]
              and "skipped 1 invalid" in res.stderr, f"{sorted(server.seen)} {res.stderr[-200:]}")
        rpath = TMP / "bom-resolvers.txt"
        rpath.write_bytes(f"\ufeff{server.endpoint}\n".encode())
        res = run_scan(["--domain", "example.test", "--words", words("one.txt", ["www"]), "--resolvers", rpath,
                        "--backend", "udp", "--rate", "100", "--errors-output", TMP / "one.tsv"])
        check("BOM resolver list loads", res.returncode == 0, res.stderr[-200:])
    finally:
        server.close()

    def dotted(server, packet, name):
        owner = bytes([16]) + b"www.example.test" + b"\x00"
        return header(packet, 0x8180, 1, 0) + owner + b"\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04\x0a\x00\x00\x63"
    server = Server(dotted)
    try:
        res = run_scan(["--domain", "example.test", "--words", words("dot.txt", ["www"]),
                        "--resolver", server.endpoint, "--backend", "udp", "--rate", "100", "--timeout-ms", "300"])
        check("an A record for the single label 'www.example.test' is not a hit", res.stdout == "", res.stdout)
    finally:
        server.close()

    import socket as s
    probe = s.socket(s.AF_INET, s.SOCK_DGRAM); probe.bind(("127.0.0.1", 0))
    port = probe.getsockname()[1]; probe.close()
    errors = TMP / "closed.tsv"
    res = run_scan(["--domain", "example.test", "--words", words("closed.txt", [f"c{i}" for i in range(2000)]),
                    "--resolver", f"127.0.0.1:{port}", "--backend", "udp", "--rate", "50000",
                    "--timeout-ms", "200", "--errors-output", errors])
    lines = errors.read_text().splitlines()
    check("ICMP-refused endpoint: no abort, every name accounted for in the errors file",
          res.returncode == 2 and "incomplete DNS coverage" in res.stderr and len(lines) == 2000,
          f"{res.stderr.strip().splitlines()[-1]} errors={len(lines)}")

    root_soa_data = b"\x01a\x0croot-servers\x03net\x00\x05nstld\x0cverisign-grs\x03com\x00" + bytes(20)
    root_soa = b"\x00\x00\x06\x00\x01\x00\x01\x51\x80" + len(root_soa_data).to_bytes(2, "big") + root_soa_data
    def recursive(server, packet, name):
        if name == "one.one.one.one":
            return header(packet, 0x8180, 1, 0) + b"\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04\x01\x01\x01\x01"
        return header(packet, 0x8183, 0, 1) + root_soa
    server = Server(recursive)
    try:
        (TMP / "rc-in.txt").write_text(server.endpoint + "\n")
        res = subprocess.run([str(RESOLVER_CHECK), "--input", TMP / "rc-in.txt", "--output", TMP / "rc-out.txt",
                              "--allow-private", "--rate", "10", "--timeout-ms", "500",
                              "--expected-a", "1.1.1.1"], capture_output=True, text=True)
        check("resolver-check accepts a resolver whose .invalid NXDOMAIN carries the root SOA",
              res.returncode == 0 and (TMP / "rc-out.txt").read_text().strip() == server.endpoint, res.stderr[-200:])
        res = subprocess.run([str(RESOLVER_CHECK), "--input", TMP / "rc-in.txt", "--output", "rc-new.txt",
                              "--all-output", "./rc-new.txt", "--allow-private"],
                             capture_output=True, text=True, cwd=TMP)
        check("resolver-check rejects two spellings of one new output path", res.returncode == 2
              and "must differ" in res.stderr, res.stderr[-200:])
    finally:
        server.close()


if __name__ == "__main__":
    print(f"scanner={BIN} resolver_checker={RESOLVER_CHECK}", flush=True)
    for step in sys.argv[1:] or ["tcp_fallback", "rate_limiter", "stall", "inputs", "campaign", "preflight_latency"]:
        globals()[step]()
    print(f"\n{len(failures)} failure(s)" + (": " + "; ".join(failures) if failures else ""))
    if not failures:
        shutil.rmtree(TMP, ignore_errors=True)
        print("review fixes integration passed")
    sys.exit(1 if failures else 0)
