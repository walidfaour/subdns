"""Read-only consistency and timing audit for a SubDNS campaign directory."""
import argparse
import pathlib
import re


def fields(text):
    return dict(re.findall(r"([a-z_]+)=([^\s]+)", text))


def count_lines(path):
    with path.open("rb") as stream:
        return sum(1 for _ in stream)


def fnv64(path):
    value = 0xCBF29CE484222325
    with path.open("rb") as stream:
        while data := stream.read(65536):
            for byte in data:
                value = ((value ^ byte) * 0x100000001B3) & ((1 << 64) - 1)
    return f"{value:016x}"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=pathlib.Path)
    parser.add_argument("--expect-hit")
    args = parser.parse_args()
    root = args.directory
    issues = []
    totals = dict.fromkeys(("candidates", "sent", "positive", "nxdomain",
                            "nodata", "unresolved", "timeout", "retries",
                            "invalid_reply", "send_error"), 0)
    scanner_seconds = 0.0
    state = fields((root / "campaign.state").read_text())
    range_start = int(state.get("start", "0"))
    next_index = range_start
    logs = sorted((path for path in root.glob("chunk-*.log")
                   if re.fullmatch(r"chunk-\d{12,}\.log", path.name)),
                  key=lambda path: int(path.stem.split("-")[1]))
    for log in logs:
        lines = log.read_text(errors="replace").splitlines()
        header = next((fields(line) for line in lines if line.startswith("candidates=")), {})
        final = next((fields(line) for line in reversed(lines) if line.startswith("elapsed=")), {})
        try:
            start_index = int(log.stem.split("-")[1])
            candidates = int(header["candidates"])
            counters = {key: int(final[key]) for key in totals if key != "candidates"}
            scanner_seconds += float(final["elapsed"].removesuffix("s"))
        except (KeyError, ValueError) as error:
            issues.append(f"{log.name}: missing or invalid counters: {error}")
            continue
        if start_index != next_index:
            issues.append(f"{log.name}: expected chunk start {next_index}")
        next_index = start_index + candidates
        totals["candidates"] += candidates
        for key, value in counters.items():
            totals[key] += value
        if sum(counters[key] for key in ("positive", "nxdomain", "nodata", "unresolved")) != candidates:
            issues.append(f"{log.name}: outcome counts differ from candidates")
        for suffix, expected in (("hits", counters["positive"] + counters["nodata"]),
                                 ("unresolved", counters["unresolved"])):
            path = root / f"{log.stem}-{suffix}.tsv"
            if not path.exists() or count_lines(path) != expected:
                issues.append(f"{path.name}: line count differs from {expected}")
    total = int(state["total"])
    position = int(state["next"])
    if totals["candidates"] != position or next_index != range_start + position:
        issues.append("committed chunk range differs from checkpoint position")
    if totals["unresolved"] != int(state["unresolved"]):
        issues.append("unresolved sum differs from checkpoint counter")
    done = root / "campaign.done"
    if done.exists():
        marker = done.read_text().splitlines()
        if position != total or len(marker) < 2 or int(marker[1]) != total:
            issues.append("completion marker differs from checkpoint")
        hits = root / "hits.tsv"
        unresolved = root / "unresolved.tsv"
        if not hits.exists() or not unresolved.exists():
            issues.append("final report missing")
        else:
            if count_lines(unresolved):
                issues.append("completed campaign has unresolved names")
            if len(marker) >= 4 and (marker[2] != f"hits={fnv64(hits)}" or
                                     marker[3] != f"unresolved={fnv64(unresolved)}"):
                issues.append("final report hash differs from completion marker")
            if args.expect_hit and not any(line.startswith(args.expect_hit + "\t")
                                           for line in hits.read_text().splitlines()):
                issues.append(f"expected hit missing: {args.expect_hit}")
    events = root / "campaign.events.tsv"
    if events.exists():
        records = [line.split("\t") for line in events.read_text().splitlines()]
        print("event_count", len(records))
        if len(records) >= 2:
            print("event_wall_seconds", round((int(records[-1][0]) - int(records[0][0])) / 1000, 3))
        ends = {int(row[2]): int(row[0]) for row in records if row[1] == "chunk_end"}
        starts = [(int(row[2]), int(row[0])) for row in records if row[1] == "chunk_start"]
        gaps = [when - ends[previous] for (previous, _), (index, when)
                in zip(starts, starts[1:]) if previous in ends]
        if gaps:
            print("max_interchunk_gap_ms", max(gaps))
    print("chunks", len(logs))
    print("range_start", range_start)
    for key, value in totals.items():
        print(key, value)
    print("scanner_seconds", round(scanner_seconds, 3))
    print("checkpoint", f"{position}/{total}")
    print("complete", done.exists())
    print("issues", len(issues))
    for issue in issues[:20]:
        print("ISSUE", issue)
    raise SystemExit(bool(issues))


if __name__ == "__main__":
    main()
