#!/usr/bin/env python3
"""Idempotently register this packet windows in research/byte-windows.json.

Run from a repository root (the publisher runs it inside a clean checkout of
main before make catalogue). Removes every window carrying this packet id
prefix from the index and from every shard listed in it, writes the current
windows.json entries into the shard that held them (default
research/byte-windows/dep-vendored-crates-05.json; the inline index list when the
registry is not sharded) and re-pins the packet evidence digests. Refuses to
rewrite a changed file if a serialization round-trip would change unrelated bytes
(unchanged shards are left alone).
"""
import bisect
import hashlib
import json
import sys
from pathlib import Path

PACKET = "research/work-items/RE-006-node115-twap-state-e-field"
PREFIX = "node115-re006-twapefield-"
PINNED = ("README.md", "windows.json", "bodies.bin", "records.json")
DEFAULT_SHARD = "research/byte-windows/dep-vendored-crates-05.json"


def dump(doc, newline, asc, indent=None):
    sep = (",", ": ") if indent else (",", ":")
    return json.dumps(doc, indent=indent, separators=sep, ensure_ascii=asc) + (chr(10) if newline else "")


def load(path):
    text = path.read_text(encoding="utf-8")
    indent = 2 if text[:2] == "{" + chr(10) else None
    doc = json.loads(text)
    newline = text.endswith("\n")
    asc = text.isascii() and dump(doc, newline, False, indent) != text
    return doc, (newline, asc, text, dump(doc, newline, asc, indent) == text, json.loads(text), indent)


def save(path, doc, fmt):
    newline, asc, text, exact, orig, indent = fmt
    if doc == orig:
        return
    if not exact:
        sys.exit("register: %s serialization round-trip differs; refusing to rewrite" % path)
    out = dump(doc, newline, asc, indent)
    if out != text:
        path.write_text(out, encoding="utf-8")


def main():
    root = Path.cwd()
    reg_path = root / "research/byte-windows.json"
    reg, reg_fmt = load(reg_path)
    doc = json.loads((root / PACKET / "windows.json").read_text(encoding="utf-8"))
    if doc["target"]["sha256"] != reg["targets"]["node115"]["sha256"]:
        sys.exit("register: target digest mismatch")
    new = doc["windows"]
    if any(not w["id"].startswith(PREFIX) for w in new):
        sys.exit("register: foreign window id")
    shards = {rel: load(root / rel) for rel in reg.get("shards", [])}
    home = None
    for rel, (sd, _) in shards.items():
        if home is None and any(w["id"].startswith(PREFIX) for w in sd["windows"]):
            home = rel
        sd["windows"] = [w for w in sd["windows"] if not w["id"].startswith(PREFIX)]
    if home is None and DEFAULT_SHARD in shards:
        home = DEFAULT_SHARD
    reg["windows"] = [w for w in reg["windows"] if not w["id"].startswith(PREFIX)]
    kept = reg["windows"] + [w for sd, _ in shards.values() for w in sd["windows"]]
    occupied = sorted((w["start"], w["end"]) for w in kept if w["target"] == "node115")
    for w in new:
        i = bisect.bisect_right(occupied, (w["start"], float("inf")))
        if (i > 0 and occupied[i - 1][1] > w["start"]) or (i < len(occupied) and occupied[i][0] < w["end"]):
            sys.exit("register: %s overlaps an existing window" % w["id"])
    if home is None:
        reg["windows"] = reg["windows"] + new
    else:
        shards[home][0]["windows"] = shards[home][0]["windows"] + new
    for name in PINNED:
        rel = f"{PACKET}/{name}"
        reg["evidence_sha256"][rel] = hashlib.sha256((root / rel).read_bytes()).hexdigest()
    for path, d, fmt in [(root / rel, sd, f) for rel, (sd, f) in shards.items()] + [(reg_path, reg, reg_fmt)]:
        if d != fmt[4] and not fmt[3]:
            sys.exit("register: %s serialization round-trip differs; refusing to rewrite" % path)
    for rel, (sd, fmt) in shards.items():
        save(root / rel, sd, fmt)
    save(reg_path, reg, reg_fmt)
    total = sum(w["end"] - w["start"] for w in new)
    print(f"register: {len(new)} windows / {total} B under {PREFIX}* in {home or reg_path.name}")


if __name__ == "__main__":
    main()
