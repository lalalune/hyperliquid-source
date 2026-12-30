#!/usr/bin/env python3
"""Idempotently register this packet windows in research/byte-windows.json.

Run from a repository root (the publisher runs it inside a clean checkout of
main before make catalogue). Removes every window carrying this packet id
prefix from the index and from every shard listed in it, writes the windows
built from records.json into the shard that held them (default
research/byte-windows/dep-rust-alloc-l1map-dedup.json; the inline index list when the
registry is not sharded) and re-pins the packet evidence digests. Refuses to
rewrite a changed file if a serialization round-trip would change unrelated bytes
(unchanged shards are left alone).
"""
import bisect
import hashlib
import json
import sys
from pathlib import Path

PACKET = "research/work-items/RE-008-node115-l1map-vote-dedup"
PREFIX = "node115-re008-vote-dedup-"
PINNED = ("README.md", "records.json", "bodies.bin")
DEFAULT_SHARD = "research/byte-windows/dep-rust-alloc-l1map-dedup.json"


VOTES = "(L1Map<[u8; 32], [u64; 9]>, L1Map<(), [u64; 9]>)"
ROWS = dict(
    dedup_by_vote_key_row96=("row (Key { address: [u8; 20], qty: u64 }, " + VOTES + "), 96 B", "0x3bcc840"),
    dedup_by_vote_unit_row64=("row ((), " + VOTES + "), 64 B", "0x3bcbb10"),
)


def window(i, r):
    row, caller = ROWS[r["name"]]
    return {
        "id": PREFIX + "%x" % r["start"],
        "label": ("alloc (rustc 1.95.0) Vec::dedup_by with the L1Map::from_iter key-equality closure, " + row
                  + ", complete function; drops the removed value through 0x3d88200; sole direct caller in"
                  + " L1Map::from_iter " + caller + " (foundation) (0x%x)" % r["start"]),
        "component": "foundation",
        "dependency": "rust-alloc",
        "target": "node115",
        "start": r["start"],
        "end": r["end"],
        "target_body_sha256": r["target_body_sha256"],
        "source": {
            "path": PACKET + "/bodies.bin",
            "encoding": "binary",
            "offset": r["source_offset"],
            "length": r["end"] - r["start"],
            "body_sha256": r["source_body_sha256"],
        },
        "source_kind": "sysroot-crate rebuild",
        "boundary_basis": ("Complete .eh_frame FDE matched by a rustc 1.95.0 rebuild of probe.rs; relocation fields"
                           " masked and each target destination checked"),
        "evidence": PACKET + "/records.json",
        "relocations": {"path": PACKET + "/records.json", "pointer": ["records", i, "relocations"]},
    }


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
    doc = json.loads((root / PACKET / "records.json").read_text(encoding="utf-8"))
    if doc["target_sha256"] != reg["targets"]["node115"]["sha256"]:
        sys.exit("register: target digest mismatch")
    new = [window(i, r) for i, r in enumerate(doc["records"])]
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
