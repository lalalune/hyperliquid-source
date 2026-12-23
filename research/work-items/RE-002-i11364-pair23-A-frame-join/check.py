"""Static replay of the selected raw output, including corruption controls."""
import copy
import csv
import hashlib
import json
import mmap
import struct
from collections import Counter
from pathlib import Path

from join import HERE, SHA, check, compare, u
from emitted import digest, raw_target


def validate(row, target):
    start, end = row["start"], row["end"]
    node = target.frame(start)
    check(json.loads(json.dumps(raw_target(target, node))) == row["target"], "target record")
    check(target.fdes[start]["end"] == end and row["literal"] >= compare.WEAK, "binding extent")
    body = target.body(start, end - start)
    check(digest(body) == row["target_code_sha256"], "target code")
    for at, kind, _, addend, value, address in row["fields"]:
        width = 8 if kind in u.WIDE else 4
        check(value == int.from_bytes(body[at:at + width], "little", signed=True), "field")
        if kind in (2, 4, 9, 41, 42):
            check(address == start + at + value - addend, "destination")
    source = row["compiled"]
    fde = bytes.fromhex(source["fde"])
    length, back, _, extent = struct.unpack_from("<IIII", fde)
    check(length + 4 == len(fde) and source["fde_at"] + 4 - back == source["cie_at"], "FDE layout")
    check(extent == end - start and extent == node["range"], "FDE range")
    cie, lsda = bytes.fromhex(source["cie"]), None
    if source["lsda"]:
        table = bytes.fromhex(source["lsda"])
        lsda = u.parse_lsda(table, 0, len(table), lambda at, v: v or None)
        check(not lsda["types"] and source["types"] == [], "unexpected type table")
    else:
        check(source["types"] is None, "unexpected types")
    tail = u.strip_lsda(fde[16:], u.PCREL_SDATA4 if lsda else None)
    marked = tail != u.trimmed(tail)
    check(marked == row["marked"], "mark")
    if marked:
        check(row["position"] == row["frame_count"] and
              (source["fde_at"] + len(fde)) % 8 == 0, "non-final marked")
    frame = u.record(None, extent, tail, cie, source["personality"], lsda)
    check(compare.digest(node) == row["target_record"] and
          compare.digest(frame) == row["compiled_record"], "compared fields")
    check(u.cause(frame, node) == row["result"] and
          u.differences(frame, node) == row["differing"], "verdict")


def run(data):
    summary = json.loads((HERE / "summary.json").read_bytes())
    check(digest(data) == SHA == summary["node_sha256"], "target")
    for path, expected in summary["inputs"].items():
        with Path(path).open("rb") as f:
            check(hashlib.file_digest(f, "sha256").hexdigest() == expected, path)
    print("Input pins", len(summary["inputs"]), "target", SHA)
    target = u.Image(data, u.TARGET_NAMES)
    section = target.secs[".eh_frame_hdr"]
    at, base = section["offset"], section["address"]
    count = 0
    for index, start in enumerate(sorted(target.fdes)):
        pair = struct.unpack_from("<ii", data, at + 12 + 8 * index)
        check(pair == (start - base, target.fdes[start]["fde"] - base), "header pair")
        count += 1
    check(data[at:at + 12] == struct.pack("<4BiI", 1, 27, 3, 59,
          target.secs[".eh_frame"]["address"] - base - 4, count), "header")
    check(section["size"] == 12 + 8 * count, "header size")
    print("Target header indexed pairs", count, "bytes", section["size"])
    for name in (".eh_frame_hdr", ".eh_frame", ".gcc_except_table"):
        sec = target.secs[name]
        print(name, hex(sec["address"]), sec["size"], digest(data[sec["offset"]:sec["offset"] + sec["size"]]))
    with (HERE / "emitted.jsonl").open() as f:
        rows = list(map(json.loads, f))
    for r in rows:
        validate(r, target)
    print("Verified emitted observations", len(rows), "addresses", len({r["start"] for r in rows}),
          "observations by result", dict(Counter(r["result"] for r in rows)))
    fresh = {r["start"] for r in rows if r["baseline"] == "missing"}
    print("New candidates", sorted(map(hex, fresh)))
    for size in (202, 249, 614, 171, 51, 92):
        sample = [r for r in rows if r["end"] - r["start"] == size]
        print("size", size, "compiled bodies", len({r["code_sha256"] for r in sample}),
              "target VAs", len({r["start"] for r in sample}),
              "address vectors", len({tuple(v[5] for v in r["fields"]) for r in sample}),
              "raw target bodies", len({r["target_code_sha256"] for r in sample}))
    bad = next(r for r in rows if r["marked"] and r["compiled"]["lsda"])
    for name in ("cie", "fde", "lsda", "position", "end", "destination", "result"):
        corrupt = copy.deepcopy(bad)
        if name in ("cie", "fde", "lsda"):
            b = bytearray.fromhex(corrupt["compiled"][name])
            b[-1] ^= 1
            corrupt["compiled"][name] = b.hex()
        elif name == "destination":
            next(v for v in corrupt["fields"] if v[5] is not None)[5] += 1
        elif name == "result":
            corrupt["result"] = "equal" if bad["result"] == "padding" else "padding"
        else:
            corrupt[name] += 1
        try:
            validate(corrupt, target)
        except ValueError as error:
            print("Rejected", name, str(error))
        else:
            raise ValueError(f"accepted {name} corruption")
    with (HERE / "uncompared.tsv").open() as f:
        rows = list(csv.DictReader(f, delimiter="\t"))
    check(len(rows) == summary["groups"]["uncompared"]["functions"], "uncompared count")
    for r in rows:
        start = int(r["start"], 16)
        check(target.fdes[start]["end"] == int(r["end"], 16) and
              compare.record_bytes(target, start) == (int(r["fde_bytes"]), int(r["lsda_bytes"])), "uncompared")
        target._frames.pop(start, None)
    print("Rechecked uncompared sizes", len(rows))


if __name__ == "__main__":
    with Path(u.TARGET).open("rb") as handle, mmap.mmap(handle.fileno(), 0, access=mmap.ACCESS_READ) as data:
        run(data)
