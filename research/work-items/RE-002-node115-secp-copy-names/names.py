#!/usr/bin/env python3
"""Name the two secp256k1-sys copies by the source link that places each function.

build/apply  one-time change of the window labels
verify       recheck committed records, shard labels and the split into two contiguous copies
"""
import json, re, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
LINK = ROOT / "research/work-items/RE-002-node115-secp-c-link/linked-comparison.json"
FOLDER = ROOT / "research/byte-windows"


def shards():
    for path in sorted(FOLDER.glob("dep-native-libraries-*.json")):
        raw = path.read_text()
        top = json.loads(raw)
        if not (json.dumps(top, separators=(",", ":")) + "\n" == raw):
            raise AssertionError()
        yield path, top


def link():
    return {r["start"]: r for r in json.loads(LINK.read_text())["records"]}


def build():
    names, rows = link(), []
    for _, top in shards():
        for w in top["windows"]:
            if w["label"].startswith("secp256k1-sys") and re.search(r"one of \d+ identical", w["label"]):
                r = names[w["start"]]
                if not (r["end"] == w["end"] and r["sha256"] == w["target_body_sha256"]):
                    raise AssertionError()
                rows.append(dict(id=w["id"], start=w["start"], end=w["end"], symbol=r["symbol"], old_label=w["label"],
                                 label="secp256k1-sys " + r["symbol"]))
    rows.sort(key=lambda r: r["start"])
    (HERE / "records.json").write_text(json.dumps(dict(records=rows), indent=1) + "\n")


def apply():
    rows = {r["id"]: r["label"] for r in json.loads((HERE / "records.json").read_text())["records"]}
    for path, top in shards():
        hit = [w for w in top["windows"] if w["id"] in rows]
        for w in hit:
            w["label"] = rows[w["id"]]
        if hit:
            path.write_text(json.dumps(top, separators=(",", ":")) + "\n")


def verify():
    names = link()
    rows = json.loads((HERE / "records.json").read_text())["records"]
    windows = {w["id"]: w for _, top in shards() for w in top["windows"]}
    for r in rows:
        w, source = windows[r["id"]], names[r["start"]]
        if not ((w["start"], w["end"], w["label"]) == (r["start"], r["end"], r["label"])):
            raise AssertionError()
        if not (r["label"] == "secp256k1-sys " + source["symbol"] and source["sha256"] == w["target_body_sha256"]):
            raise AssertionError()
    order = [re.match(r"rustsecp256k1_(v\d+_\d+(?:_\d+)?)_", names[s]["symbol"])[1] for s in sorted(names)]
    blocks = [v for i, v in enumerate(order) if i == 0 or v != order[i - 1]]
    if not (blocks == ["v0_10_0", "v0_11"]):
        raise AssertionError()
    second = sorted(names)[order.index("v0_11")]
    print("functions per copy:", {v: order.count(v) for v in blocks}, "second copy starts at", hex(second))
    print("corrected labels:", len(rows), "bytes:", sum(r["end"] - r["start"] for r in rows))
    print("labels that named the other version:", sum(r["start"] >= second and "v0_10_0" in r["old_label"] for r in rows))


if __name__ == "__main__":
    dict(build=build, apply=apply, verify=verify)[sys.argv[1]]()
