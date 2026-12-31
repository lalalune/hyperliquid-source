"""RE-002 / #3929. Replay Serde and sysroot placements from compiler sections."""
from collections import Counter, defaultdict
from pathlib import Path
import hashlib
import json
import runpy
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
VENDOR = HERE.parent / "RE-002-i3929-vendor-peer-relocations/rebuild.py"
ALGORITHM = "8ef1a21082cd9ab88096afa0ad48d68b243ba8980e0d752bdea7e5580acd2580"
if hashlib.sha256(VENDOR.read_bytes()).hexdigest() != ALGORITHM:
    raise ValueError("changed peer algorithm")
vendor = runpy.run_path(str(VENDOR))
peer = vendor["peer"]
require, digest, pinned, lines = (peer[k] for k in ("require", "digest", "pinned", "lines"))
NODE = peer["NODE"]
PACKETS = ["RE-005-node115-wave20-" + k + "-census" for k in (
    "rmp-serde-a", "rmp-serde-c", "serde-json-a", "serde-core", "rmp-serde-b", "serde-json-b"
)] + ["RE-002-node115-wave20-sysroot-mono-census"]


def select(base):
    """Freeze the unplaced subset of the original priority merge."""
    doc = json.loads(base.read_bytes())
    starts = sorted(w["start"] for w in doc["windows"]
                    if w.get("dependency") and w.get("relocations") and "prior_candidate" not in w
                    and w["target_body_sha256"] != w["source"]["body_sha256"]
                    and Path(w["evidence"]).parent.name in PACKETS)
    return dict(base_sha256=digest(base.read_bytes()), starts=starts,
                sources={p: h for p, h in doc["evidence_sha256"].items()
                         if Path(p).parent.name in PACKETS})


def inputs(selection, frames):
    rows, raw, registry = {}, {}, {}
    groups = defaultdict(list)
    pins = selection["sources"]
    starts = set(selection["starts"])
    for folder in PACKETS:
        prefix = "research/work-items/" + folder + "/"
        path, binary = prefix + "windows.json", prefix + "bodies.bin"
        doc = json.loads(pinned(ROOT / path, pins[path]))
        blob = pinned(ROOT / binary, pins[binary])
        for w in doc["windows"]:
            a = w["start"]
            if a not in starts or a in rows:
                continue
            src, ref = w["source"], w["relocations"]
            n, off = w["end"] - a, src["offset"]
            body = blob[off:off+n]
            require(a not in rows and frames[a]["end"] == w["end"] and w["target"] == "node115"
                    and w["dependency"] in ("vendored-crates", "rust-alloc", "rust-core", "rust-std")
                    and src["path"] == binary and src["encoding"] == "binary"
                    and len(body) == n and digest(body) == src["body_sha256"]
                    and ref["path"] == path and w["evidence"] == path, f"source {a:#x}")
            original = doc
            for key in ref["pointer"]:
                original = original[key]
            fields, shape, end = [], [], 0
            for f in original:
                p, k, add = f["offset"], f.get("kind", f.get("type")), f["addend"]
                require(k in (2, 4, 9) and f.get("width", 4) == 4 and p >= end
                        and body[p:p+4] == bytes(4), f"field {a:#x}")
                fields.append(dict(offset=p, width=4, kind=k, addend=add))
                shape.append((p, k, add))
                end = p + 4
            require(fields, "no references")
            groups[body, tuple(shape)].append(a)
            rows[a] = dict(end=w["end"], relocations=fields, target_body_sha256=w["target_body_sha256"])
            raw[a], registry[a] = body, w
    ordered = sorted(rows)
    require(ordered == selection["starts"] and all(rows[a]["end"] <= b
            for a, b in zip(ordered, ordered[1:])), "incomplete or overlapping input")
    return groups, rows, raw, registry


def replay(selection):
    data = pinned(ROOT / "artifacts/node/115/hl-node", NODE)
    sections = peer["sections"](data)
    frames = {f["start"]: f for f in peer["fde_extents"](data)[1] if f["section"] == ".text"}
    groups, rows, raw, registry = inputs(selection, frames)
    peers = peer["partition"](groups, set(rows))

    def captured(a):
        body = peer["read_va"](data, sections, a, len(raw[a]), True)
        require(digest(body) == rows[a]["target_body_sha256"], f"target {a:#x}")
        return body

    witnesses = {a: peer["decode_witness"](a, captured(a), raw[a], rows[a]["relocations"])
                 for a in sorted(rows.keys() - peers.keys())}
    plans, translations = peer["proposals"](groups, peers, rows, witnesses)
    local = vendor["near_calls"](plans, rows, peers, witnesses, frames)
    require(plans.keys() == peers.keys() and set(peers.values()) <= witnesses.keys(), "partition")
    stats, counts, trials, previous, code, rejected = peer["compare"](
        rows, raw, peers, witnesses, plans, captured, registry, frames)
    totals = defaultdict(Counter)
    for r in trials:
        t = totals[registry[r["start"]]["dependency"]]
        t["attempts"] += 1
        t["registered"] += r["prior_index"] is not None
        t["gain"] += r["raw_equal_bytes"] - r["before_raw_equal_bytes"]
        t["full"] += not r["relocations"]
        t["full_bytes"] += 0 if r["relocations"] else r["end"] - r["start"]
    report = dict(target_sha256=NODE, vendor_algorithm=ALGORITHM, peer_algorithm=vendor["ALGORITHM"],
                  templates=len(groups), stats=stats, counts=counts, totals=totals,
                  witnesses=[[a, frames[a]["fde"], rows[a]["target_body_sha256"], dests]
                             for a, dests in witnesses.items()],
                  translations=translations, local_calls=local,
                  records=[r for r in trials if r["prior_index"] is not None],
                  unchanged=[r for r in trials if r["prior_index"] is None])
    return {"previous.json": b"[\n" + lines(previous) + b"\n]\n",
            "comparison.json": json.dumps(report, separators=(",", ":"), sort_keys=True).encode() + b"\n",
            "placed.bin": code, "rejected.bin": rejected}


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "--base":
        selection = select(Path(sys.argv[2]))
        (HERE / "selection.json").write_text(json.dumps(selection, indent=1, sort_keys=True) + "\n")
        for name, value in replay(selection).items():
            (HERE / name).write_bytes(value)
    else:
        selection = json.loads((HERE / "selection.json").read_bytes())
        for name, value in replay(selection).items():
            require((HERE / name).read_bytes() == value, name)
            print(digest(value), name)
        report = json.loads((HERE / "comparison.json").read_bytes())
        print(NODE, len(selection["starts"]), "inputs", report["templates"], "templates",
              len(report["witnesses"]), "witnesses")
        for k in ("stats", "counts", "totals"):
            print(k, json.dumps(report[k], sort_keys=True))
