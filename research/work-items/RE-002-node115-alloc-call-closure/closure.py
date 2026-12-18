"""RE-002: direct-call closure of the registered rust-alloc windows of node 115.

Reads node 115 as data (never executed). For every registered node115 window whose dependency is rust-alloc, decodes
its bytes with Capstone and keeps each direct call or jmp rel32 whose destination lies outside the window. Each
destination is classified as: the start of a registered window (with that window owner), inside a registered window,
a PLT stub, an unregistered FDE start (with the owner and rule of RE-001 owners.tsv.gz), or none of these.

The registry and owners.tsv change every hour, so the inputs are pinned in projection.tsv: the rust-alloc window extents
and, for every destination, the registered window that holds it or its owners.tsv row. The default run decodes the
binary against that projection and checks that callees.tsv and summary.json equal the result. --refresh rebuilds the
projection from the live registry and owners table and rewrites all three files.
"""
import argparse
import bisect
import collections
import csv
import gzip
import hashlib
import io
import json
import sys
from pathlib import Path

import capstone

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from fde_extents import eh_frame_records
from elf_index import sections

TARGET = ROOT / "artifacts/node/115/hl-node"
TARGET_SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
OWNERS = ROOT / "research/work-items/RE-001-node115-function-owners/owners.tsv.gz"
DEP = "rust-alloc"
PCOLS = ["role", "start", "end", "owner", "ref"]


def as_int(v):
    return int(v, 0) if isinstance(v, str) and v.startswith("0x") else int(v)


def registry():
    out = []
    files = sorted((ROOT / "research/byte-windows").glob("*.json")) + [ROOT / "research/byte-windows.json"]
    for path in files:
        for w in json.loads(path.read_text()).get("windows", []):
            if isinstance(w, dict) and w.get("target") == "node115" and "start" in w and "end" in w:
                out.append((as_int(w["start"]), as_int(w["end"]), w.get("dependency") or w.get("component"),
                            w.get("dependency") == DEP, w.get("id")))
    return sorted(out)


def image():
    data = TARGET.read_bytes()
    if hashlib.sha256(data).hexdigest() != TARGET_SHA:
        raise SystemExit("target digest")
    secs = {s["name"]: s for s in sections(data)}
    fde_start = {f["start"]: f["end"] for f in eh_frame_records(data)[1]}
    plts = [(s["address"], s["address"] + s["size"]) for n, s in secs.items() if n.startswith(".plt")]
    return data, secs[".text"], fde_start, plts


def decode(data, text, extents):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    reached, sites = collections.defaultdict(set), collections.Counter()
    for start, end in extents:
        off = text["offset"] + start - text["address"]
        for ins in md.disasm(data[off:off + end - start], start):
            if ins.mnemonic in ("call", "jmp") and ins.size == 5 and data[off + ins.address - start] in (0xe8, 0xe9):
                dst = int(ins.op_str, 16)
                if not start <= dst < end:
                    reached[dst].add(start)
                    sites[dst] += 1
    return reached, sites


def refresh(data, text, fde_start):
    wins = registry()
    extents = sorted({(a, b) for a, b, _, mine, _ in wins if mine})
    reached, _ = decode(data, text, extents)
    starts = [w[0] for w in wins]
    with gzip.open(OWNERS, "rt", newline="") as fh:
        owners = {int(r["start_va"], 16): r for r in csv.DictReader(fh, delimiter="\t")}
    rows = [dict(role="alloc", start=hex(a), end=hex(b), owner=DEP, ref="") for a, b in extents]
    for dst in sorted(reached):
        i = bisect.bisect_right(starts, dst) - 1
        hit = None
        while i >= 0 and wins[i][0] <= dst:
            if dst < wins[i][1]:
                hit = wins[i]
                break
            i -= 1
        if hit:
            rows.append(dict(role="window", start=hex(hit[0]), end=hex(hit[1]), owner=hit[2], ref=hit[4]))
        elif dst in owners:
            r = owners[dst]
            rows.append(dict(role="owner", start=hex(dst), end=r["end_va"], owner=r["owner"] or r["class"],
                             ref=r["rule"]))
    buf = io.StringIO()
    wr = csv.DictWriter(buf, fieldnames=PCOLS, delimiter="\t", lineterminator="\n")
    wr.writeheader()
    for r in rows:
        wr.writerow(r)
    (PACKET / "projection.tsv").write_text(buf.getvalue())


def build(data, text, fde_start, plts):
    proj = list(csv.DictReader(io.StringIO((PACKET / "projection.tsv").read_text()), delimiter="\t"))
    extents = [(int(r["start"], 16), int(r["end"], 16)) for r in proj if r["role"] == "alloc"]
    wins = sorted((int(r["start"], 16), int(r["end"], 16), r["owner"]) for r in proj if r["role"] == "window")
    owner_rows = {int(r["start"], 16): r for r in proj if r["role"] == "owner"}
    starts = [w[0] for w in wins]
    reached, sites = decode(data, text, extents)
    rows = []
    for dst in sorted(reached):
        i = bisect.bisect_right(starts, dst) - 1
        w = wins[i] if i >= 0 and wins[i][0] <= dst < wins[i][1] else None
        if w:
            kind, owner, rule, size = ("registered-start" if w[0] == dst else "registered-inside"), w[2], "", w[1] - w[0]
        elif any(a <= dst < b for a, b in plts):
            kind, owner, rule, size = "plt", "import", "", 0
        elif dst in fde_start:
            r = owner_rows.get(dst, dict(owner="unknown", ref=""))
            kind, owner, rule, size = "unregistered-fde", r["owner"], r["ref"], fde_start[dst] - dst
        else:
            kind, owner, rule, size = "other", "", "", 0
        rows.append(dict(va=hex(dst), kind=kind, owner=owner, size=size, callers=len(reached[dst]),
                         sites=sites[dst], rule=rule))
    unreg = [r for r in rows if r["kind"] == "unregistered-fde"]
    per = collections.defaultdict(lambda: [0, 0])
    for r in unreg:
        per[r["owner"]][0] += 1
        per[r["owner"]][1] += r["size"]
    reg = collections.Counter(r["owner"] for r in rows if r["kind"].startswith("registered"))
    summary = dict(target_sha256=TARGET_SHA, dependency=DEP, projection_sha256=hashlib.sha256(
                       (PACKET / "projection.tsv").read_bytes()).hexdigest(),
                   windows=len(extents), window_bytes=sum(b - a for a, b in extents),
                   targets=len(rows), targets_by_kind=dict(sorted(collections.Counter(r["kind"] for r in rows).items())),
                   registered_targets_by_owner=dict(sorted(reg.items())),
                   unregistered_fde_targets=len(unreg), unregistered_fde_bytes=sum(r["size"] for r in unreg),
                   unregistered_by_owner=dict(sorted((k, dict(functions=v[0], bytes=v[1])) for k, v in per.items())))
    buf = io.StringIO()
    wr = csv.DictWriter(buf, fieldnames=["va", "kind", "owner", "size", "callers", "sites", "rule"], delimiter="\t",
                        lineterminator="\n")
    wr.writeheader()
    for r in rows:
        wr.writerow(r)
    return buf.getvalue(), json.dumps(summary, indent=1) + "\n", summary


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--refresh", action="store_true")
    args = ap.parse_args()
    data, text, fde_start, plts = image()
    if args.refresh:
        refresh(data, text, fde_start)
    tsv, js, summary = build(data, text, fde_start, plts)
    if args.refresh:
        (PACKET / "callees.tsv").write_text(tsv)
        (PACKET / "summary.json").write_text(js)
    elif (PACKET / "callees.tsv").read_text() != tsv or (PACKET / "summary.json").read_text() != js:
        raise SystemExit("committed output differs from a fresh run")
    s = summary
    print("windows", s["windows"], "bytes", s["window_bytes"], "targets", s["targets"], s["targets_by_kind"])
    print("unregistered FDE targets", s["unregistered_fde_targets"], "bytes", s["unregistered_fde_bytes"])
    for k, v in s["unregistered_by_owner"].items():
        print("  ", k, v["functions"], v["bytes"])
    print("closure.py: OK")


if __name__ == "__main__":
    main()
