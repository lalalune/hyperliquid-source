"""RE-002: data objects referenced by the registered action-dispatch windows of node 115 (static, never executed).

Inputs are pinned so the result does not move with the registry:
  projection.tsv       the first-party action-dispatch window extents (no dependency tag) taken from research/byte-windows
                       with --refresh, with the digest of each shard they came from;
  data-projection.tsv  the rows of the RE-002 partition (objects.tsv.xz) that those windows reach, with its digest.
Every RIP-relative memory operand (including LEA of jump tables) whose address lies in .rodata, .data.rel.ro or .data
is mapped to its partition object. Writes data-refs.tsv and data-summary.json with --refresh; otherwise checks that the
committed files equal a fresh run over the pinned inputs.
"""
import argparse
import bisect
import collections
import csv
import glob
import hashlib
import io
import json
import lzma
import sys
from pathlib import Path

import capstone
from capstone import x86

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from elf_index import sections

TARGET = ROOT / "artifacts/node/115/hl-node"
TARGET_SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
OBJECTS = ROOT / "research/work-items/RE-002-node115-data-objects/objects.tsv.xz"
COMPONENT = "action-dispatch"
DATA = (".rodata", ".data.rel.ro", ".data")


def refresh_projection():
    rows, digests = [], {}
    for p in sorted(glob.glob(str(ROOT / "research/byte-windows/*.json"))):
        raw = Path(p).read_bytes()
        hit = False
        for w in json.loads(raw).get("windows", []):
            if w.get("target") == "node115" and w.get("component") == COMPONENT and not w.get("dependency"):
                rows.append((w["start"], w["end"], w["id"]))
                hit = True
        if hit:
            digests[str(Path(p).relative_to(ROOT))] = hashlib.sha256(raw).hexdigest()
    buf = io.StringIO()
    for k, v in sorted(digests.items()):
        buf.write("shard\t%s\t%s\n" % (k, v))
    buf.write("start\tend\tid\n")
    for s, e, i in sorted(set(rows)):
        buf.write("%s\t%s\t%s\n" % (hex(s), hex(e), i))
    (PACKET / "projection.tsv").write_text(buf.getvalue())


def load():
    data = TARGET.read_bytes()
    if hashlib.sha256(data).hexdigest() != TARGET_SHA:
        raise SystemExit("target digest")
    secs = {s["name"]: s for s in sections(data)}
    lines = [l for l in (PACKET / "projection.tsv").read_text().splitlines() if not l.startswith("shard\t")]
    extents = [(int(r["start"], 16), int(r["end"], 16)) for r in csv.DictReader(lines, delimiter="\t")]
    return data, secs, extents


def refs(data, secs, extents):
    text = secs[".text"]
    spans = [(secs[n]["address"], secs[n]["address"] + secs[n]["size"]) for n in DATA if n in secs]
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    out = collections.defaultdict(set)
    for start, end in extents:
        off = text["offset"] + start - text["address"]
        for ins in md.disasm(data[off:off + end - start], start):
            for op in ins.operands:
                if op.type == x86.X86_OP_MEM and op.mem.base == x86.X86_REG_RIP:
                    va = ins.address + ins.size + op.mem.disp
                    if any(a <= va < b for a, b in spans):
                        out[va].add(start)
    return out


def refresh_objects(addrs):
    raw = OBJECTS.read_bytes()
    rows = []
    for line in lzma.decompress(raw).decode().splitlines():
        p = line.split("\t")
        rows.append((int(p[0], 16), int(p[1]), p[2], int(p[3]), p[4] if len(p) > 4 else ""))
    rows.sort()
    starts = [r[0] for r in rows]
    keep = {}
    for va in addrs:
        i = bisect.bisect_right(starts, va) - 1
        if i >= 0 and va < rows[i][0] + rows[i][1]:
            keep[rows[i][0]] = rows[i]
    buf = io.StringIO()
    buf.write("objects_tsv_xz_sha256\t" + hashlib.sha256(raw).hexdigest() + "\n")
    buf.write("start\tsize\tkind\tequal\towners\n")
    for r in sorted(keep.values()):
        buf.write("\t".join([hex(r[0]), str(r[1]), r[2], str(r[3]), r[4]]) + "\n")
    (PACKET / "data-projection.tsv").write_text(buf.getvalue())


def build(found):
    lines = (PACKET / "data-projection.tsv").read_text().splitlines()
    digest = lines[0].split("\t")[1]
    objs = sorted((int(o[0], 16), int(o[1]), o[2], int(o[3]), o[4]) for o in (l.split("\t") for l in lines[2:]))
    starts = [o[0] for o in objs]
    per = collections.defaultdict(set)
    unmapped = 0
    for va, users in found.items():
        i = bisect.bisect_right(starts, va) - 1
        if i >= 0 and va < objs[i][0] + objs[i][1]:
            per[objs[i]] |= users
        else:
            unmapped += 1
    rows, kinds = [], collections.defaultdict(lambda: [0, 0, 0])
    for o in sorted(per):
        excl = "exclusive" if o[4] == COMPONENT else "shared"
        rows.append(dict(start=hex(o[0]), size=o[1], kind=o[2], equal=o[3], owners=o[4], users=len(per[o])))
        k = kinds[(o[2], excl)]
        k[0] += 1
        k[1] += o[1]
        k[2] += o[3]
    tot = [sum(v[i] for v in kinds.values()) for i in range(3)]
    ex = [sum(v[i] for (kd, e), v in kinds.items() if e == "exclusive") for i in range(3)]
    summary = dict(target_sha256=TARGET_SHA, objects_tsv_xz_sha256=digest, windows=len(load_extents_cache),
                   referenced_addresses=len(found), addresses_outside_any_object=unmapped,
                   objects=tot[0], object_bytes=tot[1], equal_bytes=tot[2],
                   exclusive_objects=ex[0], exclusive_bytes=ex[1], exclusive_equal_bytes=ex[2],
                   by_kind=[dict(kind=k, owners=e, objects=v[0], bytes=v[1], equal_bytes=v[2])
                            for (k, e), v in sorted(kinds.items())])
    buf = io.StringIO()
    wr = csv.DictWriter(buf, fieldnames=["start", "size", "kind", "equal", "owners", "users"], delimiter="\t",
                        lineterminator="\n")
    wr.writeheader()
    for r in rows:
        wr.writerow(r)
    return buf.getvalue(), json.dumps(summary, indent=1, sort_keys=True) + "\n", summary


load_extents_cache = []


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--refresh", action="store_true")
    args = ap.parse_args()
    if args.refresh:
        refresh_projection()
    data, secs, extents = load()
    load_extents_cache[:] = extents
    found = refs(data, secs, extents)
    if args.refresh:
        refresh_objects(found)
    tsv, js, s = build(found)
    if args.refresh:
        (PACKET / "data-refs.tsv").write_text(tsv)
        (PACKET / "data-summary.json").write_text(js)
    elif (PACKET / "data-refs.tsv").read_text() != tsv or (PACKET / "data-summary.json").read_text() != js:
        raise SystemExit("committed output differs from a fresh run")
    print("windows", s["windows"], "addresses", s["referenced_addresses"], "outside objects", s["addresses_outside_any_object"])
    print("objects", s["objects"], "bytes", s["object_bytes"], "equal", s["equal_bytes"])
    print("action-dispatch exclusive objects", s["exclusive_objects"], "bytes", s["exclusive_bytes"], "equal",
          s["exclusive_equal_bytes"])
    for k in s["by_kind"]:
        print("  ", k["kind"], k["owners"], k["objects"], k["bytes"], k["equal_bytes"])
    print("data.py: OK")


if __name__ == "__main__":
    main()
