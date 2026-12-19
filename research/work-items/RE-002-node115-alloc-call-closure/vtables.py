"""RE-002: data that names the registered rust-alloc windows of node 115 (vtables, function tables).

Reverse direction of data.py: every R_X86_64_RELATIVE relocation outside .got whose addend is the start of an alloc
window (windows pinned in unwind-projection.tsv) is a data slot naming alloc code. Each slot is placed in the data
object of RE-002-node115-data-objects (objects.tsv.xz) that contains it; those object rows are pinned in
vtable-projection.tsv with the digest of objects.tsv.xz (--refresh re-reads it). Writes vtable-refs.tsv and
vtable-summary.json; without --refresh it recomputes both and fails if they differ from the committed files.
"""
import argparse
import bisect
import collections
import csv
import hashlib
import io
import json
import lzma
import struct
import sys
from pathlib import Path

PACKET = Path(__file__).resolve().parent
sys.path.insert(0, str(PACKET))
import closure
from elf_index import sections

OBJECTS = closure.ROOT / "research/work-items/RE-002-node115-data-objects/objects.tsv.xz"
RELATIVE = 8


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--refresh", action="store_true")
    args = ap.parse_args()
    data = closure.TARGET.read_bytes()
    if hashlib.sha256(data).hexdigest() != closure.TARGET_SHA:
        raise SystemExit("target digest")
    secs = dict((s["name"], s) for s in sections(data))
    wins = dict((int(r["start"], 16), r["id"]) for r in
                csv.DictReader(io.StringIO((PACKET / "unwind-projection.tsv").read_text()), delimiter="\t"))
    got = secs[".got"]
    rela = secs[".rela.dyn"]
    order = sorted((s["address"], s["address"] + s["size"], s["name"]) for s in secs.values() if s["address"])
    slots = []
    for off, info, add in struct.iter_unpack("<QQq", data[rela["offset"]:rela["offset"] + rela["size"]]):
        if info & 0xffffffff == RELATIVE and add in wins and not (got["address"] <= off < got["address"] + got["size"]):
            i = bisect.bisect_right(order, (off, float("inf"), "")) - 1
            slots.append((off, add, order[i][2] if i >= 0 and off < order[i][1] else "?"))
    if args.refresh:
        raw = OBJECTS.read_bytes()
        rows = []
        for line in lzma.decompress(raw).decode().splitlines():
            p = line.split("\t")
            rows.append((int(p[0], 16), int(p[1]), p[2], int(p[3]), p[4] if len(p) > 4 else ""))
        rows.sort()
        st = [r[0] for r in rows]
        keep = {}
        for off, _a, _s in slots:
            i = bisect.bisect_right(st, off) - 1
            if i >= 0 and off < rows[i][0] + rows[i][1]:
                keep[rows[i][0]] = rows[i]
        lines = ["objects_tsv_xz_sha256\t" + hashlib.sha256(raw).hexdigest(), "start\tsize\tkind\tequal\towners"]
        lines += ["\t".join([hex(r[0]), str(r[1]), r[2], str(r[3]), r[4]]) for r in sorted(keep.values())]
        (PACKET / "vtable-projection.tsv").write_text("\n".join(lines) + "\n")
    text = (PACKET / "vtable-projection.tsv").read_text().split("\n", 1)
    digest = text[0].split("\t")[1]
    objs = sorted((int(r["start"], 16), int(r["size"]), r["kind"], int(r["equal"]), r["owners"])
                  for r in csv.DictReader(io.StringIO(text[1]), delimiter="\t"))
    ost = [o[0] for o in objs]
    per = collections.defaultdict(lambda: [0, set()])
    unplaced = 0
    for off, add, _sec in slots:
        i = bisect.bisect_right(ost, off) - 1
        if i >= 0 and off < objs[i][0] + objs[i][1]:
            per[objs[i][0]][0] += 1
            per[objs[i][0]][1].add(add)
        else:
            unplaced += 1
    byo = dict((o[0], o) for o in objs)
    out = ["start\tsize\tkind\tequal\towners\talloc_slots\talloc_functions"]
    kn, kb, ke = collections.Counter(), collections.Counter(), collections.Counter()
    for s in sorted(per):
        o = byo[s]
        kn[o[2]] += 1
        kb[o[2]] += o[1]
        ke[o[2]] += o[3]
        out.append("\t".join([hex(s), str(o[1]), o[2], str(o[3]), o[4], str(per[s][0]),
                              ",".join(hex(a) for a in sorted(per[s][1]))]))
    named = set(a for _o, a, _s in slots)
    summary = dict(target_sha256=closure.TARGET_SHA, objects_tsv_xz_sha256=digest, alloc_windows=len(wins),
                   slots=len(slots), slots_by_section=dict(sorted(collections.Counter(s for _o, _a, s in slots).items())),
                   alloc_functions_named=len(named), slots_outside_any_object=unplaced, objects=len(per),
                   objects_by_kind=dict((k, dict(objects=kn[k], bytes=kb[k], equal_bytes=ke[k])) for k in sorted(kn)))
    sj = json.dumps(summary, indent=1) + "\n"
    tv = "\n".join(out) + "\n"
    if args.refresh:
        (PACKET / "vtable-summary.json").write_text(sj)
        (PACKET / "vtable-refs.tsv").write_text(tv)
        print(sj, end="")
    else:
        ok = (PACKET / "vtable-summary.json").read_text() == sj and (PACKET / "vtable-refs.tsv").read_text() == tv
        print("vtables.py: " + ("OK" if ok else "MISMATCH"))
        sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
