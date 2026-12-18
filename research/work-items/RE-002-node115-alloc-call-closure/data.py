"""RE-002: data references of the registered rust-alloc windows of node 115.

Decodes the alloc window extents pinned in projection.tsv with Capstone and keeps every RIP-relative memory operand whose
address lies in .rodata, .data.rel.ro or .data. Each address is mapped to the object of the RE-002 data-object partition
(objects.tsv.xz) that contains it. The object rows used are pinned in data-projection.tsv with the digest of the
objects.tsv.xz they came from; --refresh re-reads objects.tsv.xz. Writes data-refs.tsv and data-summary.json with
--refresh, otherwise checks that the committed files equal a fresh run.
"""
import argparse
import bisect
import collections
import csv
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
DATA = (".rodata", ".data.rel.ro", ".data")
COLS = ["start", "size", "kind", "equal", "owners"]


def load():
    data = TARGET.read_bytes()
    if hashlib.sha256(data).hexdigest() != TARGET_SHA:
        raise SystemExit("target digest")
    secs = {s["name"]: s for s in sections(data)}
    proj = csv.DictReader(io.StringIO((PACKET / "projection.tsv").read_text()), delimiter="\t")
    extents = [(int(r["start"], 16), int(r["end"], 16)) for r in proj if r["role"] == "alloc"]
    return data, secs, extents


def refs(data, secs, extents):
    text = secs[".text"]
    spans = [(n, secs[n]["address"], secs[n]["address"] + secs[n]["size"]) for n in DATA if n in secs]
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    out = collections.defaultdict(set)
    for start, end in extents:
        off = text["offset"] + start - text["address"]
        for ins in md.disasm(data[off:off + end - start], start):
            for op in ins.operands:
                if op.type == x86.X86_OP_MEM and op.mem.base == x86.X86_REG_RIP:
                    va = ins.address + ins.size + op.mem.disp
                    if any(a <= va < b for _, a, b in spans):
                        out[va].add(start)
    return out


def objects_rows(addrs):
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
    buf.write("\t".join(COLS) + "\n")
    for r in sorted(keep.values()):
        buf.write("\t".join([hex(r[0]), str(r[1]), r[2], str(r[3]), r[4]]) + "\n")
    (PACKET / "data-projection.tsv").write_text(buf.getvalue())


def build(found):
    lines = (PACKET / "data-projection.tsv").read_text().splitlines()
    digest = lines[0].split("\t")[1]
    objs = [l.split("\t") for l in lines[2:]]
    objs = sorted((int(o[0], 16), int(o[1]), o[2], int(o[3]), o[4]) for o in objs)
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
        excl = "exclusive" if o[4] == "rust-alloc" else "shared"
        rows.append(dict(start=hex(o[0]), size=o[1], kind=o[2], equal=o[3], owners=o[4], alloc_users=len(per[o])))
        k = kinds[(o[2], excl)]
        k[0] += 1
        k[1] += o[1]
        k[2] += o[3]
    tot = [sum(v[i] for v in kinds.values()) for i in range(3)]
    ex = [sum(v[i] for (kd, e), v in kinds.items() if e == "exclusive") for i in range(3)]
    summary = dict(target_sha256=TARGET_SHA, objects_tsv_xz_sha256=digest, referenced_addresses=len(found),
                   addresses_outside_any_object=unmapped, objects=tot[0], object_bytes=tot[1], equal_bytes=tot[2],
                   exclusive_objects=ex[0], exclusive_bytes=ex[1], exclusive_equal_bytes=ex[2],
                   by_kind=[dict(kind=k, owners=e, objects=v[0], bytes=v[1], equal_bytes=v[2])
                            for (k, e), v in sorted(kinds.items())])
    buf = io.StringIO()
    wr = csv.DictWriter(buf, fieldnames=["start", "size", "kind", "equal", "owners", "alloc_users"], delimiter="\t",
                        lineterminator="\n")
    wr.writeheader()
    for r in rows:
        wr.writerow(r)
    return buf.getvalue(), json.dumps(summary, indent=1) + "\n", summary


def location(data, secs, va):
    """File, line and column of a panic Location; its file pointer is a R_X86_64_RELATIVE addend."""
    import struct
    rela = secs[".rela.dyn"]
    ptr = None
    for o, info, add in struct.iter_unpack("<QQq", data[rela["offset"]:rela["offset"] + rela["size"]]):
        if o == va and info & 0xffffffff == 8:
            ptr = add

    def off(a):
        for s in secs.values():
            if s["address"] and s["address"] <= a < s["address"] + s["size"] and s["name"] != ".bss":
                return s["offset"] + a - s["address"]
    n, line, col = struct.unpack_from("<QII", data, off(va) + 8)
    return data[off(ptr):off(ptr) + n].decode(), line, col


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--refresh", action="store_true")
    args = ap.parse_args()
    data, secs, extents = load()
    found = refs(data, secs, extents)
    if args.refresh:
        objects_rows(found)
    tsv, js, s = build(found)
    if args.refresh:
        (PACKET / "data-refs.tsv").write_text(tsv)
        (PACKET / "data-summary.json").write_text(js)
    elif (PACKET / "data-refs.tsv").read_text() != tsv or (PACKET / "data-summary.json").read_text() != js:
        raise SystemExit("committed output differs from a fresh run")
    print("addresses", s["referenced_addresses"], "outside objects", s["addresses_outside_any_object"])
    print("objects", s["objects"], "bytes", s["object_bytes"], "equal", s["equal_bytes"])
    print("rust-alloc exclusive objects", s["exclusive_objects"], "bytes", s["exclusive_bytes"], "equal",
          s["exclusive_equal_bytes"])
    for k in s["by_kind"]:
        print("  ", k["kind"], k["owners"], k["objects"], k["bytes"], k["equal_bytes"])
    top = sorted((r for r in csv.DictReader(io.StringIO(tsv), delimiter=chr(9)) if r["kind"] == "panic location"
                  and r["owners"] == "rust-alloc" and r["equal"] == "0"), key=lambda r: (-int(r["alloc_users"]), r["start"]))
    for r in top[:2]:
        f, line, col = location(data, secs, int(r["start"], 16))
        print("unequal Location", r["start"], "alloc users", r["alloc_users"], f, line, col)
    print("data.py: OK")


if __name__ == "__main__":
    main()
