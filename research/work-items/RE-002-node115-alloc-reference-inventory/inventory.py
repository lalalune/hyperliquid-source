"""RE-002: caller- and data-backed inventory of the 1,793 functions of the rust-alloc work list (node 115).

For every function in list.tsv (start, end, shape; a copy of the lead work list) the node is read statically:

1. code references: e8 rel32 (call), e9 rel32 (jmp), and RIP-relative lea (48/4c 8d, mod 0, rm 5) whose
   destination is the function start. A byte hit counts only when Capstone, decoding the holding unwind range
   from its start, finds an instruction of that kind at that address (filters bytes inside other instructions);
2. GOT: R_X86_64_RELATIVE slots in .got whose addend is the start, and the decoded RIP-relative call, jmp or
   mov instructions that read such a slot;
3. data: R_X86_64_RELATIVE relocations outside .got whose addend is the start (vtables, function tables), by section.

Without --write it recomputes inventory.tsv and summary.json and fails if they differ from the committed files.
The target is never executed.
"""
import argparse
import bisect
import collections
import csv
import hashlib
import io
import json
import struct
import sys
from pathlib import Path

import capstone
import numpy as np

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from elf_index import sections
from fde_extents import eh_frame_records

TARGET = ROOT / "artifacts/node/115/hl-node"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
RELATIVE = 8


def rel32(t, p):
    return (t[p].astype(np.int64) | (t[p + 1].astype(np.int64) << 8) | (t[p + 2].astype(np.int64) << 16)
            | (t[p + 3].astype(np.int64) << 24)).astype(np.int32).astype(np.int64)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--write", action="store_true")
    args = ap.parse_args()
    data = TARGET.read_bytes()
    if hashlib.sha256(data).hexdigest() != SHA:
        raise SystemExit("target digest")
    secs = dict((s["name"], s) for s in sections(data))
    rows = list(csv.DictReader(io.StringIO((PACKET / "list.tsv").read_text()), delimiter="\t"))
    fns = [(int(r["start"], 16), int(r["end"], 16), r["shape"]) for r in rows]
    want = np.array(sorted(s for s, _, _ in fns), dtype=np.int64)
    fde = sorted((f["start"], f["end"]) for f in eh_frame_records(data)[1])
    fstart = [s for s, _ in fde]

    def holder(va):
        i = bisect.bisect_right(fstart, va) - 1
        return fde[i] if i >= 0 and va < fde[i][1] else None

    tx = secs[".text"]
    tva = tx["address"]
    t = np.frombuffer(data, dtype=np.uint8, count=tx["size"], offset=tx["offset"])
    cand = []
    for op, kind in ((0xe8, "call"), (0xe9, "jmp")):
        p = np.nonzero(t[:-5] == op)[0]
        d = tva + p + 5 + rel32(t, p + 1)
        k = np.isin(d, want)
        cand += [(tva + a, b, kind) for a, b in zip(p[k].tolist(), d[k].tolist())]
    p = np.nonzero((t[:-7] == 0x48) | (t[:-7] == 0x4c))[0]
    p = p[(t[p + 1] == 0x8d) & ((t[p + 2] & 0xc7) == 5)]
    d = tva + p + 7 + rel32(t, p + 3)
    k = np.isin(d, want)
    cand += [(tva + a, b, "lea") for a, b in zip(p[k].tolist(), d[k].tolist())]

    got = secs[".got"]
    rela = secs[".rela.dyn"]
    order = sorted((s["address"], s["address"] + s["size"], s["name"]) for s in secs.values() if s["address"])
    wantset = set(want.tolist())
    slots, dref = collections.defaultdict(list), collections.defaultdict(list)
    for off, info, add in struct.iter_unpack("<QQq", data[rela["offset"]:rela["offset"] + rela["size"]]):
        if info & 0xffffffff != RELATIVE or add not in wantset:
            continue
        if got["address"] <= off < got["address"] + got["size"]:
            slots[off].append(add)
        else:
            i = bisect.bisect_right(order, (off, float("inf"), "")) - 1
            dref[add].append(order[i][2] if i >= 0 and off < order[i][1] else "?")
    slotset = np.array(sorted(slots), dtype=np.int64)
    if len(slotset):
        for pre, opc, kind, ln in ((None, 0xff, "got-use", 6), (0x48, 0x8b, "got-use", 7), (0x4c, 0x8b, "got-use", 7)):
            if pre is None:
                p = np.nonzero(t[:-6] == 0xff)[0]
                p = p[((t[p + 1] == 0x15) | (t[p + 1] == 0x25))]
                d = tva + p + 6 + rel32(t, p + 2)
            else:
                p = np.nonzero(t[:-7] == pre)[0]
                p = p[(t[p + 1] == opc) & ((t[p + 2] & 0xc7) == 5)]
                d = tva + p + 7 + rel32(t, p + 3)
            k = np.isin(d, slotset)
            for a, b in zip(p[k].tolist(), d[k].tolist()):
                for tgt in slots[b]:
                    cand.append((tva + a, tgt, kind))

    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    byholder = collections.defaultdict(list)
    outside = 0
    for a, b, kind in cand:
        h = holder(a)
        if h is not None:
            byholder[h].append((a, b, kind))
        else:
            outside += 1
    accept = {"call": ("call",), "jmp": ("jmp",), "lea": ("lea",), "got-use": ("call", "jmp", "mov")}
    refs = collections.defaultdict(lambda: collections.defaultdict(set))
    rejected = 0
    for (hs, he), lst in byholder.items():
        off = tx["offset"] + hs - tva
        ins = dict((a, m) for a, _sz, m, _o in md.disasm_lite(data[off:off + he - hs], hs))
        for a, b, kind in lst:
            if ins.get(a) in accept[kind] and hs != b:
                refs[b][kind].add((a, hs))
            elif ins.get(a) not in accept[kind]:
                rejected += 1
    out = ["start\tend\tbytes\tshape\tcallers\tcall_sites\tjmp_sites\tlea_sites\tgot_slots\tgot_uses\tdata_refs\tdata_sections\tclass\tfirst_holder"]
    cls_n, cls_b = collections.Counter(), collections.Counter()
    for s, e, shape in fns:
        r = refs.get(s, {})
        callers = set(h for k in ("call", "jmp", "lea", "got-use") for _a, h in r.get(k, ()))
        nslot = sum(1 for v in slots.values() if s in v)
        ds = collections.Counter(dref.get(s, []))
        if r.get("call"):
            c = "called"
        elif r.get("jmp"):
            c = "tail-jumped"
        elif r.get("got-use"):
            c = "got-only"
        elif r.get("lea"):
            c = "address-in-code"
        elif ds:
            c = "data-only"
        else:
            c = "unreferenced"
        cls_n[c] += 1
        cls_b[c] += e - s
        first = hex(min(callers)) if callers else ""
        out.append("\t".join([hex(s), hex(e), str(e - s), shape, str(len(callers)), str(len(r.get("call", ()))),
                              str(len(r.get("jmp", ()))), str(len(r.get("lea", ()))), str(nslot),
                              str(len(r.get("got-use", ()))), str(sum(ds.values())),
                              ",".join("%s:%d" % kv for kv in sorted(ds.items())), c, first]))
    fdeset = dict(fde)
    summary = dict(target_sha256=SHA, list_sha256=hashlib.sha256((PACKET / "list.tsv").read_bytes()).hexdigest(),
                   functions=len(fns), bytes=sum(e - s for s, e, _ in fns),
                   one_complete_fde=sum(1 for s, e, _ in fns if fdeset.get(s) == e),
                   byte_hits=len(cand), byte_hits_outside_unwind_ranges=outside, byte_hits_not_an_instruction=rejected,
                   by_class=dict((k, dict(functions=cls_n[k], bytes=cls_b[k])) for k in sorted(cls_n)),
                   with_data_refs=sum(1 for s, _, _ in fns if dref.get(s)),
                   data_ref_sections=dict(sorted(collections.Counter(x for s, _, _ in fns for x in dref.get(s, [])).items())))
    inv = "\n".join(out) + "\n"
    sj = json.dumps(summary, indent=1) + "\n"
    if args.write:
        (PACKET / "inventory.tsv").write_text(inv)
        (PACKET / "summary.json").write_text(sj)
        print(sj, end="")
    else:
        ok = (PACKET / "inventory.tsv").read_text() == inv and (PACKET / "summary.json").read_text() == sj
        print("inventory.py: " + ("OK" if ok else "MISMATCH"))
        sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
