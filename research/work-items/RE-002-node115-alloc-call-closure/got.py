"""RE-002: indirect calls through GOT slots in the registered rust-alloc windows of node 115.

Decodes the alloc extents pinned in projection.tsv with Capstone detail and keeps every call or jmp whose operand is a
RIP-relative memory slot in .got. Each slot is resolved through .rela.dyn: R_X86_64_RELATIVE slots hold an address in
the binary (classified like closure.py: registered window start, unregistered FDE start with its owners.tsv row, or
other), R_X86_64_GLOB_DAT slots name an import. Register-indirect calls are only counted. The registry and owner rows
are pinned in got-projection.tsv; --refresh rebuilds it from the live registry and rewrites the outputs.
"""
import argparse
import bisect
import collections
import csv
import gzip
import io
import json
import struct
import sys
from pathlib import Path

import capstone
from capstone import x86

PACKET = Path(__file__).resolve().parent
sys.path.insert(0, str(PACKET))
import closure

RELATIVE, GLOB_DAT = 8, 6


def scan(data, secs, extents):
    got = secs[".got"]
    lo, hi = got["address"], got["address"] + got["size"]
    rela = secs[".rela.dyn"]
    slots = {}
    for o, info, add in struct.iter_unpack("<QQq", data[rela["offset"]:rela["offset"] + rela["size"]]):
        if lo <= o < hi:
            slots[o] = (info & 0xffffffff, add)
    text = secs[".text"]
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    sites, users, other = collections.Counter(), collections.defaultdict(set), collections.Counter()
    for start, end in extents:
        off = text["offset"] + start - text["address"]
        for ins in md.disasm(data[off:off + end - start], start):
            if ins.mnemonic not in ("call", "jmp") or len(ins.operands) != 1:
                continue
            op = ins.operands[0]
            if op.type == x86.X86_OP_MEM and op.mem.base == x86.X86_REG_RIP:
                va = ins.address + ins.size + op.mem.disp
                if va in slots:
                    sites[va] += 1
                    users[va].add(start)
                else:
                    other["rip-slot-without-rela"] += 1
            elif op.type == x86.X86_OP_REG:
                other["register"] += 1
            elif op.type == x86.X86_OP_MEM:
                other["memory-not-rip"] += 1
    return slots, sites, users, other


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--refresh", action="store_true")
    args = ap.parse_args()
    data = closure.TARGET.read_bytes()
    from elf_index import sections
    from fde_extents import eh_frame_records
    secs = dict((s["name"], s) for s in sections(data))
    fde = dict((f["start"], f["end"]) for f in eh_frame_records(data)[1])
    proj = csv.DictReader(io.StringIO((PACKET / "projection.tsv").read_text()), delimiter="\t")
    extents = [(int(r["start"], 16), int(r["end"], 16)) for r in proj if r["role"] == "alloc"]
    slots, sites, users, other = scan(data, secs, extents)
    internal = sorted(set(slots[v][1] for v in sites if slots[v][0] == RELATIVE))
    if args.refresh:
        wins = closure.registry()
        st = [w[0] for w in wins]
        with gzip.open(closure.OWNERS, "rt", newline="") as fh:
            owners = dict((int(r["start_va"], 16), r) for r in csv.DictReader(fh, delimiter="\t"))
        buf = io.StringIO()
        buf.write("role\tstart\tend\towner\tref\n")
        for t in internal:
            i = bisect.bisect_right(st, t) - 1
            hit = None
            while i >= 0 and wins[i][0] <= t:
                if t < wins[i][1]:
                    hit = wins[i]
                    break
                i -= 1
            if hit:
                buf.write("\t".join(["window", hex(hit[0]), hex(hit[1]), hit[2], hit[4] or ""]) + "\n")
            elif t in owners:
                r = owners[t]
                buf.write("\t".join(["owner", hex(t), r["end_va"], r["owner"] or r["class"], r["rule"]]) + "\n")
        (PACKET / "got-projection.tsv").write_text(buf.getvalue())
    pj = list(csv.DictReader(io.StringIO((PACKET / "got-projection.tsv").read_text()), delimiter="\t"))
    wins = sorted((int(r["start"], 16), int(r["end"], 16), r["owner"]) for r in pj if r["role"] == "window")
    own = dict((int(r["start"], 16), r) for r in pj if r["role"] == "owner")
    st = [w[0] for w in wins]
    rows = []
    for t in internal:
        i = bisect.bisect_right(st, t) - 1
        w = wins[i] if i >= 0 and wins[i][0] <= t < wins[i][1] else None
        n = sum(sites[v] for v in sites if slots[v] == (RELATIVE, t))
        u = len(set().union(*[users[v] for v in sites if slots[v] == (RELATIVE, t)]))
        if w:
            kind, owner, size = ("registered-start" if w[0] == t else "registered-inside"), w[2], w[1] - w[0]
        elif t in fde:
            kind, owner, size = "unregistered-fde", own.get(t, dict(owner="unknown"))["owner"], fde[t] - t
        else:
            kind, owner, size = "other", "", 0
        rows.append(dict(va=hex(t), kind=kind, owner=owner, size=size, callers=u, sites=n))
    unreg = [r for r in rows if r["kind"] == "unregistered-fde"]
    summary = dict(target_sha256=closure.TARGET_SHA,
                   slot_sites=dict(relative=sum(n for v, n in sites.items() if slots[v][0] == RELATIVE),
                                   glob_dat=sum(n for v, n in sites.items() if slots[v][0] == GLOB_DAT),
                                   other_rela=sum(n for v, n in sites.items() if slots[v][0] not in (RELATIVE, GLOB_DAT))),
                   not_slot=dict(sorted(other.items())),
                   internal_targets=len(rows),
                   targets_by_kind=dict(sorted(collections.Counter(r["kind"] for r in rows).items())),
                   registered_by_owner=dict(sorted(collections.Counter(r["owner"] for r in rows
                                                                       if r["kind"].startswith("registered")).items())),
                   unregistered_bytes=sum(r["size"] for r in unreg))
    buf = io.StringIO()
    wr = csv.DictWriter(buf, fieldnames=["va", "kind", "owner", "size", "callers", "sites"], delimiter="\t",
                        lineterminator="\n")
    wr.writeheader()
    for r in rows:
        wr.writerow(r)
    tsv, js = buf.getvalue(), json.dumps(summary, indent=1) + "\n"
    if args.refresh:
        (PACKET / "got-targets.tsv").write_text(tsv)
        (PACKET / "got-summary.json").write_text(js)
    elif (PACKET / "got-targets.tsv").read_text() != tsv or (PACKET / "got-summary.json").read_text() != js:
        raise SystemExit("committed output differs from a fresh run")
    print(json.dumps(summary))
    for r in unreg:
        print("unregistered", r["va"], r["owner"], r["size"], "callers", r["callers"])
    print("got.py: OK")


if __name__ == "__main__":
    main()
