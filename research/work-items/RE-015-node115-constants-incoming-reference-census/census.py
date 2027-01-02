#!/usr/bin/env python3
"""RE-015 (issue 3909): node 115 FDEs outside the global_constants CGU that reference constants-private data or code.

Static scan only; the node is never executed. Usage:
  python3 census.py            recompute and print the census (writes nothing)
  python3 census.py --write    recompute and also write census.json, including a dated registry snapshot
"""
import bisect
import collections
import glob
import json
import sys
from pathlib import Path

import capstone
import numpy as np
from elftools.elf.elffile import ELFFile

def _strict_object_pairs_267_0104(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate JSON key: %r" % (key,))
        obj[key] = value
    return obj



HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from fde_extents import fde_extents  # noqa: E402

BINARY = ROOT / "artifacts" / "node" / "115" / "hl-node"
CGU = (0x1772F80, 0x1778AD7)
RANGES = dict(
    rodata_cgu=(0x481928, 0x482150),
    relro_cgu=(0x64111D8, 0x6411450),
    aws_table=(0x6410CE8, 0x64111D8),
    aws_table2=(0x63F8788, 0x63F8788 + 79 * 16),
    f64_table=(0x4671D0, 0x4671D0 + 79 * 8),
    cgu_code=CGU,
    cgu_got=(0x64E23E0, 0x64E2418),
)
FORCE = set(["0x6411220", "0x6411248"])


def h(x):
    return int(x, 16) if isinstance(x, str) else x


def scan():
    data = BINARY.read_bytes()
    with open(BINARY, "rb") as fh:
        t = ELFFile(fh).get_section_by_name(".text")
        tva, toff, tsz = t["sh_addr"], t["sh_offset"], t["sh_size"]
    _, fdes, _ = fde_extents(data)
    fdes = [f for f in fdes if f["section"] == ".text"]
    starts = [f["start"] for f in fdes]
    buf = np.frombuffer(data[toff:toff + tsz], dtype=np.uint8).astype(np.int64)
    n = len(buf) - 4
    disp = buf[:n] | (buf[1:n + 1] << 8) | (buf[2:n + 2] << 16) | (buf[3:n + 3] << 24)
    disp = np.where(disp >= 2 ** 31, disp - 2 ** 32, disp)
    dest = tva + np.arange(n, dtype=np.int64) + 4 + disp
    hit = np.zeros(n, dtype=bool)
    for lo, hi in RANGES.values():
        hit |= (dest >= lo - 4) & (dest < hi)
    cand = sorted(set(bisect.bisect_right(starts, tva + int(p)) - 1 for p in np.nonzero(hit)[0]))
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    out = []
    for i in cand:
        f = fdes[i]
        if CGU[0] <= f["start"] < CGU[1]:
            continue
        code = data[toff + f["start"] - tva: toff + f["end"] - tva]
        refs = collections.defaultdict(set)
        for ins in md.disasm(code, f["start"]):
            tgt = None
            for op in ins.operands:
                if op.type == capstone.x86.X86_OP_MEM and op.mem.base == capstone.x86.X86_REG_RIP:
                    tgt = ins.address + ins.size + op.mem.disp
                elif op.type == capstone.x86.X86_OP_IMM and (ins.group(capstone.CS_GRP_CALL) or ins.group(capstone.CS_GRP_JUMP)):
                    tgt = op.imm
            if tgt is None:
                continue
            for k, (lo, hi) in RANGES.items():
                if lo <= tgt < hi:
                    refs[k].add(tgt)
        if refs:
            out.append(dict(start=hex(f["start"]), end=hex(f["end"]), size=f["end"] - f["start"],
                            refs=dict((k, sorted(hex(x) for x in refs[k])) for k in sorted(refs))))
    return dict(text_fdes=len(fdes), prefilter_fdes=len(cand), fdes=out)


def registry():
    ws = []
    files = sorted(glob.glob(str(ROOT / "research" / "byte-windows" / "*.json"))) + [str(ROOT / "research" / "byte-windows.json")]
    for f in files:
        d = json.load(open(f), object_pairs_hook=_strict_object_pairs_267_0104)
        for w in (d if isinstance(d, list) else d.get("windows", [])):
            if isinstance(w, dict) and "start" in w and w.get("target", "node115") == "node115":
                ws.append((h(w["start"]), h(w["end"]), w.get("component") or w.get("dependency") or "?", w["id"]))
    return ws


def owner(r, ws):
    cov = [w for w in ws if w[0] <= h(r["start"]) and w[1] >= h(r["end"])]
    return (cov[0][2], cov[0][3]) if cov else (None, None)


def summarize(res, ws):
    force_only, other = [], []
    for r in res["fdes"]:
        addrs = set(a for v in r["refs"].values() for a in v)
        (force_only if addrs <= FORCE else other).append(r)
    snap = []
    for r in other:
        comp, wid = owner(r, ws)
        snap.append(dict(start=r["start"], size=r["size"], component=comp, window=wid))
    reg_force = collections.Counter((owner(r, ws)[0] or "unregistered") for r in force_only)
    return dict(referencing_fdes=len(res["fdes"]), referencing_bytes=sum(r["size"] for r in res["fdes"]),
                force_only_fdes=len(force_only), force_only_bytes=sum(r["size"] for r in force_only),
                other_fdes=len(other), registry_snapshot_other=snap,
                registry_snapshot_force_only=dict(sorted(reg_force.items())))


def main():
    res = scan()
    summ = summarize(res, registry())
    print("text FDEs", res["text_fdes"], "prefilter FDEs", res["prefilter_fdes"])
    print("out-of-CGU FDEs referencing constants-private data/code", summ["referencing_fdes"], "bytes", summ["referencing_bytes"])
    print("force-only (vtable 0x6411220 + Location 0x6411248)", summ["force_only_fdes"], "bytes", summ["force_only_bytes"])
    print("force-only by registry owner", json.dumps(summ["registry_snapshot_force_only"], sort_keys=True))
    print("other referencing FDEs", summ["other_fdes"])
    for s in summ["registry_snapshot_other"]:
        r = next(x for x in res["fdes"] if x["start"] == s["start"])
        print(" ", s["start"], s["size"], s["component"] or "unregistered", s["window"] or "-", json.dumps(r["refs"], sort_keys=True))
    if "--write" in sys.argv:
        (HERE / "census.json").write_text(json.dumps(dict(scan=res, summary=summ), indent=1, sort_keys=True) + "\n")


if __name__ == "__main__":
    main()
