#!/usr/bin/env python3
"""RE-001 node 115: constants-component anchor census (partial scope inventory).

Lists every FDE that contains a capstone-confirmed RIP-relative operand naming a constants anchor:
(a) a core::panic::Location in .data.rel.ro whose file string contains global_constants/src/,
(b) the AwsName name tables 0x63f8788 and 0x6410ce8 (79 x 16 B) and the f64 table 0x4671d0 (79 x 8 B),
(c) STATIC_CONFIG 0x64f06c0 and its GOT slot 0x64e0918.
Anchors (b) and (c) come from RE-015-node115-constants-gate-closure. Each referencing FDE is checked
against the node 115 byte-window registry (top-level file plus shards). The ELF is read as data and
never executed. Output: census.json (--write) or a byte-for-byte comparison (default)."""
import bisect, collections, hashlib, json, struct, sys
from pathlib import Path
import numpy as np
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86 import X86_OP_MEM, X86_REG_RIP
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from elf_index import sections  # noqa: E402
from fde_extents import fde_extents  # noqa: E402
TARGET = "artifacts/node/115/hl-node"
SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
FIXED = [("awsname-names-a", 0x63f8788, 79 * 16), ("awsname-names-b", 0x6410ce8, 79 * 16),
         ("awsname-f64", 0x4671d0, 79 * 8), ("static-config", 0x64f06c0, 8), ("static-config-got", 0x64e0918, 8)]
MARK = b"global_constants/src/"


def va_to_off(secs, va):
    for s in secs:
        if s["type"] != 8 and s["address"] <= va < s["address"] + s["size"]:
            return s["offset"] + va - s["address"]
    return None


def location_anchors(data, secs):
    rela = next(s for s in secs if s["name"] == ".rela.dyn")
    drr = next(s for s in secs if s["name"] == ".data.rel.ro")
    out = []
    for i in range(rela["size"] // 24):
        off, info, add = struct.unpack_from("<QQq", data, rela["offset"] + 24 * i)
        if info & 0xffffffff != 8 or not drr["address"] <= off < drr["address"] + drr["size"]:
            continue
        so = va_to_off(secs, add)
        fo = va_to_off(secs, off)
        if so is None or fo is None:
            continue
        ln, line, col = struct.unpack_from("<QII", data, fo + 8)
        if not 0 < ln < 256:
            continue
        s = data[so:so + ln]
        if MARK in s and s.endswith(b".rs") and 0 < line < 100000 and col < 1000:
            out.append(("loc:" + s.decode() + ":" + str(line) + ":" + str(col), off, 24))
    return sorted(out, key=lambda a: a[1])


SUBSET = HERE / "registry-subset.json"


def registry(live=None):
    """Node 115 windows. Verify mode reads the committed subset (only the windows these scripts use),
    so later registry growth does not change the recorded outputs; --write reads the live registry."""
    if live is None:
        live = "--write" in sys.argv
    if not live:
        return json.loads(SUBSET.read_text(encoding="utf-8"))["windows"]
    top = json.loads((ROOT / "research/byte-windows.json").read_text(encoding="utf-8"))
    ws = list(top.get("windows", []))
    for p in top.get("shards", []):
        ws += json.loads((ROOT / p).read_text(encoding="utf-8"))["windows"]
    return [w for w in ws if w.get("target") == "node115"]


def main():
    data = (ROOT / TARGET).read_bytes()
    if hashlib.sha256(data).hexdigest() != SHA256:
        sys.exit("node 115 digest mismatch")
    secs = sections(data)
    anchors = sorted(location_anchors(data, secs) + FIXED, key=lambda a: a[1])
    lo = np.array([a[1] for a in anchors], dtype=np.int64)
    hi = lo + np.array([a[2] for a in anchors], dtype=np.int64)
    text = next(s for s in secs if s["name"] == ".text")
    buf = np.frombuffer(data, dtype=np.uint8, count=text["size"], offset=text["offset"])
    cand = set()
    for k in range(4):
        n = (len(buf) - k) // 4
        disp = np.frombuffer(buf[k:k + 4 * n].tobytes(), dtype="<i4").astype(np.int64)
        pos = text["address"] + k + 4 * np.arange(n, dtype=np.int64)
        for tail in (4, 5, 6, 8):
            tgt = pos + tail + disp
            j = np.searchsorted(lo, tgt, side="right") - 1
            ok = (j >= 0) & (tgt < hi[np.clip(j, 0, None)])
            cand.update(int(p) for p in pos[ok])
    fdes = sorted({(f["start"], f["end"]) for f in fde_extents(data)[1]})
    starts = [f[0] for f in fdes]
    hit_fdes = set()
    for p in cand:
        i = bisect.bisect_right(starts, p) - 1
        if i >= 0 and p < fdes[i][1]:
            hit_fdes.add(fdes[i])
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    md.detail = True
    refs = collections.defaultdict(set)
    for s, e in sorted(hit_fdes):
        o = va_to_off(secs, s)
        for ins in md.disasm(data[o:o + e - s], s):
            for op in ins.operands:
                if op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP:
                    t = ins.address + ins.size + op.mem.disp
                    j = bisect.bisect_right(lo.tolist(), t) - 1
                    if j >= 0 and t < hi[j]:
                        refs[(s, e)].add(anchors[j][0])
    by_extent = collections.defaultdict(list)
    reg = registry()
    if "--write" in sys.argv:
        keep = set(refs)
        gate = json.loads((ROOT / "research/work-items/RE-015-node115-constants-gate-closure/records.json").read_text(encoding="utf-8"))
        keep |= {(int(f["start"], 16), int(f["end"], 16)) for f in gate["cgu_inventory"]} | {(0x1778c60, 0x1778cca)}
        sub = [{k: w.get(k) for k in ("id", "component", "start", "end", "source_kind")} for w in reg
               if (w["start"], w["end"]) in keep or w["component"] == "constants"
               or any(w["start"] < lo_ + sz and w["end"] > lo_ for _, lo_, sz in anchors)]
        SUBSET.write_text(json.dumps({"note": "node 115 windows used by census.py/scope.py, taken from the live registry at --write time",
                                      "windows": sorted(sub, key=lambda w: (w["start"], w["id"]))}, indent=0) + "\n", encoding="utf-8")
        reg = registry(False)
    for w in reg:
        by_extent[(w["start"], w["end"])].append(w)
    rows = []
    for (s, e), names in sorted(refs.items()):
        ws = by_extent.get((s, e), [])
        rows.append({"start": hex(s), "end": hex(e), "bytes": e - s, "anchors": sorted(names),
                     "registered": bool(ws), "components": sorted({w["component"] for w in ws}),
                     "window_ids": sorted(w["id"] for w in ws)})
    comp = collections.Counter(c for r in rows for c in (r["components"] or ["(unregistered)"]))
    out = {"target": {"path": TARGET, "sha256": SHA256},
           "anchors": [{"name": a[0], "va": hex(a[1]), "size": a[2]} for a in anchors],
           "prefilter_candidate_sites": len(cand), "prefilter_fdes": len(hit_fdes),
           "summary": {"referencing_fdes": len(rows), "bytes": sum(r["bytes"] for r in rows),
                       "registered_fdes": sum(r["registered"] for r in rows),
                       "registered_bytes": sum(r["bytes"] for r in rows if r["registered"]),
                       "by_registered_component": dict(sorted(comp.items()))},
           "rows": rows}
    blob = (json.dumps(out, indent=1) + "\n").encode()
    if "--write" in sys.argv:
        (HERE / "census.json").write_bytes(blob)
    elif (HERE / "census.json").read_bytes() != blob:
        sys.exit("census.json mismatch")
    print(json.dumps(out["summary"]), "anchors", len(anchors), "candidates", len(cand), "fdes", len(hit_fdes))


if __name__ == "__main__":
    main()
