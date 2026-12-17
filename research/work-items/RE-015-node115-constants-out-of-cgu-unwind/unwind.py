#!/usr/bin/env python3
"""RE-015 (issue 3909): unwind identity of out-of-CGU constants windows found in one harness build.

Pairs every registered constants window outside the CGU 0x1772f80..0x1778ad7 with harness FDEs of the same size whose
body is relocation-qualified (comparator of RE-015-node115-constants-cgu-unwind-identity), then compares FDE pc_range,
augmentation length, CFA program and LSDA. Harness: RE-015-node115-constants-table-data-identity/harness.
Static only; the node is never executed. Usage:
  python3 unwind.py            needs the harness build; prints the comparison
  python3 unwind.py --write    also writes records.json and ours-cfa.bin (concatenated harness CFA programs)
"""
import glob
import hashlib
import importlib.util
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
_spec = importlib.util.spec_from_file_location("re015_cgu_unwind", ROOT / "research/work-items/RE-015-node115-constants-cgu-unwind-identity/verify.py")
U = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(U)
V, F = U.V, U.F
APP = ROOT / "research/work-items/RE-015-node115-constants-table-data-identity/harness/target/release/app"
CGU = (0x1772000, 0x1779000)


def h(x):
    return int(x, 16) if isinstance(x, str) else x


def windows():
    ws = []
    for f in sorted(glob.glob(str(ROOT / "research/byte-windows/*.json"))) + [str(ROOT / "research/byte-windows.json")]:
        d = json.load(open(f))
        for w in (d if isinstance(d, list) else d.get("windows", [])):
            if isinstance(w, dict) and w.get("component") == "constants" and not CGU[0] <= h(w["start"]) < CGU[1]:
                ws.append((h(w["start"]), h(w["end"]), w["id"]))
    return sorted(ws)


def node_cfa(node, nf, va):
    return U.fde_split(node, nf[va]["fde"])


def analyse():
    node, ours = V.Img(U.D.NODE), V.Img(APP)
    _, nf = F.eh_frame_records(node.data)
    _, of = F.eh_frame_records(ours.data)
    nf = dict((x["start"], x) for x in nf)
    bysize = dict()
    for x in of:
        bysize.setdefault(x["end"] - x["start"], []).append(x)
    rows, blob, ws = [], bytearray(), windows()
    for s, e, wid in ws:
        n = e - s
        for b in bysize.get(n, []):
            o = b["start"]
            c = V.compare(node.read(s, n), s, ours.read(o, n), o)
            if c is None:
                continue
            a = nf[s]
            ra, aa, _, ca = U.fde_split(node, a["fde"])
            rb, ab, _, cb = U.fde_split(ours, b["fde"])
            lsda = None
            if (a["lsda"] is None) != (b["lsda"] is None):
                lsda = "presence_mismatch"
            elif a["lsda"] is not None:
                la, _ = U.lsda_bytes(node, a["lsda"])
                lb, _ = U.lsda_bytes(ours, b["lsda"])
                lsda = dict(size=[len(la), len(lb)], equal=la == lb)
            rows.append(dict(window=wid, node_va=hex(s), our_va=hex(o), size=n, body_raw_equal=c["raw_equal"],
                             node_fde=hex(a["fde"]), node_cie=hex(a["cie"]), pc_range_equal=ra == rb, aug_len=[aa, ab],
                             cfa_equal=ca == cb, cfa_len=len(cb), cfa_offset=len(blob), lsda=lsda))
            blob += cb
    summary = dict(out_of_cgu_constants_windows=len(ws), windows_paired=len(set(r["window"] for r in rows)), pairs=len(rows),
                   pc_range_equal=sum(r["pc_range_equal"] for r in rows), cfa_equal=sum(r["cfa_equal"] for r in rows),
                   lsdas=sum(isinstance(r["lsda"], dict) for r in rows), lsda_presence_mismatch=sum(r["lsda"] == "presence_mismatch" for r in rows),
                   cies=sorted(set(r["node_cie"] for r in rows)), unpaired=[w for _, _, w in ws if w not in set(r["window"] for r in rows)])
    return dict(issue=3909, app_sha256=hashlib.sha256(APP.read_bytes()).hexdigest(), summary=summary, pairs=rows), bytes(blob)


def check_committed():
    rec = json.loads((HERE / "records.json").read_text())
    blob = (HERE / "ours-cfa.bin").read_bytes()
    node = V.Img(U.D.NODE)
    _, nf = F.eh_frame_records(node.data)
    nf = dict((x["start"], x) for x in nf)
    eq = 0
    for r in rec["pairs"]:
        _, _, _, ca = U.fde_split(node, nf[int(r["node_va"], 16)]["fde"])
        eq += ca == blob[r["cfa_offset"]:r["cfa_offset"] + r["cfa_len"]]
    return rec, eq


def main():
    rec, blob = analyse()
    for r in rec["pairs"]:
        print(r["node_va"], r["our_va"], r["size"], "body raw-equal", r["body_raw_equal"], "pc_range", r["pc_range_equal"],
              "aug", r["aug_len"], "cfa_equal", r["cfa_equal"], "cie", r["node_cie"], "lsda", r["lsda"], r["window"])
    print(json.dumps(rec["summary"], sort_keys=True))
    if "--write" in sys.argv:
        (HERE / "records.json").write_text(json.dumps(rec, indent=1, sort_keys=True) + "\n")
        (HERE / "ours-cfa.bin").write_bytes(blob)


if __name__ == "__main__":
    main()
