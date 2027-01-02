#!/usr/bin/env python3
"""RE-015 (issue 3909): unwind identity of out-of-CGU constants windows found in one harness build.

Pairs every registered constants window outside the CGU 0x1772f80..0x1778ad7 with harness FDEs of the same size whose
body is relocation-qualified (comparator of RE-015-node115-constants-cgu-unwind-identity), then compares FDE pc_range,
augmentation length, CFA program and LSDA. Harness: RE-015-node115-constants-table-data-identity/harness.
Static only; the node is never executed. Usage:
  python3 unwind.py            needs the harness build; prints the comparison
  python3 unwind.py --build    builds the harnesses first (target dirs under build/, git-ignored)
  python3 unwind.py --write    also writes records.json and ours-cfa.bin (concatenated harness CFA programs)
"""
import glob
import hashlib
import importlib.util
import json
import sys
from pathlib import Path

def _strict_object_pairs_267_0104(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate JSON key: %r" % (key,))
        obj[key] = value
    return obj



HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
_spec = importlib.util.spec_from_file_location("re015_cgu_unwind", ROOT / "research/work-items/RE-015-node115-constants-cgu-unwind-identity/verify.py")
U = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(U)
V, F = U.V, U.F
WI = ROOT / "research/work-items"
EMIT_RELOCS = "-C link-arg=-Wl,--emit-relocs"
BUILDS = [
    ("table-data-identity", WI / "RE-015-node115-constants-table-data-identity/harness", WI / "RE-015-node115-constants-table-data-identity/harness/target", ["app"], None),
    ("cross-cgu-codec-placements", WI / "RE-015-i3909-cross-cgu-codec-placements/harness", HERE / "build/codec/target", ["constants_cross_cgu_codecs", "chain_ser"], EMIT_RELOCS),
    ("aws-name-visit-enum", WI / "RE-015-node115-aws-name-visit-enum/harness", HERE / "build/visit/target", ["constants_cross_cgu_codecs", "chain_ser"], EMIT_RELOCS),
    ("scratch-name-pair", HERE / "harness", HERE / "harness/target", ["app"], None),
    ("chainname-debug-forwarders", ROOT / "research/work-items/RE-008-node115-chainname-debug-forwarders/harness", HERE / "build/re008/target", ["one", "two"], None),
    ("replica-bucket-lookup", WI / "RE-015-node115-replica-bucket-lookup/harness", HERE / "build/replica/target", ["app"], EMIT_RELOCS),
]
APP = BUILDS[0][2] / "release" / "app"


def build():
    import os
    import subprocess
    for label, harness, target, _, flags in BUILDS:
        env = dict(os.environ, CARGO_TARGET_DIR=str(target))
        if flags:
            env["RUSTFLAGS"] = flags
        subprocess.run(["cargo", "+1.95.0", "build", "--release", "--offline", "--locked", "-q"], cwd=harness, env=env, check=True)


def apps():
    for label, _, target, bins, _ in BUILDS:
        for b in bins:
            yield label + ":" + b, target / "release" / b


CGU = (0x1772000, 0x1779000)
# Windows this packet compared while they were registered as constants; RE-001-node115-constants-window-owners moved
# them to risk and foundation. They stay here so that their unwind evidence is kept.
MOVED = {0x22E20D0, 0x3D47CB0, 0x535BEE0, 0x15474D0, 0x154AA00, 0x1568D80}


def h(x):
    return int(x, 16) if isinstance(x, str) else x


def windows():
    ws = []
    for f in sorted(glob.glob(str(ROOT / "research/byte-windows/*.json"))) + [str(ROOT / "research/byte-windows.json")]:
        d = json.load(open(f), object_pairs_hook=_strict_object_pairs_267_0104)
        for w in (d if isinstance(d, list) else d.get("windows", [])):
            if isinstance(w, dict) and w.get("target") == "node115" and (
                    w.get("component") == "constants" and not CGU[0] <= h(w["start"]) < CGU[1] or h(w["start"]) in MOVED):
                ws.append((h(w["start"]), h(w["end"]), w["id"]))
    return sorted(ws)


def node_cfa(node, nf, va):
    return U.fde_split(node, nf[va]["fde"])


def analyse():
    node = V.Img(U.D.NODE)
    _, nf = F.eh_frame_records(node.data)
    nf = dict((x["start"], x) for x in nf)
    imgs = []
    for label, path in apps():
        ours = V.Img(path)
        _, of = F.eh_frame_records(ours.data)
        bysize = dict()
        for x in of:
            bysize.setdefault(x["end"] - x["start"], []).append(x)
        imgs.append((label, path, ours, bysize))
    rows, blob, ws = [], bytearray(), windows()
    for s, e, wid in ws:
        n = e - s
        for label, _, ours, bysize in imgs:
            for b in bysize.get(n, []):
                o = b["start"]
                c = V.compare(node.read(s, n), s, ours.read(o, n), o)
                if c is None:
                    continue
                a = nf[s]
                ra, aa, _, ca = U.fde_split(node, a["fde"])
                rb, ab, _, cb = U.fde_split(ours, b["fde"])
                lsda, lb = None, b""
                if (a["lsda"] is None) != (b["lsda"] is None):
                    lsda = "presence_mismatch"
                elif a["lsda"] is not None:
                    la, _ = U.lsda_bytes(node, a["lsda"])
                    lb, _ = U.lsda_bytes(ours, b["lsda"])
                    lsda = dict(size=[len(la), len(lb)], equal=la == lb, offset=len(blob) + len(cb))
                rows.append(dict(window=wid, build=label, node_va=hex(s), our_va=hex(o), size=n, body_raw_equal=c["raw_equal"],
                                 node_fde=hex(a["fde"]), node_cie=hex(a["cie"]), pc_range_equal=ra == rb, aug_len=[aa, ab],
                                 cfa_equal=ca == cb, cfa_equal_mod_trailing_nops=ca.rstrip(bytes(1)) == cb.rstrip(bytes(1)),
                                 trailing_nop_bytes=[len(ca) - len(ca.rstrip(bytes(1))), len(cb) - len(cb.rstrip(bytes(1)))], cfa_len=len(cb), cfa_offset=len(blob), lsda=lsda))
                blob += cb + lb
    paired = set(r["window"] for r in rows)
    lsd = [r["lsda"] for r in rows if isinstance(r["lsda"], dict)]
    summary = dict(out_of_cgu_constants_windows=len(ws), windows_paired=len(paired), pairs=len(rows),
                   pc_range_equal=sum(r["pc_range_equal"] for r in rows), cfa_equal=sum(r["cfa_equal"] for r in rows),
                   cfa_equal_mod_trailing_nops=sum(r["cfa_equal_mod_trailing_nops"] for r in rows),
                   trailing_nop_differences=sorted(set(r["node_va"] for r in rows if not r["cfa_equal"])),
                   windows_all_pairs_cfa_equal=sum(all(r["cfa_equal"] for r in rows if r["window"] == w) for w in paired),
                   lsdas=len(lsd), lsda_equal=sum(x["equal"] for x in lsd), lsda_bytes=sum(x["size"][0] for x in lsd),
                   lsda_presence_mismatch=sum(r["lsda"] == "presence_mismatch" for r in rows),
                   cies=sorted(set(r["node_cie"] for r in rows)), unpaired=[w for _, _, w in ws if w not in paired])
    shas = dict((label, hashlib.sha256(path.read_bytes()).hexdigest()) for label, path, _, _ in imgs)
    return dict(issue=3909, app_sha256=shas, summary=summary, pairs=rows), bytes(blob)


def check_committed():
    rec = json.loads((HERE / "records.json").read_text(), object_pairs_hook=_strict_object_pairs_267_0104)
    blob = (HERE / "ours-cfa.bin").read_bytes()
    node = V.Img(U.D.NODE)
    _, nf = F.eh_frame_records(node.data)
    nf = dict((x["start"], x) for x in nf)
    eq, eq_nops, lsda_eq = 0, 0, 0
    for r in rec["pairs"]:
        _, _, _, ca = U.fde_split(node, nf[int(r["node_va"], 16)]["fde"])
        cb = blob[r["cfa_offset"]:r["cfa_offset"] + r["cfa_len"]]
        eq += ca == cb
        eq_nops += ca.rstrip(bytes(1)) == cb.rstrip(bytes(1))
        if isinstance(r["lsda"], dict):
            la, _ = U.lsda_bytes(node, nf[int(r["node_va"], 16)]["lsda"])
            o = r["lsda"]["offset"]
            lsda_eq += la == blob[o:o + r["lsda"]["size"][1]]
    return rec, eq, eq_nops, lsda_eq


def overlap_with_codec_unwind(rec=None):
    """Windows of this packet whose unwind RE-015-node115-constants-codec-unwind already compared (linked-unwind.json)."""
    rec = rec or json.loads((HERE / "records.json").read_text(), object_pairs_hook=_strict_object_pairs_267_0104)
    prior = json.loads((ROOT / "research/work-items/RE-015-node115-constants-codec-unwind/linked-unwind.json").read_text(), object_pairs_hook=_strict_object_pairs_267_0104)
    prev = set(x["start"] for x in prior["records"])
    mine = sorted(set(int(p["node_va"], 16) for p in rec["pairs"]))
    return [hex(m) for m in mine if m in prev], [hex(m) for m in mine if m not in prev]


def main():
    if "--build" in sys.argv:
        build()
    rec, blob = analyse()
    for r in rec["pairs"]:
        print(r["node_va"], r["our_va"], r["size"], "body raw-equal", r["body_raw_equal"], "pc_range", r["pc_range_equal"],
              "aug", r["aug_len"], "cfa_equal", r["cfa_equal"], "cie", r["node_cie"], "lsda", r["lsda"], r["window"])
    print(json.dumps(rec["summary"], sort_keys=True))
    old, new = overlap_with_codec_unwind(rec)
    print("already compared by RE-015-node115-constants-codec-unwind:", len(old), "new here:", len(new), new)
    if "--write" in sys.argv:
        (HERE / "records.json").write_text(json.dumps(rec, indent=1, sort_keys=True) + "\n")
        (HERE / "ours-cfa.bin").write_bytes(blob)


if __name__ == "__main__":
    main()
