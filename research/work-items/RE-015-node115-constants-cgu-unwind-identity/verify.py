"""RE-015 / #3909: unwind identity (.eh_frame CIE/FDE + .gcc_except_table LSDA) of the
node #115 global_constants CGU against the RE-015-node115-constants-cgu-data-identity build.

For every relocation-qualified window pair (40 CGU FDEs + 4 extra windows) compare:
  - the FDE pc_range, augmentation length and CFA program (trailing DW_CFA_nop bytes
    reported separately, never silently dropped);
  - the CIE (byte-equal except the personality pcrel field) and the personality routine
    it reaches through DW.ref.rust_eh_personality (relocation-qualified body);
  - the LSDA header, call-site table, action table and type table bytes (all position
    independent: offsets are relative to the function start or to the LSDA itself).
Static comparison only: the captured node binary is never executed.
"""
from __future__ import annotations

import argparse, hashlib, importlib.util, json, struct, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
DATA = ROOT / "research/work-items/RE-015-node115-constants-cgu-data-identity"
_spec = importlib.util.spec_from_file_location("re015_cgu_data", DATA / "verify.py")
D = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(D)
V = D.V
sys.path.insert(0, str(ROOT / "tools"))
import fde_extents as F  # noqa: E402

PERSONALITY_NODE = 0x5CAD7B0


def _strict_object_pairs_218_2334(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def record(img, va):
    return img.read(va, 4 + struct.unpack("<I", img.read(va, 4))[0])


def fde_split(img, va):
    r = record(img, va)
    al, p = F.uleb(r, 16, len(r))
    return r[12:16], al, r[p:p + al], r[p + al:]


def personality(img, cie_va):
    r = record(img, cie_va)
    i = r.index(b"\x9b", 9)
    slot = cie_va + i + 1 + struct.unpack("<i", r[i + 1:i + 5])[0]
    return i + 1, slot, img.relative().get(slot)


def lsda_bytes(img, va):
    d = img.read(va, 4096)
    assert d[0] == 0xFF, "LPStart encoding other than omit"
    tt, p, ttbase = d[1], 2, None
    if tt != 0xFF:
        off, p = F.uleb(d, p, len(d))
        ttbase = p + off
    cs = d[p]
    cl, p = F.uleb(d, p + 1, len(d))
    end_cs, maxa = p + cl, 0
    while p < end_cs:
        if cs == 0x01:
            for _ in range(3):
                _, p = F.uleb(d, p, len(d))
        else:
            assert cs == 0x03, cs
            p += 12
        a, p = F.uleb(d, p, len(d))
        maxa = max(maxa, a)
    end = p
    if maxa:
        q = p + maxa - 1
        while True:
            _, q2 = F.sleb(d, q, len(d))
            nx, q3 = F.sleb(d, q2, len(d))
            end = max(end, q3)
            if nx == 0:
                break
            q = q2 + nx
    if ttbase is not None:
        end = max(end, ttbase)
    return d[:end], tt


def analyse(app: Path):
    V.EXTRA = D.EXTRA
    rec, _ = V.analyse(app)
    node, ours = V.Img(D.NODE), V.Img(app)
    _, nf = F.eh_frame_records(node.data)
    _, of = F.eh_frame_records(ours.data)
    nf = dict((x["start"], x) for x in nf)
    of = dict((x["start"], x) for x in of)
    blob, rows, cies = bytearray(), [], dict()
    for r in rec["records"]:
        if r.get("status") != "relocation_qualified":
            continue
        n, o = int(r["node_va"], 16), int(r["our_va"], 16)
        a, b = nf[n], of[o]
        ra, aa, _, ca = fde_split(node, a["fde"])
        rb, ab, _, cb = fde_split(ours, b["fde"])
        row = dict(node_va=hex(n), our_va=hex(o), size=r["size"], node_fde=hex(a["fde"]), node_cie=hex(a["cie"]),
                   pc_range_equal=ra == rb, aug_len=[aa, ab],
                   cfa_equal=ca == cb, cfa_equal_mod_trailing_nops=ca.rstrip(b"\0") == cb.rstrip(b"\0"),
                   trailing_nop_bytes=[len(ca) - len(ca.rstrip(b"\0")), len(cb) - len(cb.rstrip(b"\0"))],
                   cfa_offset=len(blob), cfa_len=len(cb))
        blob += cb
        cies.setdefault(hex(a["cie"]), b["cie"])
        if (a["lsda"] is None) != (b["lsda"] is None):
            row["lsda"] = "presence_mismatch"
        elif a["lsda"] is not None:
            la, ta = lsda_bytes(node, a["lsda"])
            lb, tb = lsda_bytes(ours, b["lsda"])
            row["lsda"] = dict(node_va=hex(a["lsda"]), size=[len(la), len(lb)], ttype_enc=[ta, tb],
                               equal=la == lb, offset=len(blob), sha256=hashlib.sha256(la).hexdigest())
            blob += lb
        rows.append(row)
    cie_rows = []
    for ncie, ocie in sorted(cies.items()):
        na, oa = record(node, int(ncie, 16)), record(ours, ocie)
        row = dict(node_cie=ncie, size=[len(na), len(oa)], offset=len(blob))
        mask = set()
        if b"zPLR" in na:
            fo, slot, tgt = personality(node, int(ncie, 16))
            _, oslot, otgt = personality(ours, ocie)
            mask = set(range(fo, fo + 4))
            zn, zo = node.fdes[tgt] - tgt, ours.fdes[otgt] - otgt
            cmp = V.compare(node.read(tgt, zn), tgt, ours.read(otgt, zo), otgt) if zn == zo else None
            row.update(personality_slot=hex(slot), personality=hex(tgt), personality_size=zn,
                       personality_relocation_qualified=cmp is not None,
                       personality_raw_equal=cmp and cmp["raw_equal"])
        row["equal_outside_personality"] = len(na) == len(oa) and all(
            na[i] == oa[i] for i in range(len(na)) if i not in mask)
        blob += oa
        cie_rows.append(row)
    lsdas = [x["lsda"] for x in rows if isinstance(x.get("lsda"), dict)]
    summary = dict(
        fde_pairs=len(rows),
        cfa_equal=sum(x["cfa_equal"] for x in rows),
        cfa_equal_mod_trailing_nops=sum(x["cfa_equal_mod_trailing_nops"] for x in rows),
        trailing_nop_differences=[x["node_va"] for x in rows if not x["cfa_equal"]],
        pc_range_equal=sum(x["pc_range_equal"] for x in rows),
        lsdas=len(lsdas), lsda_equal=sum(x["equal"] for x in lsdas),
        lsda_bytes=sum(x["size"][0] for x in lsdas),
        lsda_presence_mismatch=sum(1 for x in rows if x.get("lsda") == "presence_mismatch"),
        cies=len(cie_rows), cies_equal_outside_personality=sum(x["equal_outside_personality"] for x in cie_rows),
    )
    return dict(schema_version=1, issue=3909, target_sha256=V.NODE_SHA, app_sha256=ours.sha,
                summary=summary, fdes=rows, cies=cie_rows), bytes(blob)


def check_committed(rec=None, blob=None) -> dict:
    """Offline: compare node #115 unwind bytes with the committed harness unwind bytes."""
    rec = rec or json.loads((HERE / "records.json").read_text(), object_pairs_hook=_strict_object_pairs_218_2334)
    blob = blob if blob is not None else (HERE / "ours-unwind.bin").read_bytes()
    node = V.Img(D.NODE)
    assert node.sha == V.NODE_SHA, "node #115 digest mismatch"
    _, nf = F.eh_frame_records(node.data)
    nf = dict((x["start"], x) for x in nf)
    seen = 0
    for r in rec["fdes"]:
        a = nf[int(r["node_va"], 16)]
        assert hex(a["fde"]) == r["node_fde"] and hex(a["cie"]) == r["node_cie"], r["node_va"]
        _, aa, _, ca = fde_split(node, a["fde"])
        cb = blob[r["cfa_offset"]: r["cfa_offset"] + r["cfa_len"]]
        assert (ca == cb) == r["cfa_equal"], r["node_va"]
        assert ca.rstrip(b"\0") == cb.rstrip(b"\0") and r["cfa_equal_mod_trailing_nops"], r["node_va"]
        assert r["pc_range_equal"] and aa == r["aug_len"][0] == r["aug_len"][1], r["node_va"]
        assert node.fdes[int(r["node_va"], 16)] - int(r["node_va"], 16) == r["size"], r["node_va"]
        if isinstance(r.get("lsda"), dict):
            L = r["lsda"]
            assert a["lsda"] == int(L["node_va"], 16), r["node_va"]
            la, _ = lsda_bytes(node, a["lsda"])
            lb = blob[L["offset"]: L["offset"] + L["size"][1]]
            assert L["equal"] and la == lb and hashlib.sha256(la).hexdigest() == L["sha256"], r["node_va"]
        else:
            assert r.get("lsda") is None and a["lsda"] is None, r["node_va"]
        seen += 1
    for c in rec["cies"]:
        na = record(node, int(c["node_cie"], 16))
        oa = blob[c["offset"]: c["offset"] + c["size"][1]]
        mask = set()
        if "personality" in c:
            fo, slot, tgt = personality(node, int(c["node_cie"], 16))
            assert hex(slot) == c["personality_slot"] and tgt == PERSONALITY_NODE == int(c["personality"], 16)
            assert c["personality_relocation_qualified"]
            mask = set(range(fo, fo + 4))
        assert len(na) == len(oa) and all(na[i] == oa[i] for i in range(len(na)) if i not in mask), c["node_cie"]
    res = dict(fdes_rechecked=seen, cies_rechecked=len(rec["cies"]))
    res.update(rec["summary"])
    return res


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--rebuild", action="store_true", help="rebuild the data-identity harness and re-derive records")
    ap.add_argument("--app", type=Path, help="analyse an already built harness binary")
    ap.add_argument("--write", action="store_true")
    a = ap.parse_args()
    if a.rebuild or a.app:
        app = a.app or D.build(DATA / "harness", ROOT / "work/re015-cgu-unwind-identity")
        rec, blob = analyse(app)
        js = json.dumps(rec, indent=1) + "\n"
        if a.write:
            (HERE / "records.json").write_text(js)
            (HERE / "ours-unwind.bin").write_bytes(blob)
        else:
            assert (HERE / "records.json").read_text() == js, "records.json differs from rebuild"
            assert (HERE / "ours-unwind.bin").read_bytes() == blob, "ours-unwind.bin differs from rebuild"
        print(json.dumps(rec["summary"], indent=1))
        return
    print(json.dumps(check_committed(), indent=1))


if __name__ == "__main__":
    main()
