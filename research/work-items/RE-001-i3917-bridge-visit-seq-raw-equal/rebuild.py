"""Independently place the 9 relocation fields of the six node 115 bridge
UserAndUsd / DestinationAndUsd serde visit_seq windows (3 ThinLTO CGU copies each).

Every destination is derived without reading the bridge window own native
displacement: unique .rodata strings, .rela.dyn R_X86_64_RELATIVE slots,
registry windows proven by other packets, and serde_core 1.0.229 source
(src/de/value.rs:1096:17). Modes: default (write packet), --check, --apply.
"""
import argparse
import hashlib
import json
import struct
import sys
from pathlib import Path

PACKET_DIR = Path(__file__).resolve().parent
PACKET_REL = "research/work-items/RE-001-i3917-bridge-visit-seq-raw-equal"
ROOT = PACKET_DIR.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare, load_registry
from byte_windows_io import replace_windows
from elf_index import sections

TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
CENSUS = "research/work-items/RE-001-node115-first-party-ws-thinlto-wave1-census"
WINDOW_IDS = [
    "node115-fp-wst-w1-bridge-1802cc0", "node115-fp-wst-w1-bridge-18099e0",
    "node115-fp-wst-w1-bridge-2f87190", "node115-fp-wst-w1-bridge-2f8e3b0",
    "node115-fp-wst-w1-bridge-47d9fd0", "node115-fp-wst-w1-bridge-47e10f0",
]
LIN_LENGTH = "invalid_length17ha8567e1385db0611E"
VISIT_U8 = "visit_u817h00422af3a973b3e3E"
OVERFLOW_ADD = "rustc 1.95.0 _RNvNtNtCsgEmfK2I1SDS_4core3num14overflow_panic3add"
STR_EXPECTED_FMT = "serde_core 1.0.229 _ZN52_$LT$$RF$str$u20$as$u20$serde_core..de..Expected$GT$3fmt17hd4035b1b3594e2a2E"
VALUE_RS = b"/home/ubuntu/hl/code_Mainnet/z_vendor/serde_core/src/de/value.rs"
VALUE_RS_LINE_COL = (1096, 17)
ROLES = {40: "expected_str_slot", 47: "str_expected_vtable", 54: "invalid_length",
         106: "user_visit_u8", 314: "expected_str_slot", 321: "str_expected_vtable",
         337: "invalid_length", 349: "value_rs_location", 355: "got_overflow_add"}


def sha(b):
    return hashlib.sha256(b).hexdigest()


def derive_anchors():
    tb = (ROOT / TARGET_REL).read_bytes()
    if not (sha(tb) == TARGET_SHA):
        raise AssertionError("target digest mismatch")
    secs = {s["name"]: s for s in sections(tb)}
    text, ro, drr, got = secs[".text"], secs[".rodata"], secs[".data.rel.ro"], secs[".got"]

    def tread(va, n):
        o = text["offset"] + va - text["address"]
        return tb[o:o + n]

    def dq(va, fmt):
        return struct.unpack_from(fmt, tb, drr["offset"] + va - drr["address"])

    rd = secs[".rela.dyn"]
    rel, by_addend = {}, {}
    for o in range(rd["offset"], rd["offset"] + rd["size"], 24):
        r_off, info, addend = struct.unpack_from("<QQq", tb, o)
        if info & 0xffffffff == 8:
            rel[r_off] = addend
            by_addend.setdefault(addend, []).append(r_off)
    rob = tb[ro["offset"]:ro["offset"] + ro["size"]]

    def rodata_hits(needle):
        out, i = [], rob.find(needle)
        while i >= 0:
            out.append(ro["address"] + i)
            i = rob.find(needle, i + 1)
        return out

    reg = load_registry(ROOT)
    regw = reg["windows"]
    by_start = {w["start"]: w for w in regw}
    A = {}
    A["invalid_length"] = sorted(w["start"] for w in regw if LIN_LENGTH in w["label"])
    fmt = [w["start"] for w in regw if w["label"].startswith(STR_EXPECTED_FMT)]
    if not (len(fmt) == 1):
        raise AssertionError(fmt)
    A["str_expected_fmt"] = fmt[0]
    A["str_expected_vtable"] = sorted(s - 24 for s in by_addend.get(fmt[0], []) if dq(s - 16, "<QQ") == (16, 8))
    ovf = [w["start"] for w in regw if w["label"].startswith(OVERFLOW_ADD)]
    if not (len(ovf) == 1):
        raise AssertionError(ovf)
    A["overflow_add"] = ovf[0]
    A["got_overflow_add"] = [s for s in by_addend.get(ovf[0], []) if got["address"] <= s < got["address"] + got["size"]]
    if not (len(A["got_overflow_add"]) == 1):
        raise AssertionError()
    vrs = rodata_hits(VALUE_RS)
    if not (len(vrs) == 1):
        raise AssertionError(vrs)
    A["value_rs"] = vrs[0]
    A["value_rs_location"] = sorted(s for s in by_addend.get(vrs[0], []) if dq(s + 8, "<QII") == (len(VALUE_RS),) + VALUE_RS_LINE_COL)
    u8 = []
    for w in regw:
        if VISIT_U8 in w["label"] and w.get("relocations") is None and w["end"] - w["start"] == 114:
            f = w["start"]
            vt = f + 0x27 + struct.unpack_from("<i", tread(f + 0x23, 4))[0]
            e = by_start.get(rel.get(vt + 24))
            if e and e.get("relocations") is None and "Visitor::expecting(tuple struct User)" in e["label"]:
                u8.append(f)
    A["user_visit_u8"] = sorted(u8)
    if not (len(u8) == 3):
        raise AssertionError(u8)

    def str_slots(anchor):
        a = anchor.encode()
        return sorted(s for h in rodata_hits(a) for s in by_addend.get(h, []) if dq(s + 8, "<Q")[0] == len(a))
    return tb, tread, reg, A, str_slots


def build(mode):
    tb, tread, reg, A, str_slots = derive_anchors()
    regw = reg["windows"]
    census = {w["id"]: w for w in json.loads((ROOT / CENSUS / "windows.json").read_text())["windows"]}
    for w in census.values():
        w["start"], w["end"] = (int(w[k], 0) if isinstance(w[k], str) else w[k] for k in ("start", "end"))
    bodies = (ROOT / CENSUS / "bodies.bin").read_bytes()
    records, placed, previous, delta, alt_fail = [], bytearray(), [], [], 0
    for wid in WINDOW_IDS:
        cw = census[wid]
        s, e = cw["start"], cw["end"]
        size = e - s
        peers = sorted(census[o]["start"] for o in WINDOW_IDS if census[o]["anchor"] == cw["anchor"])
        ordinal = peers.index(s)
        slots = str_slots(cw["anchor"])
        tbody = tread(s, size)

        def constrained(cands, off):
            hits = [c for c in cands if struct.pack("<i", c - 4 - (s + off)) == tbody[off:off + 4]]
            if not (len(hits) == 1):
                raise AssertionError((wid, off, hits))
            return hits[0]
        slot = constrained(slots, 40)
        cand = {"expected_str_slot": slots, "str_expected_vtable": A["str_expected_vtable"],
                "invalid_length": A["invalid_length"], "user_visit_u8": A["user_visit_u8"],
                "value_rs_location": A["value_rs_location"], "got_overflow_add": A["got_overflow_add"]}
        dest = {"expected_str_slot": slot,
                "str_expected_vtable": max(v for v in cand["str_expected_vtable"] if v < slot),
                "invalid_length": max(x for x in cand["invalid_length"] if x < s),
                "user_visit_u8": A["user_visit_u8"][ordinal],
                "value_rs_location": constrained(A["value_rs_location"], 349),
                "got_overflow_add": A["got_overflow_add"][0]}
        rule = {"expected_str_slot": "candidate-constrained: unique member of the RELATIVE &str slots of the anchor string reproducing the field",
                "str_expected_vtable": "nearest <&str as Expected> vtable below the &str slot",
                "invalid_length": "nearest registry invalid_length window below the caller",
                "user_visit_u8": "CGU ordinal among 3 visit_u8 copies whose Expected vtable names User expecting",
                "value_rs_location": "candidate-constrained: unique member of the value.rs:1096:17 Location set reproducing the field",
                "got_overflow_add": "unique .got RELATIVE slot naming overflow_panic::add"}
        unl = bodies[cw["body_offset"]:cw["body_offset"] + size]
        if not (sha(unl) == cw["body_sha256"]):
            raise AssertionError()
        relocs = {r["offset"]: r for r in cw["relocations"]}
        if not (set(relocs) == set(ROLES)):
            raise AssertionError()
        body = bytearray(unl)
        fields = []
        for off, role in sorted(ROLES.items()):
            r = relocs[off]
            if not (r["addend"] == -4 and unl[off:off + 4] == bytes(4)):
                raise AssertionError()
            struct.pack_into("<i", body, off, dest[role] + r["addend"] - (s + off))
            fields.append({"offset": off, "kind": r["kind"], "role": role, "rule": rule[role],
                           "destination": dest[role], "destination_va": hex(dest[role]),
                           "addend": r["addend"], "candidates": len(cand[role])})
        if not (sha(tbody) == cw["target_body_sha256"]):
            raise AssertionError()
        before = compare(unl, tbody, [])["raw_equal_bytes"]
        if not (bytes(body) == tbody and compare(bytes(body), tbody, [])["raw_equal"]):
            raise AssertionError(wid)
        for f in fields:
            for c in [f["destination"] + 8] + [c for c in cand[f["role"]] if c != f["destination"]]:
                t = bytearray(body)
                struct.pack_into("<i", t, f["offset"], c + f["addend"] - (s + f["offset"]))
                if not (bytes(t) != tbody):
                    raise AssertionError()
                alt_fail += c != f["destination"] + 8
        flip = bytearray(body)
        flip[0] ^= 1
        if not (bytes(flip) != tbody):
            raise AssertionError()
        rev = bytearray(body)
        for f in fields:
            rev[f["offset"]:f["offset"] + 4] = bytes(4)
        if not (bytes(rev) == unl):
            raise AssertionError()
        base = next(w for w in regw if w["id"] == wid)
        if mode != "check":
            if not (base["relocations"] is not None):
                raise AssertionError(wid + " already raw-equal")
        else:
            base = base.get("prior_candidate", base)
        poff = len(placed)
        placed += body
        records.append({"id": wid, "start": s, "end": e, "start_va": hex(s), "size": size,
                        "anchor": cw["anchor"], "cgu_ordinal": ordinal, "placed_offset": poff,
                        "target_body_sha256": cw["target_body_sha256"],
                        "unlinked_body_sha256": cw["body_sha256"], "placed_body_sha256": sha(bytes(body)),
                        "raw_equal_before": before, "raw_equal_after": size, "fields": fields})
        previous.append(base)
        delta.append({"id": wid, "label": base["label"], "component": "bridge", "target": "node115",
                      "start": s, "end": e, "target_body_sha256": base["target_body_sha256"],
                      "source": {"path": PACKET_REL + "/placed.bin", "encoding": "binary",
                                 "offset": poff, "body_sha256": sha(bytes(body))},
                      "source_kind": base["source_kind"],
                      "boundary_basis": base["boundary_basis"] + " (independently linked to 100% raw-equal)",
                      "evidence": PACKET_REL + "/comparison.json", "relocations": None,
                      "prior_candidate": base})
    return tb, reg, A, records, placed, previous, delta, alt_fail


def main(mode):
    tb, reg, A, records, placed, previous, delta, alt_fail = build(mode)
    nf = sum(len(r["fields"]) for r in records)
    summary = {
        "windows": len(records), "total_bytes": sum(r["size"] for r in records),
        "raw_equal_windows_after": len(records),
        "raw_equal_bytes_before": sum(r["raw_equal_before"] for r in records),
        "raw_equal_bytes_after": sum(r["raw_equal_after"] for r in records),
        "relocations_placed": nf, "relocations_remaining": 0,
        "shift8_controls_failed": nf, "alternative_candidate_controls_failed": alt_fail,
        "bitflip_controls_failed": len(records), "reversibility_verified": len(records),
        "placed_bin_sha256": sha(bytes(placed)),
    }
    anchors = {k: (hex(v) if isinstance(v, int) else [hex(x) for x in v]) for k, v in A.items()}
    anchors["value_rs_line_col"] = list(VALUE_RS_LINE_COL)
    doc = {"schema_version": 1, "packet": PACKET_DIR.name, "issue": 3917, "component": "bridge",
           "target": {"path": TARGET_REL, "sha256": TARGET_SHA}, "anchors": anchors,
           "summary": summary, "records": records}
    if mode == "check":
        if not ((PACKET_DIR / "placed.bin").read_bytes() == bytes(placed)):
            raise AssertionError("placed.bin drift")
        if not (json.loads((PACKET_DIR / "comparison.json").read_text()) == json.loads(json.dumps(doc))):
            raise AssertionError("comparison drift")
        if not (json.loads((PACKET_DIR / "previous.json").read_text()) == previous):
            raise AssertionError("previous drift")
        print(json.dumps({"status": "CHECK_PASS", "summary": summary}, indent=2))
        return
    (PACKET_DIR / "placed.bin").write_bytes(bytes(placed))
    (PACKET_DIR / "comparison.json").write_text(json.dumps(doc, indent=2) + "\n")
    (PACKET_DIR / "previous.json").write_text(json.dumps(previous, indent=2) + "\n")
    if mode == "apply":
        reg["evidence_sha256"][PACKET_REL + "/placed.bin"] = sha(bytes(placed))
        reg["evidence_sha256"][PACKET_REL + "/comparison.json"] = sha((PACKET_DIR / "comparison.json").read_bytes())
        by_id = {d["id"]: d for d in delta}
        replace_windows(ROOT, by_id, reg["evidence_sha256"])
    print(json.dumps({"status": "WRITTEN", "summary": summary}, indent=2))


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--apply", action="store_true", help="also rewrite research/byte-windows.json")
    a = ap.parse_args()
    main("check" if a.check else "apply" if a.apply else "write")
