"""Place the relocation fields of the three node 115 bridge BridgeEthIdA JSON
struct serializers (serialize wave3 census records 37, 38 and 109).

Records 37 and 109 share one unlinked body (harness h73e77ec897dec133, 20 fields);
record 38 is h46ea81f9c34f419e (14 fields). Roles come from the rebuilt wave3
harness object (rustc 1.95.0, serde_json 1.0.140 in the harness).
Derived fields: three .got slots (unique RELATIVE slot naming the registry
serde_json Error::syntax, core::panicking::panic and overflow_panic::add windows).
Candidate-constrained fields: one-byte keys (all .rodata hits of the key byte),
direct callees (all .eh_frame_hdr FDE starts), reserve callees (registry
do_reserve_and_handle copies), the unreachable!() message (all .rodata hits) and
two panic Locations (all .data.rel.ro Locations whose file is serde_json/src/ser.rs).
Modes: default (write packet), --check, --apply.
"""
import argparse
import hashlib
import json
import struct
import sys
from pathlib import Path

PACKET_DIR = Path(__file__).resolve().parent
PACKET_REL = "research/work-items/RE-001-i3917-bridge-ethida-serialize-raw-equal"
ROOT = PACKET_DIR.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare, load_registry
from byte_windows_io import replace_windows
from elf_index import sections

TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
CENSUS = "research/work-items/RE-001-node115-first-party-serialize-wave3-census"
RECORDS = [37, 38, 109]
SYNTAX = "serde_json (1.0.120,1.0.140) _ZN10serde_json5error5Error6syntax17h"
PANIC = "rustc 1.95.0 _RNvNtCsgEmfK2I1SDS_4core9panicking5panic"
ADD = "rustc 1.95.0 _RNvNtNtCsgEmfK2I1SDS_4core3num14overflow_panic3add"
RESERVE = "do_reserve_and_handle"
UNREACHABLE = b"internal error: entered unreachable code"
SER_RS = b"serde_json/src/ser.rs"
ROLES_A = {84: ("key", b"b"), 100: ("fde", "serialize_entry"), 130: ("key", b"t"), 143: ("fde", "serialize_entry"),
           169: ("key", b"e"), 182: ("fde", "Compound::serialize_key"), 250: ("fde", "K2::serialize"),
           271: ("key", b"i"), 284: ("fde", "serialize_entry"), 306: ("key", b"h"), 322: ("fde", "serialize_entry"),
           335: ("fde", "Compound::SerializeStruct::end"), 363: ("got_syntax", None), 405: ("reserve", None),
           424: ("unreachable", None), 431: ("location", None), 442: ("got_panic", None), 469: ("reserve", None),
           488: ("location", None), 494: ("got_add", None)}
ROLES_B = {58: ("key", b"b"), 76: ("fde", "serialize_entry"), 107: ("key", b"t"), 122: ("fde", "serialize_entry"),
           153: ("key", b"e"), 168: ("fde", "serialize_entry"), 195: ("key", b"i"), 210: ("fde", "serialize_entry"),
           233: ("key", b"h"), 251: ("fde", "serialize_entry"), 287: ("key", b"}"), 297: ("fde", "Vec::extend_from_slice"),
           325: ("got_syntax", None), 365: ("reserve", None)}
ROLES = {37: ROLES_A, 38: ROLES_B, 109: ROLES_A}
RULES = {"key": "candidate-constrained: all .rodata hits of the one-byte key",
         "fde": "candidate-constrained: all .eh_frame_hdr FDE starts",
         "reserve": "candidate-constrained: registry RawVecInner do_reserve_and_handle copies",
         "unreachable": "candidate-constrained: all .rodata hits of the unreachable!() message",
         "location": "candidate-constrained: all .data.rel.ro Locations whose file string ends in serde_json/src/ser.rs",
         "got_syntax": "unique .got RELATIVE slot naming the registry serde_json Error::syntax window",
         "got_panic": "unique .got RELATIVE slot naming the registry core::panicking::panic window",
         "got_add": "unique .got RELATIVE slot naming the registry overflow_panic::add window"}


def sha(b):
    return hashlib.sha256(b).hexdigest()


def hits(buf, base, needle):
    out, i = [], buf.find(needle)
    while i >= 0:
        out.append(base + i)
        i = buf.find(needle, i + 1)
    return out


def build(mode):
    tb = (ROOT / TARGET_REL).read_bytes()
    if not (sha(tb) == TARGET_SHA):
        raise AssertionError("target digest mismatch")
    secs = dict((s["name"], s) for s in sections(tb))
    text, ro, got, rd, drr = secs[".text"], secs[".rodata"], secs[".got"], secs[".rela.dyn"], secs[".data.rel.ro"]
    rob = tb[ro["offset"]:ro["offset"] + ro["size"]]

    def tread(va, n):
        o = text["offset"] + va - text["address"]
        return tb[o:o + n]

    rel = dict()
    for o in range(rd["offset"], rd["offset"] + rd["size"], 24):
        r_off, info, addend = struct.unpack_from("<QQq", tb, o)
        if info & 0xffffffff == 8:
            rel[r_off] = addend
    reg = load_registry(ROOT)
    regw = reg["windows"]

    def got_slot(pred):
        f = sorted(set(w["start"] for w in regw if pred(w["label"])))
        if not (len(f) == 1):
            raise AssertionError(f)
        g = sorted(s for s, a in rel.items() if a == f[0] and got["address"] <= s < got["address"] + got["size"])
        if not (len(g) == 1):
            raise AssertionError(g)
        return f[0], g
    fn_syntax, g_syntax = got_slot(lambda x: x.startswith(SYNTAX))
    fn_panic, g_panic = got_slot(lambda x: x == PANIC)
    fn_add, g_add = got_slot(lambda x: x == ADD)
    registered = set(w["start"] for w in regw if RESERVE in w["label"])
    reserve = sorted(int(x, 16) for x in json.loads((PACKET_DIR / "reserve_candidates.json").read_text()))
    if not (set(reserve) <= registered):
        raise AssertionError("frozen do_reserve_and_handle candidate is no longer registered")
    eh = secs[".eh_frame_hdr"]
    hb = tb[eh["offset"]:eh["offset"] + eh["size"]]
    if not (hb[0] == 1 and hb[1] == 0x1b and hb[2] == 0x03 and hb[3] == 0x3b):
        raise AssertionError(hb[:4].hex())
    nfde = struct.unpack_from("<I", hb, 8)[0]
    fdes = sorted(eh["address"] + struct.unpack_from("<i", hb, 12 + 8 * k)[0] for k in range(nfde))
    keys = dict((n, hits(rob, ro["address"], n)) for n in (b"b", b"t", b"e", b"i", b"h", b"}"))
    unreachable = hits(rob, ro["address"], UNREACHABLE)
    locations = []
    for s, a in sorted(rel.items()):
        if drr["address"] <= s < drr["address"] + drr["size"] - 24 and ro["address"] <= a < ro["address"] + ro["size"]:
            n = struct.unpack_from("<Q", tb, drr["offset"] + s + 8 - drr["address"])[0]
            if 0 < n < 512 and rob[a - ro["address"]:a - ro["address"] + n].endswith(SER_RS):
                locations.append(s)
    cand = {"fde": fdes, "reserve": reserve, "unreachable": unreachable, "location": locations,
            "got_syntax": g_syntax, "got_panic": g_panic, "got_add": g_add}
    recs_all = json.loads((ROOT / CENSUS / "records.json").read_text())["records"]
    bodies = (ROOT / CENSUS / "bodies.bin").read_bytes()
    records, placed, previous, delta, alt_fail = [], bytearray(), [], [], 0
    for ri in RECORDS:
        cr = recs_all[ri]
        s, e, size = cr["start"], cr["end"], cr["size"]
        tbody = tread(s, size)
        if not (sha(tbody) == cr["target_body_sha256"]):
            raise AssertionError()

        def field(c, off):
            return struct.pack("<i", c - 4 - (s + off))

        def constrained(cands, off):
            m = [c for c in cands if field(c, off) == tbody[off:off + 4]]
            if not (len(m) == 1):
                raise AssertionError((hex(s), off, m))
            return m[0]
        unl = bodies[cr["source_offset"]:cr["source_offset"] + size]
        if not (sha(unl) == cr["source_body_sha256"]):
            raise AssertionError()
        roles = ROLES[ri]
        relocs = dict((r["offset"], r) for r in cr["relocations"])
        if not (set(relocs) == set(roles)):
            raise AssertionError(sorted(relocs))
        body = bytearray(unl)
        fields = []
        for off, (role, name) in sorted(roles.items()):
            r = relocs[off]
            if not (r["addend"] == -4 and unl[off:off + 4] == bytes(4)):
                raise AssertionError()
            cands = keys[name] if role == "key" else cand[role]
            dst = cands[0] if role.startswith("got_") else constrained(cands, off)
            struct.pack_into("<i", body, off, dst + r["addend"] - (s + off))
            fields.append({"offset": off, "kind": r["kind"], "role": role, "rule": RULES[role],
                           "name": name if isinstance(name, str) else name.decode() if name else None, "destination": dst,
                           "destination_va": hex(dst), "addend": r["addend"], "candidates": len(cands)})
            if not (field(dst + 8, off) != tbody[off:off + 4]):
                raise AssertionError()
            for c in cands:
                if c != dst:
                    if not (field(c, off) != tbody[off:off + 4]):
                        raise AssertionError()
                    alt_fail += 1
        if not (bytes(body) == tbody and compare(bytes(body), tbody, [])["raw_equal"]):
            raise AssertionError(hex(s))
        flip = bytearray(body)
        flip[0] ^= 1
        if not (bytes(flip) != tbody):
            raise AssertionError()
        rev = bytearray(body)
        for f in fields:
            rev[f["offset"]:f["offset"] + 4] = bytes(4)
        if not (bytes(rev) == unl):
            raise AssertionError()
        wid = next(w["id"] for w in regw if w["start"] == s and w["component"] == "bridge")
        base = next(w for w in regw if w["id"] == wid)
        if mode == "check":
            while base["evidence"] != PACKET_REL + "/comparison.json" and "prior_candidate" in base:
                base = base["prior_candidate"]  # a later packet replaced this row and keeps it
            base = base.get("prior_candidate", base)
        else:
            if not (base["relocations"] is not None):
                raise AssertionError(wid + " already raw-equal")
        poff = len(placed)
        placed += body
        records.append({"id": wid, "census_record": ri, "start": s, "end": e, "start_va": hex(s), "size": size,
                        "placed_offset": poff,
                        "target_body_sha256": cr["target_body_sha256"], "unlinked_body_sha256": cr["source_body_sha256"],
                        "placed_body_sha256": sha(bytes(body)),
                        "raw_equal_before": compare(unl, tbody, [])["raw_equal_bytes"], "raw_equal_after": size,
                        "fields": fields})
        previous.append(base)
        delta.append({"id": wid, "label": base["label"], "component": "bridge", "target": "node115",
                      "start": s, "end": e, "target_body_sha256": base["target_body_sha256"],
                      "source": {"path": PACKET_REL + "/placed.bin", "encoding": "binary",
                                 "offset": poff, "body_sha256": sha(bytes(body))},
                      "source_kind": base["source_kind"],
                      "boundary_basis": base["boundary_basis"] + " (independently linked to 100% raw-equal)",
                      "evidence": PACKET_REL + "/comparison.json", "relocations": None, "prior_candidate": base})
    anchors = {"error_syntax": hex(fn_syntax), "got_error_syntax": hex(g_syntax[0]),
               "panic": hex(fn_panic), "got_panic": hex(g_panic[0]),
               "overflow_add": hex(fn_add), "got_overflow_add": hex(g_add[0]),
               "key_hits": dict((k.decode(), len(v)) for k, v in keys.items()),
               "unreachable_hits": len(unreachable), "ser_rs_locations": len(locations),
               "eh_frame_hdr_fde_starts": len(fdes), "do_reserve_and_handle_copies": len(reserve)}
    return reg, anchors, records, placed, previous, delta, alt_fail


def main(mode):
    reg, anchors, records, placed, previous, delta, alt_fail = build(mode)
    nf = sum(len(r["fields"]) for r in records)
    summary = {
        "windows": len(records), "total_bytes": sum(r["size"] for r in records),
        "raw_equal_windows_after": len(records),
        "raw_equal_bytes_before": sum(r["raw_equal_before"] for r in records),
        "raw_equal_bytes_after": sum(r["raw_equal_after"] for r in records),
        "relocations_placed": nf, "relocations_remaining": 0,
        "candidate_constrained_fields": sum(1 for r in records for f in r["fields"] if f["rule"].startswith("candidate")),
        "shift8_controls_failed": nf, "alternative_candidate_controls_failed": alt_fail,
        "bitflip_controls_failed": len(records), "reversibility_verified": len(records),
        "placed_bin_sha256": sha(bytes(placed)),
    }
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
        by_id = {x["id"]: x for x in delta}
        replace_windows(ROOT, by_id, reg["evidence_sha256"])
    print(json.dumps({"status": "WRITTEN", "summary": summary}, indent=2))


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--apply", action="store_true", help="also rewrite research/byte-windows.json")
    a = ap.parse_args()
    main("check" if a.check else "apply" if a.apply else "write")
