"""Place the 33 relocation fields of the node 115 bridge Bridge2 JSON PrettyFormatter
serializer copy 2 at 0x44d27a0 (RE-001-i3917-bridge-abi-and-state-serialize record 0).

Roles come from the rebuilt harness_state object (rustc 1.95.0, serde_json 1.0.140
in the harness; Bridge2Json44d27a0::serialize haa909fc937c4d836, body f820620c).
Derived fields: three .got slots (unique RELATIVE slot naming the registry
serde_json Error::syntax, core::panicking::panic and overflow_panic::add windows).
Candidate-constrained fields: eight map keys (all .rodata hits of the key),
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
PACKET_REL = "research/work-items/RE-001-i3917-bridge-bridge2-pretty-serialize-raw-equal"
ROOT = PACKET_DIR.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare, load_registry
from byte_windows_io import replace_windows
from elf_index import sections

TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
CENSUS = "research/work-items/RE-001-i3917-bridge-abi-and-state-serialize"
RECORDS = [0]
SYNTAX = "serde_json (1.0.120,1.0.140) _ZN10serde_json5error5Error6syntax17h"
PANIC = "rustc 1.95.0 _RNvNtCsgEmfK2I1SDS_4core9panicking5panic"
ADD = "rustc 1.95.0 _RNvNtNtCsgEmfK2I1SDS_4core3num14overflow_panic3add"
RESERVE = "do_reserve_and_handle"
UNREACHABLE = b"internal error: entered unreachable code"
SER_RS = b"serde_json/src/ser.rs"
KEYS = [b'eth_id_to_deposit_votes', b'finished_deposits_data', b'dvp', b'dvpd', b'lfd', b'bal', b'last_pruned_deposit_block_number', b'oaw']
ROLES = {0: {
    84: ('key', KEYS[0]),
    97: ('fde', 'Compound::serialize_key'),
    165: ('fde', 'K2::serialize'),
    193: ('key', KEYS[1]),
    206: ('fde', 'serialize_entry'),
    236: ('key', KEYS[2]),
    249: ('fde', 'serialize_entry'),
    282: ('key', KEYS[3]),
    295: ('fde', 'serialize_entry'),
    319: ('fde', 'k3_serialize_field'),
    352: ('key', KEYS[4]),
    365: ('fde', 'serialize_entry'),
    389: ('fde', 'k3_serialize_field'),
    413: ('fde', 'k3_serialize_field'),
    437: ('fde', 'k3_serialize_field'),
    461: ('fde', 'k3_serialize_field'),
    485: ('fde', 'k3_serialize_field'),
    518: ('key', KEYS[5]),
    531: ('fde', 'serialize_entry'),
    560: ('key', KEYS[6]),
    573: ('fde', 'serialize_entry'),
    598: ('key', KEYS[7]),
    611: ('fde', 'serialize_entry'),
    627: ('fde', 'k3_serialize_field'),
    651: ('fde', 'k3_end'),
    679: ('got_syntax', None),
    721: ('reserve', None),
    740: ('unreachable', None),
    747: ('location', None),
    758: ('got_panic', None),
    785: ('reserve', None),
    804: ('location', None),
    810: ('got_add', None),
}}
RULES = {"key": "candidate-constrained: all .rodata hits of the map key",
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
    keys = dict((n, hits(rob, ro["address"], n)) for n in KEYS)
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
