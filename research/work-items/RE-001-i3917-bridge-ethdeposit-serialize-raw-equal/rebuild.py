"""Place the 9 relocation fields of the two node 115 bridge BridgeEthDeposit JSON
struct serializers (serialize wave2 census records 54 and 180, one shared unlinked body).

Relocation roles come from the rebuilt wave2 harness object (rustc 1.95.0,
SerStructFam38::serialize h1de965e3721068cf): three PC32 field-name keys
(user, usd, ethId), three PLT32 SerializeMap::serialize_entry callees, one
GOTPCREL call slot for serde_json::error::Error::syntax and two PLT32
RawVecInner::do_reserve_and_handle callees.
Derived field: the GOT slot (unique .got RELATIVE slot naming the registry
Error::syntax window). Candidate-constrained fields: key strings (all .rodata
hits of the key), serialize_entry callees (all .eh_frame_hdr FDE starts) and
reserve callees (registry do_reserve_and_handle copies).
Modes: default (write packet), --check, --apply.
"""
import argparse
import hashlib
import json
import struct
import sys
from pathlib import Path

PACKET_DIR = Path(__file__).resolve().parent
PACKET_REL = "research/work-items/RE-001-i3917-bridge-ethdeposit-serialize-raw-equal"
ROOT = PACKET_DIR.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare, load_registry
from byte_windows_io import replace_windows
from elf_index import sections

TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
CENSUS = "research/work-items/RE-001-node115-first-party-serialize-wave2-census"
RECORDS = [54, 180]
SYNTAX = "serde_json (1.0.120,1.0.140) _ZN10serde_json5error5Error6syntax17h"
RESERVE = "do_reserve_and_handle"
ROLES = {62: ("key", b"user"), 77: ("entry", None), 100: ("key", b"usd"), 118: ("entry", None),
         141: ("key", b"ethId"), 159: ("entry", None), 240: ("got_syntax", None),
         280: ("reserve", None), 316: ("reserve", None)}
RULES = {"key": "candidate-constrained: all .rodata hits of the field-name key",
         "entry": "candidate-constrained: all .eh_frame_hdr FDE starts (SerializeMap::serialize_entry callee)",
         "got_syntax": "unique .got RELATIVE slot naming the registry serde_json Error::syntax window",
         "reserve": "candidate-constrained: registry RawVecInner do_reserve_and_handle copies"}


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
    text, ro, got, rd = secs[".text"], secs[".rodata"], secs[".got"], secs[".rela.dyn"]
    rob = tb[ro["offset"]:ro["offset"] + ro["size"]]

    def tread(va, n):
        o = text["offset"] + va - text["address"]
        return tb[o:o + n]

    by_addend = dict()
    for o in range(rd["offset"], rd["offset"] + rd["size"], 24):
        r_off, info, addend = struct.unpack_from("<QQq", tb, o)
        if info & 0xffffffff == 8:
            by_addend.setdefault(addend, []).append(r_off)
    reg = load_registry(ROOT)
    sys.path.insert(0, str(ROOT / "research/work-items/RE-001-node115-four-list-owner-moves"))
    from owner_moves import before  # the owners of the day these records were made
    regw = before(reg["windows"])
    syntax = [w["start"] for w in regw if w["label"].startswith(SYNTAX)]
    if not (len(syntax) == 1):
        raise AssertionError(syntax)
    gslot = [s for s in by_addend.get(syntax[0], []) if got["address"] <= s < got["address"] + got["size"]]
    if not (len(gslot) == 1):
        raise AssertionError(gslot)
    registered = set(w["start"] for w in regw if RESERVE in w["label"])
    reserve = sorted(int(x, 16) for x in json.loads((PACKET_DIR / "reserve_candidates.json").read_text()))
    if not (set(reserve) <= registered):
        raise AssertionError("frozen do_reserve_and_handle candidate is no longer registered")
    eh = secs[".eh_frame_hdr"]
    hb = tb[eh["offset"]:eh["offset"] + eh["size"]]
    if not (hb[0] == 1 and hb[1] == 0x1b and hb[2] == 0x03 and hb[3] == 0x3b):
        raise AssertionError(hb[:4].hex())
    nfde = struct.unpack_from("<I", hb, 8)[0]
    starts = sorted(eh["address"] + struct.unpack_from("<i", hb, 12 + 8 * k)[0] for k in range(nfde))
    keys = dict((n, hits(rob, ro["address"], n)) for n in (b"user", b"usd", b"ethId"))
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
        relocs = dict((r["offset"], r) for r in cr["relocations"])
        if not (set(relocs) == set(ROLES)):
            raise AssertionError(sorted(relocs))
        body = bytearray(unl)
        fields = []
        for off, (role, name) in sorted(ROLES.items()):
            r = relocs[off]
            if not (r["addend"] == -4 and unl[off:off + 4] == bytes(4)):
                raise AssertionError()
            cands = keys[name] if role == "key" else starts if role == "entry" else reserve if role == "reserve" else gslot
            dst = gslot[0] if role == "got_syntax" else constrained(cands, off)
            struct.pack_into("<i", body, off, dst + r["addend"] - (s + off))
            fields.append({"offset": off, "kind": r["kind"], "role": role, "rule": RULES[role],
                           "name": name.decode() if name else None, "destination": dst,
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
    anchors = {"error_syntax": hex(syntax[0]), "got_error_syntax": hex(gslot[0]),
               "key_hits": dict((k.decode(), len(v)) for k, v in keys.items()),
               "eh_frame_hdr_fde_starts": len(starts), "do_reserve_and_handle_copies": len(reserve)}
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
