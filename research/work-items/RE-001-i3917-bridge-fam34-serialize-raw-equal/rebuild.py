"""Place the 15 relocation fields of the five node 115 bridge Fam34 JSON enum
serializers (BridgeEvent variant names; serialize census records 27, 28, 99, 156, 157).

Relocation roles come from the rebuilt serialize-census harness object
(rustc 1.95.0, serde_json 1.0.154). Derived fields: jump table (blind .rodata
scan using the harness case offsets), five variant-name strings (harness anon
order block, nearest above the jump table), cst32 constant (unique 32-byte hit).
Candidate-constrained fields: format_escaped_str_contents and
RawVecInner::do_reserve_and_handle callees (registry copies by label).
Modes: default (write packet), --check, --apply.
"""
import argparse
import hashlib
import json
import struct
import sys
from pathlib import Path

PACKET_DIR = Path(__file__).resolve().parent
PACKET_REL = "research/work-items/RE-001-i3917-bridge-fam34-serialize-raw-equal"
ROOT = PACKET_DIR.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare, load_registry
from byte_windows_io import replace_windows
from elf_index import sections

TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
CENSUS = "research/work-items/RE-001-node115-first-party-serialize-census"
RECORDS = [27, 28, 99, 156, 157]
JT_ADDENDS = [0x14, 0xd5, 0x7c, 0xb0, 0x54, 0x112]
NAMES = [b"Deposit", b"InvalidatedWithdrawal", b"RequestedWithdrawal", b"FinalizedWithdrawal", b"FinalizedValidatorSetUpdate"]
CST32 = b"RequestedValidatorSetUpdateEvent"
ESCAPED = "serde_json (1.0.154) _ZN10serde_json3ser27format_escaped_str_contents17h"
RESERVE = "do_reserve_and_handle"
ROLES = {7: ("jump_table", None), 54: ("name", b"Deposit"), 102: ("name", b"FinalizedValidatorSetUpdate"),
         150: ("name", b"RequestedWithdrawal"), 198: ("name", b"FinalizedWithdrawal"),
         243: ("name", b"InvalidatedWithdrawal"), 288: ("cst32", None), 301: ("escaped", None)}
for _o in (353, 383, 416, 449, 482, 515, 548):
    ROLES[_o] = ("reserve", None)
RULES = {"jump_table": "unique .rodata table whose 6 entries resolve to the harness case offsets",
         "name": "harness anon-order 5-name block nearest above the jump table, plus name offset",
         "cst32": "unique .rodata hit of the 32-byte constant",
         "escaped": "candidate-constrained: registry format_escaped_str_contents copies",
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
    secs = {s["name"]: s for s in sections(tb)}
    text, ro = secs[".text"], secs[".rodata"]
    rob = tb[ro["offset"]:ro["offset"] + ro["size"]]

    def tread(va, n):
        o = text["offset"] + va - text["address"]
        return tb[o:o + n]

    def find_jt(s):
        found = []
        for t in range(ro["address"], ro["address"] + ro["size"] - 24, 4):
            o = t - ro["address"]
            if struct.unpack_from("<i", rob, o)[0] != s + JT_ADDENDS[0] - t:
                continue
            if all(struct.unpack_from("<i", rob, o + 4 * k)[0] == s + JT_ADDENDS[k] - 4 * k - t for k in range(6)):
                found.append(t)
        return found

    reg = load_registry(ROOT)
    regw = reg["windows"]
    blocks = hits(rob, ro["address"], b"".join(NAMES))
    if not (len(blocks) == 3):
        raise AssertionError(blocks)
    cst = hits(rob, ro["address"], CST32)
    if not (len(cst) == 1):
        raise AssertionError(cst)
    escaped = sorted(w["start"] for w in regw if w["label"].startswith(ESCAPED))
    registered = set(w["start"] for w in regw if RESERVE in w["label"])
    reserve = sorted(int(x, 16) for x in json.loads((PACKET_DIR / "reserve_candidates.json").read_text()))
    if not (set(reserve) <= registered):
        raise AssertionError("frozen do_reserve_and_handle candidate is no longer registered")
    recs_all = json.loads((ROOT / CENSUS / "records.json").read_text())["records"]
    bodies = (ROOT / CENSUS / "bodies.bin").read_bytes()
    records, placed, previous, delta, alt_fail = [], bytearray(), [], [], 0
    for ri in RECORDS:
        cr = recs_all[ri]
        s, e, size = cr["start"], cr["end"], cr["size"]
        tbody = tread(s, size)
        if not (sha(tbody) == cr["target_body_sha256"]):
            raise AssertionError()
        jt = find_jt(s)
        if not (len(jt) == 1):
            raise AssertionError((hex(s), jt))
        block = min(x for x in blocks if x > jt[0])

        def constrained(cands, off):
            m = [c for c in cands if struct.pack("<i", c - 4 - (s + off)) == tbody[off:off + 4]]
            if not (len(m) == 1):
                raise AssertionError((hex(s), off, m))
            return m[0]
        cand = {"jump_table": jt, "cst32": cst, "escaped": escaped, "reserve": reserve}
        unl = bodies[cr["source_offset"]:cr["source_offset"] + size]
        if not (sha(unl) == cr["source_body_sha256"]):
            raise AssertionError()
        relocs = {r["offset"]: r for r in cr["relocations"]}
        if not (set(relocs) == set(ROLES)):
            raise AssertionError(sorted(relocs))
        body = bytearray(unl)
        fields = []
        for off, (role, name) in sorted(ROLES.items()):
            r = relocs[off]
            if not (r["addend"] == -4 and unl[off:off + 4] == bytes(4)):
                raise AssertionError()
            if role == "name":
                dst = block + len(b"".join(NAMES[:NAMES.index(name)]))
                cands = [b + len(b"".join(NAMES[:NAMES.index(name)])) for b in blocks]
            elif role in ("escaped", "reserve"):
                dst = constrained(cand[role], off)
                cands = cand[role]
            else:
                dst = cand[role][0]
                cands = cand[role]
            struct.pack_into("<i", body, off, dst + r["addend"] - (s + off))
            fields.append({"offset": off, "kind": r["kind"], "role": role, "rule": RULES[role],
                           "name": name.decode() if name else None, "destination": dst,
                           "destination_va": hex(dst), "addend": r["addend"], "candidates": len(cands)})
            for c in [dst + 8] + [c for c in cands if c != dst]:
                t = bytearray(body)
                struct.pack_into("<i", t, off, c + r["addend"] - (s + off))
                if not (bytes(t[off:off + 4]) != tbody[off:off + 4]):
                    raise AssertionError()
                alt_fail += c != dst + 8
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
                        "jump_table": hex(jt[0]), "name_block": hex(block), "placed_offset": poff,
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
    anchors = {"name_blocks": [hex(x) for x in blocks], "cst32": hex(cst[0]),
               "format_escaped_str_contents": [hex(x) for x in escaped], "do_reserve_and_handle_copies": len(reserve)}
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
