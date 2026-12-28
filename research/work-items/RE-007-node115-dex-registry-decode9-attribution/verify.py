#!/usr/bin/env python3
"""Recheck who owns 13 HIP-3 reader windows and which element decoder 17 row visitors call.

verify.py            compare attribution.json, the registry and #115
verify.py --apply    derive again and write component, dependency and label into the registry shards
"""
import hashlib, json, struct, sys
from pathlib import Path

import capstone
from capstone import x86

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
NODE = (ROOT / "artifacts/node/115/hl-node").read_bytes()
ITEMS = ROOT / "research/work-items"
BATCH9 = json.loads((ITEMS / "RE-007-node115-dex-registry-identity-batch-9/census.json").read_text(encoding="utf-8"))["windows"]
RECORDS = {
    "Hip3State": ["last_settlement_time", "deploy_time", "n_reserve_deployments_used", "disabled_state"],
    "Hip3Limits": ["total_oi_cap2", "oi_sz_cap_per_perp", "max_transfer_ntl2", "max_under_initial_margin_transfer_ntl2",
                   "daily_px_range", "max_n_users_with_positions"],
    "MainOrHip3::Main": ["asset_to_recent_oi", "override_max_oi_per_second", "reset_recent_oi_bucket_guard",
                         "assets_at_open_interest_cap"],
    "MainOrHip3::Hip3": ["schema", "state", "hip3_backstop_liquidator_state", "ss"],
    "Hip3Schema": ["name", "deployer", "oracle_updater", "fee_recipient", "asset_to_oi_cap", "sub_deployers"],
}
KIND = "first-party clean-room rebuild"
EVERY = [n for names in RECORDS.values() for n in names]
CONTROLS = ["total_oi_cap3", "deploy_tame", "resat_recent_oi_bucket_guard", "schemo", "hip4_backstop_liquidator_state"]
OWNED = {
    0x18021c0: "Hip3State", 0x2f86630: "Hip3State", 0x47d9470: "Hip3State",
    0x1867990: "MainOrHip3::Hip3", 0x2fef3f0: "MainOrHip3::Hip3", 0x483c5c0: "MainOrHip3::Hip3",
    0x44643f0: "MainOrHip3::Main",
    0x2b94110: "Hip3Limits", 0x443f590: "Hip3Limits", 0x5469400: "Hip3Limits",
    0x1b71080: "Hip3Limits", 0x30dc610: "Hip3Limits", 0x49fb510: "Hip3Limits",
    0x1f17dc0: "Hip3Limits", 0x4060ee0: "Hip3Limits",
    0x2b949e0: "Hip3Schema", 0x2b94b40: "Hip3Schema", 0x443fe60: "Hip3Schema", 0x443ffc0: "Hip3Schema",
    0x5469cd0: "Hip3Schema",
}
ANY_INNER = {
    0x19dd630: "Hip3State", 0x30d6480: "Hip3State", 0x4ac9920: "Hip3State",
    0x1a568d0: "MainOrHip3::Main", 0x30fef80: "MainOrHip3::Main", 0x4956f90: "MainOrHip3::Main",
    0x33900c0: "MainOrHip3::Hip3",
    0x1af49d0: "Hip3Schema", 0x339a0a0: "Hip3Schema", 0x49bca60: "Hip3Schema",
}
JSON = (0x1f17dc0, 0x4060ee0)
NAMELESS = [0x1aeb300, 0x3370780, 0x4afa940, 0x17fcec0, 0x2f81210, 0x47d40a0, 0x1808950]
PHOFF, = struct.unpack_from("<Q", NODE, 32)
PHNUM, = struct.unpack_from("<H", NODE, 56)
SEGMENTS = [struct.unpack_from("<IIQQQQQQ", NODE, PHOFF + 56 * i) for i in range(PHNUM)]


def offset(va):
    for kind, _, off, vaddr, _, filesz, _, _ in SEGMENTS:
        if kind in (1,) and vaddr <= va < vaddr + filesz:
            return va - vaddr + off


def digest(data):
    return hashlib.sha256(data).hexdigest()


def names_in(code, start, names):
    """Names held completely, as compared immediates at their own offsets or as referenced read-only bytes."""
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    chunks, refs = {}, []
    for i in md.disasm(code, start):
        mem = [o for o in i.operands if o.type in (x86.X86_OP_MEM,)]
        refs += [i.address + i.size + m.mem.disp for m in mem if m.mem.base in (x86.X86_REG_RIP,)]
        if i.mnemonic not in ("cmp", "xor", "movabs", "mov", "sub"):
            continue
        for o in i.operands:
            if o.type in (x86.X86_OP_IMM,):
                piece = (o.imm & ((1 << 8 * o.size) - 1)).to_bytes(o.size, "little").rstrip(bytes(1))
                chunks.setdefault(piece, set()).add(mem[0].mem.disp if mem else None)
    out = {}
    for name in names:
        text, seen = name.encode(), set()
        for piece, where in chunks.items():
            for p in range(len(text) - len(piece) + 1):
                if piece and text.startswith(piece, p) and (p in where or (None in where and len(piece) > 1)):
                    seen |= set(range(p, p + len(piece)))
        if len(seen) >= len(text):
            out[name] = "immediates"
        elif any(offset(r) and NODE.startswith(text, offset(r)) for r in refs):
            out[name] = "read-only data"
    return out


def registry():
    return {w["start"]: w for w in byte_progress.load_registry(ROOT)["windows"] if w["target"] in ("node115",)}


def element_symbols():
    """Full symbols from the packets that matched the element decoders."""
    out = {}
    for name in ("RE-008-alt-exchange-book-rmp", "RE-008-alt-oracle-hip3-template", "RE-008-alt-spot-evm-outcome",
                 "RE-008-alt-state-decoders"):
        for w in json.loads((ITEMS / name / "census.json").read_text(encoding="utf-8"))["windows"]:
            out[name, w["start"]] = w["symbol"]
    return out


def body(start, end):
    return NODE[offset(start):offset(start) + end - start]


def derive():
    assert digest(NODE) in (SHA,)
    reg, symbols = registry(), element_symbols()
    owned, rows = [], []
    for start, record in sorted(OWNED.items()):
        end = reg[start]["end"]
        code = body(start, end)
        held = names_in(code, start, RECORDS[record])
        assert len(held) >= len(RECORDS[record]), (hex(start), held)
        rest = [n for n in EVERY if n not in RECORDS[record]] + CONTROLS
        assert not names_in(code, start, rest), hex(start)
        owned.append(dict(start=start, end=end, record=record, names=held, target_body_sha256=digest(code)))
    kept = []
    for start, record in sorted(ANY_INNER.items()):
        w = reg[start]
        assert (w["component"], w.get("dependency")) == ("dex-registry", None) and "any_inner" in w["label"], hex(start)
        held = names_in(body(start, w["end"]), start, RECORDS[record])
        assert len(held) >= len(RECORDS[record]), hex(start)
        kept.append(dict(start=start, end=w["end"], record=record))
    for start in NAMELESS:
        assert not names_in(body(start, reg[start]["end"]), start, EVERY), hex(start)
    main = {w["start"]: w["body_sha256"] for w in BATCH9}
    assert len({main[a] for a in (0x44643f0, 0x2bac580, 0x5479010)}) in (1,)
    for w in BATCH9:
        if not w["body_sha256"].startswith("1c2dccf4"):
            continue
        dest = []
        for off in (0x9f, 0x10e):
            at = offset(w["start"]) + off
            assert off in [r["offset"] for r in w["relocations"]] and NODE[at - 1] in (0xe8,)
            dest.append(w["start"] + off + 4 + struct.unpack_from("<i", NODE, at)[0])
        hit = reg.get(dest[0])
        symbol = symbols[hit["source"]["path"].split("/")[2], dest[0]] if hit else None
        rows.append(dict(start=w["start"], end=w["end"], element_decoder=dest[0], map_builder=dest[1],
                         element_symbol=symbol))
    assert len(rows) in (17,)
    return dict(target_sha256=SHA, owned=owned, any_inner_kept=kept, nameless=NAMELESS, row_visitors=rows)


def expected(doc):
    out = {}
    for r in doc["owned"]:
        kind = "JSON" if r["start"] in JSON else "MessagePack"
        out[r["start"]] = ("dex-registry", "%s %s reader, field names in the body (%#x)" % (r["record"], kind, r["start"]))
    for r in doc["row_visitors"]:
        what = (r["element_symbol"] or "not compared").split("any_inner::<")[-1]
        out[r["start"]] = ("foundation", "L1Map row-list visitor (%#x); element decoder %#x: %s; compiled body is the "
                           "Rows<usize, i64> copy" % (r["start"], r["element_decoder"], what))
    return out


def apply(doc):
    want = expected(doc)
    for name in ("fp-dex-registry", "fp-foundation"):
        path = ROOT / "research/byte-windows" / (name + ".json")
        raw = path.read_text(encoding="utf-8")
        tail = raw[len(raw.rstrip()):]
        shard = json.loads(raw)
        form = [a for a in (True, False)
                if json.dumps(shard, separators=(",", ":"), ensure_ascii=a) + tail in (raw,)]
        assert form, path
        for w in shard["windows"]:
            if w["target"] in ("node115",) and w["start"] in want:
                w["component"], w["label"] = want.pop(w["start"])
                if w.pop("dependency", None):
                    w["source_kind"] = KIND
        path.write_text(json.dumps(shard, separators=(",", ":"), ensure_ascii=form[0]) + tail, encoding="utf-8")
    assert not want, want


def altered_names(doc):
    """Put a letter no name uses at the end of every name compared inline: none may still be found."""
    n = 0
    for r in doc["owned"]:
        for name, how in r["names"].items():
            if how in ("immediates",):
                other = name[:-1] + "Z"
                assert not names_in(body(r["start"], r["end"]), r["start"], [other]), (name, other)
                n += 1
    return n


if __name__ in ("__main__",):
    doc = derive()
    saved = HERE / "attribution.json"
    if "--apply" in sys.argv:
        saved.write_text(json.dumps(doc, indent=1) + chr(10), encoding="utf-8")
        apply(doc)
    assert json.loads(saved.read_text(encoding="utf-8")) == doc
    reg = registry()
    for start, want in expected(doc).items():
        w = reg[start]
        assert (w["component"], w["label"]) == want and not w.get("dependency"), hex(start)
        assert w["component"] not in ("dex-registry",) or not w["source_kind"].startswith("sysroot"), hex(start)
    for record in RECORDS:
        sizes = [r["end"] - r["start"] for r in doc["owned"] if r["record"] in (record,)]
        print(record, len(sizes), "windows", sum(sizes), "bytes; all", len(RECORDS[record]), "names in every body")
    print(len(doc["any_inner_kept"]), "rmp_serde any_inner readers already under dex-registry hold every name of their record")
    print("owned total", len(doc["owned"]), "windows", sum(r["end"] - r["start"] for r in doc["owned"]), "bytes")
    print(len(CONTROLS), "misspelled names found nowhere;", altered_names(doc), "altered names rejected;",
          len(NAMELESS), "readers without names left with their present owner")
    for r in doc["row_visitors"]:
        print("%#x -> %#x" % (r["start"], r["element_decoder"]), r["element_symbol"] or "not compared")
