#!/usr/bin/env python3
"""Verify RE-010 #3924 clean-room 0-diff match of liquidation group selectors 0x523f7f0 & 0x523ff20.

Static verification only; captured node #115 binary is never executed.
"""
import argparse
import copy
from hashlib import sha256
import json
from pathlib import Path
import struct
import sys

from capstone import CS_ARCH_X86, CS_MODE_64, Cs

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress as bp  # noqa: E402
import unwind_compare_115 as uc  # noqa: E402
import unwind_registry as ur  # noqa: E402

PACKET_REL = "research/work-items/RE-010-i3924-group-reloads-match"
SHARD_REL = "research/byte-windows/ported-codex-branches-115.json"
INDEX_REL = "research/byte-windows.json"
PRIOR_REL = "research/work-items/RE-010-i3924-group-reloads"

SIZE = 1829
EXPECTED_RELOAD_HEX = "488b442428488b4c2430"
PRIOR_SWAPPED_RELOAD_HEX = "488b4c2430488b442428"
PRIOR_DIFF_OFFSETS = [0x5f2, 0x5f4, 0x5f7, 0x5f9]
CONTROL_GT_DIFF_OFFSETS = [0x3ae, 0x3b3]
CONTROL_DEFAULT_PHI_SIZE = 1795
SIBLING_DEX_DIFF_OFFSETS = [84, 85, 387, 388]

SPECS = (
    {
        "layout": "timed",
        "id": "node115-i3924-liquidation-selector-523f7f0",
        "label": "Liquidation group selector (timed, 0x523f7f0)",
        "start": 0x523f7f0,
        "end": 0x523f7f0 + SIZE,
        "peer": 0x523ff20,
        "offset": 0,
        "dex_offset": "0x7c0",
    },
    {
        "layout": "recording",
        "id": "node115-i3924-liquidation-selector-523ff20",
        "label": "Liquidation group selector (recording, 0x523ff20)",
        "start": 0x523ff20,
        "end": 0x523ff20 + SIZE,
        "peer": 0x523f7f0,
        "offset": SIZE,
        "dex_offset": "0x1330",
    },
)

# 16 compiler RELA sites: offset -> (r_type, symbol substring, destination VA, destination kind, resolution)
SITES = {
    102: (9, "13asset_46aac00", 0x64e5b38, "got-slot -> 0x46aac00 (asset_46aac00)", "target_filled"),
    164: (4, "6insert", 0x51d20f0, "fde 0x51d20f0..0x51d224f (BTreeSet<u64>::insert)", "target_filled"),
    1404: (9, "13asset_46aac00", 0x64e5b38, "got-slot -> 0x46aac00 (asset_46aac00)", "target_filled"),
    1468: (4, "6insert", 0x51d20f0, "fde 0x51d20f0..0x51d224f (BTreeSet<u64>::insert)", "target_filled"),
    1695: (4, "4drop", 0x5242f10, "fde 0x5242f10..0x52431ea (BTreeMap<u64, ()>::drop)", "target_filled"),
    1735: (2, "anon.", 0x64a3718, ".data.rel.ro panic location navigate.rs:534:47", "target_filled"),
    1741: (9, "unwrap_failed", 0x64df830, "got-slot -> 0x1680c10 (core::option::unwrap_failed)", "target_filled"),
    1750: (2, "anon.", 0x64a2068, ".data.rel.ro panic location navigate.rs:161:36", "target_filled"),
    1756: (9, "unwrap_failed", 0x64df830, "got-slot -> 0x1680c10 (core::option::unwrap_failed)", "target_filled"),
    1765: (2, "anon.", 0x64a3718, ".data.rel.ro panic location navigate.rs:534:47", "target_filled"),
    1771: (9, "unwrap_failed", 0x64df830, "got-slot -> 0x1680c10 (core::option::unwrap_failed)", "target_filled"),
    1780: (2, "anon.", 0x64a2068, ".data.rel.ro panic location navigate.rs:161:36", "target_filled"),
    1786: (9, "unwrap_failed", 0x64df830, "got-slot -> 0x1680c10 (core::option::unwrap_failed)", "target_filled"),
    1809: (4, "4drop", 0x5242f10, "fde 0x5242f10..0x52431ea (BTreeMap<u64, ()>::drop)", "target_filled"),
    1817: (4, "_Unwind_Resume", 0x63f0a50, "plt 0x63f0a50 (_Unwind_Resume@plt)", "predicted"),
    1823: (9, "panic_in_cleanup", 0x64df4c0, "got-slot -> 0x1680cab (core::panicking::panic_in_cleanup)", "target_filled"),
}


def need(ok, why):
    if not ok:
        raise ValueError(why)


def digest(data):
    return sha256(data).hexdigest()


def plain_frame(frame):
    return json.loads(json.dumps(frame, default=bytes.hex))


def restore_frame(doc):
    out = dict(doc)
    for k in ("cfa", "cie", "lsda"):
        if out.get(k) is not None:
            out[k] = bytes.fromhex(out[k])
    out["sites"] = [tuple(s) for s in out["sites"]]
    out["types"] = tuple(out["types"]) if out.get("types") is not None else None
    out["filters"] = (
        {int(k): tuple(v) for k, v in out["filters"].items()}
        if out.get("filters") is not None
        else None
    )
    return out


def disasm_pairs(code, base):
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    insns = [(ins.address - base, ins.mnemonic, ins.op_str) for ins in md.disasm(code, base)]
    need(len(insns) > 0, "empty capstone disassembly")
    return insns


def extract_strict(directory):
    matches = []
    for path in sorted(directory.glob("*.rcgu.o")):
        obj = uc.Object(path.read_bytes())
        for names, sec, pos, size in obj.functions():
            if not any("9liquidate17h" in n for n in names):
                continue
            need(pos == 0 and size == SIZE, f"object extent {pos}+{size} != {SIZE}")
            rels = []
            for off, (kind, idx, add) in sorted(obj.relocations(sec).items()):
                label, _, section, _, _ = obj.syms[idx]
                symbol = obj.text(label) or obj.section_name(section)
                need(off in SITES, f"unexpected relocation offset {off}")
                k, role, dest, dest_kind, res = SITES[off]
                need(role in symbol and k == kind and add == -4, f"compiler reloc mismatch at {off}: {symbol}")
                rels.append(
                    {
                        "offset": off,
                        "kind": kind,
                        "width": 4,
                        "addend": add,
                        "role": role,
                        "symbol": symbol,
                        "destination": f"{dest:#x}",
                        "destination_kind": dest_kind,
                        "resolution": res,
                    }
                )
            need([r["offset"] for r in rels] == sorted(SITES), "relocation site list mismatch")
            body = obj.body(sec, 0, SIZE)[0]
            frame = plain_frame(obj.frame(sec, 0))
            matches.append((body, rels, frame, names[0]))
    need(len(matches) == 1, f"expected 1 liquidate function, found {len(matches)}")
    return matches[0]


def extract_any(directory):
    """Extract liquidate body and relocations without enforcing exact size (for compiler controls)."""
    matches = []
    for path in sorted(directory.glob("*.rcgu.o")):
        obj = uc.Object(path.read_bytes())
        for names, sec, pos, size in obj.functions():
            if not any("9liquidate17h" in n for n in names):
                continue
            body, fields = obj.body(sec, pos, size)
            rels = []
            for off, (kind, idx, add) in sorted(obj.relocations(sec).items()):
                rels.append({"offset": off, "kind": kind, "width": 4, "addend": add})
            matches.append((body, rels))
    need(len(matches) == 1, f"expected 1 liquidate function in control, found {len(matches)}")
    return matches[0]


def verify_one(spec, raw, rels, frame_doc, symbol, image):
    start, end, peer = spec["start"], spec["end"], spec["peer"]
    need(len(raw) == SIZE, f"raw body length {len(raw)} != {SIZE}")
    need(start in image.fdes and image.fdes[start]["end"] == end, f"missing/mismatched #115 FDE at {start:#x}")
    need([r["offset"] for r in rels] == sorted(SITES), "relocation offset list mismatch")

    target = image.body(start, SIZE)
    other = image.body(peer, SIZE)
    placed = bytearray(raw)

    for r in rels:
        pos, kind, add = r["offset"], r["kind"], r["addend"]
        exp_kind, exp_role, exp_dest, exp_dest_kind, exp_res = SITES[pos]
        need(r.get("width", 4) == 4 and kind == exp_kind and add == -4, f"reloc metadata mismatch at {pos}")
        need(r.get("role") == exp_role and r.get("resolution") == exp_res, f"reloc role/resolution mismatch at {pos}")
        need(raw[pos : pos + 4] == bytes(4), f"non-zero placeholder in unlinked object body at +{pos}")

        # Verify instruction opcode prefix and static destination against both node #115 and peer sibling.
        peer_dest = peer + pos + struct.unpack_from("<i", other, pos)[0] - add
        tgt_dest = start + pos + struct.unpack_from("<i", target, pos)[0] - add
        need(peer_dest == tgt_dest == exp_dest, f"reloc dest mismatch at +{pos}: {tgt_dest:#x} vs {exp_dest:#x}")
        need(int(r["destination"], 16) == exp_dest, f"recorded dest mismatch at +{pos}")
        need(r.get("destination_kind") == exp_dest_kind, f"destination_kind mismatch at +{pos}")

        if kind == 4:
            need(raw[pos - 1] == 0xe8 and (exp_dest in image.fdes or exp_role == "_Unwind_Resume"), f"bad PLT32 at {pos}")
        elif kind == 9:
            need(raw[pos - 2 : pos] == b"\xff\x15" and exp_dest in image.slots, f"bad GOTPCREL at {pos}")
        elif kind == 2:
            need(raw[pos - 3 : pos] == b"\x48\x8d\x3d", f"bad PC32 at {pos}")
        else:
            raise ValueError(f"unexpected relocation kind {kind}")

        struct.pack_into("<i", placed, pos, exp_dest + add - start - pos)

    # Check exact reload window at +0x5f0..+0x5fa (fixes the 4-byte swap from RE-010-i3924-group-reloads).
    need(
        raw[0x5f0:0x5fa] == bytes.fromhex(EXPECTED_RELOAD_HEX)
        and target[0x5f0:0x5fa] == bytes.fromhex(EXPECTED_RELOAD_HEX),
        "reload window +0x5f0..+0x5fa mismatch",
    )

    # Check byte_progress.compare (exact non-relocation equality on unlinked object bytes).
    bp_rels = [{"offset": r["offset"], "kind": r["kind"], "width": 4, "addend": r["addend"]} for r in rels]
    cmp_res = bp.compare(raw, target, bp_rels)
    need(cmp_res["relocation_qualified"], f"non-relocation diffs: {cmp_res['non_relocation_difference_offsets']}")
    need(cmp_res["non_relocation_difference_offsets"] == [], "unexpected non-relocation diffs")
    need(cmp_res["relocation_bytes"] == 64, "expected 64 masked relocation bytes across 16 fields")
    need(cmp_res["non_relocation_bytes"] == SIZE - 64 == 1765, "expected 1765 non-relocation bytes")
    need(cmp_res["equal_non_relocation_bytes"] == 1765, "expected 1765 equal non-relocation bytes")

    # Check full placed byte equality + Capstone disassembly parity.
    need(bytes(placed) == target, "placed bytes differ from #115 target")
    placed_insns = disasm_pairs(bytes(placed), start)
    target_insns = disasm_pairs(target, start)
    need(placed_insns == target_insns, "Capstone disassembly mismatch")

    # Check complete .eh_frame / LSDA unwind parity via unwind_compare_115 & unwind_registry.
    target_frame = image.frame(start)
    compiled_frame = restore_frame(frame_doc)
    need(
        set(frame_doc) == {"start", "range", "cfa", "cie", "personality", "lsda", "types", "sites", "filters"},
        "unexpected unwind frame keys",
    )
    cause = uc.cause(compiled_frame, target_frame)
    need(cause == "equal", f"unwind mismatch: {cause}")
    need(
        compiled_frame["sites"] == target_frame["sites"]
        and compiled_frame["filters"] == target_frame["filters"],
        "unwind sites/filters mismatch",
    )
    fde_bytes, lsda_bytes = ur.frame_sizes(target_frame)
    rec_digest = ur.frame_digest(compiled_frame)
    unwind_reg = {
        "result": "equal",
        "record": rec_digest,
        "fde_bytes": fde_bytes,
        "lsda_bytes": lsda_bytes,
        "evidence": f"{PACKET_REL}/records.json",
    }
    ur.validate_unwind_record(unwind_reg, start, image)

    return {
        "layout": spec["layout"],
        "id": spec["id"],
        "label": spec["label"],
        "start": start,
        "end": end,
        "size": SIZE,
        "offset": spec["offset"],
        "dex_offset": spec["dex_offset"],
        "symbol": symbol,
        "source_offset": spec["offset"],
        "source_body_sha256": digest(raw),
        "target_body_sha256": digest(target),
        "placed_sha256": digest(bytes(placed)),
        "raw_equal_bytes": cmp_res["raw_equal_bytes"],
        "relocation_bytes": cmp_res["relocation_bytes"],
        "non_relocation_bytes": cmp_res["non_relocation_bytes"],
        "equal_non_relocation_bytes": cmp_res["equal_non_relocation_bytes"],
        "non_relocation_difference_offsets": cmp_res["non_relocation_difference_offsets"],
        "reload_window_hex": raw[0x5f0:0x5fa].hex(),
        "capstone_insns": len(placed_insns),
        "relocations": rels,
        "unwind": {
            **unwind_reg,
            "call_sites": len(target_frame["sites"]),
            "frame": frame_doc,
        },
    }


def evaluate_controls(ctrl_objs, image):
    summary = {}
    # 1. control_gt (`if assets.len() > 10_000`) -> 1,829 B, 2 fixed diffs at [0x3ae, 0x3b3]
    gt_rows = {}
    for spec in SPECS:
        body, rels = ctrl_objs["control_gt"][spec["layout"]]
        need(len(body) == SIZE, f"control_gt size {len(body)} != {SIZE}")
        target = image.body(spec["start"], SIZE)
        cmp_res = bp.compare(body, target, rels)
        need(not cmp_res["relocation_qualified"], "control_gt unexpectedly qualified")
        need(
            cmp_res["non_relocation_difference_offsets"] == CONTROL_GT_DIFF_OFFSETS,
            f"control_gt diffs {cmp_res['non_relocation_difference_offsets']} != {CONTROL_GT_DIFF_OFFSETS}",
        )
        gt_rows[spec["layout"]] = {
            "size": len(body),
            "body_sha256": digest(body),
            "non_relocation_difference_offsets": cmp_res["non_relocation_difference_offsets"],
        }
    summary["control_gt"] = gt_rows

    # 2. control_default_phi (omitting -phi-node-folding-threshold=0) -> 1,795 B extent mismatch
    phi_rows = {}
    for spec in SPECS:
        body, _ = ctrl_objs["control_default_phi"][spec["layout"]]
        need(len(body) == CONTROL_DEFAULT_PHI_SIZE, f"control_default_phi size {len(body)} != {CONTROL_DEFAULT_PHI_SIZE}")
        phi_rows[spec["layout"]] = {
            "size": len(body),
            "delta_bytes": len(body) - SIZE,
            "body_sha256": digest(body),
        }
    summary["control_default_phi"] = phi_rows
    return summary


def build_report(compiled_pair, ctrl_objs, image, rustc_ver):
    blob = bytearray()
    rows = []
    for spec in SPECS:
        raw, rels, frame_doc, symbol = compiled_pair[spec["layout"]]
        need(len(blob) == spec["offset"], "unexpected blob offset")
        row = verify_one(spec, raw, rels, frame_doc, symbol, image)
        blob.extend(raw)
        rows.append(row)

    # Confirm the two sibling raw bodies differ ONLY at the 4 Context::dexes offset bytes.
    b0, b1 = bytes(blob[:SIZE]), bytes(blob[SIZE:])
    sib_diffs = [i for i, (a, b) in enumerate(zip(b0, b1)) if a != b]
    need(sib_diffs == SIBLING_DEX_DIFF_OFFSETS, f"sibling diff offsets {sib_diffs} != {SIBLING_DEX_DIFF_OFFSETS}")

    controls = evaluate_controls(ctrl_objs, image)
    doc = {
        "schema_version": 1,
        "work_item": "RE-010-i3924-group-reloads-match",
        "tracking_issue": 3924,
        "component": "action-dispatch",
        "target": "node115",
        "target_sha256": uc.SHA256,
        "toolchain": {
            "rustc": rustc_ver,
            "edition": "2024",
            "codegen_units": 16,
            "lto": "thin",
            "overflow_checks": True,
            "llvm_args": ["-phi-node-folding-threshold=0"],
            "dual_pass_identical": True,
        },
        "bodies_path": f"{PACKET_REL}/bodies.bin",
        "bodies_bytes": len(blob),
        "bodies_sha256": digest(bytes(blob)),
        "sibling_dex_diff_offsets": sib_diffs,
        "records": rows,
        "controls": controls,
    }
    return bytes(blob), doc


def load_stored():
    blob = (HERE / "bodies.bin").read_bytes()
    doc = bp.loads_evidence((HERE / "records.json").read_text())
    return blob, doc


def check_stored(image, check_registry=True):
    blob, doc = load_stored()
    need(doc["target_sha256"] == uc.SHA256, "target sha256 mismatch")
    need(len(blob) == 2 * SIZE == doc["bodies_bytes"], "bodies.bin length mismatch")
    need(digest(blob) == doc["bodies_sha256"], "bodies.bin sha256 mismatch")
    need(len(doc["records"]) == 2, "expected 2 records")

    recomputed = []
    for spec, rec in zip(SPECS, doc["records"]):
        raw = blob[spec["offset"] : spec["offset"] + SIZE]
        row = verify_one(spec, raw, rec["relocations"], rec["unwind"]["frame"], rec["symbol"], image)
        need(row == rec, f"recomputed record mismatch for {spec['layout']}")
        recomputed.append(row)

    b0, b1 = blob[:SIZE], blob[SIZE:]
    sib_diffs = [i for i, (a, b) in enumerate(zip(b0, b1)) if a != b]
    need(sib_diffs == SIBLING_DEX_DIFF_OFFSETS == doc["sibling_dex_diff_offsets"], "sibling diff mismatch")

    if check_registry:
        shard_path = ROOT / SHARD_REL
        index_path = ROOT / INDEX_REL
        shard = bp.loads_evidence(shard_path.read_text())
        index = bp.loads_evidence(index_path.read_text())
        pinned = index["evidence_sha256"]
        need(pinned.get(f"{PACKET_REL}/bodies.bin") == doc["bodies_sha256"], "bodies.bin pin mismatch")
        need(pinned.get(f"{PACKET_REL}/records.json") == digest((HERE / "records.json").read_bytes()), "records.json pin mismatch")
        need(pinned.get(SHARD_REL) == digest(shard_path.read_bytes()), "shard pin mismatch")

        prior_doc = bp.loads_evidence((ROOT / PRIOR_REL / "records.json").read_text())
        for idx, (spec, rec, prior_idx) in enumerate(zip(SPECS, doc["records"], (0, 2))):
            matches = [w for w in shard["windows"] if w["start"] == spec["start"]]
            need(len(matches) == 1, f"expected 1 registry row for {spec['start']:#x}")
            w = matches[0]
            need(w["id"] == spec["id"] and w["end"] == spec["end"], "registry id/end mismatch")
            need(w["source"]["path"] == f"{PACKET_REL}/bodies.bin", "registry source path mismatch")
            need(w["source"]["offset"] == spec["offset"] and w["source"]["length"] == SIZE, "registry offset/len mismatch")
            need(w["source"]["body_sha256"] == rec["source_body_sha256"], "registry body_sha256 mismatch")
            need(w["target_body_sha256"] == rec["target_body_sha256"], "registry target_body_sha256 mismatch")
            need(w["evidence"] == f"{PACKET_REL}/records.json", "registry evidence mismatch")
            need(w["relocations"] == {"path": f"{PACKET_REL}/records.json", "pointer": ["records", idx, "relocations"]}, "registry reloc pointer mismatch")
            ur.validate_unwind_record(w["unwind"], spec["start"], image)
            need(w["unwind"]["result"] == "equal" and w["unwind"]["record"] == rec["unwind"]["record"], "registry unwind mismatch")

            # Verify prior_candidate preserves the superseded 4-diff candidate verbatim.
            prior = w.get("prior_candidate")
            need(isinstance(prior, dict), "missing prior_candidate")
            pr = prior_doc["records"][prior_idx]
            need(prior["source"]["path"] == f"{PRIOR_REL}/objects.bin", "prior_candidate source path mismatch")
            need(prior["source"]["offset"] == pr["offset"], "prior_candidate offset mismatch")
            need(prior["source"]["body_sha256"] == pr["source_sha256"], "prior_candidate body_sha256 mismatch")
            need(prior["evidence"] == f"{PRIOR_REL}/records.json", "prior_candidate evidence mismatch")
            need(prior["relocations"]["pointer"] == ["records", prior_idx, "relocations"], "prior_candidate reloc pointer mismatch")

    return blob, doc


def run_self_test(image):
    blob, doc = load_stored()
    controls_rejected = 0

    def expect_fail(fn, label):
        nonlocal controls_rejected
        try:
            fn()
        except ValueError:
            controls_rejected += 1
            return
        raise AssertionError(f"negative control was NOT rejected: {label}")

    spec0, rec0 = SPECS[0], doc["records"][0]
    raw0 = blob[:SIZE]
    rels0 = rec0["relocations"]
    frame0 = rec0["unwind"]["frame"]
    sym0 = rec0["symbol"]

    # 1. Single-byte code flips including all 4 formerly-differing reload positions.
    for pos in (0, 0x5f2, 0x5f4, 0x5f7, 0x5f9, SIZE - 7):
        mut = bytearray(raw0)
        mut[pos] ^= 0x01
        expect_fail(lambda m=bytes(mut): verify_one(spec0, m, rels0, frame0, sym0, image), f"flip@{pos:#x}")

    # 2. Reload-order swap back to RE-010-i3924-group-reloads (488b4c2430488b442428).
    swapped = bytearray(raw0)
    swapped[0x5f0:0x5fa] = bytes.fromhex(PRIOR_SWAPPED_RELOAD_HEX)
    expect_fail(lambda: verify_one(spec0, bytes(swapped), rels0, frame0, sym0, image), "reload-swap")

    # 3. Non-zero byte inside a masked relocation placeholder slot.
    patched = bytearray(raw0)
    patched[102] = 0x01
    expect_fail(lambda: verify_one(spec0, bytes(patched), rels0, frame0, sym0, image), "nonzero-placeholder")

    # 4. Dropped relocation field.
    expect_fail(lambda: verify_one(spec0, raw0, rels0[:-1], frame0, sym0, image), "dropped-reloc")

    # 5. Wrong relocation type.
    bad_rels = copy.deepcopy(rels0)
    bad_rels[0]["kind"] = 4
    expect_fail(lambda: verify_one(spec0, raw0, bad_rels, frame0, sym0, image), "wrong-reloc-kind")

    # 6. Crossed layout (timed object compared against recording VA 0x523ff20).
    expect_fail(lambda: verify_one(SPECS[1], raw0, rels0, frame0, sym0, image), "crossed-layout")

    # 7. Tampered unwind LSDA call-site offset and raw LSDA byte.
    bad_frame = copy.deepcopy(frame0)
    bad_frame["sites"][0][0] += 1
    expect_fail(lambda: verify_one(spec0, raw0, rels0, bad_frame, sym0, image), "tampered-lsda-site")
    bad_lsda = copy.deepcopy(frame0)
    lsda_b = bytearray(bytes.fromhex(bad_lsda["lsda"]))
    lsda_b[0] ^= 0x01
    bad_lsda["lsda"] = lsda_b.hex()
    expect_fail(lambda: verify_one(spec0, raw0, rels0, bad_lsda, sym0, image), "tampered-lsda-bytes")

    # 8. Tampered unwind CFA byte.
    bad_cfa = copy.deepcopy(frame0)
    cfa_b = bytearray(bytes.fromhex(bad_cfa["cfa"]))
    cfa_b[0] ^= 0x01
    bad_cfa["cfa"] = cfa_b.hex()
    expect_fail(lambda: verify_one(spec0, raw0, rels0, bad_cfa, sym0, image), "tampered-cfa")

    # 9. Tampered unwind digest against unwind_registry.validate_unwind_record.
    bad_u = dict(rec0["unwind"])
    bad_u.pop("frame")
    bad_u.pop("call_sites")
    bad_u["record"] = "0" * 16
    expect_fail(lambda: ur.validate_unwind_record(bad_u, spec0["start"], image), "tampered-unwind-digest")

    return controls_rejected


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--check", action="store_true", help="Verify stored bodies.bin, records.json, and registry")
    ap.add_argument("--rebuild", action="store_true", help="Run dual clean offline rebuilds + compiler controls")
    ap.add_argument("--self-test", action="store_true", help="Run negative corruption controls")
    ap.add_argument("--update", action="store_true", help="Write bodies.bin and records.json from dual rebuild")
    ap.add_argument("--skip-registry", action="store_true", help="Skip registry assertions (used before register.py)")
    args = ap.parse_args(argv)

    if not (args.check or args.rebuild or args.self_test or args.update):
        args.check = True

    image = uc.load_target()

    if args.update or args.rebuild:
        from build import compile_controls, compile_dual, rustc_version

        ver = rustc_version()
        pair = compile_dual(extract_strict)
        ctrls = compile_controls(extract_any)
        blob, doc = build_report(pair, ctrls, image, ver)
        if args.update:
            (HERE / "bodies.bin").write_bytes(blob)
            (HERE / "records.json").write_text(json.dumps(doc, indent=2) + "\n")
            print(f"UPDATE OK: wrote bodies.bin ({len(blob)} B, {doc['bodies_sha256'][:16]}) and records.json")
        if args.rebuild:
            stored_blob, stored_doc = load_stored()
            need(blob == stored_blob, "rebuilt bodies.bin differs from committed bodies.bin")
            need(doc == stored_doc, "rebuilt records.json differs from committed records.json")
            print(
                f"REBUILD OK: dual pass A == pass B == committed bodies.bin "
                f"({doc['bodies_sha256'][:16]}, 2 x {SIZE} B, 0 non-reloc diffs; "
                f"controls: control_gt=2 diffs [0x3ae, 0x3b3], control_default_phi={CONTROL_DEFAULT_PHI_SIZE} B)"
            )

    if args.check:
        _, doc = check_stored(image, check_registry=not args.skip_registry)
        r0, r1 = doc["records"]
        print(
            f"CHECK OK: 0x523f7f0 ({r0['equal_non_relocation_bytes']}/{r0['non_relocation_bytes']} non-reloc, "
            f"{r0['raw_equal_bytes']}/{SIZE} raw, {len(r0['relocations'])} relocs, {r0['capstone_insns']} insns, "
            f"unwind {r0['unwind']['result']} {r0['unwind']['record']} FDE={r0['unwind']['fde_bytes']}B "
            f"LSDA={r0['unwind']['lsda_bytes']}B/{r0['unwind']['call_sites']} sites) & "
            f"0x523ff20 ({r1['equal_non_relocation_bytes']}/{r1['non_relocation_bytes']} non-reloc, "
            f"{r1['raw_equal_bytes']}/{SIZE} raw, {len(r1['relocations'])} relocs, {r1['capstone_insns']} insns, "
            f"unwind {r1['unwind']['result']} {r1['unwind']['record']} FDE={r1['unwind']['fde_bytes']}B "
            f"LSDA={r1['unwind']['lsda_bytes']}B/{r1['unwind']['call_sites']} sites)"
        )

    if args.self_test:
        n = run_self_test(image)
        print(f"SELF-TEST OK: {n}/{n} negative corruption controls rejected")


if __name__ == "__main__":
    main()
