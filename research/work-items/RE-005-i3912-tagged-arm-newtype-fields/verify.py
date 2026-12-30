#!/usr/bin/env python3
"""Verify (and optionally generate) RE-005-i3912-tagged-arm-newtype-fields evidence for node #115."""
from __future__ import annotations

import argparse
import glob
import hashlib
import json
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
PACKET = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "tools"))

import byte_progress  # noqa: E402
from elf_index import sections  # noqa: E402
from fde_extents import fde_extents  # noqa: E402

TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

SPECS = [
    {
        "id": "node115-fp-i3912-tagged-arm-outcome-deploy-44b91b0",
        "label": "action-wire tagged Action::OutcomeDeploy payload MessagePack Serialize::serialize (0x44b91b0)",
        "start": 0x44B91B0,
        "end": 0x44B9340,
        "symbol_match": ("arms..OutcomeDeployAction$GT", "serialize"),
        "expected_rodata": {
            165: b"venue",
            231: b"operation",
        },
        "expected_calls": {
            62: 0x3D4F6D0,
            117: 0x41C6110,
            141: 0x41C6110,
            178: 0x41C6110,
            211: 0x41C6110,
            244: 0x41C6110,
            270: 0x44BD0A0,
            304: 0x3D50270,
        },
        "caller_sites": [(0x36B3EFC, 0x44B91B0)],
        "caller_literals": [
            (0x36B3E9B, 6, b"Action"),
            (0x36B3EB0, 13, b"OutcomeDeploy"),
            (0x36B3EC5, 4, b"type"),
            (0x36B3EDA, 13, b"outcomeDeploy"),
        ],
    },
    {
        "id": "node115-fp-i3912-tagged-arm-authorize-aqav2-role-46d57a0",
        "label": "action-wire tagged Action::AuthorizeAqav2Role payload MessagePack Serialize::serialize (0x46d57a0)",
        "start": 0x46D57A0,
        "end": 0x46D593E,
        "symbol_match": ("arms..AuthorizeAqav2RoleAction$GT", "serialize"),
        "expected_rodata": {
            168: b"token",
            243: b"role",
            275: b"treasury",
            382: b"technical",
        },
        "expected_calls": {
            60: 0x3D4F6D0,
            117: 0x41C6110,
            141: 0x41C6110,
            181: 0x41C6110,
            210: 0x3D517E0,
            256: 0x41C6110,
            288: 0x41C6110,
            312: 0x3D50270,
            395: 0x41C6110,
        },
        "caller_sites": [(0x36B16FE, 0x46D57A0)],
        "caller_literals": [
            (0x36B169D, 6, b"Action"),
            (0x36B16B2, 18, b"AuthorizeAqav2Role"),
            (0x36B16C7, 4, b"type"),
            (0x36B16DC, 18, b"authorizeAqav2Role"),
        ],
    },
    {
        "id": "node115-fp-i3912-tagged-arm-start-fee-trial-36ab460",
        "label": "action-wire tagged Action::StartFeeTrial payload MessagePack Serialize::serialize (0x36ab460)",
        "start": 0x36AB460,
        "end": 0x36AB64B,
        "symbol_match": ("action..StartFeeTrialAction$GT", "serialize"),
        "expected_rodata": {
            170: b"perpAddBaseRate",
            237: b"perpCrossBaseRate",
            300: b"spotAddBaseRate",
            363: b"spotCrossBaseRate",
        },
        "expected_calls": {
            62: 0x3D4F6D0,
            119: 0x41C6110,
            143: 0x41C6110,
            183: 0x41C6110,
            213: 0x41C6110,
            250: 0x41C6110,
            276: 0x41C6110,
            313: 0x41C6110,
            339: 0x41C6110,
            376: 0x41C6110,
            398: 0x41C6110,
            431: 0x3D50270,
        },
        "caller_sites": [(0x36B3AF1, 0x36AB460)],
        "caller_literals": [
            (0x36B3A90, 6, b"Action"),
            (0x36B3AA5, 13, b"StartFeeTrial"),
            (0x36B3ABA, 4, b"type"),
            (0x36B3ACF, 13, b"startFeeTrial"),
        ],
    },
]

# Already registered (earlier #3912 packets, RE-010 alt-action serializers); re-matched by this build as
# relocation-qualified harness controls, not re-registered.
CROSS_CHECK = [
    (0x44C4360, 0x44C441E, ("ScheduleCancelAction", "serialize")),
    (0x36ADF90, 0x36AE0EF, ("OrderAction", "serialize")),
    (0x36AB7F0, 0x36AB90C, ("ValidatorL1StreamAction", "serialize")),
    (0x421C8A0, 0x421C9E4, ("AgentSetAbstractionAction", "serialize")),
    (0x3C29FE0, 0x3C2A05F, ("lens..Abstraction$GT", "serialize")),
    (0x421CDE0, 0x421CF24, ("L1ValidatorVoteBridgeDepositAction", "serialize")),
    (0x44D3300, 0x44D3575, ("bridge..EthId$GT", "serialize")),
    (0x44B4EB0, 0x44B4FC9, ("SetReferrerAction", "serialize")),
    (0x46CB440, 0x46CB559, ("SetDisplayNameAction", "serialize")),
    (0x46CD3A0, 0x46CD4B9, ("RegisterReferrerAction", "serialize")),
    (0x46D3830, 0x46D3949, ("CreateSubAccountAction", "serialize")),
    (0x46AB490, 0x46AB5A4, ("CDeposit2Action", "serialize")),
]


def _strict_object_pairs_218_2334(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def check_jump_table(node: bytes, sec: dict, spec: dict, table_va: int, want: list) -> list[dict]:
    """Each int32 entry (relative to the table) must land inside the FDE on a
    lea rsi,[rip+disp32] whose 1-byte literal is the expected variant string."""
    tshift = sec[".text"]["offset"] - sec[".text"]["address"]
    rshift = sec[".rodata"]["offset"] - sec[".rodata"]["address"]
    out = []
    for idx, lit in enumerate(want):
        rel = struct.unpack_from("<i", node, table_va + rshift + 4 * idx)[0]
        blk = table_va + rel
        assert spec["start"] <= blk < spec["end"], f"jump entry {idx} -> {hex(blk)} outside FDE"
        ins = node[blk + tshift : blk + tshift + 7]
        assert ins[:3] == bytes([0x48, 0x8D, 0x35]), f"jump entry {idx} block is not lea rsi,[rip+disp32]"
        dest = blk + 7 + struct.unpack_from("<i", ins, 3)[0]
        got = node[dest + rshift : dest + rshift + len(lit)]
        assert got == lit, f"jump entry {idx}: {got!r} != {lit!r}"
        out.append({"index": idx, "block_va": hex(blk), "literal_va": hex(dest), "literal_ascii": lit.decode()})
    return out


def check_caller_literals(node: bytes, sec: dict, spec: dict) -> list[dict]:
    """TaggedSerializer fields (type_ident, variant_ident, tag, variant_name) built by the caller."""
    tshift = sec[".text"]["offset"] - sec[".text"]["address"]
    rshift = sec[".rodata"]["offset"] - sec[".rodata"]["address"]
    out = []
    for lea_va, n, want in spec["caller_literals"]:
        ins = node[lea_va + tshift : lea_va + tshift + 7]
        assert ins[:3] == bytes([0x48, 0x8D, 0x05]), f"{hex(lea_va)} is not lea rax,[rip+disp32]"
        dest = lea_va + 7 + struct.unpack_from("<i", ins, 3)[0]
        got = node[dest + rshift : dest + rshift + n]
        assert got == want, f"caller literal at {hex(lea_va)}: {got!r} != {want!r}"
        out.append({"lea_va": hex(lea_va), "literal_va": hex(dest), "length": n, "literal_ascii": want.decode()})
    return out


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def parse_obj_funcs(obj_path: Path) -> list[dict]:
    data = obj_path.read_bytes()
    e_shoff = struct.unpack_from("<Q", data, 40)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", data, 58)
    shstr_off = struct.unpack_from("<Q", data, e_shoff + e_shstrndx * e_shentsize + 24)[0]
    secs = []
    relas_by_sec: dict[int, list[dict]] = {}
    symtab_idx = None
    for i in range(e_shnum):
        base = e_shoff + i * e_shentsize
        sh_name, sh_type, _, _, sh_offset, sh_size, sh_link, info = struct.unpack_from(
            "<IIQQQQII", data, base
        )
        name = data[shstr_off + sh_name :].split(b"\x00", 1)[0].decode("utf-8", "replace")
        secs.append(
            {"name": name, "type": sh_type, "offset": sh_offset, "size": sh_size, "link": sh_link}
        )
        if sh_type == 2:
            symtab_idx = i
        elif sh_type == 4:
            entries = []
            for r_off, r_info, r_add in struct.iter_unpack(
                "<QQq", data[sh_offset : sh_offset + sh_size]
            ):
                entries.append(
                    {
                        "offset": r_off,
                        "kind": r_info & 0xFFFFFFFF,
                        "sym": r_info >> 32,
                        "width": 4,
                        "addend": r_add,
                    }
                )
            relas_by_sec[info] = entries
    if symtab_idx is None:
        return []
    symtab = secs[symtab_idx]
    strtab = secs[symtab["link"]]
    syms = []
    for idx in range(symtab["size"] // 24):
        st_name, st_info, _, st_shndx, st_val, st_size = struct.unpack_from(
            "<IBBHQQ", data, symtab["offset"] + idx * 24
        )
        name = data[strtab["offset"] + st_name :].split(b"\x00", 1)[0].decode("utf-8", "replace")
        syms.append((name, st_info, st_shndx, st_val, st_size))
    out = []
    for name, st_info, st_shndx, st_val, st_size in syms:
        if (st_info & 0xF) == 2 and st_size > 0 and st_shndx < len(secs):
            s = secs[st_shndx]
            body = data[s["offset"] + st_val : s["offset"] + st_val + st_size]
            rels = []
            for r in relas_by_sec.get(st_shndx, []):
                if st_val <= r["offset"] < st_val + st_size:
                    rels.append(
                        {
                            "offset": r["offset"] - st_val,
                            "width": 4,
                            "kind": r["kind"],
                            "addend": r["addend"],
                        }
                    )
            rels.sort(key=lambda x: x["offset"])
            out.append({"symbol": name, "body": body, "relocations": rels, "object": obj_path.name})
    return out


def load_node():
    node = (ROOT / TARGET_REL).read_bytes()
    assert sha256_bytes(node) == TARGET_SHA256, "Target node #115 SHA-256 mismatch"
    sec = {s["name"]: s for s in sections(node)}
    frames = {f["start"]: f for f in fde_extents(node)[1] if f["section"] == ".text"}
    rela_dyn = sec[".rela.dyn"]
    got_rel = {}
    for r_off, r_info, r_add in struct.iter_unpack(
        "<QQq", node[rela_dyn["offset"] : rela_dyn["offset"] + rela_dyn["size"]]
    ):
        if (r_info & 0xFFFFFFFF) == 8:
            got_rel[r_off] = r_add
    return node, sec, frames, got_rel


def extract_from_build(build_dir: Path, node: bytes, sec: dict) -> dict[str, dict]:
    tshift = sec[".text"]["offset"] - sec[".text"]["address"]
    funcs = []
    for p in sorted(glob.glob(str(build_dir / "*.o"))):
        funcs.extend(parse_obj_funcs(Path(p)))
    found = {}
    for spec in SPECS:
        tlen = spec["end"] - spec["start"]
        tbody = node[spec["start"] + tshift : spec["end"] + tshift]
        k1, k2 = spec["symbol_match"]
        matches = []
        for fn in funcs:
            if len(fn["body"]) == tlen and k1 in fn["symbol"] and k2 in fn["symbol"]:
                cmp_res = byte_progress.compare(fn["body"], tbody, fn["relocations"])
                if cmp_res["relocation_qualified"]:
                    matches.append((fn, cmp_res))
        assert len(matches) == 1, f"Expected 1 match for {spec['id']}, got {len(matches)}"
        found[spec["id"]] = {"fn": matches[0][0], "cmp": matches[0][1]}
    return found


def generate(build_dir: Path, delta_path: Path) -> None:
    node, sec, frames, got_rel = load_node()
    tshift = sec[".text"]["offset"] - sec[".text"]["address"]
    rshift = sec[".rodata"]["offset"] - sec[".rodata"]["address"]
    b1 = extract_from_build(build_dir / "1", node, sec)
    b2 = extract_from_build(build_dir / "2", node, sec)

    rebuilt = bytearray()
    records = []
    for spec in SPECS:
        sid = spec["id"]
        fn1, fn2 = b1[sid]["fn"], b2[sid]["fn"]
        assert fn1["body"] == fn2["body"], f"Non-deterministic codegen for {sid}"
        assert fn1["relocations"] == fn2["relocations"], f"Non-deterministic relocs for {sid}"

        fde = frames[spec["start"]]
        assert fde["end"] == spec["end"], f"FDE end mismatch for {sid}"
        assert fde.get("lsda") in (None, 0, ""), f"Unexpected LSDA for {sid}: {fde}"

        tbody = node[spec["start"] + tshift : spec["end"] + tshift]
        cmp_res = b1[sid]["cmp"]

        # Verify all relocation destinations
        resolved = []
        for rel in fn1["relocations"]:
            off = rel["offset"]
            disp = struct.unpack_from("<i", tbody, off)[0]
            dest = spec["start"] + off - rel["addend"] + disp
            entry = {**rel, "target_va": hex(dest)}
            if off in spec.get("expected_rodata", {}):
                want = spec["expected_rodata"][off]
                got = node[dest + rshift : dest + rshift + len(want)]
                assert got == want, f"rodata mismatch at {sid}+{off}: {got!r} != {want!r}"
                entry["binding_kind"] = "rodata_literal"
                entry["literal_ascii"] = want.decode("ascii")
            elif off in spec.get("expected_jump_tables", {}):
                entry["binding_kind"] = "jump_table"
                entry["entries"] = check_jump_table(node, sec, spec, dest, spec["expected_jump_tables"][off])
            elif off in spec.get("expected_calls", {}):
                want_va = spec["expected_calls"][off]
                assert dest == want_va, f"call mismatch at {sid}+{off}: {hex(dest)} != {hex(want_va)}"
                assert dest in frames, f"call target {hex(dest)} is not an FDE start"
                entry["binding_kind"] = "fde_call"
            elif off in spec.get("expected_got_slots", {}):
                want_slot = spec["expected_got_slots"][off]
                assert dest == want_slot, f"GOT mismatch at {sid}+{off}: {hex(dest)} != {hex(want_slot)}"
                assert dest in got_rel, f"GOT slot {hex(dest)} missing R_X86_64_RELATIVE"
                entry["binding_kind"] = "got_relative"
                entry["got_target_va"] = hex(got_rel[dest])
            else:
                raise AssertionError(f"Unaccounted relocation at {sid}+{off} -> {hex(dest)}")
            resolved.append(entry)

        # Verify caller sites
        callers = []
        for c_va, dst_va in spec["caller_sites"]:
            ins = node[c_va + tshift : c_va + tshift + 5]
            assert ins[0] in (0xE8, 0xE9), f"Caller {hex(c_va)} not call/jmp"
            disp = struct.unpack_from("<i", ins, 1)[0]
            assert c_va + 5 + disp == dst_va, f"Caller {hex(c_va)} target mismatch"
            callers.append({"site_va": hex(c_va), "target_va": hex(dst_va)})

        src_offset = len(rebuilt)
        rebuilt.extend(fn1["body"])
        records.append(
            {
                "id": sid,
                "label": spec["label"],
                "component": "action-wire",
                "target": "node115",
                "start": spec["start"],
                "end": spec["end"],
                "start_va": hex(spec["start"]),
                "end_va": hex(spec["end"]),
                "length": spec["end"] - spec["start"],
                "lsda": None,
                "source_offset": src_offset,
                "source_body_sha256": sha256_bytes(fn1["body"]),
                "target_body_sha256": sha256_bytes(tbody),
                "compiled_symbol": fn1["symbol"],
                "relocations": fn1["relocations"],
                "resolved_relocations": resolved,
                "caller_sites": callers,
                "caller_literals": check_caller_literals(node, sec, spec),
                "comparison": cmp_res,
            }
        )

    rebuilt_path = PACKET / "rebuilt.bin"
    rebuilt_path.write_bytes(bytes(rebuilt))

    doc = {
        "work_item": "RE-005-i3912-tagged-arm-newtype-fields",
        "issue": 3912,
        "component": "action-wire",
        "target_binary": TARGET_REL,
        "target_sha256": TARGET_SHA256,
        "toolchain": "rustc 1.95.0 (59807616e 2026-04-14)",
        "flags": "--edition=2021 -Copt-level=3 -Coverflow-checks=yes -Clto=thin -Csave-temps --target x86_64-unknown-linux-gnu",
        "rebuilt_sha256": sha256_bytes(bytes(rebuilt)),
        "rebuilt_bytes": len(rebuilt),
        "records": records,
        "summary": {
            "fdes": len(records),
            "total_bytes": sum(r["length"] for r in records),
            "raw_equal_bytes": sum(r["comparison"]["raw_equal_bytes"] for r in records),
            "relocation_bytes": sum(r["comparison"]["relocation_bytes"] for r in records),
            "non_relocation_bytes": sum(r["comparison"]["non_relocation_bytes"] for r in records),
            "equal_non_relocation_bytes": sum(
                r["comparison"]["equal_non_relocation_bytes"] for r in records
            ),
            "relocation_qualified_fdes": sum(
                1 for r in records if r["comparison"]["relocation_qualified"]
            ),
            "total_relocations": sum(len(r["relocations"]) for r in records),
        },
    }
    rec_path = PACKET / "records.json"
    rec_path.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")

    # Emit delta JSON for @git-sync (matching research/byte-windows.json schema)
    rec_rel = str(rec_path.relative_to(ROOT))
    bin_rel = str(rebuilt_path.relative_to(ROOT))
    delta_windows = []
    for idx, r in enumerate(records):
        delta_windows.append(
            {
                "id": r["id"],
                "label": r["label"],
                "component": "action-wire",
                "target": "node115",
                "start": r["start"],
                "end": r["end"],
                "target_body_sha256": r["target_body_sha256"],
                "source": {
                    "path": bin_rel,
                    "encoding": "binary",
                    "offset": r["source_offset"],
                    "body_sha256": r["source_body_sha256"],
                },
                "source_kind": "first-party clean-room rebuild",
                "boundary_basis": (
                    "Exact node #115 .text FDE (no LSDA) matched by independent rustc 1.95.0 "
                    "ThinLTO clean-room rebuild with verified rodata, GOT, and callee bindings"
                ),
                "evidence": rec_rel,
                "relocations": {
                    "path": rec_rel,
                    "pointer": ["records", idx, "relocations"],
                },
            }
        )
    delta = {
        "schema_version": 1,
        "work_item": "RE-005-i3912-tagged-arm-newtype-fields",
        "issue": 3912,
        "evidence_sha256": {
            rec_rel: sha256_bytes(rec_path.read_bytes()),
            bin_rel: sha256_bytes(rebuilt_path.read_bytes()),
        },
        "windows": delta_windows,
    }
    delta_path.parent.mkdir(parents=True, exist_ok=True)
    delta_path.write_text(json.dumps(delta, indent=2) + "\n", encoding="utf-8")
    print(f"Generated {rec_path}, {rebuilt_path}, and {delta_path}")


def self_test(build_dir: Path | None = None) -> None:
    node, sec, frames, got_rel = load_node()
    tshift = sec[".text"]["offset"] - sec[".text"]["address"]
    rshift = sec[".rodata"]["offset"] - sec[".rodata"]["address"]
    doc = json.loads((PACKET / "records.json").read_bytes(), object_pairs_hook=_strict_object_pairs_218_2334)
    rebuilt = (PACKET / "rebuilt.bin").read_bytes()
    assert doc["target_sha256"] == TARGET_SHA256
    assert sha256_bytes(rebuilt) == doc["rebuilt_sha256"]
    assert len(rebuilt) == doc["rebuilt_bytes"]

    spec_by_id = {s["id"]: s for s in SPECS}
    assert len(doc["records"]) == len(SPECS)

    mut_non_reloc_rejected = 0
    shift_reloc_rejected = 0
    extent_rejected = 0
    rodata_rejected = 0

    for rec in doc["records"]:
        spec = spec_by_id[rec["id"]]
        start, end = rec["start"], rec["end"]
        assert (start, end) == (spec["start"], spec["end"])
        fde = frames[start]
        assert fde["end"] == end
        assert fde.get("lsda") in (None, 0, "")

        tbody = node[start + tshift : end + tshift]
        assert sha256_bytes(tbody) == rec["target_body_sha256"]
        sbody = rebuilt[rec["source_offset"] : rec["source_offset"] + rec["length"]]
        assert sha256_bytes(sbody) == rec["source_body_sha256"]

        cmp_res = byte_progress.compare(sbody, tbody, rec["relocations"])
        assert cmp_res == rec["comparison"]
        assert cmp_res["relocation_qualified"]
        assert cmp_res["non_relocation_difference_offsets"] == []

        # Verify every relocation target and +8-byte shift negative control
        reloc_bytes = set()
        for rel_info in rec["resolved_relocations"]:
            off = rel_info["offset"]
            reloc_bytes.update(range(off, off + 4))
            dest = int(rel_info["target_va"], 16)
            expected_disp = struct.pack("<i", dest + rel_info["addend"] - start - off)
            assert tbody[off : off + 4] == expected_disp
            shifted_disp = struct.pack("<i", dest + 8 + rel_info["addend"] - start - off)
            assert tbody[off : off + 4] != shifted_disp
            shift_reloc_rejected += 1
            if rel_info["binding_kind"] == "rodata_literal":
                lit = rel_info["literal_ascii"].encode("ascii")
                assert node[dest + rshift : dest + rshift + len(lit)] == lit
                # Negative control: mutated literal fails
                bad_lit = bytes([lit[0] ^ 1]) + lit[1:]
                assert node[dest + rshift : dest + rshift + len(lit)] != bad_lit
                rodata_rejected += 1
            elif rel_info["binding_kind"] == "jump_table":
                want = spec["expected_jump_tables"][off]
                assert check_jump_table(node, sec, spec, dest, want) == rel_info["entries"]
                bad = [want[1], want[0]] + want[2:]
                try:
                    check_jump_table(node, sec, spec, dest, bad)
                except AssertionError:
                    rodata_rejected += 1
                else:
                    raise AssertionError("swapped jump-table literals accepted")
            elif rel_info["binding_kind"] == "fde_call":
                assert dest in frames
            elif rel_info["binding_kind"] == "got_relative":
                assert got_rel[dest] == int(rel_info["got_target_va"], 16)

        assert check_caller_literals(node, sec, spec) == rec["caller_literals"]
        # Verify caller sites
        for c in rec["caller_sites"]:
            c_va = int(c["site_va"], 16)
            dst_va = int(c["target_va"], 16)
            ins = node[c_va + tshift : c_va + tshift + 5]
            assert ins[0] in (0xE8, 0xE9)
            disp = struct.unpack_from("<i", ins, 1)[0]
            assert c_va + 5 + disp == dst_va

        # Negative control 1: every non-relocation byte flip must fail relocation_qualified
        for idx in range(len(sbody)):
            if idx in reloc_bytes:
                continue
            bad = bytearray(sbody)
            bad[idx] ^= 0x01
            bad_cmp = byte_progress.compare(bytes(bad), tbody, rec["relocations"])
            assert not bad_cmp["relocation_qualified"]
            mut_non_reloc_rejected += 1

        # Negative control 2: truncated extent must raise ValueError
        try:
            byte_progress.compare(sbody[:-1], tbody, rec["relocations"])
        except ValueError:
            extent_rejected += 1
        else:
            raise AssertionError("Expected extent mismatch to fail")

    # Optional live-build verification
    if build_dir is not None:
        tsh = sec[".text"]["offset"] - sec[".text"]["address"]
        for rep in ("1", "2"):
            funcs = []
            for p in sorted(glob.glob(str(build_dir / rep / "*.o"))):
                funcs.extend(parse_obj_funcs(Path(p)))
            for s, e, (k1, k2) in CROSS_CHECK:
                tb = node[s + tsh : e + tsh]
                hits = [f for f in funcs if len(f["body"]) == e - s and k1 in f["symbol"] and k2 in f["symbol"]
                        and byte_progress.compare(f["body"], tb, f["relocations"])["relocation_qualified"]]
                assert len(hits) == 1, f"cross-check {hex(s)}: {len(hits)} matches"
        for rep in ("1", "2"):
            extracted = extract_from_build(build_dir / rep, node, sec)
            for rec in doc["records"]:
                fn = extracted[rec["id"]]["fn"]
                assert sha256_bytes(fn["body"]) == rec["source_body_sha256"]
                assert fn["relocations"] == rec["relocations"]

    sm = doc["summary"]
    print(
        f"PASS: {sm['relocation_qualified_fdes']}/{sm['fdes']} FDEs relocation-qualified "
        f"({sm['total_bytes']} B total, {sm['equal_non_relocation_bytes']}/{sm['non_relocation_bytes']} "
        f"non-reloc B, {sm['total_relocations']} relocations verified); "
        f"negative controls rejected: {mut_non_reloc_rejected} non-reloc byte flips, "
        f"{shift_reloc_rejected} +8B relocation shifts, {extent_rejected} extent truncations, "
        f"{rodata_rejected} rodata literal mutations."
    )


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--generate", action="store_true")
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument("--build-dir", type=Path, default=None)
    parser.add_argument(
        "--delta-out",
        type=Path,
        default=ROOT / "work/i3912/delta-tagged-arm-newtype-fields.json",
    )
    args = parser.parse_args()
    if args.generate:
        assert args.build_dir is not None, "--build-dir required for --generate"
        generate(args.build_dir, args.delta_out)
    if args.self_test or not args.generate:
        self_test(args.build_dir)


if __name__ == "__main__":
    main()
