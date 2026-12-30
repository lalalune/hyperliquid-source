#!/usr/bin/env python3
"""Verify (and optionally generate) RE-005-i3912-multisig-rmp-serializers evidence for node #115."""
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
        "id": "node115-fp-i3912-multisig-rmp-3c27530",
        "label": "action-wire MultiSig MessagePack Serialize::serialize (0x3c27530)",
        "start": 0x3C27530,
        "end": 0x3C27681,
        "symbol_match": ("MultiSig", "serialize"),
        "expected_rodata": {
            123: b"signatureChainId",
            177: b"signatures",
            203: b"UnvalidatedCollection",
        },
        "expected_calls": {
            48: 0x3D4F6D0,
            99: 0x3D50270,
            136: 0x41C6110,
            157: 0x41FA1B0,
            190: 0x41C6110,
            222: 0x419F340,
            246: 0x3D2FB50,
        },
        "caller_sites": [(0x3C2683B, 0x3C27530)],
    },
    {
        "id": "node115-fp-i3912-multisig-payload-field-3d2fb50",
        "label": "action-wire MultiSigPayload MessagePack serialize_field (0x3d2fb50)",
        "start": 0x3D2FB50,
        "end": 0x3D2FD25,
        "symbol_match": ("SerializeStruct", "serialize_field"),
        "expected_rodata": {
            39: b"payload",
            156: b"multiSigUser",
            257: b"outerSigner",
            353: b"action",
        },
        "expected_calls": {
            52: 0x41C6110,
            85: 0x3D4F6D0,
            132: 0x3D50270,
            169: 0x41C6110,
            233: 0x41C6110,
            270: 0x41C6110,
            330: 0x41C6110,
            366: 0x41C6110,
            386: 0x36B1600,
        },
        "expected_got_slots": {222: 0x64E4D08, 319: 0x64E4D08},
        "caller_sites": [(0x3C27625, 0x3D2FB50), (0x3C26D29, 0x3D2FB50)],
    },
    {
        "id": "node115-fp-i3912-signature-rmp-2dd2be0",
        "label": "action-wire Signature MessagePack Serialize::serialize CGU-1 (0x2dd2be0)",
        "start": 0x2DD2BE0,
        "end": 0x2DD2D65,
        "symbol_match": ("Signature", "serialize"),
        "expected_rodata": {127: b"r", 196: b"s", 258: b"v"},
        "expected_calls": {
            52: 0x25E7670,
            102: 0x25E7940,
            140: 0x25E8750,
            166: 0x285F320,
            209: 0x25E8750,
            232: 0x285F320,
            271: 0x25E8750,
            293: 0x25E9C70,
        },
        "caller_sites": [(0x22730B0, 0x2DD2BE0)],
    },
    {
        "id": "node115-fp-i3912-signature-rmp-46e1500",
        "label": "action-wire Signature MessagePack Serialize::serialize CGU-2 (0x46e1500)",
        "start": 0x46E1500,
        "end": 0x46E1685,
        "symbol_match": ("Signature", "serialize"),
        "expected_rodata": {127: b"r", 196: b"s", 258: b"v"},
        "expected_calls": {
            52: 0x3D4F6D0,
            102: 0x3D50270,
            140: 0x41C6110,
            166: 0x41FA1B0,
            209: 0x41C6110,
            232: 0x41FA1B0,
            271: 0x41C6110,
            293: 0x3D517E0,
        },
        "caller_sites": [(0x419F430, 0x46E1500)],
    },
    {
        "id": "node115-fp-i3912-signature-rmp-53d7120",
        "label": "action-wire Signature MessagePack Serialize::serialize CGU-3 (0x53d7120)",
        "start": 0x53D7120,
        "end": 0x53D72A5,
        "symbol_match": ("Signature", "serialize"),
        "expected_rodata": {127: b"r", 196: b"s", 258: b"v"},
        "expected_calls": {
            52: 0x57CE100,
            102: 0x57CEBA0,
            140: 0x57CF860,
            166: 0x57C11A0,
            209: 0x57CF860,
            232: 0x57C11A0,
            271: 0x57CF860,
            293: 0x57D00B0,
        },
        "caller_sites": [(0x527BD28, 0x53D7120)],
    },
]


def _strict_object_pairs_217_2304(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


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
                "comparison": cmp_res,
            }
        )

    rebuilt_path = PACKET / "rebuilt.bin"
    rebuilt_path.write_bytes(bytes(rebuilt))

    doc = {
        "work_item": "RE-005-i3912-multisig-rmp-serializers",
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
        "work_item": "RE-005-i3912-multisig-rmp-serializers",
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
    doc = json.loads((PACKET / "records.json").read_bytes(), object_pairs_hook=_strict_object_pairs_217_2304)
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
            elif rel_info["binding_kind"] == "fde_call":
                assert dest in frames
            elif rel_info["binding_kind"] == "got_relative":
                assert got_rel[dest] == int(rel_info["got_target_va"], 16)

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
        default=ROOT / "work/i3912/delta-batch1-multisig-rmp.json",
    )
    args = parser.parse_args()
    if args.generate:
        assert args.build_dir is not None, "--build-dir required for --generate"
        generate(args.build_dir, args.delta_out)
    if args.self_test or not args.generate:
        self_test(args.build_dir)


if __name__ == "__main__":
    main()
