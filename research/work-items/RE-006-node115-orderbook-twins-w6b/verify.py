#!/usr/bin/env python3
"""Verify RE-006 #3915 Wave 6b orderbook functions against node #115.

Static verification only: neither artifacts/node/115/hl-node nor the cdylib probes are executed.

  verify.py                 recheck bodies.bin, census.json, shard, registry pins, and MANIFEST.sha256
  verify.py --self-test     the same, plus exhaustive negative controls
  verify.py --rebuild       also rebuild the pure-std harness twice offline (empty CARGO_HOME) and compare
  verify.py --write         rebuild twice offline, write bodies.bin, census.json, shard, and registry pins
"""
import argparse
import hashlib
import json
import os
import struct
import subprocess
import sys
import tempfile
from pathlib import Path
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
REL = HERE.relative_to(ROOT).as_posix()
SHARD_REL = "research/byte-windows/node115-orderbook-twins-w6b.json"
SHARD_PATH = ROOT / SHARD_REL
REGISTRY_PATH = ROOT / "research/byte-windows.json"
TARGET_PATH = ROOT / "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

sys.path.insert(0, str(ROOT / "tools"))
import byte_progress as bp  # noqa: E402
from fde_extents import fde_extents  # noqa: E402
import unwind_compare_115 as uc  # noqa: E402
import unwind_registry as ur  # noqa: E402

TARGETS = [
    {
        "id": "node115-i3915-orderbook-pair-emap-ref-22f6d50",
        "role": "pair_emap_ref_flip_users",
        "label": "Orderbook perpetual matching Pair::emap_ref flip-user collector (0x22f6d50)",
        "start": 0x22F6D50,
        "end": 0x22F71D2,
        "probe_prefix": "flip_probe.",
        "symbol_needle": "emap_ref",
        "expected_unwind": "padding",
        "boundary_basis": (
            "Complete #115 .eh_frame FDE equal to one rustc 1.95.0 ThinLTO STT_FUNC outside 12 verified RELA fields; "
            ".eh_frame CFA matches up to trailing DW_CFA_nop padding (no LSDA)"
        ),
        "expected_relocs": {
            0x0CA: ("got_import", "memcmp"),
            0x1AB: ("fde", 0x26DC590),
            0x27D: ("got_import", "memcmp"),
            0x360: ("fde", 0x26DC590),
            0x40A: ("location", "l1/src/qtys/impl_sz.rs:39:1"),
            0x419: ("got_relative_fde", 0x4524E40),
            0x43F: ("location", "l1/src/qtys/impl_sz.rs:39:1"),
            0x44E: ("got_relative_fde", 0x4524E40),
            0x460: ("rodata_str", "called `Result::unwrap()` on an `Err` value"),
            0x467: ("vtable", 0x6484120),
            0x46E: ("location", "l1/src/qtys/mod.rs:848:1"),
            0x47E: ("got_relative_fde", 0x1680C30),
        },
    },
    {
        "id": "node115-i3915-orderbook-spot-twap-slice-wide-5a124d0",
        "role": "spot_twap_slice_reply_wide",
        "label": "Orderbook spot TWAP slice reply, first copy calling 0x5a13f70 (0x5a124d0)",
        "start": 0x5A124D0,
        "end": 0x5A12B49,
        "probe_prefix": "twap_probe.",
        "symbol_needle": "15slice_spot_wide17h",
        "expected_unwind": "equal",
        "boundary_basis": (
            "Complete #115 .eh_frame FDE equal to one rustc 1.95.0 ThinLTO STT_FUNC outside 30 verified RELA fields; "
            "exact .eh_frame CFA/CIE/personality/LSDA match"
        ),
        "expected_relocs": {
            0x05A: ("fde", 0x4DC2040),
            0x062: ("fde", 0x4DA7360),
            0x0F0: ("fde", 0x57F36B0),
            0x19B: ("vtable", 0x64B80B8),
            0x1B4: ("got_relative_fde", 0x41C9B70),
            0x27E: ("fde", 0x5A13F70),
            0x295: ("fde", 0x4E4C690),
            0x2C9: ("fde", 0x5182640),
            0x3BA: ("got_relative_fde", 0x5962310),
            0x3D8: ("got_import", "memcpy"),
            0x3F7: ("fde", 0x5A10560),
            0x475: ("fde", 0x5A4A6F0),
            0x4A5: ("got_relative_fde", 0x4524E40),
            0x502: ("location", "l1/src/qtys/mod.rs:831:1"),
            0x55F: ("location", "l1/src/qtys/mod.rs:833:1"),
            0x5B1: ("location", "l1/src/qtys/mod.rs:831:1"),
            0x5B9: ("got_relative_fde", 0x4524E40),
            0x5D3: ("location", "l1/src/qtys/mod.rs:833:1"),
            0x5DB: ("got_relative_fde", 0x4524E40),
            0x5F5: ("rodata_str", "a Display implementation returned an error unexpectedly"),
            0x5FC: ("vtable", 0x64B8358),
            0x603: ("location", "library/alloc/src/string.rs:2916:14"),
            0x613: ("got_relative_fde", 0x1680C30),
            0x625: ("fde", 0x5948DB0),
            0x62D: ("got_relative_fde", 0x1680CAB),
            0x643: ("got_relative_fde", 0x635DE30),
            0x64B: ("plt_stub", 0x63F0A50),
            0x660: ("plt_stub", 0x63F0A50),
            0x66D: ("got_relative_fde", 0x635DE30),
            0x675: ("plt_stub", 0x63F0A50),
        },
    },
    {
        "id": "node115-i3915-orderbook-spot-twap-slice-5a12b50",
        "role": "spot_twap_slice_reply_state",
        "label": "Orderbook spot TWAP slice reply, second copy calling 0x5a14c30 (0x5a12b50)",
        "start": 0x5A12B50,
        "end": 0x5A131C9,
        "probe_prefix": "twap_probe.",
        "symbol_needle": "10slice_spot17h",
        "expected_unwind": "equal",
        "boundary_basis": (
            "Complete #115 .eh_frame FDE equal to one rustc 1.95.0 ThinLTO STT_FUNC outside 30 verified RELA fields; "
            "exact .eh_frame CFA/CIE/personality/LSDA match"
        ),
        "expected_relocs": {
            0x05A: ("fde", 0x4DC2040),
            0x062: ("fde", 0x4DA7360),
            0x0F0: ("fde", 0x57F36B0),
            0x19B: ("vtable", 0x64B80B8),
            0x1B4: ("got_relative_fde", 0x41C9B70),
            0x27E: ("fde", 0x5A14C30),
            0x295: ("fde", 0x4E4C690),
            0x2C9: ("fde", 0x5182640),
            0x3BA: ("got_relative_fde", 0x5962310),
            0x3D8: ("got_import", "memcpy"),
            0x3F7: ("fde", 0x5A10560),
            0x475: ("fde", 0x5A4A6F0),
            0x4A5: ("got_relative_fde", 0x4524E40),
            0x502: ("location", "l1/src/qtys/mod.rs:831:1"),
            0x55F: ("location", "l1/src/qtys/mod.rs:833:1"),
            0x5B1: ("location", "l1/src/qtys/mod.rs:831:1"),
            0x5B9: ("got_relative_fde", 0x4524E40),
            0x5D3: ("location", "l1/src/qtys/mod.rs:833:1"),
            0x5DB: ("got_relative_fde", 0x4524E40),
            0x5F5: ("rodata_str", "a Display implementation returned an error unexpectedly"),
            0x5FC: ("vtable", 0x64B8358),
            0x603: ("location", "library/alloc/src/string.rs:2916:14"),
            0x613: ("got_relative_fde", 0x1680C30),
            0x625: ("fde", 0x5948DB0),
            0x62D: ("got_relative_fde", 0x1680CAB),
            0x643: ("got_relative_fde", 0x635DE30),
            0x64B: ("plt_stub", 0x63F0A50),
            0x660: ("plt_stub", 0x63F0A50),
            0x66D: ("got_relative_fde", 0x635DE30),
            0x675: ("plt_stub", 0x63F0A50),
        },
    },
]


class Failed(Exception):
    pass


def need(cond, msg):
    if not cond:
        raise Failed(msg)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class Node115:
    def __init__(self):
        data = TARGET_PATH.read_bytes()
        need(sha256_bytes(data) == TARGET_SHA256, "target SHA-256 mismatch")
        self.data = data
        self.fdes = {row["start"]: row["end"] for row in fde_extents(data)[1]}
        self.uc = uc.load_target()
        self.loads = []
        self.rel_dyn = {}
        self.imp_dyn = {}
        with TARGET_PATH.open("rb") as f:
            ef = ELFFile(f)
            for seg in ef.iter_segments():
                if seg["p_type"] == "PT_LOAD":
                    self.loads.append((seg["p_vaddr"], seg["p_offset"], seg["p_filesz"]))
            rd = ef.get_section_by_name(".rela.dyn")
            dsym = ef.get_section_by_name(".dynsym")
            if rd and dsym:
                for r in rd.iter_relocations():
                    if r["r_info_type"] == 8:
                        self.rel_dyn[r["r_offset"]] = r["r_addend"]
                    elif r["r_info_sym"]:
                        self.imp_dyn[r["r_offset"]] = dsym.get_symbol(r["r_info_sym"]).name

    def read_va(self, va: int, size: int) -> bytes:
        for start, off, filesz in self.loads:
            if start <= va and va + size <= start + filesz:
                return self.data[off + (va - start):off + (va - start) + size]
        raise Failed(f"unmapped VA {va:#x}..{va + size:#x}")

    def verify_reloc_target(self, target_va: int, spec):
        kind, expected = spec
        if kind == "fde":
            need(target_va == expected and target_va in self.fdes, f"expected FDE {expected:#x}, got {target_va:#x}")
        elif kind == "got_import":
            got = self.imp_dyn.get(target_va)
            need(got == expected, f"expected GOT import {expected!r}, got {got!r} at {target_va:#x}")
        elif kind == "got_relative_fde":
            dest = self.rel_dyn.get(target_va)
            need(dest == expected and dest in self.fdes, f"expected GOT relative FDE {expected:#x}, got {dest} at {target_va:#x}")
        elif kind == "plt_stub":
            need(target_va == expected, f"expected PLT stub {expected:#x}, got {target_va:#x}")
            stub = self.read_va(target_va, 6)
            need(stub[:2] == b"\xff\x25", f"expected indirect jmp PLT stub at {target_va:#x}")
        elif kind == "rodata_str":
            raw = self.read_va(target_va, len(expected))
            need(raw == expected.encode("ascii"), f"expected rodata {expected!r}, got {raw!r} at {target_va:#x}")
        elif kind == "location":
            ptr = self.rel_dyn.get(target_va)
            need(ptr is not None, f"expected Location pointer at {target_va:#x}")
            sz, line, col = struct.unpack_from("<QII", self.read_va(target_va + 8, 16))
            path = self.read_va(ptr, sz).decode("utf-8")
            got = f"{path}:{line}:{col}"
            need(got.endswith(expected), f"expected Location ending {expected!r}, got {got!r} at {target_va:#x}")
        elif kind == "vtable":
            need(target_va == expected, f"expected vtable {expected:#x}, got {target_va:#x}")
            raw = self.read_va(target_va, 32)
            need(len(raw) == 32, f"vtable read short at {target_va:#x}")
        else:
            raise Failed(f"unknown relocation spec kind: {kind}")


def build_once(node: Node115):
    harness = HERE / "harness"
    lock_txt = (harness / "Cargo.lock").read_text(encoding="utf-8")
    need("registry+" not in lock_txt, "Cargo.lock contains external registry+ dependencies")
    with tempfile.TemporaryDirectory(prefix="w6b_build_") as td:
        td_path = Path(td)
        target_dir = td_path / "target"
        cargo_home = td_path / "cargo_home"
        cargo_home.mkdir()
        env = os.environ.copy()
        env["CARGO_TARGET_DIR"] = str(target_dir)
        env["CARGO_HOME"] = str(cargo_home)
        env["RUSTFLAGS"] = "-C linker=true -C save-temps -Awarnings"
        cmd = [
            "cargo", "+1.95.0", "build", "--release", "--offline", "--locked", "-j", "2",
            "--target", "x86_64-unknown-linux-gnu",
            "-p", "flip_probe", "-p", "twap_probe",
        ]
        res = subprocess.run(cmd, cwd=harness, env=env, capture_output=True, text=True)
        need(res.returncode == 0, f"cargo build failed:\n{res.stdout}\n{res.stderr}")

        deps = target_dir / "x86_64-unknown-linux-gnu/release/deps"
        objs = {}
        for of in sorted(deps.glob("*.o")):
            raw = of.read_bytes()
            if raw[:4] != b"\x7fELF":
                continue
            objs[of.name] = (of, raw, uc.Object(raw))

        built = []
        for spec in TARGETS:
            matches = []
            for oname, (of, raw, obj_uc) in objs.items():
                if not oname.startswith(spec["probe_prefix"]):
                    continue
                for names, shndx, foff, fsz in obj_uc.functions():
                    if spec["symbol_needle"] in names[0]:
                        matches.append((of, raw, obj_uc, names[0], shndx, foff, fsz))
            need(len(matches) == 1, f"expected 1 match for {spec['role']}, got {len(matches)}")
            of, raw, obj_uc, sym_name, shndx, foff, fsz = matches[0]

            va, end = spec["start"], spec["end"]
            length = end - va
            need(fsz == length, f"{spec['role']}: cand len {fsz} != target len {length}")
            need(node.fdes.get(va) == end, f"{spec['role']}: FDE end mismatch")

            body, _fields = obj_uc.body(shndx, foff, fsz)
            tcode = node.uc.body(va, length)
            have_frame = obj_uc.frame(shndx, foff)
            want_frame = node.uc.frame(va)
            udiffs = uc.differences(have_frame, want_frame)
            ucause = uc.cause(have_frame, want_frame)
            need(ucause == spec["expected_unwind"], f"{spec['role']}: unwind cause {ucause!r} != {spec['expected_unwind']!r}")

            relocs = []
            with of.open("rb") as f:
                ef = ELFFile(f)
                st = ef.get_section_by_name(".symtab")
                sym = next(s for s in st.iter_symbols() if s.name == sym_name)
                sec = ef.get_section(sym["st_shndx"])
                soff = sym["st_value"]
                rel_sec = ef.get_section_by_name(".rela" + sec.name)
                need(rel_sec is not None, f"{spec['role']}: missing RELA section")
                for r in rel_sec.iter_relocations():
                    ro = r["r_offset"] - soff
                    if 0 <= ro < length:
                        rtype = r["r_info_type"]
                        addend = r["r_addend"]
                        rsym = st.get_symbol(r["r_info_sym"]).name
                        need(body[ro:ro + 4] == b"\x00\x00\x00\x00", f"{spec['role']}: non-zero RELA slot at +{ro:#x}")
                        disp = struct.unpack_from("<i", tcode, ro)[0]
                        target_va = va + ro + 4 + disp
                        relocs.append({
                            "offset": ro,
                            "width": 4,
                            "kind": rtype,
                            "addend": addend,
                            "target_va": target_va,
                            "candidate_symbol": rsym,
                        })
            relocs.sort(key=lambda x: x["offset"])
            rel_fields = [dict(offset=r["offset"], width=r["width"], kind=r["kind"], addend=r["addend"]) for r in relocs]
            stats = bp.compare(body, tcode, rel_fields)
            need(stats["relocation_qualified"], f"{spec['role']}: not relocation-qualified")
            need(stats["non_relocation_difference_offsets"] == [], f"{spec['role']}: non-reloc diffs {stats['non_relocation_difference_offsets']}")

            fde_bytes, lsda_bytes = ur.frame_sizes(want_frame)
            built.append({
                "spec": spec,
                "symbol": sym_name,
                "body": body,
                "target_body_sha256": sha256_bytes(tcode),
                "body_sha256": sha256_bytes(body),
                "relocations": relocs,
                "stats": stats,
                "unwind_result": ucause,
                "unwind_diffs": udiffs,
                "unwind_record_digest": ur.frame_digest(have_frame),
                "fde_bytes": fde_bytes,
                "lsda_bytes": lsda_bytes,
                "cie_hex": have_frame["cie"].hex(),
                "cfa_hex": have_frame["cfa"].hex(),
                "lsda_hex": (have_frame["lsda"] or b"").hex(),
                "target_cfa_hex": want_frame["cfa"].hex(),
                "target_lsda_hex": (want_frame["lsda"] or b"").hex(),
            })
        return built


def verify_records(node: Node115, bodies: bytes, census: dict):
    need(census.get("target_sha256") == TARGET_SHA256, "census target_sha256 mismatch")
    recs = census.get("records", [])
    need(len(recs) == len(TARGETS), f"expected {len(TARGETS)} records, got {len(recs)}")
    total_len = 0
    total_nonreloc = 0
    for rec, spec in zip(recs, TARGETS):
        va, end = rec["start"], rec["end"]
        need((va, end) == (spec["start"], spec["end"]), f"{spec['role']}: VA range mismatch")
        length = end - va
        total_len += length
        need(node.fdes.get(va) == end, f"{spec['role']}: FDE mismatch in #115")

        off = rec["source_offset"]
        cand = bodies[off:off + length]
        need(len(cand) == length, f"{spec['role']}: truncated candidate body")
        need(sha256_bytes(cand) == rec["source_body_sha256"], f"{spec['role']}: candidate SHA-256 mismatch")

        tcode = node.uc.body(va, length)
        need(sha256_bytes(tcode) == rec["target_body_sha256"], f"{spec['role']}: target SHA-256 mismatch")

        relocs = rec["relocations"]
        expected_map = spec["expected_relocs"]
        need(len(relocs) == len(expected_map), f"{spec['role']}: reloc count {len(relocs)} != {len(expected_map)}")
        for r in relocs:
            ro = r["offset"]
            need(ro in expected_map, f"{spec['role']}: unexpected reloc offset +{ro:#x}")
            need(r["width"] == 4, f"{spec['role']}: reloc width != 4")
            need(cand[ro:ro + 4] == b"\x00\x00\x00\x00", f"{spec['role']}: non-zero placeholder bytes at +{ro:#x}")
            disp = struct.unpack_from("<i", tcode, ro)[0]
            resolved_va = va + ro + 4 + disp
            need(resolved_va == r["target_va"], f"{spec['role']}: target_va mismatch at +{ro:#x}")
            node.verify_reloc_target(resolved_va, expected_map[ro])

        rel_fields = [dict(offset=r["offset"], width=r["width"], kind=r["kind"], addend=r["addend"]) for r in relocs]
        stats = bp.compare(cand, tcode, rel_fields)
        need(stats["relocation_qualified"], f"{spec['role']}: not relocation-qualified")
        need(stats["non_relocation_difference_offsets"] == [], f"{spec['role']}: non-relocation diffs")
        total_nonreloc += stats["equal_non_relocation_bytes"]

        tf = node.uc.frame(va)
        need(bytes.fromhex(rec["cie_hex"]) == tf["cie"], f"{spec['role']}: CIE mismatch")
        cand_cfa = bytes.fromhex(rec["cfa_hex"])
        cand_lsda = bytes.fromhex(rec["lsda_hex"]) if rec["lsda_hex"] else None
        if spec["expected_unwind"] == "equal":
            need(cand_cfa == tf["cfa"], f"{spec['role']}: CFA mismatch")
            need(cand_lsda == tf["lsda"], f"{spec['role']}: LSDA mismatch")
        elif spec["expected_unwind"] == "padding":
            need(cand_cfa.rstrip(b"\x00") == tf["cfa"].rstrip(b"\x00"), f"{spec['role']}: CFA differs beyond DW_CFA_nop padding")
            need(cand_lsda is None and tf["lsda"] is None, f"{spec['role']}: unexpected LSDA")
        else:
            raise Failed(f"unexpected unwind expectation {spec['expected_unwind']}")

    return total_len, total_nonreloc


def verify_shard_and_registry(node: Node115, bodies: bytes, census: dict, check_manifest: bool = True):
    shard = json.loads(SHARD_PATH.read_text(encoding="utf-8"))
    need(len(shard["windows"]) == len(TARGETS), "shard window count mismatch")
    for w, rec, spec in zip(shard["windows"], census["records"], TARGETS):
        need(w["id"] == spec["id"], f"shard id mismatch: {w['id']}")
        need(w["component"] == "orderbook", f"component != orderbook: {w['component']}")
        need(w["target"] == "node115", f"target != node115: {w['target']}")
        need("dependency" not in w, f"unexpected dependency tag on pure first-party window {w['id']}")
        need((w["start"], w["end"]) == (spec["start"], spec["end"]), f"window bounds mismatch: {w['id']}")
        need(w["target_body_sha256"] == rec["target_body_sha256"], f"shard target_body_sha256 mismatch: {w['id']}")
        need(w["source"]["body_sha256"] == rec["source_body_sha256"], f"shard source body_sha256 mismatch: {w['id']}")
        need(ur.validate_unwind_record(w["unwind"], w["start"], node.uc), f"unwind_registry validation failed: {w['id']}")
        need(w["unwind"]["result"] == spec["expected_unwind"], f"unwind result mismatch: {w['id']}")

    reg = json.loads(REGISTRY_PATH.read_text(encoding="utf-8"))
    need(SHARD_REL in reg["shards"], f"{SHARD_REL} missing from research/byte-windows.json shards")
    pins = reg["evidence_sha256"]
    for rel_p in (SHARD_REL, f"{REL}/bodies.bin", f"{REL}/census.json"):
        actual = sha256_bytes((ROOT / rel_p).read_bytes())
        need(pins.get(rel_p) == actual, f"evidence_sha256 pin mismatch for {rel_p}")

    if check_manifest:
        mpath = HERE / "MANIFEST.sha256"
        need(mpath.exists(), "MANIFEST.sha256 missing")
        listed = {}
        for line in mpath.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            digest, rpath = line.split("  ", 1)
            listed[rpath] = digest
        actual_files = sorted(
            p.relative_to(HERE).as_posix()
            for p in HERE.rglob("*")
            if p.is_file() and p.name != "MANIFEST.sha256" and "__pycache__" not in p.parts
        )
        need(sorted(listed.keys()) == actual_files, f"MANIFEST.sha256 file set mismatch:\n  listed={sorted(listed.keys())}\n  actual={actual_files}")
        for rpath, digest in listed.items():
            need(sha256_bytes((HERE / rpath).read_bytes()) == digest, f"MANIFEST.sha256 digest mismatch for {rpath}")


def run_self_test(node: Node115, bodies: bytes, census: dict):
    # 1. Exhaustive single-bit flip in EVERY non-relocation byte of all 3 records
    flipped_checked = 0
    for rec in census["records"]:
        off = rec["source_offset"]
        length = rec["end"] - rec["start"]
        tcode = node.uc.body(rec["start"], length)
        cand = bodies[off:off + length]
        rel_fields = [dict(offset=r["offset"], width=r["width"], kind=r["kind"], addend=r["addend"]) for r in rec["relocations"]]
        rel_mask = set()
        for r in rel_fields:
            rel_mask.update(range(r["offset"], r["offset"] + r["width"]))
        for i in range(length):
            if i in rel_mask:
                continue
            mut = bytearray(cand)
            mut[i] ^= 1
            stats = bp.compare(bytes(mut), tcode, rel_fields)
            need(not stats["relocation_qualified"] and i in stats["non_relocation_difference_offsets"],
                 f"bit-flip negative control failed at {rec['role']} +{i:#x}")
            flipped_checked += 1

    # 2. Truncated length control
    bad_bodies = bodies[:-1]
    try:
        verify_records(node, bad_bodies, census)
        raise AssertionError("truncated bodies accepted")
    except Failed:
        pass

    # 3. Non-zero RELA placeholder byte control
    mut_bodies = bytearray(bodies)
    r0 = census["records"][0]["relocations"][0]["offset"]
    mut_bodies[census["records"][0]["source_offset"] + r0] ^= 0x5A
    bad_census = json.loads(json.dumps(census))
    off0 = bad_census["records"][0]["source_offset"]
    len0 = bad_census["records"][0]["end"] - bad_census["records"][0]["start"]
    bad_census["records"][0]["source_body_sha256"] = sha256_bytes(bytes(mut_bodies[off0:off0 + len0]))
    try:
        verify_records(node, bytes(mut_bodies), bad_census)
        raise AssertionError("non-zero RELA slot accepted")
    except Failed:
        pass

    # 4. Relocation target VA tamper control
    bad_census = json.loads(json.dumps(census))
    bad_census["records"][1]["relocations"][0]["target_va"] ^= 0x10
    try:
        verify_records(node, bodies, bad_census)
        raise AssertionError("tampered target_va accepted")
    except Failed:
        pass

    # 5. Unwind CFA tamper control
    bad_census = json.loads(json.dumps(census))
    cfa_b = bytearray(bytes.fromhex(bad_census["records"][1]["cfa_hex"]))
    cfa_b[0] ^= 0xFF
    bad_census["records"][1]["cfa_hex"] = cfa_b.hex()
    try:
        verify_records(node, bodies, bad_census)
        raise AssertionError("tampered CFA accepted")
    except Failed:
        pass

    # 6. Unwind LSDA tamper control
    bad_census = json.loads(json.dumps(census))
    lsda_b = bytearray(bytes.fromhex(bad_census["records"][1]["lsda_hex"]))
    lsda_b[0] ^= 0xFF
    bad_census["records"][1]["lsda_hex"] = lsda_b.hex()
    try:
        verify_records(node, bodies, bad_census)
        raise AssertionError("tampered LSDA accepted")
    except Failed:
        pass

    # 7. unwind_registry wrong result tamper control
    shard = json.loads(SHARD_PATH.read_text(encoding="utf-8"))
    bad_u = dict(shard["windows"][0]["unwind"], result="equal")
    try:
        ur.validate_unwind_record(bad_u, shard["windows"][0]["start"], node.uc)
        raise AssertionError("wrong unwind result accepted")
    except ValueError:
        pass

    print(f"self-test negative controls passed: {flipped_checked} single-bit non-reloc flips + 6 structural/reloc/unwind controls rejected")


def write_artifacts(node: Node115, built_a, built_b):
    need(len(built_a) == len(built_b), "dual build count mismatch")
    for a, b in zip(built_a, built_b):
        need(a["body"] == b["body"], f"non-deterministic body for {a['spec']['role']}")
        need(a["relocations"] == b["relocations"], f"non-deterministic relocs for {a['spec']['role']}")
        need(a["cfa_hex"] == b["cfa_hex"] and a["lsda_hex"] == b["lsda_hex"], f"non-deterministic unwind for {a['spec']['role']}")

    bodies = bytearray()
    records = []
    windows = []
    for idx, item in enumerate(built_a):
        spec = item["spec"]
        off = len(bodies)
        bodies.extend(item["body"])
        length = len(item["body"])
        records.append({
            "id": spec["id"],
            "role": spec["role"],
            "symbol": item["symbol"],
            "start": spec["start"],
            "end": spec["end"],
            "length": length,
            "source_offset": off,
            "source_body_sha256": item["body_sha256"],
            "target_body_sha256": item["target_body_sha256"],
            "raw_equal_bytes": item["stats"]["raw_equal_bytes"],
            "equal_non_relocation_bytes": item["stats"]["equal_non_relocation_bytes"],
            "relocation_count": len(item["relocations"]),
            "relocations": item["relocations"],
            "unwind_result": item["unwind_result"],
            "unwind_record_digest": item["unwind_record_digest"],
            "fde_bytes": item["fde_bytes"],
            "lsda_bytes": item["lsda_bytes"],
            "cie_hex": item["cie_hex"],
            "cfa_hex": item["cfa_hex"],
            "lsda_hex": item["lsda_hex"],
        })
        windows.append({
            "id": spec["id"],
            "component": "orderbook",
            "target": "node115",
            "start": spec["start"],
            "end": spec["end"],
            "label": spec["label"],
            "target_body_sha256": item["target_body_sha256"],
            "source": {
                "path": f"{REL}/bodies.bin",
                "encoding": "binary",
                "offset": off,
                "length": length,
                "body_sha256": item["body_sha256"],
            },
            "source_kind": "first-party clean-room rebuild",
            "boundary_basis": spec["boundary_basis"],
            "evidence": f"{REL}/census.json",
            "relocations": {
                "path": f"{REL}/census.json",
                "pointer": ["records", idx, "relocations"],
            },
            "unwind": {
                "result": item["unwind_result"],
                "record": item["unwind_record_digest"],
                "fde_bytes": item["fde_bytes"],
                "lsda_bytes": item["lsda_bytes"],
                "evidence": f"{REL}/census.json",
                "symbol": item["symbol"],
            },
        })

    (HERE / "bodies.bin").write_bytes(bytes(bodies))
    census = {
        "schema_version": 1,
        "target": "node115",
        "target_sha256": TARGET_SHA256,
        "toolchain": "rustc 1.95.0 (x86_64-unknown-linux-gnu, ThinLTO, opt-level=3, overflow-checks=true)",
        "records": records,
    }
    (HERE / "census.json").write_text(json.dumps(census, indent=2) + "\n", encoding="utf-8", newline="\n")
    shard = {"schema_version": 1, "windows": windows}
    SHARD_PATH.write_text(json.dumps(shard, indent=2) + "\n", encoding="utf-8", newline="\n")

    reg = json.loads(REGISTRY_PATH.read_text(encoding="utf-8"))
    if SHARD_REL not in reg["shards"]:
        reg["shards"].append(SHARD_REL)
    for rel_p in (SHARD_REL, f"{REL}/bodies.bin", f"{REL}/census.json"):
        reg["evidence_sha256"][rel_p] = sha256_bytes((ROOT / rel_p).read_bytes())
    REGISTRY_PATH.write_text(json.dumps(reg, separators=(",", ":")) + "\n", encoding="utf-8", newline="\n")


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--write", action="store_true", help="rebuild twice offline and write bodies.bin, census.json, shard, and registry pins")
    ap.add_argument("--rebuild", action="store_true", help="rebuild twice offline and compare against committed artifacts")
    ap.add_argument("--self-test", action="store_true", help="run exhaustive negative controls")
    args = ap.parse_args()

    node = Node115()
    if args.write:
        built_a = build_once(node)
        built_b = build_once(node)
        write_artifacts(node, built_a, built_b)
        print("wrote bodies.bin, census.json, shard, and research/byte-windows.json pins (dual build deterministic)")

    bodies = (HERE / "bodies.bin").read_bytes()
    census = json.loads((HERE / "census.json").read_text(encoding="utf-8"))

    if args.rebuild and not args.write:
        built_a = build_once(node)
        built_b = build_once(node)
        for a, b, rec in zip(built_a, built_b, census["records"]):
            need(a["body"] == b["body"], f"dual rebuild mismatch on {rec['role']}")
            off = rec["source_offset"]
            need(a["body"] == bodies[off:off + rec["length"]], f"rebuilt body != committed bodies.bin on {rec['role']}")
            need(a["relocations"] == rec["relocations"], f"rebuilt relocs != committed census.json on {rec['role']}")
            need(a["cfa_hex"] == rec["cfa_hex"] and a["lsda_hex"] == rec["lsda_hex"], f"rebuilt unwind != committed census.json on {rec['role']}")
        print("dual offline rebuild verified: pass_a == pass_b == committed bodies.bin & census.json")

    total_len, total_nonreloc = verify_records(node, bodies, census)
    verify_shard_and_registry(node, bodies, census, check_manifest=not args.write)
    if args.self_test:
        run_self_test(node, bodies, census)

    print(
        f"OK: 3 orderbook FDEs ({total_len} B total, {total_nonreloc}/{total_nonreloc} non-reloc bytes exact, "
        f"72/72 relocs verified, unwind padding/equal/equal)"
    )


if __name__ == "__main__":
    main()
