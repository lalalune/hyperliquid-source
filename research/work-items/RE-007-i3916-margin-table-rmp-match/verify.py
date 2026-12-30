#!/usr/bin/env python3
"""Verify exact clean-room rustc 1.95.0 ThinLTO rebuild of all three MarginTable
MessagePack Vec<u8> writers (0x274e900, 0x38b60e0, 0x4d71b30; 1,263 B each) in
Linux x86-64 node #115. Static inspection only; captured binaries never execute."""
import argparse
import hashlib
import io
import json
import os
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

import capstone
import elftools
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare as bp_compare  # noqa: E402
import unwind_compare_115 as uc  # noqa: E402
import unwind_registry as ur  # noqa: E402

NODE_REL = "artifacts/node/115/hl-node"
NODE_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
CRATE_REL = "src/node115-risk-margin-table-serde"
RUSTFLAGS = "-Csymbol-mangling-version=v0 -Csave-temps -Cdebuginfo=2"
CMD = [
    "cargo", "+1.95.0", "rustc", "--release", "--offline", "--locked",
    "--bin", "risk_margin_table_serde", "--", "-C", "linker=true",
]
SIZE = 1263
RELOC_COUNT = 26
NON_RELOC_SIZE = 1159
FDE_BYTES = 84
LSDA_BYTES = 44
LSDA_CALL_SITES = 7
UNWIND_DIGEST = "25a7fa041af02a89"

PATH_BYTES = b"/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/alloc/src/collections/btree/map.rs"
LOC_LINE = 306
LOC_COL = 46
TOKEN_VA = 0x456030
TOKEN_BYTES = b"collateral_token"
UNWIND_PLT = 0x63F0A50

# Verified PIE GOT slots in node #115 (.rela.dyn): (r_type, r_addend, dynsym_name)
GOT_SLOTS = {
    0x64DF480: (8, 0x6355830, None, "_rjem_malloc"),
    0x64DF508: (6, 0x0, "memcpy", "memcpy"),
    0x64DF4A0: (8, 0x635DE30, None, "_rjem_sdallocx"),
    0x64DF830: (8, 0x1680C10, None, "4core6option13unwrap_failed"),
    0x64DF498: (8, 0x141E264, None, "5alloc7raw_vec12handle_error"),
}

# Symbol fragments required for each of the 26 compiler relocation offsets.
OFFSET_SPEC = {
    44: ("got", 0x64DF480, ("_rjem_malloc",)),
    71: ("got", 0x64DF508, ("memcpy",)),
    111: ("callee", None, ("8BTreeMap", "13clone_subtree", "10MarginTier")),
    153: ("callee", None, ("8VecDeque", "10MarginTier", "5Clone5clone")),
    291: ("callee", None, ("15MarginTierSerde", "13L1MapIntoIter", "9from_iter")),
    386: ("callee", None, ("5alloc7raw_vec", "21do_reserve_and_handle")),
    516: ("callee", None, ("3rmp6encode3str9write_str", "5alloc3vec3Vech")),
    629: ("callee", None, ("9rmp_serde6encode", "11collect_seq", "15MarginTierSerde")),
    716: ("token", TOKEN_VA, ()),
    743: ("callee", None, ("3rmp6encode4uint10write_uint", "5alloc3vec3Vech")),
    803: ("got", 0x64DF4A0, ("_rjem_sdallocx",)),
    834: ("got", 0x64DF4A0, ("_rjem_sdallocx",)),
    936: ("callee", None, ("5alloc7raw_vec", "21do_reserve_and_handle")),
    970: ("callee", None, ("5alloc7raw_vec", "21do_reserve_and_handle")),
    1008: ("callee", None, ("5alloc7raw_vec", "21do_reserve_and_handle")),
    1030: ("location", None, ()),
    1036: ("got", 0x64DF830, ("4core6option13unwrap_failed",)),
    1062: ("callee", None, ("5alloc7raw_vec", "21do_reserve_and_handle")),
    1100: ("callee", None, ("5alloc7raw_vec", "21do_reserve_and_handle")),
    1139: ("callee", None, ("5alloc7raw_vec", "21do_reserve_and_handle")),
    1177: ("callee", None, ("5alloc7raw_vec", "21do_reserve_and_handle")),
    1206: ("got", 0x64DF498, ("5alloc7raw_vec12handle_error",)),
    1221: ("callee", None, ("13drop_in_place", "16MarginTableSerde")),
    1229: ("plt", UNWIND_PLT, ("_Unwind_Resume",)),
    1251: ("got", 0x64DF4A0, ("_rjem_sdallocx",)),
    1259: ("plt", UNWIND_PLT, ("_Unwind_Resume",)),
}

TARGETS = [
    {
        "id": "node115-risk-margin-table-writer-274e900",
        "name": "lower",
        "start": 0x274E900,
        "end": 0x274E900 + SIZE,
        "caller": 0x2290D80,
        "call_site": 0x2290E51,
        "location_va": 0x64304C0,
        "callees": {
            111: (0x2466D20, 1037),
            153: (0x24EBD00, 1069),
            291: (0x3D70FD0, 1092),
            386: (0x231E050, 142),
            516: (0x25E8BF0, 650),
            629: (0x224A250, 844),
            743: (0x25E9F10, 901),
            936: (0x231E050, 142),
            970: (0x231E050, 142),
            1008: (0x231E050, 142),
            1062: (0x231E050, 142),
            1100: (0x231E050, 142),
            1139: (0x231E050, 142),
            1177: (0x231E050, 142),
            1221: (0x2782670, 56),
        },
    },
    {
        "id": "node115-risk-margin-vec-writer-38b60e0",
        "name": "mid",
        "start": 0x38B60E0,
        "end": 0x38B60E0 + SIZE,
        "caller": 0x41C4830,
        "call_site": 0x41C4901,
        "location_va": 0x646F278,
        "callees": {
            111: (0x3921D90, 1037),
            153: (0x458A390, 920),
            291: (0x3D70FD0, 1092),
            386: (0x43BD910, 142),
            516: (0x41C6610, 532),
            629: (0x4143450, 844),
            743: (0x3D51450, 901),
            936: (0x43BD910, 142),
            970: (0x43BD910, 142),
            1008: (0x43BD910, 142),
            1062: (0x43BD910, 142),
            1100: (0x43BD910, 142),
            1139: (0x43BD910, 142),
            1177: (0x43BD910, 142),
            1221: (0x38FBF20, 56),
        },
    },
    {
        "id": "node115-risk-margin-table-writer-4d71b30",
        "name": "upper",
        "start": 0x4D71B30,
        "end": 0x4D71B30 + SIZE,
        "caller": 0x53128D0,
        "call_site": 0x53129A1,
        "location_va": 0x64A3EB8,
        "callees": {
            111: (0x5221270, 1037),
            153: (0x5838020, 920),
            291: (0x3D70FD0, 1092),
            386: (0x5963A10, 142),
            516: (0x57CF5D0, 650),
            629: (0x52D0CB0, 844),
            743: (0x57CFD20, 901),
            936: (0x5963A10, 142),
            970: (0x5963A10, 142),
            1008: (0x5963A10, 142),
            1062: (0x5963A10, 142),
            1100: (0x5963A10, 142),
            1139: (0x5963A10, 142),
            1177: (0x5963A10, 142),
            1221: (0x4DFA0B0, 56),
        },
    },
]


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def require(cond: bool, msg: str) -> None:
    if not cond:
        raise AssertionError(msg)


def flip_byte(data: bytes, offset: int) -> bytes:
    buf = bytearray(data)
    buf[offset] ^= 0x01
    return bytes(buf)


def expect_reject(label: str, fn, *args) -> None:
    try:
        fn(*args)
    except (AssertionError, ValueError) as exc:
        return
    raise AssertionError(f"negative control failed to reject: {label}")


class Node115:
    def __init__(self, raw: bytes):
        require(sha256_bytes(raw) == NODE_SHA256, "node #115 digest mismatch")
        self.raw = raw
        self.elf = ELFFile(io.BytesIO(raw))
        self.uc_target = uc.load_target()
        self.fdes = {va: info["end"] - va for va, info in self.uc_target.fdes.items()}
        self.rela_dyn = {}
        dynsym = self.elf.get_section_by_name(".dynsym")
        for rel in self.elf.get_section_by_name(".rela.dyn").iter_relocations():
            sym_idx = rel["r_info_sym"]
            sym_name = dynsym.get_symbol(sym_idx).name if sym_idx else None
            self.rela_dyn[rel["r_offset"]] = (rel["r_info_type"], rel["r_addend"], sym_name)

    def read_va(self, va: int, length: int) -> bytes:
        (off,) = self.elf.address_offsets(va, length)
        return self.raw[off : off + length]


def build_once():
    """Run one clean offline ThinLTO rebuild with isolated CARGO_HOME & CARGO_TARGET_DIR."""
    with tempfile.TemporaryDirectory() as tmp:
        env = dict(
            os.environ,
            CARGO_HOME=os.path.join(tmp, "home"),
            CARGO_TARGET_DIR=os.path.join(tmp, "target"),
            CARGO_INCREMENTAL="0",
            CARGO_BUILD_JOBS="4",
            RUSTFLAGS=RUSTFLAGS,
        )
        env.pop("CARGO_ENCODED_RUSTFLAGS", None)
        proc = subprocess.run(CMD, cwd=ROOT / CRATE_REL, env=env, text=True, capture_output=True)
        require(proc.returncode == 0, f"cargo build failed:\n{proc.stderr[-1200:]}")
        objects = []
        for obj_path in sorted(Path(tmp, "target/release/deps").glob("risk_margin_table_serde-*.rcgu.o")):
            data = obj_path.read_bytes()
            if data.startswith(b"\x7fELF"):
                objects.append((data, ELFFile(io.BytesIO(data))))

    def find_symbol(*hints):
        hits = [
            (raw, elf, sym)
            for raw, elf in objects
            for sym in elf.get_section_by_name(".symtab").iter_symbols()
            if isinstance(sym["st_shndx"], int)
            and sym["st_size"]
            and all(h in sym.name for h in hints)
        ]
        require(len(hits) == 1, f"expected unique symbol for {hints}, found {len(hits)}")
        return hits[0]

    def section_relocs(elf, sym):
        tables = [
            sec for sec in elf.iter_sections()
            if sec["sh_type"] == "SHT_RELA" and sec["sh_info"] == sym["st_shndx"]
        ]
        require(len(tables) == 1, f"expected one RELA table for {sym.name}")
        table = tables[0]
        symtab = elf.get_section(table["sh_link"])
        out = []
        for rel in table.iter_relocations():
            dst = symtab.get_symbol(rel["r_info_sym"])
            out.append((rel["r_offset"], rel["r_info_type"], rel["r_addend"], dst))
        out.sort(key=lambda item: item[0])
        return out

    obj_raw, elf, sym = find_symbol(
        "11MarginTable", "9Serialize9serialize", "6encode10Serializer", "5alloc3vec3Vech"
    )
    body = elf.get_section(sym["st_shndx"]).data()
    require(
        sym["st_info"]["type"] == "STT_FUNC" and sym["st_value"] == 0 and sym["st_size"] == len(body) == SIZE,
        f"unexpected writer STT_FUNC extent: size={len(body)}",
    )
    rels = []
    for pos, kind, addend, dst in section_relocs(elf, sym):
        require(dst["st_value"] == 0, f"interior relocation target at +{pos}")
        require(addend == -4 and kind in (2, 4, 9, 41, 42), f"unexpected reloc kind={kind} addend={addend} at +{pos}")
        require(body[pos : pos + 4] == b"\x00\x00\x00\x00", f"nonzero placeholder in writer.bin at +{pos}")
        if pos == 716:
            key_sec = elf.get_section(dst["st_shndx"])
            require(key_sec.name.startswith(".rodata.") and key_sec.data() == TOKEN_BYTES, "source collateral_token")
        if pos == 1030:
            _, loc_elf, loc_sym = find_symbol(dst.name)
            loc_data = loc_elf.get_section(loc_sym["st_shndx"]).data()
            require(loc_data == struct.pack("<QQII", 0, len(PATH_BYTES), LOC_LINE, LOC_COL), "source Location struct")
            loc_rels = section_relocs(loc_elf, loc_sym)
            require(len(loc_rels) == 1 and loc_rels[0][:3] == (0, 1, 0), "source Location pointer reloc")
            path_sym = loc_rels[0][3]
            path_sec = loc_elf.get_section(path_sym["st_shndx"]).data()
            begin = path_sym["st_value"]
            require(path_sec[begin : begin + len(PATH_BYTES)] == PATH_BYTES, "source Location path")
        rels.append((pos, kind, addend, dst.name))
    require(len(rels) == RELOC_COUNT, f"expected {RELOC_COUNT} relocations, got {len(rels)}")
    return sym.name, body, rels, obj_raw


def verify_target_copy(node: Node115, spec: dict, body: bytes, rels: list, symbol_name: str,
                       target_body: bytes | None = None, obj_raw: bytes | None = None) -> dict:
    start = spec["start"]
    require(node.fdes.get(start) == SIZE, f"node FDE extent mismatch at {start:#x}")
    tbytes = node.read_va(start, SIZE) if target_body is None else target_body
    require(len(tbytes) == SIZE, f"target body length mismatch at {start:#x}")
    require(len(body) == SIZE, f"source body length mismatch: {len(body)}")

    # Verify pair-writer caller E8 call site statically in node #115.
    caller_va, site_va = spec["caller"], spec["call_site"]
    require(caller_va in node.fdes, f"missing caller FDE {caller_va:#x}")
    site_bytes = node.read_va(site_va, 5)
    require(site_bytes[0] == 0xE8, f"caller site {site_va:#x} is not E8 call")
    call_dst = site_va + 5 + struct.unpack_from("<i", site_bytes, 1)[0]
    require(call_dst == start, f"caller {caller_va:#x} @ {site_va:#x} targets {call_dst:#x}, expected {start:#x}")

    # Verify relocation fields and every destination statically in node #115.
    require([pos for pos, _, _, _ in rels] == sorted(OFFSET_SPEC), "relocation offset set mismatch")
    reloc_fields = []
    bindings = []
    for pos, kind, addend, sym_str in rels:
        require(body[pos : pos + 4] == b"\x00\x00\x00\x00", f"source placeholder nonzero at +{pos}")
        role, fixed_va, fragments = OFFSET_SPEC[pos]
        expected_kinds = {
            "got": (9, 41, 42),
            "callee": (4,),
            "plt": (4,),
            "token": (2,),
            "location": (2,),
        }[role]
        require(addend == -4 and kind in expected_kinds, f"invalid RELA kind={kind} addend={addend} for role={role} at +{pos}")
        for frag in fragments:
            require(frag in sym_str, f"missing symbol fragment {frag!r} in {sym_str!r} at +{pos}")
        disp = struct.unpack_from("<i", tbytes, pos)[0]
        dest = start + pos + 4 + disp
        if role == "got":
            require(dest == fixed_va, f"{start:#x}+{pos}: GOT {dest:#x} != {fixed_va:#x}")
            exp_type, exp_add, exp_sym, _ = GOT_SLOTS[fixed_va]
            require(node.rela_dyn.get(fixed_va) == (exp_type, exp_add, exp_sym), f"GOT .rela.dyn mismatch {fixed_va:#x}")
            resolution = "predicted_dynamic" if exp_sym is not None else "target_filled_got_relative"
        elif role == "plt":
            require(dest == UNWIND_PLT, f"{start:#x}+{pos}: PLT {dest:#x} != {UNWIND_PLT:#x}")
            resolution = "predicted_dynamic"
        elif role == "token":
            require(dest == TOKEN_VA, f"{start:#x}+{pos}: token {dest:#x} != {TOKEN_VA:#x}")
            require(node.read_va(TOKEN_VA, len(TOKEN_BYTES)) == TOKEN_BYTES, "node collateral_token bytes mismatch")
            resolution = "content_verified_literal"
        elif role == "location":
            loc_va = spec["location_va"]
            require(dest == loc_va, f"{start:#x}+{pos}: Location {dest:#x} != {loc_va:#x}")
            loc_raw = node.read_va(loc_va, 24)
            ptr, path_len, line, col = struct.unpack("<QQII", loc_raw)
            require((ptr, path_len, line, col) == (0, len(PATH_BYTES), LOC_LINE, LOC_COL), f"node Location fields {loc_va:#x}")
            rel_info = node.rela_dyn.get(loc_va)
            require(rel_info is not None and rel_info[0] == 8 and rel_info[2] is None, f"node Location .rela.dyn {loc_va:#x}")
            require(node.read_va(rel_info[1], len(PATH_BYTES)) == PATH_BYTES, f"node Location path {loc_va:#x}")
            resolution = "content_verified_literal"
        elif role == "callee":
            exp_va, exp_fde_len = spec["callees"][pos]
            require(dest == exp_va, f"{start:#x}+{pos}: callee {dest:#x} != {exp_va:#x}")
            require(node.fdes.get(exp_va) == exp_fde_len, f"callee FDE {exp_va:#x} extent != {exp_fde_len}")
            resolution = "target_filled"
        else:
            raise AssertionError(f"unknown role {role}")

        reloc_fields.append({"offset": pos, "width": 4, "kind": kind, "addend": addend, "symbol": sym_str})
        bindings.append({
            "offset": pos,
            "role": role,
            "resolution": resolution,
            "destination": hex(dest),
            "kind": kind,
            "addend": addend,
            "symbol": sym_str,
        })

    comparison = bp_compare(body, tbytes, reloc_fields)
    require(comparison["bytes"] == SIZE, "comparison length")
    require(comparison["relocation_bytes"] == RELOC_COUNT * 4, "relocation byte count")
    require(comparison["non_relocation_bytes"] == NON_RELOC_SIZE, "non-relocation byte count")
    require(comparison["equal_non_relocation_bytes"] == NON_RELOC_SIZE, "non-relocation byte diffs present")
    require(comparison["non_relocation_difference_offsets"] == [], "non-relocation diff offsets nonempty")
    require(comparison["relocation_qualified"] is True, "window is not relocation_qualified")

    # Verify unwind metadata (FDE/CIE/personality/LSDA) against node #115.
    node_frame = node.uc_target.frame(start)
    fde_b, lsda_b = ur.frame_sizes(node_frame)
    digest = ur.frame_digest(node_frame)
    require((fde_b, lsda_b) == (FDE_BYTES, LSDA_BYTES), f"unwind sizes {(fde_b, lsda_b)} != {(FDE_BYTES, LSDA_BYTES)}")
    require(digest == UNWIND_DIGEST, f"unwind digest {digest} != {UNWIND_DIGEST}")

    if obj_raw is not None:
        compiled = uc.Object(obj_raw)
        hits = [r for r in compiled.functions() if symbol_name in r[0]]
        require(len(hits) == 1, f"expected 1 compiled unwind function for {symbol_name}, got {len(hits)}")
        _, shndx, offset, size = hits[0]
        left = compiled.frame(shndx, offset)
        c_body, c_fields = compiled.body(shndx, offset, size)
        t_code = node.uc_target.body(start, node_frame["range"])
        require(uc.same_code(c_body, c_fields, t_code), f"unwind same_code failed for {start:#x}")
        diffs = uc.differences(left, node_frame)
        result = uc.cause(left, node_frame)
        require(diffs == [] and result == "equal", f"unwind mismatch for {start:#x}: diffs={diffs} result={result}")
        require(len(left["sites"]) == LSDA_CALL_SITES, "LSDA call-site count")

    unwind_rec = {
        "result": "equal",
        "record": digest,
        "fde_bytes": fde_b,
        "lsda_bytes": lsda_b,
        "evidence": f"research/work-items/{HERE.name}/records.json",
        "symbol": symbol_name,
    }
    ur.validate_unwind_record(unwind_rec, start, node.uc_target)

    # Disassemble unlinked body for instruction-count audit.
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    insns = list(md.disasm(body, 0))
    require(sum(i.size for i in insns) == SIZE, "Capstone full decode coverage")

    return {
        "id": spec["id"],
        "name": spec["name"],
        "target_sha256": NODE_SHA256,
        "start": start,
        "end": spec["end"],
        "length": SIZE,
        "instruction_count": len(insns),
        "target_body_sha256": sha256_bytes(tbytes),
        "source_offset": 0,
        "source_body_sha256": sha256_bytes(body),
        "caller": {"function": hex(caller_va), "call_site": hex(site_va)},
        "relocations": reloc_fields,
        "bindings": bindings,
        "comparison": comparison,
        "unwind": {
            **unwind_rec,
            "lsda_call_sites": LSDA_CALL_SITES,
        },
    }


def run_self_test(node: Node115, body: bytes, rels: list, symbol_name: str) -> int:
    """Negative corruption controls proving checks fail closed on any byte/reloc/unwind mutation."""
    controls = 0
    # 1. Flip non-relocation bytes across prologue, middle, block-layout boundary, and epilogue.
    for pos in (0, 120, 651, 767, 791, 800, 858, 863, 912, 1240):
        t0 = node.read_va(TARGETS[0]["start"], SIZE)
        expect_reject(f"non-reloc byte flip +{pos}", verify_target_copy, node, TARGETS[0], body, rels, symbol_name, flip_byte(t0, pos))
        controls += 1
    # 2. Inject nonzero placeholder byte into unlinked writer.bin relocation field.
    for pos in (44, 803, 834, 1259):
        expect_reject(f"nonzero reloc placeholder +{pos}", verify_target_copy, node, TARGETS[0], flip_byte(body, pos), rels, symbol_name)
        controls += 1
    # 3. Redirect every single one of the 26 relocation destinations on all 3 targets.
    for spec in TARGETS:
        torig = node.read_va(spec["start"], SIZE)
        for pos, _, _, _ in rels:
            expect_reject(f"reloc dest redirect {spec['start']:#x}+{pos}", verify_target_copy, node, spec, body, rels, symbol_name, flip_byte(torig, pos))
            controls += 1
    # 4. Truncation, extension, missing RELA, wrong symbol fragment.
    expect_reject("truncated source body", verify_target_copy, node, TARGETS[0], body[:-1], rels, symbol_name)
    expect_reject("extended source body", verify_target_copy, node, TARGETS[0], body + b"\x90", rels, symbol_name)
    expect_reject("missing relocation entry", verify_target_copy, node, TARGETS[0], body, rels[:-1], symbol_name)
    bad_rels = list(rels)
    bad_rels[0] = (bad_rels[0][0], bad_rels[0][1], bad_rels[0][2], "wrong_symbol_name")
    expect_reject("corrupted relocation symbol", verify_target_copy, node, TARGETS[0], body, bad_rels, symbol_name)
    controls += 4
    # 5. Corrupted unwind digest / FDE size / LSDA size.
    good_uw = {
        "result": "equal",
        "record": UNWIND_DIGEST,
        "fde_bytes": FDE_BYTES,
        "lsda_bytes": LSDA_BYTES,
        "evidence": f"research/work-items/{HERE.name}/records.json",
        "symbol": symbol_name,
    }
    expect_reject("corrupted unwind digest", ur.validate_unwind_record, {**good_uw, "record": "0000000000000000"}, TARGETS[0]["start"], node.uc_target)
    expect_reject("corrupted unwind fde_bytes", ur.validate_unwind_record, {**good_uw, "fde_bytes": FDE_BYTES + 4}, TARGETS[0]["start"], node.uc_target)
    expect_reject("corrupted unwind lsda_bytes", ur.validate_unwind_record, {**good_uw, "lsda_bytes": LSDA_BYTES - 1}, TARGETS[0]["start"], node.uc_target)
    controls += 3
    return controls


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--write", action="store_true", help="Rebuild twice cleanly and write writer.bin and records.json")
    ap.add_argument("--check", action="store_true", help="Verify committed writer.bin and records.json without rebuilding")
    ap.add_argument("--rebuild", action="store_true", help="Force dual clean offline rebuild even when --check is passed")
    ap.add_argument("--self-test", action="store_true", help="Run negative corruption controls")
    args = ap.parse_args()

    do_rebuild = args.write or args.rebuild or not args.check
    rustc_ver = subprocess.check_output(["rustc", "+1.95.0", "-vV"], text=True).splitlines()[0]
    print(f"packet={HERE.name} node115={NODE_SHA256}")
    print(f"toolchain={rustc_ver} capstone={capstone.__version__} pyelftools={elftools.__version__}")
    print(f"crate={CRATE_REL} rustflags={RUSTFLAGS!r} cmd={' '.join(CMD)}")

    node = Node115((ROOT / NODE_REL).read_bytes())
    writer_path = HERE / "writer.bin"
    records_path = HERE / "records.json"

    obj_raw = None
    if do_rebuild:
        sym_a, body_a, rels_a, obj_a = build_once()
        sym_b, body_b, rels_b, obj_b = build_once()
        require(sym_a == sym_b, "dual build symbol mismatch")
        require(body_a == body_b, "dual build body mismatch")
        require(rels_a == rels_b, "dual build relocations mismatch")
        # Verify object-level FDE + LSDA determinism across both clean builds!
        obj_a_parsed = uc.Object(obj_a)
        obj_b_parsed = uc.Object(obj_b)
        (_, sh_a, off_a, _), = [r for r in obj_a_parsed.functions() if sym_a in r[0]]
        (_, sh_b, off_b, _), = [r for r in obj_b_parsed.functions() if sym_b in r[0]]
        require(obj_a_parsed.frame(sh_a, off_a) == obj_b_parsed.frame(sh_b, off_b), "dual build unwind frame mismatch")
        symbol_name, body, rels, obj_raw = sym_a, body_a, rels_a, obj_a
        print(f"REBUILD OK: pass_a == pass_b == {sha256_bytes(body)} ({len(body)} B, {len(rels)} relocs, unwind deterministic)")
    else:
        doc = json.loads(records_path.read_bytes().decode("utf-8"))
        symbol_name = doc["symbol"]
        body = writer_path.read_bytes()
        require(sha256_bytes(body) == doc["source_body_sha256"], "writer.bin digest mismatch vs records.json")
        rels = [(r["offset"], r["kind"], r["addend"], r["symbol"]) for r in doc["records"][0]["relocations"]]

    records = [verify_target_copy(node, spec, body, rels, symbol_name, obj_raw=obj_raw) for spec in TARGETS]
    for rec in records:
        cmp_d = rec["comparison"]
        uw = rec["unwind"]
        print(
            f"MATCH {rec['name']:5s} {rec['start']:#x}..{rec['end']:#x}: "
            f"non_reloc={cmp_d['equal_non_relocation_bytes']}/{cmp_d['non_relocation_bytes']} "
            f"(diffs={len(cmp_d['non_relocation_difference_offsets'])}), "
            f"raw={cmp_d['raw_equal_bytes']}/{cmp_d['bytes']}, "
            f"relocs={len(rec['relocations'])} (104 B unlinked 00000000), "
            f"insns={rec['instruction_count']}, "
            f"unwind={uw['result']} ({uw['record']}, FDE={uw['fde_bytes']} B, LSDA={uw['lsda_bytes']} B, sites={uw['lsda_call_sites']})"
        )

    payload = {
        "schema_version": 1,
        "packet": HERE.name,
        "component": "risk",
        "tracking_issue": 3916,
        "target_sha256": NODE_SHA256,
        "crate": CRATE_REL,
        "toolchain": rustc_ver,
        "rustflags": RUSTFLAGS,
        "build_command": CMD,
        "symbol": symbol_name,
        "source_body_sha256": sha256_bytes(body),
        "body_length": SIZE,
        "relocation_count": RELOC_COUNT,
        "non_relocation_bytes": NON_RELOC_SIZE,
        "records": records,
    }
    text = (json.dumps(payload, indent=2, allow_nan=False) + "\n").encode("utf-8")

    if args.write:
        writer_path.write_bytes(body)
        records_path.write_bytes(text)
    else:
        require(writer_path.read_bytes() == body, "archived writer.bin differs from verified build")
        require(records_path.read_bytes() == text, "archived records.json differs from verified output")

    print(f"CHECK OK: writer.bin={sha256_bytes(body)} records.json={sha256_bytes(text)}")

    if args.self_test:
        n_controls = run_self_test(node, body, rels, symbol_name)
        print(f"SELF-TEST OK: rejected {n_controls}/{n_controls} negative corruption controls")


if __name__ == "__main__":
    main()
