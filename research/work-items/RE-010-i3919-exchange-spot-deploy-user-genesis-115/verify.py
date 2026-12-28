#!/usr/bin/env python3
"""Offline verification for Exchange<A>::spot_deploy_user_genesis 3-twin family on Linux x86-64 node #115.

Target FDEs (all 3,558 bytes, component `exchange`, issue #3919):
  - 0x2c55a20..0x2c56806  SimAux  (aux +0x7c0,  callers 0x29490f7 in 0x2948700, 0x2c5cf88 in 0x2c5cce0)
  - 0x55c8fe0..0x55c9dc6  SimAux  (aux +0x7c0,  callers 0x543a7d0 in 0x5439d70, 0x55d68c8 in 0x55d6720)
  - 0x55c9dd0..0x55cabb6  LiveAux (aux +0x1330, callers 0x5439ca0 in 0x5439240, 0x55d6538 in 0x55d6390)

Usage:
  python3 -B verify.py                      # Offline replay against artifacts/node/115/hl-node
  python3 -B verify.py --controls           # Replay + exhaustive byte & structural negative controls
  python3 -B verify.py --rebuild            # 2-build deterministic offline rebuild + unwind_compare_115
  python3 -B verify.py --rebuild --controls # Full rebuild + all byte/structural/source controls
  python3 -B verify.py --write              # Rebuild and write committed bodies.bin & records.json

Static ELF inspection only; artifacts/node/115/hl-node and compiled objects are never executed.
"""

import argparse
import hashlib
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = next(p for p in HERE.parents if (p / "tools/byte_progress.py").is_file())
sys.path.insert(0, str(ROOT / "tools"))

import byte_progress as bp  # noqa: E402
import elf_index  # noqa: E402
import unwind_compare_115 as uc  # noqa: E402
import unwind_registry as ur  # noqa: E402

NODE_REL = "artifacts/node/115/hl-node"
NODE_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
PACKET_REL = "research/work-items/RE-010-i3919-exchange-spot-deploy-user-genesis-115"
HARNESS_DIR = HERE / "harness"
BODIES_PATH = HERE / "bodies.bin"
RECORDS_PATH = HERE / "records.json"

TOOLCHAIN = "+1.95.0"
TARGET_TRIPLE = "x86_64-unknown-linux-gnu"
CGU_COUNT = "16"

BODY_LEN = 3558
RELOC_COUNT = 38
NON_RELOC_LEN = BODY_LEN - RELOC_COUNT * 4  # 3406

ONCE_LOCATION_VA = 0x63FE278
ONCE_LOCATION_WANT = (
    "/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/std/src/sync/once.rs",
    219,
    20,
)
ONCE_VTABLE_VA = 0x63FE250
GUARD_VAS = {0: 0x64F01C0, 0x18: 0x64F01D8}
UNWIND_RESUME_PLT = 0x63F0A50

TWIN_SPECS = (
    {
        "id": "node115-i3919-exchange-spot-deploy-user-genesis-sim-2c55a20",
        "variant": "SimAux",
        "aux_offset": 0x7C0,
        "start": 0x2C55A20,
        "end": 0x2C56806,
        "source_offset": 0,
        "callers": (
            (0x29490F7, 0x2948700),
            (0x2C5CF88, 0x2C5CCE0),
        ),
        "expected_unwind": "equal",
        "rodata_strings": {
            0x60E6FA: "at most 10000 genesis users and 2 anchor tokens are allowed",
            0x60E735: "vaults and subaccounts are not allowed in genesis",
            0x60E766: "missing token max_supply",
        },
        "once_locs": {ONCE_LOCATION_VA: ONCE_LOCATION_WANT},
        "once_vtable": ONCE_VTABLE_VA,
        "guard_vas": GUARD_VAS,
    },
    {
        "id": "node115-i3919-exchange-spot-deploy-user-genesis-sim-55c8fe0",
        "variant": "SimAux",
        "aux_offset": 0x7C0,
        "start": 0x55C8FE0,
        "end": 0x55C9DC6,
        "source_offset": 0,
        "callers": (
            (0x543A7D0, 0x5439D70),
            (0x55D68C8, 0x55D6720),
        ),
        "expected_unwind": "equal",
        "rodata_strings": {
            0x92A314: "at most 10000 genesis users and 2 anchor tokens are allowed",
            0x92A34F: "vaults and subaccounts are not allowed in genesis",
            0x92A380: "missing token max_supply",
        },
        "once_locs": {ONCE_LOCATION_VA: ONCE_LOCATION_WANT},
        "once_vtable": ONCE_VTABLE_VA,
        "guard_vas": GUARD_VAS,
    },
    {
        "id": "node115-i3919-exchange-spot-deploy-user-genesis-live-55c9dd0",
        "variant": "LiveAux",
        "aux_offset": 0x1330,
        "start": 0x55C9DD0,
        "end": 0x55CABB6,
        "source_offset": BODY_LEN,
        "callers": (
            (0x5439CA0, 0x5439240),
            (0x55D6538, 0x55D6390),
        ),
        "expected_unwind": "equal",
        "rodata_strings": {
            0x92A314: "at most 10000 genesis users and 2 anchor tokens are allowed",
            0x92A34F: "vaults and subaccounts are not allowed in genesis",
            0x92A380: "missing token max_supply",
        },
        "once_locs": {ONCE_LOCATION_VA: ONCE_LOCATION_WANT},
        "once_vtable": ONCE_VTABLE_VA,
        "guard_vas": GUARD_VAS,
    },
)


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def require(cond: bool, msg: str) -> None:
    if not cond:
        raise ValueError(msg)


def authenticate_node(node_path: Path) -> bytes:
    require(node_path.is_file(), f"missing node binary: {node_path}")
    raw = node_path.read_bytes()
    require(not raw.startswith(b"version https://git-lfs.github.com/spec/v1"), "node binary is an LFS pointer stub")
    got = sha256(raw)
    require(got == NODE_SHA256, f"node SHA-256 mismatch: got {got}, want {NODE_SHA256}")
    return raw


class NodeImage:
    def __init__(self, node_path: Path):
        self.raw = authenticate_node(node_path)
        self.secs = elf_index.sections(self.raw)
        self.by_name = {s["name"]: s for s in self.secs}
        self.target = uc.Image(self.raw, uc.TARGET_NAMES)
        self.got_slots = self._parse_rela_dyn()

    def _parse_rela_dyn(self) -> dict:
        rela = self.by_name[".rela.dyn"]
        dynsym = self.by_name[".dynsym"]
        dynstr = self.by_name[".dynstr"]
        dstr = self.raw[dynstr["offset"] : dynstr["offset"] + dynstr["size"]]
        slots = {}
        for off in range(rela["offset"], rela["offset"] + rela["size"], 24):
            r_off, r_info, r_add = struct.unpack_from("<QQq", self.raw, off)
            rtype = r_info & 0xFFFFFFFF
            if rtype == 8:  # R_X86_64_RELATIVE
                slots[r_off] = ("RELATIVE", r_add)
            elif rtype in (1, 6):  # R_X86_64_64 or R_X86_64_GLOB_DAT
                sym_idx = r_info >> 32
                st_name = struct.unpack_from("<I", self.raw, dynsym["offset"] + sym_idx * 24)[0]
                end = dstr.find(b"\x00", st_name)
                tag = "GLOB_DAT" if rtype == 6 else "GLOB_64"
                slots[r_off] = (tag, dstr[st_name:end].decode("ascii"))
        return slots

    def section_of(self, va: int, size: int = 1) -> str:
        for s in self.secs:
            if (s["flags"] & 2) and s["address"] <= va and va + size <= s["address"] + s["size"]:
                return s["name"]
        raise ValueError(f"VA range {va:#x}..{va + size:#x} not in any ALLOC section")

    def read_va(self, va: int, size: int) -> bytes:
        for s in self.secs:
            if (s["flags"] & 2) and s["type"] != 8 and s["address"] <= va and va + size <= s["address"] + s["size"]:
                off = s["offset"] + (va - s["address"])
                return self.raw[off : off + size]
        raise ValueError(f"VA range {va:#x}..{va + size:#x} not mapped in file-backed ALLOC section")

    def read_panic_location(self, loc_va: int) -> tuple:
        require(self.section_of(loc_va, 24) == ".data.rel.ro", f"Location {loc_va:#x} not in .data.rel.ro")
        ptr_slot = self.got_slots.get(loc_va)
        require(ptr_slot is not None and ptr_slot[0] == "RELATIVE", f"missing RELATIVE Location.file ptr at {loc_va:#x}")
        s_len, line, col = struct.unpack_from("<QII", self.read_va(loc_va + 8, 16), 0)
        file_str = self.read_va(ptr_slot[1], s_len).decode("utf-8")
        return (file_str, line, col)

    def read_once_vtable(self, vt_va: int) -> dict:
        require(self.section_of(vt_va, 40) == ".data.rel.ro", f"vtable {vt_va:#x} not in .data.rel.ro")
        q0, q1, q2 = struct.unpack_from("<QQQ", self.read_va(vt_va, 24), 0)
        require(q0 == 0 and q1 == 8 and q2 == 8, f"unexpected Once vtable header at {vt_va:#x}: {(q0, q1, q2)}")
        for qoff in (0x18, 0x20):
            slot = self.got_slots.get(vt_va + qoff)
            require(slot is not None and slot[0] == "RELATIVE", f"missing RELATIVE fn ptr at {vt_va + qoff:#x}")
            require(self.section_of(slot[1], 1) == ".text", f"vtable slot {vt_va + qoff:#x} -> {slot[1]:#x} not in .text")
        return {"size": q1, "align": q2, "bytes": 40}

    def read_guard_data(self, va: int, field_off: int) -> dict:
        require(self.section_of(va, 8) == ".data", f"GUARD {va:#x} not in .data")
        if field_off == 0:
            slot = self.got_slots.get(va)
            require(slot is not None and slot[0] == "RELATIVE", f"missing RELATIVE init ptr at GUARD {va:#x}")
            require(self.section_of(slot[1], 1) == ".text", f"GUARD init ptr {slot[1]:#x} not in .text")
            state = struct.unpack_from("<Q", self.read_va(va + 0x18, 8), 0)[0]
            require(state == 3, f"unexpected GUARD Once state at {va + 0x18:#x}: {state}")
            return {"section": ".data", "field_offset": 0, "once_initial_state": state}
        if field_off == 0x18:
            state = struct.unpack_from("<Q", self.read_va(va, 8), 0)[0]
            require(state == 3, f"unexpected GUARD+0x18 Once state at {va:#x}: {state}")
            return {"section": ".data", "field_offset": 0x18, "once_initial_state": state}
        raise ValueError(f"unexpected GUARD field offset {field_off:#x}")

    def fde_end(self, start: int) -> int:
        fde = self.target.fdes.get(start)
        require(fde is not None, f"no FDE in node #115 at {start:#x}")
        return fde["end"]


def normalize_build_symbol(raw_name: str, offset: int, pc32_info=None) -> str:
    """Strip host/crate-hash disambiguators so records.json is path- and host-independent."""
    if raw_name in ("memcmp", "_Unwind_Resume", "_rjem_sdallocx"):
        return raw_name
    if "8IndexMap" in raw_name and "4hash" in raw_name:
        return "indexmap::map::IndexMap<User, User>::hash"
    if "12IndexMapCore" in raw_name and "12get_index_of" in raw_name:
        return "indexmap::map::core::IndexMapCore<User, User>::get_index_of"
    if "8VecDeque" in raw_name and "16binary_search_by" in raw_name:
        if "Vault" in raw_name:
            return "alloc::collections::vec_deque::VecDeque<(User, Vault)>::binary_search_by"
        return "alloc::collections::vec_deque::VecDeque<(usize, u64)>::binary_search_by"
    if "check_genesis_limits" in raw_name:
        return "ext::SpotClearinghouse::check_genesis_limits [stand-in]"
    if "check_genesis_update" in raw_name:
        return "ext::SpotClearinghouse::check_genesis_update [stand-in]"
    if "compute_existing_distribution" in raw_name:
        return "ext::SpotClearinghouse::compute_existing_distribution [stand-in]"
    if "write_user_genesis" in raw_name:
        return "ext::SpotClearinghouse::write_user_genesis [stand-in]"
    if "write_existing_genesis" in raw_name:
        return "ext::SpotClearinghouse::write_existing_genesis [stand-in]"
    if "update_genesis_blacklist" in raw_name:
        return "ext::SpotClearinghouse::update_genesis_blacklist [stand-in]"
    if "8grow_one" in raw_name:
        if offset == 0x72F:
            return "alloc::raw_vec::RawVec<(usize, u64)>::grow_one"
        if offset == 0x921:
            return "alloc::raw_vec::RawVec<(User, u64)>::grow_one"
        return "alloc::raw_vec::RawVec::grow_one"
    if "4Once4call" in raw_name:
        return "std::sys::sync::once::futex::Once::call"
    if pc32_info is not None:
        kind, payload = pc32_info
        if kind == "rodata_str":
            return f"rodata::str({payload!r})"
        if kind == "location":
            return f"core::panic::Location({payload[0]}:{payload[1]}:{payload[2]})"
        if kind == "vtable":
            return "core::ops::function::FnOnce::vtable(Once::call_once_force)"
        if kind == "guard":
            return "exch::GUARD" if payload == 0 else f"exch::GUARD+{payload:#x}"
    s = re.sub(r"Cs[0-9A-Za-z]+_", "CsHASH_", raw_name)
    s = re.sub(r"17h[0-9a-f]{16}E", "17hHASHE", s)
    s = re.sub(r"\.llvm\.[0-9]+", ".llvm.HASH", s)
    return s


def parse_elf_object(raw: bytes) -> dict:
    """Parse a relocatable ELF64 object (.rcgu.o) using pure Python stdlib."""
    require(raw[:4] == b"\x7fELF" and raw[4] == 2 and raw[5] == 1, "not a little-endian ELF64 object")
    secs = elf_index.sections(raw)
    symtab = next(s for s in secs if s["name"] == ".symtab")
    strtab = next(s for s in secs if s["name"] == ".strtab")
    sdata = raw[strtab["offset"] : strtab["offset"] + strtab["size"]]

    def get_str(off: int) -> str:
        end = sdata.find(b"\x00", off)
        return sdata[off:end].decode("utf-8", "replace")

    syms = []
    for off in range(symtab["offset"], symtab["offset"] + symtab["size"], 24):
        st_name, st_info, _st_other, st_shndx, st_value, st_size = struct.unpack_from("<IBBHQQ", raw, off)
        syms.append(
            {
                "name": get_str(st_name),
                "type": st_info & 0xF,
                "bind": st_info >> 4,
                "shndx": st_shndx,
                "value": st_value,
                "size": st_size,
            }
        )

    relas = {}
    e_shoff = struct.unpack_from("<Q", raw, 40)[0]
    e_shentsize, e_shnum = struct.unpack_from("<HH", raw, 58)
    for idx in range(e_shnum):
        hdr = e_shoff + idx * e_shentsize
        sh_type = struct.unpack_from("<I", raw, hdr + 4)[0]
        if sh_type == 4:  # SHT_RELA
            sh_offset, sh_size, _sh_link, sh_info = struct.unpack_from("<QQII", raw, hdr + 24)
            rows = []
            for roff in range(sh_offset, sh_offset + sh_size, 24):
                r_off, r_info, r_add = struct.unpack_from("<QQq", raw, roff)
                rows.append((r_off, r_info & 0xFFFFFFFF, r_info >> 32, r_add))
            relas[sh_info] = sorted(rows)

    return {"raw": raw, "secs": secs, "syms": syms, "relas": relas}


def _extract_pc32_from_section(
    parsed: dict,
    shndx: int,
    sec_off: int,
    field_off: int,
    global_bytes: dict,
    sym_size: int = 0,
):
    """Classify a PC32 target residing inside a known section of a relocatable .rcgu.o."""
    raw = parsed["raw"]
    secs = parsed["secs"]
    syms = parsed["syms"]
    relas = parsed["relas"]
    tsec = secs[shndx]
    if tsec["type"] == 8:  # SHT_NOBITS (.bss)
        return None
    tname = tsec["name"]

    if tname.startswith(".rodata.") and not tname.startswith(".rodata.cst"):
        end_off = sec_off + sym_size if sym_size > 0 else tsec["size"]
        ro = raw[tsec["offset"] + sec_off : tsec["offset"] + end_off]
        try:
            return ("rodata_str", ro.decode("utf-8"))
        except UnicodeDecodeError:
            return None

    if tname.startswith(".data.rel.ro."):
        rem = sym_size if sym_size > 0 else (tsec["size"] - sec_off)
        if rem == 24:
            data = raw[tsec["offset"] + sec_off : tsec["offset"] + sec_off + 24]
            s_len, line, col = struct.unpack_from("<QII", data, 8)
            for r_off, r_type, r_sym, r_add in relas.get(shndx, []):
                if r_off == sec_off and r_type == 1:  # R_X86_64_64
                    ts = syms[r_sym]
                    if 0 < ts["shndx"] < len(secs):
                        fsec = secs[ts["shndx"]]
                        at = fsec["offset"] + ts["value"] + r_add
                        txt = raw[at : at + s_len].decode("utf-8", "replace")
                        if txt.endswith(".rs"):
                            return ("location", (txt, line, col))
                    elif ts["name"] in global_bytes:
                        gbytes = global_bytes[ts["name"]]
                        txt = gbytes[r_add : r_add + s_len].decode("utf-8", "replace")
                        if txt.endswith(".rs"):
                            return ("location", (txt, line, col))
        if rem == 40:
            data = raw[tsec["offset"] + sec_off : tsec["offset"] + sec_off + 40]
            q0, q1, q2 = struct.unpack_from("<QQQ", data, 0)
            rel_offs = {r_off - sec_off for r_off, r_type, _rs, _ra in relas.get(shndx, []) if r_type == 1}
            if q0 == 0 and q1 == 8 and q2 == 8 and {0x18, 0x20}.issubset(rel_offs):
                return ("vtable", {"size": q1, "align": q2, "bytes": 40})

    if tname.startswith(".data.") and "5GUARD" in tname:
        if tsec["size"] in (28, 32) and field_off in (0, 0x18):
            return ("guard", field_off)

    return None


def run_clean_build(harness_dir: Path, target_dir: Path) -> dict:
    """Compile harness offline into target_dir and extract SimAux/LiveAux + callees + PC32 objects."""
    cargo_home = target_dir / "_cargo_home"
    cargo_home.mkdir(parents=True, exist_ok=True)
    env = dict(os.environ)
    env["CARGO_TARGET_DIR"] = str(target_dir)
    env["CARGO_HOME"] = str(cargo_home)
    env["CARGO_INCREMENTAL"] = "0"
    cmd = [
        "cargo",
        TOOLCHAIN,
        "rustc",
        "--release",
        "--offline",
        "--locked",
        "--target",
        TARGET_TRIPLE,
        "--manifest-path",
        str(harness_dir / "Cargo.toml"),
        "-p",
        "exch",
        "--",
        "-C",
        "save-temps",
        "-C",
        "symbol-mangling-version=v0",
        "-C",
        "linker=true",
        "-C",
        f"codegen-units={CGU_COUNT}",
    ]
    res = subprocess.run(cmd, env=env, capture_output=True, text=True)
    if res.returncode != 0:
        raise RuntimeError(f"offline cargo build failed (rc={res.returncode}):\n{res.stderr}")

    deps = target_dir / TARGET_TRIPLE / "release/deps"
    obj_paths = sorted(deps.glob("exch-*.rcgu.o"))
    require(bool(obj_paths), f"no exch-*.rcgu.o emitted in {deps}")

    parsed_objs = []
    global_bytes = {}
    for obj_path in obj_paths:
        raw = obj_path.read_bytes()
        if raw[:4] != b"\x7fELF":
            continue
        parsed = parse_elf_object(raw)
        parsed["obj_path"] = obj_path
        parsed_objs.append(parsed)
        secs = parsed["secs"]
        for sym in parsed["syms"]:
            if sym["name"] and sym["size"] > 0 and 0 < sym["shndx"] < len(secs):
                sec = secs[sym["shndx"]]
                if sec["type"] != 8:
                    global_bytes[sym["name"]] = raw[sec["offset"] + sym["value"] : sec["offset"] + sym["value"] + sym["size"]]

    # Index any cross-CGU defined symbols (e.g. anon.* Locations/vtables/strings or GUARD)
    global_pc32 = {}
    for parsed in parsed_objs:
        secs = parsed["secs"]
        for sym in parsed["syms"]:
            if sym["name"] and 0 < sym["shndx"] < len(secs):
                info = _extract_pc32_from_section(parsed, sym["shndx"], sym["value"], 0, global_bytes, sym["size"])
                if info is not None:
                    global_pc32[sym["name"]] = info

    variants = {}
    all_funcs = {}
    for parsed in parsed_objs:
        raw = parsed["raw"]
        secs = parsed["secs"]
        syms = parsed["syms"]
        relas = parsed["relas"]
        obj_path = parsed["obj_path"]
        for sym in syms:
            if sym["type"] == 2 and sym["size"] > 0 and sym["shndx"] < len(secs):
                sec = secs[sym["shndx"]]
                body = raw[sec["offset"] + sym["value"] : sec["offset"] + sym["value"] + sym["size"]]
                f_rels = []
                for r_off, r_type, r_sym, r_add in relas.get(sym["shndx"], []):
                    if sym["value"] <= r_off < sym["value"] + sym["size"]:
                        target_sym = syms[r_sym]
                        tname = target_sym["name"]
                        if not tname and target_sym["shndx"] < len(secs):
                            tname = secs[target_sym["shndx"]]["name"]
                        rel_off = r_off - sym["value"]
                        pc32_info = None
                        if r_type == 2:
                            field_off = r_add + 4
                            if 0 < target_sym["shndx"] < len(secs):
                                pc32_info = _extract_pc32_from_section(
                                    parsed,
                                    target_sym["shndx"],
                                    target_sym["value"] + field_off,
                                    field_off,
                                    global_bytes,
                                    target_sym["size"],
                                )
                            elif "5GUARD" in tname and field_off in (0, 0x18):
                                pc32_info = ("guard", field_off)
                            elif tname in global_pc32 and field_off == 0:
                                pc32_info = global_pc32[tname]
                        f_rels.append(
                            {
                                "offset": rel_off,
                                "width": 4,
                                "kind": r_type,
                                "addend": r_add,
                                "raw_symbol": tname,
                                "norm_symbol": normalize_build_symbol(tname, rel_off, pc32_info),
                                "pc32_info": pc32_info,
                            }
                        )
                all_funcs[sym["name"]] = (body, f_rels)
                if "spot_deploy_user_genesis" in sym["name"]:
                    variant = "LiveAux" if "LiveAux" in sym["name"] else "SimAux"
                    require(variant not in variants, f"duplicate compiled variant {variant}")
                    uo = uc.Object(raw)
                    uframe = uo.frame(sym["shndx"], sym["value"])
                    variants[variant] = {
                        "obj_path": obj_path,
                        "obj_raw": raw,
                        "raw_symbol": sym["name"],
                        "body": body,
                        "rels": f_rels,
                        "unwind_frame": uframe,
                    }

    require(set(variants.keys()) == {"SimAux", "LiveAux"}, f"missing variants: {sorted(variants)}")
    return {"variants": variants, "all_funcs": all_funcs}


def classify_callee_check(node: NodeImage, build: dict, raw_sym: str, dest_va: int) -> str:
    """Honestly classify how a compiled callee relates to node #115."""
    if raw_sym == "memcmp":
        return "external libc symbol via R_X86_64_GLOB_DAT GOT slot"
    if raw_sym == "_Unwind_Resume":
        return "external libunwind PLT thunk"
    if raw_sym == "_rjem_sdallocx":
        return "jemalloc allocator symbol via R_X86_64_RELATIVE GOT slot (node 0x635de30 registered in RE-002-node115-jemalloc-source-link)"
    if "check_genesis_limits" in raw_sym:
        return "stand-in interface only (node 0x3bf9590, 1,918 B; undecided in RE-010-node115-exchange-binary-inventory)"
    if "check_genesis_update" in raw_sym:
        return "stand-in interface only (node 0x3bfa400, 1,039 B, separately matched in re-007-node115-genesis-checks.json)"
    if "compute_existing_distribution" in raw_sym:
        return "stand-in interface only (node 0x3bfb650, 2,206 B; undecided in RE-010-node115-exchange-binary-inventory)"
    if "write_user_genesis" in raw_sym:
        return "stand-in interface only (node 0x3bf9360, 555 B, separately matched in fp-risk.json)"
    if "write_existing_genesis" in raw_sym:
        return "stand-in interface only (node 0x3bfbef0, 517 B, separately matched in fp-assets.json)"
    if "update_genesis_blacklist" in raw_sym:
        return "stand-in interface only (node 0x3bfc380, 1,120 B; undecided in RE-010-node115-exchange-binary-inventory)"
    if "8grow_one" in raw_sym:
        if dest_va == 0x43BBBF0:
            return "Rust alloc RawVec<(usize, u64)>::grow_one via R_X86_64_RELATIVE GOT slot (node 0x43bbbf0, 100 B, registered in RE-002-node115-vecdeque-growth-link)"
        if dest_va == 0x43BBE20:
            return "Rust alloc RawVec<(User, u64)>::grow_one via R_X86_64_RELATIVE GOT slot (node 0x43bbe20, 100 B, registered in RE-002-node115-wave20-clone-growth-link)"
        return f"Rust alloc RawVec::grow_one via R_X86_64_RELATIVE GOT slot (node {dest_va:#x})"
    if "4Once4call" in raw_sym:
        return "Rust std Once::call via R_X86_64_RELATIVE GOT slot (node 0x5c87d50, 540 B, registered in RE-002-node115-std-table-link)"
    found = build["all_funcs"].get(raw_sym)
    if found is None and raw_sym.startswith(".text."):
        found = build["all_funcs"].get(raw_sym[len(".text.") :])
    if found is None:
        return "defined in sysroot/upstream crate"
    cbody, crels = found
    if dest_va not in node.target.fdes:
        return f"no node FDE at {dest_va:#x}"
    nfde_end = node.fde_end(dest_va)
    nlen = nfde_end - dest_va
    if len(cbody) != nlen:
        if "8IndexMap" in raw_sym and "4hash" in raw_sym:
            return (
                f"same library function (20-byte key SipHash), different length "
                f"(node {nlen} B inlines User::hash, registered in RE-002-node115-indexmap-hash-calls-link; build {len(cbody)} B calls User::hash)"
            )
        return f"same library function, different length (node {nlen} B, build {len(cbody)} B)"
    ntarget = node.read_va(dest_va, nlen)
    cmasks = [{"offset": r["offset"], "width": r["width"], "kind": r["kind"], "addend": r["addend"]} for r in crels]
    cmp = bp.compare(cbody, ntarget, cmasks)
    if cmp["relocation_qualified"]:
        return f"compiled callee matches node outside its {len(cmasks)} relocations ({nlen} B)"
    nd = len(cmp["non_relocation_difference_offsets"])
    return f"same length ({nlen} B), {nd} non-reloc diffs"


def build_records(node: NodeImage, build: dict) -> tuple:
    sim = build["variants"]["SimAux"]
    live = build["variants"]["LiveAux"]
    bodies = sim["body"] + live["body"]
    require(len(sim["body"]) == BODY_LEN and len(live["body"]) == BODY_LEN, "unexpected compiled body length")

    records = []
    for spec in TWIN_SPECS:
        var = build["variants"][spec["variant"]]
        va, end = spec["start"], spec["end"]
        length = end - va
        require(node.fde_end(va) == end, f"{va:#x}: node FDE end mismatch")
        target = node.read_va(va, length)
        masks = [{"offset": r["offset"], "width": r["width"], "kind": r["kind"], "addend": r["addend"]} for r in var["rels"]]
        require(len(masks) == RELOC_COUNT, f"{va:#x}: expected {RELOC_COUNT} relocations, got {len(masks)}")
        cmp = bp.compare(var["body"], target, masks)
        require(cmp["relocation_qualified"], f"{va:#x}: non-relocation diffs: {cmp['non_relocation_difference_offsets']}")

        # Verify the two RawVec::grow_one slots come from distinct monomorphizations in the object
        grow_syms = {r["offset"]: r["raw_symbol"] for r in var["rels"] if "8grow_one" in r["raw_symbol"]}
        require(set(grow_syms.keys()) == {0x72F, 0x921}, f"{va:#x}: unexpected RawVec::grow_one offsets {sorted(grow_syms)}")
        require(grow_syms[0x72F] != grow_syms[0x921], f"{va:#x}: both RawVec::grow_one slots collapsed to one symbol")

        referents = []
        for r in var["rels"]:
            off, kind = r["offset"], r["kind"]
            disp = struct.unpack_from("<i", target, off)[0]
            dest = va + off + 4 + disp
            entry = {
                "offset": f"{off:#x}",
                "kind": kind,
                "addend": r["addend"],
                "build_symbol": r["norm_symbol"],
            }
            if kind == 9:  # GOTPCREL
                slot_info = node.got_slots.get(dest)
                require(slot_info is not None, f"{va:#x}+{off:#x}: missing GOT slot {dest:#x} in .rela.dyn")
                entry["got_slot"] = f"{dest:#x}"
                entry["got_reloc_type"] = slot_info[0]
                if slot_info[0] == "RELATIVE":
                    target_va = slot_info[1]
                    entry["node_va"] = f"{target_va:#x}"
                    entry["basis"] = classify_callee_check(node, build, r["raw_symbol"], target_va)
                elif slot_info[0] == "GLOB_DAT":
                    require(slot_info[1] == r["raw_symbol"], f"{va:#x}+{off:#x}: GLOB_DAT {slot_info[1]!r} != {r['raw_symbol']!r}")
                    entry["dynamic_symbol"] = slot_info[1]
                    entry["basis"] = classify_callee_check(node, build, r["raw_symbol"], 0)
                else:
                    raise ValueError(f"{va:#x}+{off:#x}: unexpected GOT reloc {slot_info}")
            elif kind == 4:  # PLT32
                entry["node_va"] = f"{dest:#x}"
                entry["basis"] = classify_callee_check(node, build, r["raw_symbol"], dest)
            elif kind == 2:  # PC32 (.rodata strings, Location, FnOnce vtable, or GUARD .data)
                entry["node_va"] = f"{dest:#x}"
                info = r["pc32_info"]
                require(info is not None, f"{va:#x}+{off:#x}: unclassified PC32 symbol {r['raw_symbol']!r} (addend={r['addend']})")
                pkind, payload = info
                entry["pc32_kind"] = pkind
                if pkind == "rodata_str":
                    require(dest in spec["rodata_strings"], f"{va:#x}+{off:#x}: unexpected .rodata string VA {dest:#x}")
                    want_txt = spec["rodata_strings"][dest]
                    want_bytes = want_txt.encode("utf-8")
                    got_bytes = node.read_va(dest, len(want_bytes))
                    require(got_bytes == want_bytes, f"{va:#x}+{off:#x}: node .rodata mismatch at {dest:#x}")
                    require(payload == want_txt, f"{va:#x}+{off:#x}: build .rodata {payload!r} != {want_txt!r}")
                    entry["rodata_text"] = want_txt
                    entry["rodata_bytes"] = len(want_bytes)
                    entry["basis"] = f"exact .rodata UTF-8 string literal ({len(want_bytes)} B identical in build and node #115)"
                elif pkind == "location":
                    require(dest in spec["once_locs"], f"{va:#x}+{off:#x}: unexpected PC32 Location VA {dest:#x}")
                    want_loc = spec["once_locs"][dest]
                    got_loc = node.read_panic_location(dest)
                    require(got_loc == want_loc, f"{va:#x}+{off:#x}: node Location {got_loc} != {want_loc}")
                    require(payload == want_loc, f"{va:#x}+{off:#x}: build Location {payload} != {want_loc}")
                    entry["location"] = {"file": got_loc[0], "line": got_loc[1], "col": got_loc[2]}
                    entry["basis"] = "exact core::panic::Location struct (identical file path, line, and column in build and node #115)"
                elif pkind == "vtable":
                    require(dest == spec["once_vtable"], f"{va:#x}+{off:#x}: unexpected Once vtable VA {dest:#x}")
                    got_vt = node.read_once_vtable(dest)
                    require(got_vt == payload, f"{va:#x}+{off:#x}: vtable mismatch {got_vt} != {payload}")
                    entry["vtable"] = got_vt
                    entry["basis"] = "exact 40-byte FnOnce vtable in .data.rel.ro (size=8, align=8, two RELATIVE .text entries)"
                elif pkind == "guard":
                    want_va = spec["guard_vas"][payload]
                    require(dest == want_va, f"{va:#x}+{off:#x}: GUARD+{payload:#x} VA {dest:#x} != {want_va:#x}")
                    ginfo = node.read_guard_data(dest, payload)
                    entry["guard_offset"] = payload
                    entry["guard_info"] = ginfo
                    entry["basis"] = (
                        f"writable .data LazyLock static ({'base' if payload == 0 else 'Once state at +0x18'}, initial state=3 INCOMPLETE)"
                    )
                else:
                    raise ValueError(f"unsupported pc32_kind {pkind!r}")
            else:
                raise ValueError(f"unsupported relocation kind {kind}")
            referents.append(entry)

        # Unwind validation
        nframe = node.target.frame(va)
        cframe = var["unwind_frame"]
        uresult = uc.cause(cframe, nframe)
        require(uresult == spec["expected_unwind"], f"{va:#x}: unwind result {uresult!r} != expected {spec['expected_unwind']!r}")
        fde_b, lsda_b = ur.frame_sizes(nframe)
        cdig = ur.frame_digest(cframe)
        unwind_rec = {
            "result": uresult,
            "record": cdig,
            "fde_bytes": fde_b,
            "lsda_bytes": lsda_b,
            "evidence": f"{PACKET_REL}/records.json",
            "harness": f"{PACKET_REL}/harness/Cargo.toml",
        }
        ur.validate_unwind_record(unwind_rec, va, node.target)

        # Inbound callers verification
        caller_rows = []
        for csite, cfn in spec["callers"]:
            call_ins = node.read_va(csite, 5)
            require(call_ins[0] == 0xE8, f"caller {csite:#x} is not call rel32")
            call_dest = csite + 5 + struct.unpack_from("<i", call_ins, 1)[0]
            require(call_dest == va, f"caller {csite:#x} targets {call_dest:#x} != {va:#x}")
            require(cfn <= csite < node.fde_end(cfn), f"caller site {csite:#x} outside caller FDE {cfn:#x}")
            caller_rows.append({"call_site": f"{csite:#x}", "function": f"{cfn:#x}"})

        records.append(
            {
                "id": spec["id"],
                "component": "exchange",
                "variant": spec["variant"],
                "aux_offset": f"{spec['aux_offset']:#x}",
                "start": va,
                "end": end,
                "start_hex": f"{va:#x}",
                "end_hex": f"{end:#x}",
                "source_offset": spec["source_offset"],
                "source_body_sha256": sha256(var["body"]),
                "target_body_sha256": sha256(target),
                "callers": caller_rows,
                "comparison": {k: v for k, v in cmp.items() if not k.endswith("_offsets")},
                "unwind": unwind_rec,
                "unwind_details": {
                    "node_digest": ur.frame_digest(nframe),
                    "compiled_digest": cdig,
                    "compiled_cfa_bytes": len(cframe["cfa"]),
                    "node_cfa_bytes": len(nframe["cfa"]),
                    "lsda_call_sites": len(nframe["sites"]),
                },
                "relocations": masks,
                "referents": referents,
            }
        )

    doc = {
        "schema_version": 1,
        "component": "exchange",
        "issue": "#3919",
        "node_path": NODE_REL,
        "node_sha256": NODE_SHA256,
        "toolchain": "rustc 1.95.0 (x86_64-unknown-linux-gnu)",
        "build_flags": [
            "cargo +1.95.0 rustc --release --offline --locked --target x86_64-unknown-linux-gnu -p exch",
            f"-- -C save-temps -C symbol-mangling-version=v0 -C linker=true -C codegen-units={CGU_COUNT}",
        ],
        "bodies_sha256": sha256(bodies),
        "bodies_bytes": len(bodies),
        "records": records,
    }
    return bodies, doc


def verify_replay(node: NodeImage, bodies: bytes, doc: dict, verbose: bool = True) -> None:
    require(doc.get("node_sha256") == NODE_SHA256, "records.json node_sha256 mismatch")
    require(len(bodies) == doc.get("bodies_bytes") == BODY_LEN * 2, f"unexpected bodies.bin length {len(bodies)}")
    require(sha256(bodies) == doc.get("bodies_sha256"), "bodies.bin SHA-256 mismatch against records.json")
    recs = doc.get("records", [])
    require(len(recs) == len(TWIN_SPECS), f"expected {len(TWIN_SPECS)} records, got {len(recs)}")

    for spec, rec in zip(TWIN_SPECS, recs):
        va, end = rec["start"], rec["end"]
        require(va == spec["start"] and end == spec["end"], f"window bounds mismatch for {rec['id']}")
        length = end - va
        require(length == BODY_LEN, f"{va:#x}: unexpected window length {length}")
        require(node.fde_end(va) == end, f"{va:#x}: node FDE extent mismatch")

        code = bodies[rec["source_offset"] : rec["source_offset"] + length]
        target = node.read_va(va, length)
        require(sha256(code) == rec["source_body_sha256"], f"{va:#x}: source_body_sha256 mismatch")
        require(sha256(target) == rec["target_body_sha256"], f"{va:#x}: target_body_sha256 mismatch")

        rels = rec["relocations"]
        refs = rec["referents"]
        require(len(rels) == len(refs) == RELOC_COUNT, f"{va:#x}: expected {RELOC_COUNT} relocations/referents")

        cmp = bp.compare(code, target, rels)
        require(cmp["relocation_qualified"], f"{va:#x}: non-relocation diffs: {cmp['non_relocation_difference_offsets']}")
        require(
            cmp["non_relocation_bytes"] == NON_RELOC_LEN and cmp["equal_non_relocation_bytes"] == NON_RELOC_LEN,
            f"{va:#x}: non-reloc byte count mismatch",
        )
        for k, v in rec["comparison"].items():
            require(cmp[k] == v, f"{va:#x}: comparison.{k} mismatch ({cmp[k]} != {v})")

        # Verify every relocation binding and 1-to-1 symbol consistency
        sym_to_dest = {}
        for m, ref in zip(rels, refs):
            off, kind = m["offset"], m["kind"]
            require(int(ref["offset"], 16) == off and ref["kind"] == kind, f"{va:#x}: referent/reloc alignment mismatch")
            disp = struct.unpack_from("<i", target, off)[0]
            dest = va + off + 4 + disp
            if kind == 9:
                want_slot = int(ref["got_slot"], 16)
                require(dest == want_slot, f"{va:#x}+{off:#x}: GOT slot {dest:#x} != {want_slot:#x}")
                slot_info = node.got_slots.get(dest)
                if ref["got_reloc_type"] == "RELATIVE":
                    want_va = int(ref["node_va"], 16)
                    require(slot_info == ("RELATIVE", want_va), f"{va:#x}+{off:#x}: .rela.dyn {slot_info} != RELATIVE {want_va:#x}")
                    require(want_va in node.target.fdes, f"{va:#x}+{off:#x}: GOT target {want_va:#x} has no FDE")
                    bound = (dest, want_va)
                elif ref["got_reloc_type"] == "GLOB_DAT":
                    want_sym = ref["dynamic_symbol"]
                    require(slot_info == ("GLOB_DAT", want_sym), f"{va:#x}+{off:#x}: .rela.dyn {slot_info} != GLOB_DAT {want_sym!r}")
                    bound = (dest, want_sym)
                else:
                    raise ValueError(f"unsupported got_reloc_type {ref['got_reloc_type']!r}")
                sym_key = (kind, ref["build_symbol"])
                if sym_key in sym_to_dest:
                    require(sym_to_dest[sym_key] == bound, f"{va:#x}: inconsistent GOT binding for {sym_key}")
                sym_to_dest[sym_key] = bound
            elif kind == 4:
                want_va = int(ref["node_va"], 16)
                require(dest == want_va, f"{va:#x}+{off:#x}: PLT32 dest {dest:#x} != {want_va:#x}")
                if want_va != UNWIND_RESUME_PLT:
                    require(want_va in node.target.fdes, f"{va:#x}+{off:#x}: PLT32 target {want_va:#x} has no FDE")
                sym_key = (kind, ref["build_symbol"])
                if sym_key in sym_to_dest:
                    require(sym_to_dest[sym_key] == want_va, f"{va:#x}: inconsistent PLT32 binding for {sym_key}")
                sym_to_dest[sym_key] = want_va
            elif kind == 2:
                want_va = int(ref["node_va"], 16)
                require(dest == want_va, f"{va:#x}+{off:#x}: PC32 dest {dest:#x} != {want_va:#x}")
                pkind = ref["pc32_kind"]
                if pkind == "rodata_str":
                    want_txt = ref["rodata_text"]
                    want_bytes = want_txt.encode("utf-8")
                    require(len(want_bytes) == ref["rodata_bytes"], f"{va:#x}+{off:#x}: rodata_bytes mismatch")
                    require(spec["rodata_strings"].get(dest) == want_txt, f"{va:#x}+{off:#x}: unexpected rodata string VA/text")
                    got_bytes = node.read_va(dest, len(want_bytes))
                    require(got_bytes == want_bytes, f"{va:#x}+{off:#x}: node .rodata bytes mismatch at {dest:#x}")
                elif pkind == "location":
                    loc = ref["location"]
                    want_loc = (loc["file"], loc["line"], loc["col"])
                    got_loc = node.read_panic_location(dest)
                    require(got_loc == want_loc, f"{va:#x}+{off:#x}: Location {got_loc} != {want_loc}")
                elif pkind == "vtable":
                    require(dest == spec["once_vtable"], f"{va:#x}+{off:#x}: unexpected vtable VA {dest:#x}")
                    got_vt = node.read_once_vtable(dest)
                    require(got_vt == ref["vtable"], f"{va:#x}+{off:#x}: vtable {got_vt} != {ref['vtable']}")
                elif pkind == "guard":
                    foff = ref["guard_offset"]
                    require(dest == spec["guard_vas"][foff], f"{va:#x}+{off:#x}: unexpected GUARD VA {dest:#x}")
                    got_g = node.read_guard_data(dest, foff)
                    require(got_g == ref["guard_info"], f"{va:#x}+{off:#x}: GUARD info mismatch")
                else:
                    raise ValueError(f"unsupported pc32_kind {pkind!r}")
                sym_key = (kind, ref["build_symbol"])
                if sym_key in sym_to_dest:
                    require(sym_to_dest[sym_key] == dest, f"{va:#x}: inconsistent PC32 binding for {sym_key}")
                sym_to_dest[sym_key] = dest
            else:
                raise ValueError(f"unsupported relocation kind {kind}")

        # Verify all inbound callers
        require(len(rec["callers"]) == len(spec["callers"]), f"{va:#x}: caller count mismatch")
        caller_strs = []
        for crow in rec["callers"]:
            csite = int(crow["call_site"], 16)
            cfn = int(crow["function"], 16)
            call_ins = node.read_va(csite, 5)
            require(call_ins[0] == 0xE8, f"caller {csite:#x}: not call rel32")
            require(csite + 5 + struct.unpack_from("<i", call_ins, 1)[0] == va, f"caller {csite:#x}: target mismatch")
            require(cfn <= csite < node.fde_end(cfn), f"caller {csite:#x}: outside caller FDE {cfn:#x}")
            caller_strs.append(f"{csite:#x} in {cfn:#x}")

        # Verify unwind record against authenticated node #115
        ur.validate_unwind_record(rec["unwind"], va, node.target)
        require(rec["unwind"]["result"] == spec["expected_unwind"], f"{va:#x}: unexpected unwind verdict")

        if verbose:
            print(
                f"{va:#x}..{end:#x} [{rec['variant']}, aux+{rec['aux_offset']}]: "
                f"{length} B, raw_equal={cmp['raw_equal_bytes']}/{length}, "
                f"non_reloc={cmp['equal_non_relocation_bytes']}/{cmp['non_relocation_bytes']} (0 diffs), "
                f"relocs={len(rels)}/{RELOC_COUNT} bound, callers=[{', '.join(caller_strs)}], "
                f"unwind={rec['unwind']['result']} ({rec['unwind']['record']}, "
                f"FDE={rec['unwind']['fde_bytes']}B, LSDA={rec['unwind']['lsda_bytes']}B)"
            )


def run_negative_controls(node: NodeImage, bodies: bytes, doc: dict) -> None:
    recs = doc["records"]
    total_flips = 0
    for rec in recs:
        va, end = rec["start"], rec["end"]
        length = end - va
        code = bodies[rec["source_offset"] : rec["source_offset"] + length]
        target = node.read_va(va, length)
        rels = rec["relocations"]
        masked = {m["offset"] + i for m in rels for i in range(m["width"])}
        for at in range(length):
            if at in masked:
                continue
            corrupted = bytearray(target)
            corrupted[at] ^= 0x01
            res = bp.compare(code, bytes(corrupted), rels)
            require(not res["relocation_qualified"], f"control failed: byte flip at {va:#x}+{at:#x} accepted")
            total_flips += 1

    # Structural & metadata controls
    r0, r2 = recs[0], recs[2]  # SimAux (0x2c55a20) and LiveAux (0x55c9dd0)
    sim_code = bodies[r0["source_offset"] : r0["source_offset"] + BODY_LEN]
    live_code = bodies[r2["source_offset"] : r2["source_offset"] + BODY_LEN]
    sim_target = node.read_va(r0["start"], BODY_LEN)
    live_target = node.read_va(r2["start"], BODY_LEN)

    # 1. Truncated & extended extents rejected
    for label, bad_src in (("truncated(-1B)", sim_code[:-1]), ("extended(+1B)", sim_code + b"\x90")):
        try:
            bp.compare(bad_src, sim_target, r0["relocations"])
        except ValueError:
            pass
        else:
            raise AssertionError(f"control failed: {label} accepted")

    # 2. Deleted relocation (37/38) & empty relocations rejected
    for label, bad_rels in ((f"deleted-reloc({RELOC_COUNT - 1}/{RELOC_COUNT})", r0["relocations"][:-1]), (f"no-relocs(0/{RELOC_COUNT})", [])):
        res = bp.compare(sim_code, sim_target, bad_rels)
        require(not res["relocation_qualified"], f"control failed: {label} accepted")

    # 3. Cross-twin swap rejected (SimAux +0x7c0 vs LiveAux +0x1330 offset)
    res_swap_a = bp.compare(sim_code, live_target, r2["relocations"])
    require(not res_swap_a["relocation_qualified"], "control failed: SimAux body accepted for LiveAux target")
    res_swap_b = bp.compare(live_code, sim_target, r0["relocations"])
    require(not res_swap_b["relocation_qualified"], "control failed: LiveAux body accepted for SimAux target")

    # 4. Corrupted .rodata string, Location, vtable, and GUARD PC32 referents rejected in replay
    def mutate_pc32(pkind: str, fn):
        bad = json.loads(json.dumps(doc))
        for ref in bad["records"][0]["referents"]:
            if ref["kind"] == 2 and ref.get("pc32_kind") == pkind:
                fn(ref)
                return bad
        raise AssertionError(f"no PC32 referent of kind {pkind}")

    pc32_cases = (
        ("rodata-str", mutate_pc32("rodata_str", lambda r: r.__setitem__("rodata_text", "X" + r["rodata_text"][1:]))),
        ("Location-line", mutate_pc32("location", lambda r: r["location"].__setitem__("line", r["location"]["line"] + 1))),
        ("vtable-va", mutate_pc32("vtable", lambda r: r.__setitem__("node_va", hex(int(r["node_va"], 16) + 8)))),
        ("GUARD-va", mutate_pc32("guard", lambda r: r.__setitem__("node_va", hex(int(r["node_va"], 16) + 8)))),
    )
    for label, bad_d in pc32_cases:
        try:
            verify_replay(node, bodies, bad_d, verbose=False)
        except ValueError:
            pass
        else:
            raise AssertionError(f"control failed: corrupted {label} accepted")

    # 5. Corrupted RELATIVE GOT target & GLOB_DAT dynamic symbol rejected in replay
    bad_rel_got = json.loads(json.dumps(doc))
    for ref in bad_rel_got["records"][0]["referents"]:
        if ref["kind"] == 9 and ref["got_reloc_type"] == "RELATIVE":
            ref["node_va"] = hex(int(ref["node_va"], 16) + 0x10)
            break
    bad_glob_got = json.loads(json.dumps(doc))
    for ref in bad_glob_got["records"][0]["referents"]:
        if ref["kind"] == 9 and ref["got_reloc_type"] == "GLOB_DAT":
            ref["dynamic_symbol"] = "memcpy"
            break
    for label, bad_d in (("RELATIVE-GOT", bad_rel_got), ("GLOB_DAT-GOT", bad_glob_got)):
        try:
            verify_replay(node, bodies, bad_d, verbose=False)
        except ValueError:
            pass
        else:
            raise AssertionError(f"control failed: corrupted {label} accepted")

    # 6. Corrupted inbound caller rejected in replay
    bad_caller = json.loads(json.dumps(doc))
    bad_caller["records"][0]["callers"][0]["call_site"] = hex(int(bad_caller["records"][0]["callers"][0]["call_site"], 16) + 1)
    try:
        verify_replay(node, bodies, bad_caller, verbose=False)
    except ValueError:
        pass
    else:
        raise AssertionError("control failed: corrupted caller accepted")

    # 7. Unwind negative controls (verdict mismatch, digest mismatch, FDE/LSDA size mismatch, non-FDE VA)
    u_eq = dict(r0["unwind"])
    bad_dig = ("0" if u_eq["record"][0] != "0" else "1") + u_eq["record"][1:]
    for label, bad_u, va in (
        ("equal-with-bad-digest", {**u_eq, "record": bad_dig}, r0["start"]),
        ("padding-with-equal-digest", {**u_eq, "result": "padding"}, r0["start"]),
        ("wrong-fde-bytes", {**u_eq, "fde_bytes": u_eq["fde_bytes"] + 4}, r0["start"]),
        ("wrong-lsda-bytes", {**u_eq, "lsda_bytes": u_eq["lsda_bytes"] + 1}, r0["start"]),
        ("non-fde-start-va", u_eq, r0["start"] + 1),
    ):
        try:
            ur.validate_unwind_record(bad_u, va, node.target)
        except ValueError:
            pass
        else:
            raise AssertionError(f"control failed: unwind {label} accepted")

    # 8. LFS pointer stub and wrong SHA-256 rejected by authenticate_node
    with tempfile.TemporaryDirectory() as td:
        stub = Path(td) / "lfs_stub"
        stub.write_text("version https://git-lfs.github.com/spec/v1\noid sha256:" + "0" * 64 + "\nsize 123\n")
        wrong = Path(td) / "wrong_bin"
        wrong.write_bytes(b"\x7fELF" + b"\x00" * 60)
        for label, path in (("lfs-stub", stub), ("wrong-sha256", wrong)):
            try:
                authenticate_node(path)
            except ValueError:
                pass
            else:
                raise AssertionError(f"control failed: {label} accepted")

    print(
        f"controls: PASS ({total_flips} exhaustive non-reloc byte flips rejected; "
        "extent/reloc/cross-twin-swap/rodata/Location/vtable/GUARD/GOT-RELATIVE/GOT-GLOB_DAT/caller/unwind/LFS-stub/SHA controls all rejected)"
    )


def run_source_mutation_controls(node: NodeImage) -> None:
    """Verify source-level mutations in clean harness copies fail cleanly against node #115."""
    vendor_root = (ROOT / "src/node115-risk-spot-hold-reserve/vendor").resolve()
    mutations = [
        (
            "wrong_live_aux_offset(0xb78)",
            "exch/src/main.rs",
            "pub struct LiveAux(pub [u8; 0xb70]);",
            "pub struct LiveAux(pub [u8; 0xb78]);",
            "LiveAux",
            0x55C9DD0,
        ),
        (
            "wrong_string_too_long_tag(0x159)",
            "ext/src/lib.rs",
            "StringTooLong = 0x158,",
            "StringTooLong = 0x159,",
            "SimAux",
            0x2C55A20,
        ),
    ]
    results = []
    for label, rel_file, old, new, variant, check_va in mutations:
        with tempfile.TemporaryDirectory() as td:
            ws = Path(td) / "harness"
            shutil.copytree(HARNESS_DIR, ws)
            cargo_toml = ws / "Cargo.toml"
            cargo_toml.write_text(
                cargo_toml.read_text().replace(
                    "../../../../src/node115-risk-spot-hold-reserve/vendor",
                    str(vendor_root),
                )
            )
            src_path = ws / rel_file
            txt = src_path.read_text()
            require(old in txt, f"source control pattern missing: {old}")
            src_path.write_text(txt.replace(old, new, 1))
            b = run_clean_build(ws, Path(td) / "target")
            v = b["variants"][variant]
            target = node.read_va(check_va, BODY_LEN)
            if len(v["body"]) != len(target):
                results.append(f"{label}:rejected(len={len(v['body'])})")
            else:
                masks = [{"offset": r["offset"], "width": r["width"], "kind": r["kind"], "addend": r["addend"]} for r in v["rels"]]
                cmp = bp.compare(v["body"], target, masks)
                require(not cmp["relocation_qualified"], f"source control failed: {label} still matched {check_va:#x}")
                results.append(f"{label}:rejected(diffs={len(cmp['non_relocation_difference_offsets'])})")
    print("source controls: PASS (" + "; ".join(results) + ")")


def run_rebuild_check(node: NodeImage) -> None:
    """Run 2 independent clean offline builds, assert determinism, match committed files, and run unwind_compare_115."""
    with tempfile.TemporaryDirectory() as td1, tempfile.TemporaryDirectory() as td2:
        b1 = run_clean_build(HARNESS_DIR, Path(td1))
        b2 = run_clean_build(HARNESS_DIR, Path(td2))
        bodies1, doc1 = build_records(node, b1)
        bodies2, doc2 = build_records(node, b2)

        require(bodies1 == bodies2, "non-deterministic bodies.bin across 2 clean offline builds")
        j1 = json.dumps(doc1, indent=1) + "\n"
        j2 = json.dumps(doc2, indent=1) + "\n"
        require(j1 == j2, "non-deterministic records.json across 2 clean offline builds")

        committed_bodies = BODIES_PATH.read_bytes()
        committed_records = RECORDS_PATH.read_text()
        require(bodies1 == committed_bodies, "rebuilt bodies.bin differs from committed bodies.bin")
        require(j1 == committed_records, "rebuilt records.json differs from committed records.json")

        # Run tools/unwind_compare_115.py CLI directly on the rebuilt .rcgu.o for all 3 twins
        uc_summary = []
        for spec in TWIN_SPECS:
            v = b1["variants"][spec["variant"]]
            proc = subprocess.run(
                [sys.executable, "-B", str(ROOT / "tools/unwind_compare_115.py"), str(v["obj_path"]), v["raw_symbol"], f"{spec['start']:#x}"],
                capture_output=True,
                text=True,
            )
            want_rc = 0 if spec["expected_unwind"] == "equal" else 1
            require(proc.returncode == want_rc, f"unwind_compare_115 {spec['start']:#x} rc={proc.returncode} != {want_rc}:\n{proc.stdout}\n{proc.stderr}")
            require("code outside relocation fields True" in proc.stdout, f"unwind_compare_115 {spec['start']:#x} code check failed")
            require(f"result {spec['expected_unwind']}" in proc.stdout, f"unwind_compare_115 {spec['start']:#x} result mismatch:\n{proc.stdout}")
            uc_summary.append(f"{spec['start']:#x}:{spec['expected_unwind']}")

        # Object-level .eh_frame & LSDA mutation control on rebuilt object
        sim_v = b1["variants"]["SimAux"]
        nframe = node.target.frame(0x2C55A20)
        raw_obj = sim_v["obj_raw"]
        uo_orig = uc.Object(raw_obj)
        hits = [r for r in uo_orig.functions() if sim_v["raw_symbol"] in r[0]]
        require(len(hits) == 1, "expected unique SimAux function in object")
        _, sim_shndx, sim_off, _ = hits[0]
        uo_orig.frame(sim_shndx, sim_off)
        eh_shndx, fde_pos, _fde_end, _, _ = uo_orig._sites[(sim_shndx, sim_off)]
        eh_file_off = uo_orig.sh[eh_shndx][4]
        lsda_rel = uo_orig.relocations(eh_shndx)[fde_pos + 17]
        lsda_shndx, lsda_off = uo_orig.place(lsda_rel)
        lsda_file_off = uo_orig.sh[lsda_shndx][4] + lsda_off
        mut_eh = bytearray(raw_obj)
        mut_eh[eh_file_off + fde_pos + 24] ^= 0x01
        mut_exc = bytearray(raw_obj)
        mut_exc[lsda_file_off + 10] ^= 0x01
        for label, mutated in (("eh_frame-cfa-flip", bytes(mut_eh)), ("gcc_except_table-flip", bytes(mut_exc))):
            rejected = False
            try:
                uo = uc.Object(mutated)
                mf = uo.frame(sim_shndx, sim_off)
                rejected = uc.cause(mf, nframe) != "equal"
            except Exception:
                rejected = True
            require(rejected, f"object-level unwind control failed: {label} accepted")

    print(
        f"rebuild: PASS (2/2 clean offline builds byte-identical, bodies.bin={sha256(bodies1)[:16]}.., "
        f"unwind_compare_115=[{', '.join(uc_summary)}], object .eh_frame/LSDA mutations rejected)"
    )


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--write", action="store_true", help="Rebuild offline and write bodies.bin & records.json")
    ap.add_argument("--rebuild", action="store_true", help="Run 2-build determinism check + unwind_compare_115")
    ap.add_argument("--controls", action="store_true", help="Run exhaustive byte, structural, and (with --rebuild) source controls")
    ap.add_argument("--source-controls", action="store_true", help="Run source-level harness mutation controls")
    args = ap.parse_args()

    node = NodeImage(ROOT / NODE_REL)
    if args.write:
        with tempfile.TemporaryDirectory() as td:
            build = run_clean_build(HARNESS_DIR, Path(td))
            bodies, doc = build_records(node, build)
            BODIES_PATH.write_bytes(bodies)
            RECORDS_PATH.write_text(json.dumps(doc, indent=1) + "\n")
            print(f"wrote {BODIES_PATH.name} ({len(bodies)} B, sha256={sha256(bodies)}) and {RECORDS_PATH.name}")

    bodies = BODIES_PATH.read_bytes()
    doc = json.loads(RECORDS_PATH.read_text())
    verify_replay(node, bodies, doc, verbose=True)

    if args.rebuild:
        run_rebuild_check(node)
    if args.controls:
        run_negative_controls(node, bodies, doc)
    if args.source_controls or (args.rebuild and args.controls):
        run_source_mutation_controls(node)
    return 0


if __name__ == "__main__":
    sys.exit(main())
