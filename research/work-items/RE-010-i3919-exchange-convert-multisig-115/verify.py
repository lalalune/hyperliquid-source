#!/usr/bin/env python3
"""Offline verification for Exchange<A>::convert_to_multi_sig_user 3-twin family on Linux x86-64 node #115.

Target FDEs (all 2,691 bytes, component `exchange`, issue #3919):
  - 0x2c77bb0..0x2c78633  SimAux  (perp_dexs +0x7c0,  callers 0x239acc1 in 0x239ac10, 0x2c09353 in 0x2c08f00)
  - 0x5610500..0x5610f83  LiveAux (perp_dexs +0x1330, callers 0x551eced in 0x551e560, 0x58c2b31 in 0x58c2a80)
  - 0x5610f90..0x5611a13  SimAux  (perp_dexs +0x7c0,  callers 0x55357fd in 0x5535070, 0x58c2c51 in 0x58c2ba0)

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
PACKET_REL = "research/work-items/RE-010-i3919-exchange-convert-multisig-115"
HARNESS_DIR = HERE / "harness"
BODIES_PATH = HERE / "bodies.bin"
RECORDS_PATH = HERE / "records.json"

TOOLCHAIN = "+1.95.0"
TARGET_TRIPLE = "x86_64-unknown-linux-gnu"
CGU_COUNT = "8"

TWIN_SPECS = (
    {
        "id": "node115-i3919-exchange-convert-multisig-sim-2c77bb0",
        "variant": "SimAux",
        "aux_offset": 0x7C0,
        "start": 0x2C77BB0,
        "end": 0x2C78633,
        "source_offset": 0,
        "callers": (
            (0x239ACC1, 0x239AC10),
            (0x2C09353, 0x2C08F00),
        ),
        "expected_unwind": "equal",
        "panic_locs": {
            0x642FBC0: (
                "/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/alloc/src/collections/btree/navigate.rs",
                534,
                47,
            ),
            0x642E318: (
                "/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/alloc/src/collections/btree/navigate.rs",
                161,
                36,
            ),
        },
    },
    {
        "id": "node115-i3919-exchange-convert-multisig-live-5610500",
        "variant": "LiveAux",
        "aux_offset": 0x1330,
        "start": 0x5610500,
        "end": 0x5610F83,
        "source_offset": 2691,
        "callers": (
            (0x551ECED, 0x551E560),
            (0x58C2B31, 0x58C2A80),
        ),
        "expected_unwind": "padding",
        "panic_locs": {
            0x64A3718: (
                "/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/alloc/src/collections/btree/navigate.rs",
                534,
                47,
            ),
            0x64A2068: (
                "/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/alloc/src/collections/btree/navigate.rs",
                161,
                36,
            ),
        },
    },
    {
        "id": "node115-i3919-exchange-convert-multisig-sim-5610f90",
        "variant": "SimAux",
        "aux_offset": 0x7C0,
        "start": 0x5610F90,
        "end": 0x5611A13,
        "source_offset": 0,
        "callers": (
            (0x55357FD, 0x5535070),
            (0x58C2C51, 0x58C2BA0),
        ),
        "expected_unwind": "equal",
        "panic_locs": {
            0x64A3718: (
                "/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/alloc/src/collections/btree/navigate.rs",
                534,
                47,
            ),
            0x64A2068: (
                "/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/alloc/src/collections/btree/navigate.rs",
                161,
                36,
            ),
        },
    },
)

UNWIND_RESUME_PLT = 0x63F0A50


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

    def read_va(self, va: int, size: int) -> bytes:
        for s in self.secs:
            if (s["flags"] & 2) and s["type"] != 8 and s["address"] <= va and va + size <= s["address"] + s["size"]:
                off = s["offset"] + (va - s["address"])
                return self.raw[off : off + size]
        raise ValueError(f"VA range {va:#x}..{va + size:#x} not mapped in file-backed ALLOC section")

    def read_panic_location(self, loc_va: int) -> tuple:
        ptr_slot = self.got_slots.get(loc_va)
        require(ptr_slot is not None and ptr_slot[0] == "RELATIVE", f"missing RELATIVE Location.file ptr at {loc_va:#x}")
        s_len, line, col = struct.unpack_from("<QII", self.read_va(loc_va + 8, 16), 0)
        file_str = self.read_va(ptr_slot[1], s_len).decode("utf-8")
        return (file_str, line, col)

    def fde_end(self, start: int) -> int:
        fde = self.target.fdes.get(start)
        require(fde is not None, f"no FDE in node #115 at {start:#x}")
        return fde["end"]


def normalize_build_symbol(raw_name: str, loc_info=None) -> str:
    """Strip host/crate-hash disambiguators so records.json is path- and host-independent."""
    if raw_name in ("memcmp", "_Unwind_Resume"):
        return raw_name
    if "8IndexMap" in raw_name and "4hash" in raw_name:
        if "PerpUserState" in raw_name:
            return "indexmap::map::IndexMap<User, PerpUserState>::hash"
        if "SpotUserState" in raw_name:
            return "indexmap::map::IndexMap<User, SpotUserState>::hash"
        return "indexmap::map::IndexMap<User, User>::hash"
    if "8RawTable" in raw_name and "4find" in raw_name:
        if "PerpUserState" in raw_name:
            return "hashbrown::raw::RawTable<usize>::find [PerpUserState stride 0x98]"
        if "SpotUserState" in raw_name:
            return "hashbrown::raw::RawTable<usize>::find [SpotUserState stride 0x70]"
    if "12IndexMapCore" in raw_name and "12get_index_of" in raw_name:
        return "indexmap::map::core::IndexMapCore<User, User>::get_index_of"
    if "8VecDeque" in raw_name and "16binary_search_by" in raw_name:
        return "alloc::collections::vec_deque::VecDeque<(User, Vault)>::binary_search_by"
    if "dying_next" in raw_name:
        return "alloc::collections::btree::map::IntoIter<User, SetValZST>::dying_next"
    if "8BTreeMap" in raw_name and "4drop" in raw_name:
        return "<alloc::collections::btree::map::BTreeMap<User, SetValZST> as Drop>::drop"
    if "remove_user" in raw_name:
        return "ext::MultiSigTracker::remove_user [stand-in]"
    if "register_user" in raw_name:
        return "ext::MultiSigTracker::register_user [stand-in]"
    if "unwrap_failed" in raw_name:
        return "core::option::unwrap_failed"
    if "panic_in_cleanup" in raw_name:
        return "core::panicking::panic_in_cleanup"
    if loc_info is not None:
        return f"core::panic::Location({loc_info[0]}:{loc_info[1]}:{loc_info[2]})"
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


def run_clean_build(harness_dir: Path, target_dir: Path) -> dict:
    """Compile harness offline into target_dir and extract SimAux/LiveAux + callees + panic Locations."""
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
    all_locations = {}
    for obj_path in obj_paths:
        raw = obj_path.read_bytes()
        if raw[:4] != b"\x7fELF":
            continue
        parsed = parse_elf_object(raw)
        parsed["obj_path"] = obj_path
        parsed_objs.append(parsed)
        secs = parsed["secs"]
        syms = parsed["syms"]
        relas = parsed["relas"]
        # Collect defined 24-byte panic::Location objects across all CGUs
        for sym in syms:
            if sym["size"] == 24 and 0 < sym["shndx"] < len(secs) and sym["name"].startswith("anon."):
                sec = secs[sym["shndx"]]
                data = raw[sec["offset"] + sym["value"] : sec["offset"] + sym["value"] + 24]
                s_len, line, col = struct.unpack_from("<QII", data, 8)
                for r_off, r_type, r_sym, r_add in relas.get(sym["shndx"], []):
                    if r_off == sym["value"] and r_type == 1:  # R_X86_64_64
                        ts = syms[r_sym]
                        if 0 < ts["shndx"] < len(secs):
                            tsec = secs[ts["shndx"]]
                            at = tsec["offset"] + ts["value"] + r_add
                            if 0 <= at and at + s_len <= len(raw):
                                txt = raw[at : at + s_len].decode("utf-8", "replace")
                                if txt.endswith(".rs"):
                                    all_locations[sym["name"]] = (txt, line, col)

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
                        loc_info = all_locations.get(tname) if r_type == 2 else None
                        f_rels.append(
                            {
                                "offset": r_off - sym["value"],
                                "width": 4,
                                "kind": r_type,
                                "addend": r_add,
                                "raw_symbol": tname,
                                "norm_symbol": normalize_build_symbol(tname, loc_info),
                                "loc_info": loc_info,
                            }
                        )
                all_funcs[sym["name"]] = (body, f_rels)
                if "convert_to_multi_sig_user" in sym["name"]:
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
    if "remove_user" in raw_sym:
        return "stand-in interface only (node 0x3bf12b0 separately matched in RE-001-node115-p06-address-map-remove)"
    if "register_user" in raw_sym:
        return "stand-in interface only (node 0x3bf1740 separately matched in RE-001-node115-p06-multisig-set)"
    if any(k in raw_sym for k in ("unwrap_failed", "panic_in_cleanup")):
        return "rust core panic symbol (defined in sysroot rlib)"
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
    require(len(sim["body"]) == 2691 and len(live["body"]) == 2691, "unexpected compiled body length")

    records = []
    for spec in TWIN_SPECS:
        var = build["variants"][spec["variant"]]
        va, end = spec["start"], spec["end"]
        length = end - va
        require(node.fde_end(va) == end, f"{va:#x}: node FDE end mismatch")
        target = node.read_va(va, length)
        masks = [{"offset": r["offset"], "width": r["width"], "kind": r["kind"], "addend": r["addend"]} for r in var["rels"]]
        cmp = bp.compare(var["body"], target, masks)
        require(cmp["relocation_qualified"], f"{va:#x}: non-relocation diffs: {cmp['non_relocation_difference_offsets']}")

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
            elif kind == 2:  # PC32 (core::panic::Location)
                entry["node_va"] = f"{dest:#x}"
                require(dest in spec["panic_locs"], f"{va:#x}+{off:#x}: unexpected PC32 Location VA {dest:#x}")
                want_loc = spec["panic_locs"][dest]
                got_loc = node.read_panic_location(dest)
                require(got_loc == want_loc, f"{va:#x}+{off:#x}: node Location {got_loc} != {want_loc}")
                require(r["loc_info"] == want_loc, f"{va:#x}+{off:#x}: build Location {r['loc_info']} != {want_loc}")
                entry["location"] = {"file": got_loc[0], "line": got_loc[1], "col": got_loc[2]}
                entry["basis"] = "exact core::panic::Location struct (identical file path, line, and column in build and node #115)"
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
                "aux_perp_dexs_offset": f"{spec['aux_offset']:#x}",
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
    require(len(bodies) == doc.get("bodies_bytes") == 5382, f"unexpected bodies.bin length {len(bodies)}")
    require(sha256(bodies) == doc.get("bodies_sha256"), "bodies.bin SHA-256 mismatch against records.json")
    recs = doc.get("records", [])
    require(len(recs) == len(TWIN_SPECS), f"expected {len(TWIN_SPECS)} records, got {len(recs)}")

    for spec, rec in zip(TWIN_SPECS, recs):
        va, end = rec["start"], rec["end"]
        require(va == spec["start"] and end == spec["end"], f"window bounds mismatch for {rec['id']}")
        length = end - va
        require(node.fde_end(va) == end, f"{va:#x}: node FDE extent mismatch")

        code = bodies[rec["source_offset"] : rec["source_offset"] + length]
        target = node.read_va(va, length)
        require(sha256(code) == rec["source_body_sha256"], f"{va:#x}: source_body_sha256 mismatch")
        require(sha256(target) == rec["target_body_sha256"], f"{va:#x}: target_body_sha256 mismatch")

        rels = rec["relocations"]
        refs = rec["referents"]
        require(len(rels) == len(refs) == 24, f"{va:#x}: expected 24 relocations/referents")

        cmp = bp.compare(code, target, rels)
        require(cmp["relocation_qualified"], f"{va:#x}: non-relocation diffs: {cmp['non_relocation_difference_offsets']}")
        require(cmp["non_relocation_bytes"] == 2595 and cmp["equal_non_relocation_bytes"] == 2595, f"{va:#x}: non-reloc byte count mismatch")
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
                loc = ref["location"]
                want_loc = (loc["file"], loc["line"], loc["col"])
                got_loc = node.read_panic_location(dest)
                require(got_loc == want_loc, f"{va:#x}+{off:#x}: Location {got_loc} != {want_loc}")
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
                f"{va:#x}..{end:#x} [{rec['variant']}, perp_dexs+{rec['aux_perp_dexs_offset']}]: "
                f"{length} B, raw_equal={cmp['raw_equal_bytes']}/{length}, "
                f"non_reloc={cmp['equal_non_relocation_bytes']}/{cmp['non_relocation_bytes']} (0 diffs), "
                f"relocs={len(rels)}/24 bound, callers=[{', '.join(caller_strs)}], "
                f"unwind={rec['unwind']['result']} ({rec['unwind']['record']}, FDE={rec['unwind']['fde_bytes']}B, LSDA={rec['unwind']['lsda_bytes']}B)"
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
    r0, r1 = recs[0], recs[1]
    sim_code = bodies[r0["source_offset"] : r0["source_offset"] + 2691]
    live_code = bodies[r1["source_offset"] : r1["source_offset"] + 2691]
    sim_target = node.read_va(r0["start"], 2691)
    live_target = node.read_va(r1["start"], 2691)

    # 1. Truncated & extended extents rejected
    for label, bad_src in (("truncated(-1B)", sim_code[:-1]), ("extended(+1B)", sim_code + b"\x90")):
        try:
            bp.compare(bad_src, sim_target, r0["relocations"])
        except ValueError:
            pass
        else:
            raise AssertionError(f"control failed: {label} accepted")

    # 2. Deleted relocation (23/24) & empty relocations rejected
    for label, bad_rels in (("deleted-reloc(23/24)", r0["relocations"][:-1]), ("no-relocs(0/24)", [])):
        res = bp.compare(sim_code, sim_target, bad_rels)
        require(not res["relocation_qualified"], f"control failed: {label} accepted")

    # 3. Cross-twin swap rejected (SimAux 0x7c0 vs LiveAux 0x1330 offset)
    res_swap_a = bp.compare(sim_code, live_target, r1["relocations"])
    require(not res_swap_a["relocation_qualified"], "control failed: SimAux body accepted for LiveAux target")
    res_swap_b = bp.compare(live_code, sim_target, r0["relocations"])
    require(not res_swap_b["relocation_qualified"], "control failed: LiveAux body accepted for SimAux target")

    # 4. Corrupted panic Location rejected in replay
    bad_loc = json.loads(json.dumps(doc))
    for ref in bad_loc["records"][0]["referents"]:
        if ref["kind"] == 2:
            ref["location"]["line"] += 1
            break
    try:
        verify_replay(node, bodies, bad_loc, verbose=False)
    except ValueError:
        pass
    else:
        raise AssertionError("control failed: corrupted panic Location accepted")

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

    # 7. Unwind negative controls (verdict mismatch, FDE/LSDA size mismatch, non-FDE VA)
    u_eq = dict(r0["unwind"])
    u_pad = dict(r1["unwind"])
    for label, bad_u, va in (
        ("equal-with-padding-digest", {**u_pad, "result": "equal"}, r1["start"]),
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
        "extent/reloc/cross-twin-swap/Location/GOT-RELATIVE/GOT-GLOB_DAT/caller/unwind/LFS-stub/SHA controls all rejected)"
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
            0x5610500,
        ),
        (
            "wrong_self_signer_tag(0x12b)",
            "ext/src/lib.rs",
            "MultiSigSelfSigner = 0x12a,",
            "MultiSigSelfSigner = 0x12b,",
            "SimAux",
            0x2C77BB0,
        ),
    ]
    results = []
    for label, rel_file, old, new, variant, check_va in mutations:
        with tempfile.TemporaryDirectory() as td:
            ws = Path(td) / "harness"
            shutil.copytree(HARNESS_DIR, ws)
            # Re-anchor vendored [patch.crates-io] paths inside the temp copy only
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
            target = node.read_va(check_va, 2691)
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
        nframe = node.target.frame(0x2C77BB0)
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
        # Flip one CFA opcode byte inside SimAux's FDE (past header + augmentation length + LSDA ptr)
        mut_eh = bytearray(raw_obj)
        mut_eh[eh_file_off + fde_pos + 24] ^= 0x01
        # Flip one byte inside SimAux's own LSDA table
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
