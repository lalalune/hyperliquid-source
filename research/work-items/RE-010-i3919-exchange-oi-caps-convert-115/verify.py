#!/usr/bin/env python3
"""Offline verification for Exchange<A>::convert_oi_caps 3-twin family on Linux x86-64 node #115.

Target FDEs (all 2,691 bytes, component `exchange`, issue #3919):
  - 0x2c4efa0..0x2c4fa23  SimAux  (perp_dexs +0x7c0,  caller 0x2c490a3 in 0x2c47660)
  - 0x55bbaf0..0x55bc573  LiveAux (perp_dexs +0x1330, caller 0x55ae463 in 0x55aca20)
  - 0x55bc580..0x55bd003  SimAux  (perp_dexs +0x7c0,  caller 0x55b4163 in 0x55b2720)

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
PACKET_REL = "research/work-items/RE-010-i3919-exchange-oi-caps-convert-115"
HARNESS_DIR = HERE / "harness"
BODIES_PATH = HERE / "bodies.bin"
RECORDS_PATH = HERE / "records.json"

TOOLCHAIN = "+1.95.0"
TARGET_TRIPLE = "x86_64-unknown-linux-gnu"
CGU_COUNT = "4"

TWIN_SPECS = (
    {
        "id": "node115-i3919-exchange-convert-oi-caps-sim-2c4efa0",
        "variant": "SimAux",
        "aux_offset": 0x7C0,
        "start": 0x2C4EFA0,
        "end": 0x2C4FA23,
        "source_offset": 0,
        "caller_site": 0x2C490A3,
        "caller_fn": 0x2C47660,
        "expected_unwind": "equal",
        "rodata_base_long": 0x60E3F1,
        "rodata_base_short": 0x60E435,
    },
    {
        "id": "node115-i3919-exchange-convert-oi-caps-live-55bbaf0",
        "variant": "LiveAux",
        "aux_offset": 0x1330,
        "start": 0x55BBAF0,
        "end": 0x55BC573,
        "source_offset": 2691,
        "caller_site": 0x55AE463,
        "caller_fn": 0x55ACA20,
        "expected_unwind": "padding",
        "rodata_base_long": 0x92A00B,
        "rodata_base_short": 0x92A04F,
    },
    {
        "id": "node115-i3919-exchange-convert-oi-caps-sim-55bc580",
        "variant": "SimAux",
        "aux_offset": 0x7C0,
        "start": 0x55BC580,
        "end": 0x55BD003,
        "source_offset": 0,
        "caller_site": 0x55B4163,
        "caller_fn": 0x55B2720,
        "expected_unwind": "equal",
        "rodata_base_long": 0x92A00B,
        "rodata_base_short": 0x92A04F,
    },
)

ERR_LONG = b"Open interest cap must be at least half of the current open interest"
ERR_SHORT = b"Open interest cap too low"
FLOAT_CONSTS = {
    0x459490: ("f64(0.5)", bytes.fromhex("000000000000e03f")),
    0x459808: ("f64(-2^63 / i64::MIN)", bytes.fromhex("000000000000e0c3")),
    0x459360: ("f64(+2^63)", bytes.fromhex("000000000000e043")),
    0x458E50: ("f64(0x43dfffffffffffff / i64::MAX-below)", bytes.fromhex("ffffffffffffdf43")),
}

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
            elif rtype == 1:  # R_X86_64_64
                sym_idx = r_info >> 32
                st_name = struct.unpack_from("<I", self.raw, dynsym["offset"] + sym_idx * 24)[0]
                end = dstr.find(b"\x00", st_name)
                slots[r_off] = ("GLOB_64", dstr[st_name:end].decode("ascii"))
        return slots

    def read_va(self, va: int, size: int) -> bytes:
        for s in self.secs:
            if (s["flags"] & 2) and s["type"] != 8 and s["address"] <= va and va + size <= s["address"] + s["size"]:
                off = s["offset"] + (va - s["address"])
                return self.raw[off : off + size]
        raise ValueError(f"VA range {va:#x}..{va + size:#x} not mapped in file-backed ALLOC section")

    def fde_end(self, start: int) -> int:
        fde = self.target.fdes.get(start)
        require(fde is not None, f"no FDE in node #115 at {start:#x}")
        return fde["end"]


def normalize_build_symbol(raw_name: str) -> str:
    """Strip host/crate-hash disambiguators so records.json is path- and host-independent."""
    if raw_name in ("_rjem_malloc", "_rjem_sdallocx", "_Unwind_Resume"):
        return raw_name
    if "dying_next" in raw_name:
        if "Unval" in raw_name:
            return "alloc::collections::btree::map::IntoIter<Unval<String>, Option<Unval<u64>>>::dying_next"
        return "alloc::collections::btree::map::IntoIter<u64, Option<u64>>::dying_next"
    if "CharSearcher" in raw_name and "next_match" in raw_name:
        return "core::str::pattern::CharSearcher::next_match"
    if "L1MapIntoIter" in raw_name and "drop_in_place" in raw_name:
        return "core::ptr::drop_in_place<base_l1map::L1MapIntoIter<Unval<String>, Option<Unval<u64>>>>"
    if "5L1Map" in raw_name and "drop_in_place" in raw_name:
        return "core::ptr::drop_in_place<base_l1map::L1Map<u64, Option<u64>>>"
    if "5L1Map" in raw_name and "6insert" in raw_name:
        return "base_l1map::L1Map<u64, Option<u64>>::insert [stand-in]"
    if "PerpDexs" in raw_name and "by_name" in raw_name:
        return "ext::PerpDexs::by_name [stand-in]"
    if "coin_to_perp" in raw_name:
        return "ext::coin_to_perp [stand-in]"
    if "current_oi" in raw_name:
        return "ext::current_oi [stand-in]"
    if "handle_error" in raw_name and "raw_vec" in raw_name:
        return "alloc::raw_vec::handle_error"
    if "panic_in_cleanup" in raw_name:
        return "core::panicking::panic_in_cleanup"
    if raw_name.startswith(".LCPI"):
        return ".rodata.cst8[" + raw_name.rsplit("_", 1)[-1] + "]"
    if ".Lanon." in raw_name:
        return ".rodata.str"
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
    """Compile harness offline into target_dir and extract SimAux/LiveAux + callee bodies."""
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

    variants = {}
    all_funcs = {}
    for obj_path in obj_paths:
        raw = obj_path.read_bytes()
        if raw[:4] != b"\x7fELF":
            continue
        parsed = parse_elf_object(raw)
        secs = parsed["secs"]
        syms = parsed["syms"]
        relas = parsed["relas"]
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
                        data_bytes = None
                        if r_type == 2 and target_sym["shndx"] < len(secs):
                            tsec = secs[target_sym["shndx"]]
                            at = target_sym["value"] + r_add + 4
                            tsec_data = raw[tsec["offset"] : tsec["offset"] + tsec["size"]]
                            if 0 <= at < len(tsec_data):
                                data_bytes = tsec_data[at : at + (8 if ".cst" in tsec["name"] or tname.startswith(".LCPI") else 16)]
                        f_rels.append(
                            {
                                "offset": r_off - sym["value"],
                                "width": 4,
                                "kind": r_type,
                                "addend": r_add,
                                "raw_symbol": tname,
                                "norm_symbol": normalize_build_symbol(tname),
                                "data_bytes": data_bytes,
                            }
                        )
                all_funcs[sym["name"]] = (body, f_rels)
                if "convert_oi_caps" in sym["name"]:
                    variant = "SimAux" if "SimAux" in sym["name"] else "LiveAux"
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
    if raw_sym in ("_rjem_malloc", "_rjem_sdallocx"):
        return "extern C jemalloc ABI symbol (defined outside build)"
    if raw_sym == "_Unwind_Resume":
        return "external libunwind PLT thunk"
    if any(k in raw_sym for k in ("by_name", "coin_to_perp", "current_oi", "6insert")):
        return "stand-in interface only (callee body not reconstructed here)"
    if any(k in raw_sym for k in ("handle_error", "panic_in_cleanup")):
        return "rust std/alloc panic symbol (defined in sysroot rlib)"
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
                require(slot_info is not None and slot_info[0] == "RELATIVE", f"{va:#x}+{off:#x}: missing RELATIVE GOT slot {dest:#x}")
                target_va = slot_info[1]
                entry["got_slot"] = f"{dest:#x}"
                entry["node_va"] = f"{target_va:#x}"
                entry["basis"] = classify_callee_check(node, build, r["raw_symbol"], target_va)
            elif kind == 4:  # PLT32
                entry["node_va"] = f"{dest:#x}"
                entry["basis"] = classify_callee_check(node, build, r["raw_symbol"], dest)
            elif kind == 2:  # PC32
                entry["node_va"] = f"{dest:#x}"
                if dest in FLOAT_CONSTS:
                    flabel, fbytes = FLOAT_CONSTS[dest]
                    nbytes = node.read_va(dest, 8)
                    require(nbytes == fbytes, f"{va:#x}+{off:#x}: float const bytes mismatch at {dest:#x}")
                    if r["data_bytes"] is not None:
                        require(r["data_bytes"][:8] == fbytes, f"{va:#x}+{off:#x}: build float const mismatch")
                    entry["data_label"] = flabel
                    entry["data_hex"] = fbytes.hex()
                    entry["basis"] = "exact 8-byte IEEE-754 f64 constant in .rodata"
                else:
                    # 16-byte SSE chunk of error string literal
                    chunk = node.read_va(dest, 16)
                    if spec["rodata_base_long"] <= dest < spec["rodata_base_long"] + len(ERR_LONG):
                        off_s = dest - spec["rodata_base_long"]
                        want = ERR_LONG[off_s : off_s + 16]
                        require(chunk == want, f"{va:#x}+{off:#x}: long error string mismatch")
                        entry["data_label"] = "long_err_str[" + f"{off_s}:{off_s + 16}" + "]"
                    elif spec["rodata_base_short"] <= dest < spec["rodata_base_short"] + len(ERR_SHORT):
                        off_s = dest - spec["rodata_base_short"]
                        want = ERR_SHORT[off_s : off_s + 16]
                        require(chunk == want, f"{va:#x}+{off:#x}: short error string mismatch")
                        entry["data_label"] = "short_err_str[" + f"{off_s}:{off_s + 16}" + "]"
                    else:
                        raise ValueError(f"{va:#x}+{off:#x}: unexpected PC32 target {dest:#x}")
                    if r["data_bytes"] is not None:
                        require(r["data_bytes"][:16] == chunk, f"{va:#x}+{off:#x}: build string chunk mismatch")
                    entry["data_hex"] = chunk.hex()
                    entry["basis"] = "exact 16-byte UTF-8 error literal slice in .rodata"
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

        # Caller verification
        call_ins = node.read_va(spec["caller_site"], 5)
        require(call_ins[0] == 0xE8, f"caller {spec['caller_site']:#x} is not call rel32")
        call_dest = spec["caller_site"] + 5 + struct.unpack_from("<i", call_ins, 1)[0]
        require(call_dest == va, f"caller {spec['caller_site']:#x} targets {call_dest:#x} != {va:#x}")
        require(spec["caller_fn"] <= spec["caller_site"] < node.fde_end(spec["caller_fn"]), "caller site outside caller FDE")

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
                "caller": {
                    "call_site": f"{spec['caller_site']:#x}",
                    "function": f"{spec['caller_fn']:#x}",
                },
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
            "-- -C save-temps -C symbol-mangling-version=v0 -C linker=true -C codegen-units=4",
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
        require(len(rels) == len(refs) == 43, f"{va:#x}: expected 43 relocations/referents")

        cmp = bp.compare(code, target, rels)
        require(cmp["relocation_qualified"], f"{va:#x}: non-relocation diffs: {cmp['non_relocation_difference_offsets']}")
        require(cmp["non_relocation_bytes"] == 2519 and cmp["equal_non_relocation_bytes"] == 2519, f"{va:#x}: non-reloc byte count mismatch")
        for k, v in rec["comparison"].items():
            require(cmp[k] == v, f"{va:#x}: comparison.{k} mismatch ({cmp[k]} != {v})")

        # Verify every relocation binding and 1-to-1 symbol consistency
        sym_to_dest = {}
        for m, ref in zip(rels, refs):
            off, kind = m["offset"], m["kind"]
            require(int(ref["offset"], 16) == off and ref["kind"] == kind, f"{va:#x}: referent/reloc alignment mismatch")
            disp = struct.unpack_from("<i", target, off)[0]
            dest = va + off + 4 + disp
            want_va = int(ref["node_va"], 16)
            if kind == 9:
                want_slot = int(ref["got_slot"], 16)
                require(dest == want_slot, f"{va:#x}+{off:#x}: GOT slot {dest:#x} != {want_slot:#x}")
                slot_info = node.got_slots.get(dest)
                require(slot_info == ("RELATIVE", want_va), f"{va:#x}+{off:#x}: .rela.dyn {slot_info} != RELATIVE {want_va:#x}")
                require(want_va in node.target.fdes, f"{va:#x}+{off:#x}: GOT target {want_va:#x} has no FDE")
                sym_key = (kind, ref["build_symbol"])
                if sym_key in sym_to_dest:
                    require(sym_to_dest[sym_key] == (dest, want_va), f"{va:#x}: inconsistent GOT binding for {sym_key}")
                sym_to_dest[sym_key] = (dest, want_va)
            elif kind == 4:
                require(dest == want_va, f"{va:#x}+{off:#x}: PLT32 dest {dest:#x} != {want_va:#x}")
                if want_va != UNWIND_RESUME_PLT:
                    require(want_va in node.target.fdes, f"{va:#x}+{off:#x}: PLT32 target {want_va:#x} has no FDE")
                sym_key = (kind, ref["build_symbol"])
                if sym_key in sym_to_dest:
                    require(sym_to_dest[sym_key] == want_va, f"{va:#x}: inconsistent PLT32 binding for {sym_key}")
                sym_to_dest[sym_key] = want_va
            elif kind == 2:
                require(dest == want_va, f"{va:#x}+{off:#x}: PC32 dest {dest:#x} != {want_va:#x}")
                want_bytes = bytes.fromhex(ref["data_hex"])
                got_bytes = node.read_va(dest, len(want_bytes))
                require(got_bytes == want_bytes, f"{va:#x}+{off:#x}: .rodata bytes mismatch at {dest:#x}")
            else:
                raise ValueError(f"unsupported relocation kind {kind}")

        # Verify inbound caller
        csite = int(rec["caller"]["call_site"], 16)
        cfn = int(rec["caller"]["function"], 16)
        call_ins = node.read_va(csite, 5)
        require(call_ins[0] == 0xE8, f"caller {csite:#x}: not call rel32")
        require(csite + 5 + struct.unpack_from("<i", call_ins, 1)[0] == va, f"caller {csite:#x}: target mismatch")
        require(cfn <= csite < node.fde_end(cfn), f"caller {csite:#x}: outside caller FDE {cfn:#x}")

        # Verify unwind record against authenticated node #115
        ur.validate_unwind_record(rec["unwind"], va, node.target)
        require(rec["unwind"]["result"] == spec["expected_unwind"], f"{va:#x}: unexpected unwind verdict")

        if verbose:
            print(
                f"{va:#x}..{end:#x} [{rec['variant']}, perp_dexs+{rec['aux_perp_dexs_offset']}]: "
                f"{length} B, raw_equal={cmp['raw_equal_bytes']}/{length}, "
                f"non_reloc={cmp['equal_non_relocation_bytes']}/{cmp['non_relocation_bytes']} (0 diffs), "
                f"relocs={len(rels)}/43 bound, caller={csite:#x} in {cfn:#x}, "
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

    # 2. Deleted relocation (42/43) & empty relocations rejected
    for label, bad_rels in (("deleted-reloc(42/43)", r0["relocations"][:-1]), ("no-relocs(0/43)", [])):
        res = bp.compare(sim_code, sim_target, bad_rels)
        require(not res["relocation_qualified"], f"control failed: {label} accepted")

    # 3. Cross-twin swap rejected (SimAux 0x7c0 vs LiveAux 0x1330 offset)
    res_swap_a = bp.compare(sim_code, live_target, r1["relocations"])
    require(not res_swap_a["relocation_qualified"], "control failed: SimAux body accepted for LiveAux target")
    res_swap_b = bp.compare(live_code, sim_target, r0["relocations"])
    require(not res_swap_b["relocation_qualified"], "control failed: LiveAux body accepted for SimAux target")

    # 4. Corrupted .rodata constant/string rejected in replay
    bad_doc = json.loads(json.dumps(doc))
    for ref in bad_doc["records"][0]["referents"]:
        if ref["kind"] == 2:
            raw_b = bytearray.fromhex(ref["data_hex"])
            raw_b[0] ^= 0xFF
            ref["data_hex"] = raw_b.hex()
            break
    try:
        verify_replay(node, bodies, bad_doc, verbose=False)
    except ValueError:
        pass
    else:
        raise AssertionError("control failed: corrupted .rodata constant accepted")

    # 5. Corrupted GOT slot binding rejected in replay
    bad_got = json.loads(json.dumps(doc))
    for ref in bad_got["records"][0]["referents"]:
        if ref["kind"] == 9:
            ref["node_va"] = hex(int(ref["node_va"], 16) + 0x10)
            break
    try:
        verify_replay(node, bodies, bad_got, verbose=False)
    except ValueError:
        pass
    else:
        raise AssertionError("control failed: corrupted GOT target accepted")

    # 6. Unwind negative controls (verdict mismatch, FDE/LSDA size mismatch, non-FDE VA)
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

    # 7. LFS pointer stub and wrong SHA-256 rejected by authenticate_node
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
        "extent/reloc/cross-twin-swap/rodata/GOT/unwind/LFS-stub/SHA controls all rejected)"
    )


def run_source_mutation_controls(node: NodeImage) -> None:
    """Verify source-level mutations in clean harness copies fail cleanly against node #115."""
    mutations = [
        (
            "wrong_live_aux_offset(0xb78)",
            "exch/src/main.rs",
            "pub struct LiveAux(pub [u8; 0xb70]);",
            "pub struct LiveAux(pub [u8; 0xb78]);",
            "LiveAux",
            0x55BBAF0,
        ),
        (
            "wrong_min_cap(1_000_001)",
            "exch/src/main.rs",
            "if cap < 1_000_000 {",
            "if cap < 1_000_001 {",
            "SimAux",
            0x2C4EFA0,
        ),
    ]
    results = []
    for label, rel_file, old, new, variant, check_va in mutations:
        with tempfile.TemporaryDirectory() as td:
            ws = Path(td) / "harness"
            shutil.copytree(HARNESS_DIR, ws)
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
        nframe = node.target.frame(0x2C4EFA0)
        raw_obj = sim_v["obj_raw"]
        uo_orig = uc.Object(raw_obj)
        hits = [r for r in uo_orig.functions() if sim_v["raw_symbol"] in r[0]]
        require(len(hits) == 1, "expected unique SimAux function in object")
        _, sim_shndx, sim_off, _ = hits[0]
        uo_orig.frame(sim_shndx, sim_off)
        eh_shndx, fde_pos, fde_end, _, _ = uo_orig._sites[(sim_shndx, sim_off)]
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
