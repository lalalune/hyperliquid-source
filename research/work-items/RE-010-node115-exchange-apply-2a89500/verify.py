#!/usr/bin/env python3
"""Offline verification of node #115 exchange apply twins (0x2a89500, 0x55a07e0, 0x55a12e0).

Modes:
  verify.py                    Replay committed bodies.bin and records.json against node #115.
  verify.py --rebuild          Two-build deterministic offline rebuild; require exact equality with
                               committed bodies.bin and records.json plus compiled unwind equality.
  verify.py --write            Two-build deterministic offline rebuild and write bodies.bin & records.json.
  verify.py --controls         Run exhaustive single-byte flip and structural/unwind/target corruption controls.
  verify.py --rebuild --controls
                               Also compile two mutated Rust harnesses offline and verify both are rejected.

Static parsing only; nothing built is linked or run, and captured node binaries are never executed.
"""
import argparse
import copy
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = next(p for p in HERE.parents if (p / "tools/byte_progress.py").is_file())
sys.path.insert(0, str(ROOT / "tools"))

from byte_progress import compare as fixed_compare  # noqa: E402
import unwind_compare_115 as uc  # noqa: E402
import unwind_registry as ur  # noqa: E402

NODE_PATH = ROOT / "artifacts/node/115/hl-node"
NODE_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
ALLOWED_RELOC_KINDS = {2: "PC32", 4: "PLT32", 9: "GOTPCREL"}
GOT_KINDS = (9,)

WINDOWS = (
    {
        "id": "node115-re010-exchange-apply-2a89500",
        "start": 0x2A89500,
        "end": 0x2A8A000,
        "variant": "AuxNoop",
        "source_offset": 0,
        "role": "exchange lending/spot apply (AuxNoop, chain +0xb9a, aux +0xb9b, copy 1)",
        "inbound_callers": (
            {"caller": 0x2A890D0, "offset": 0x14A, "opcode": "call"},
            {"caller": 0x2A892F0, "offset": 0x144, "opcode": "call"},
        ),
    },
    {
        "id": "node115-re010-exchange-apply-55a07e0",
        "start": 0x55A07E0,
        "end": 0x55A12E0,
        "variant": "AuxNoop",
        "source_offset": 0,
        "role": "exchange lending/spot apply (AuxNoop, chain +0xb9a, aux +0xb9b, copy 2)",
        "inbound_callers": (
            {"caller": 0x55A01A0, "offset": 0x14A, "opcode": "call"},
            {"caller": 0x55A03C0, "offset": 0x144, "opcode": "call"},
        ),
    },
    {
        "id": "node115-re010-exchange-apply-55a12e0",
        "start": 0x55A12E0,
        "end": 0x55A1DE0,
        "variant": "AuxRecording",
        "source_offset": 2816,
        "role": "exchange lending/spot apply (AuxRecording, aux +0x7c0, chain +0x170a)",
        "inbound_callers": (
            {"caller": 0x559FF80, "offset": 0x14A, "opcode": "call"},
            {"caller": 0x55A05D0, "offset": 0x144, "opcode": "call"},
        ),
    },
)


COMMON_TARGETS = {
    0x12C: "0x3bf4b00",
    0x170: "0x3bfa910",
    0x189: "0x45547e0",
    0x1DF: "0x3c49360",
    0x22B: "0x3bfa910",
    0x296: "0x3ce15b0",
    0x2F2: "0x3ce3400",
    0x34A: "0x35bd800",
    0x3DB: "0x455b7b0",
    0x411: "0x35bf460",
    0x43E: "0x4556410",
    0x47A: "0x36a0d80",
    0x531: "0x35bd800",
    0x5D6: "0x635de30",
    0x64D: "0x455b7b0",
    0x6A6: "0x635de30",
    0x7EE: "0x369a210",
    0x827: "0x35bd800",
    0x842: "0x455b7b0",
    0x8BA: "0x6355830",
    0x933: "0x421dc00",
    0x96E: "0x421b2e0",
    0x9A0: "0x456790",
    0x9AC: "0x454dc0",
    0x9C0: "0x452030",
    0x9CD: "0x452040",
    0x9D8: "0x7cab68",
    0xA67: "0x141e251",
    0xA6E: "0x64768d8",
    0xA74: "0x1680c10",
    0xA8B: "0x1680cab",
    0xA9D: "0x36dc2d0",
    0xAA5: "0x1680cab",
    0xACA: "0x1680cab",
    0xAE4: "0x635de30",
    0xAF4: "0x635de30",
    0xAFC: "0x63f0a50",
}

EXPECTED_TARGETS = {
    0x2A89500: {
        **COMMON_TARGETS,
        0x6E7: "0x2444fa0",
        0x737: "0x2444fa0",
        0x7B7: "0x2444fa0",
        0xA45: "0x3fbb2a0",
        0xA83: "0x2ab5ee0",
        0xAB5: "0x2ac02a0",
        0xAC2: "0x2ab7a90",
    },
    0x55A07E0: {
        **COMMON_TARGETS,
        0x6E7: "0x51e06d0",
        0x737: "0x51e06d0",
        0x7B7: "0x51e06d0",
        0xA45: "0x3fbb2a0",
        0xA83: "0x5636db0",
        0xAB5: "0x563e320",
        0xAC2: "0x5637a30",
    },
    0x55A12E0: {
        **COMMON_TARGETS,
        0x6E7: "0x51e06d0",
        0x737: "0x51e06d0",
        0x7B7: "0x51e06d0",
        0xA45: "0x51fb310",
        0xA83: "0x5636db0",
        0xAB5: "0x563e320",
        0xAC2: "0x5637a30",
    },
}


def need(ok, message):
    if not ok:
        raise SystemExit("FAILED: " + str(message))


def sha256_bytes(data):
    return hashlib.sha256(data).hexdigest()


class NodeImage:
    """Read-only authenticated ELF64 view of artifacts/node/115/hl-node (stdlib only)."""

    def __init__(self, path=NODE_PATH):
        data = Path(path).read_bytes()
        need(not data.startswith(b"version https://git-lfs.github.com/spec/"), "node artifact is a Git LFS pointer")
        need(sha256_bytes(data) == NODE_SHA256, "node #115 SHA-256 mismatch")
        self.data = data
        self.image = uc.Image(data, uc.TARGET_NAMES)
        phoff, shoff = struct.unpack_from("<QQ", data, 32)
        phnum, = struct.unpack_from("<H", data, 56)
        shnum, = struct.unpack_from("<H", data, 60)
        self.segs = []
        for i in range(phnum):
            p_type, _, p_off, p_vaddr, _, p_filesz, _, _ = struct.unpack_from("<IIQQQQQQ", data, phoff + 56 * i)
            if p_type == 1:
                self.segs.append((p_vaddr, p_filesz, p_off))
        self.sh = [struct.unpack_from("<IIQQQQIIQQ", data, shoff + 64 * i) for i in range(shnum)]
        self.rela_dyn = {}
        for s in self.sh:
            if s[1] == 4:  # SHT_RELA
                symtab = self.sh[s[6]]
                strtab = self.sh[symtab[6]]
                for k in range(s[5] // 24):
                    r_off, r_info, r_add = struct.unpack_from("<QQq", data, s[4] + 24 * k)
                    r_type = r_info & 0xFFFFFFFF
                    if r_type == 8:  # R_X86_64_RELATIVE
                        self.rela_dyn[r_off] = r_add
                    elif r_info >> 32:
                        sym_idx = r_info >> 32
                        st_name, = struct.unpack_from("<I", data, symtab[4] + 24 * sym_idx)
                        end = data.index(0, strtab[4] + st_name)
                        self.rela_dyn[r_off] = data[strtab[4] + st_name:end].decode("ascii")

    def read_va(self, va, size):
        for vaddr, filesz, off in self.segs:
            if vaddr <= va and va + size <= vaddr + filesz:
                return self.data[off + va - vaddr:off + va - vaddr + size]
        return None

    def fde_extent(self, start):
        fde = self.image.fdes.get(start)
        return None if fde is None else fde["end"]

    def panic_location(self, va):
        raw = self.read_va(va, 24)
        ptr = self.rela_dyn.get(va)
        if raw is None or type(ptr) is not int:
            return None
        length, line, col = struct.unpack("<QII", raw[8:])
        if not (0 < length < 512):
            return None
        path_bytes = self.read_va(ptr, length)
        if path_bytes is None:
            return None
        try:
            text = path_bytes.decode("ascii")
        except UnicodeDecodeError:
            return None
        if not text.endswith(".rs"):
            return None
        return {"file": text, "line": line, "column": col}


class BuiltObjects:
    """Pure-stdlib parser over post-ThinLTO *.rcgu.o objects produced by build.sh."""

    def __init__(self, deps_dir):
        self.deps_dir = Path(deps_dir)
        self.objs = []
        self.funcs = {}
        self.rodata_syms = {}
        self.loc_syms = {}
        self.path_leaks = []
        for path in sorted(self.deps_dir.glob("*.rcgu.o")):
            raw = path.read_bytes()
            if raw[:4] != b"\x7fELF":
                continue
            if (path.name.startswith("exchange_apply_2a89500-") or path.name.startswith("deps_l1-")) and (b"/" + b"Users/") in raw:
                self.path_leaks.append(path.name)
            obj = uc.Object(raw)
            idx = len(self.objs)
            self.objs.append((path, obj))
            self._index_object(idx, path, obj)

    def _index_object(self, idx, path, obj):
        sec_names = [obj.section_name(i) for i in range(len(obj.sh))]
        sym_names = [obj.text(s[0]) for s in obj.syms]
        # Index .rodata* and .data.rel.ro* named symbols across all CGUs.
        for s_idx, (_, st_type, shndx, val, size) in enumerate(obj.syms):
            name = sym_names[s_idx]
            if not name or not size or not (0 < shndx < len(obj.sh)):
                continue
            sname = sec_names[shndx]
            if sname.startswith(".rodata") and not any(
                val <= ro < val + size for ro in obj.relocations(shndx)
            ):
                self.rodata_syms.setdefault(name, obj.section(shndx)[val:val + size])
            elif sname.startswith(".data.rel.ro") and size == 24:
                loc = self._read_location(obj, sec_names, shndx, val)
                if loc is not None:
                    self.loc_syms.setdefault(name, loc)

        # Map (shndx, val) -> primary STT_FUNC symbol name for section-relative call targets.
        func_starts = {}
        for names, shndx, val, _ in obj.functions():
            func_starts[(shndx, val)] = names[0]

        # Index all defined STT_FUNC symbols.
        for names, shndx, val, size in obj.functions():
            sec_data = obj.section(shndx)
            body = sec_data[val:val + size]
            rels = []
            for ro, (kind, sym_idx, addend) in sorted(obj.relocations(shndx).items()):
                if not (val <= ro < val + size):
                    continue
                _, r_type, r_shndx, r_val, r_size = obj.syms[sym_idx]
                r_name = sym_names[sym_idx]
                section_rel = (not r_name) or (r_type == 3)
                if section_rel and kind == 4 and (r_shndx, r_val + addend + 4) in func_starts:
                    r_name = func_starts[(r_shndx, r_val + addend + 4)]
                elif not r_name:
                    r_name = sec_names[r_shndx] if 0 < r_shndx < len(obj.sh) else ""
                entry = {
                    "offset": ro - val,
                    "kind": kind,
                    "width": 4,
                    "addend": addend,
                    "symbol": r_name,
                    "section_rel": section_rel,
                }
                # Resolve local .rodata constant or .data.rel.ro panic Location within the same object.
                if 0 < r_shndx < len(obj.sh):
                    target_sec = sec_names[r_shndx]
                    at = r_val + (addend + 4 if section_rel else 0)
                    if target_sec.startswith(".rodata") and kind == 2:
                        ent_size = r_size or obj.sh[r_shndx][9] or (obj.sh[r_shndx][5] - at)
                        if ent_size > 0 and not any(at <= x < at + ent_size for x in obj.relocations(r_shndx)):
                            entry["data"] = obj.section(r_shndx)[at:at + ent_size].hex()
                    elif target_sec.startswith(".data.rel.ro") and kind == 2:
                        loc = self._read_location(obj, sec_names, r_shndx, at)
                        if loc is not None:
                            entry["location"] = loc
                rels.append(entry)
            frame = obj.frame(shndx, val)
            rec = {
                "obj_path": path,
                "obj": obj,
                "shndx": shndx,
                "val": val,
                "names": names,
                "symbol": names[0],
                "body": body,
                "relocations": rels,
                "frame": frame,
            }
            for nm in names:
                self.funcs.setdefault(nm, []).append(rec)

    @staticmethod
    def _read_location(obj, sec_names, shndx, at):
        raw = obj.section(shndx)[at:at + 24]
        if len(raw) != 24:
            return None
        rel = obj.relocations(shndx).get(at)
        if rel is None or rel[0] != 1:  # R_X86_64_64
            return None
        _, _, p_shndx, p_val, _ = obj.syms[rel[1]]
        if not (0 < p_shndx < len(obj.sh)) or not sec_names[p_shndx].startswith(".rodata"):
            return None
        length, line, col = struct.unpack("<QII", raw[8:])
        if not (0 < length < 512):
            return None
        p_at = p_val + rel[2]
        text_bytes = obj.section(p_shndx)[p_at:p_at + length]
        try:
            text = text_bytes.decode("ascii")
        except UnicodeDecodeError:
            return None
        if not text.endswith(".rs"):
            return None
        return {"file": text, "line": line, "column": col}

    def attach_cross_cgu_constants(self, rels):
        out = []
        for r in rels:
            d = dict(r)
            if "data" not in d and d["kind"] == 2 and d["addend"] == -4 and d["symbol"] in self.rodata_syms:
                d["data"] = self.rodata_syms[d["symbol"]].hex()
            if "location" not in d and d["kind"] == 2 and d["addend"] == -4 and d["symbol"] in self.loc_syms:
                d["location"] = dict(self.loc_syms[d["symbol"]])
            out.append(d)
        return out

    def pick_apply(self, variant):
        hits = []
        for nm, recs in self.funcs.items():
            if "exchange_apply_2a89500" in nm and "5apply" in nm:
                for rec in recs:
                    if any("record_ledger_event" in r["symbol"] and variant in r["symbol"] for r in rec["relocations"]):
                        hits.append(rec)
        need(len(hits) == 1, f"expected 1 compiled apply<{variant}>, found {len(hits)}")
        return hits[0]


def run_build(out_dir, harness_dir=None):
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    if harness_dir is None:
        cmd = ["sh", str(HERE / "build.sh"), str(out_dir)]
        env = dict(os.environ, CARGO_HOME=str(out_dir / "cargo-home"), CARGO_BUILD_JOBS="2")
    else:
        harness_dir = Path(harness_dir)
        env = dict(
            os.environ,
            CARGO_HOME=str(out_dir / "cargo-home"),
            CARGO_TARGET_DIR=str(out_dir / "target"),
            CARGO_BUILD_JOBS="2",
            CARGO_INCREMENTAL="0",
            CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER="true",
            CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS=(
                f"-C save-temps --remap-path-prefix={harness_dir}=/src --remap-path-prefix={ROOT}=/repo"
            ),
        )
        cmd = [
            "cargo", "+1.95.0", "build", "--release", "--offline", "--locked",
            "--target", "x86_64-unknown-linux-gnu",
            "--manifest-path", str(harness_dir / "Cargo.toml"),
        ]
    res = subprocess.run(cmd, env=env, capture_output=True, text=True)
    need(res.returncode == 0, f"offline build failed:\n{res.stderr}")
    return out_dir / "target/x86_64-unknown-linux-gnu/release/deps"


def classify_symbol(sym_name):
    """Label stand-in callees vs compiled library/first-party helpers."""
    stand_in_tokens = (
        "try_add_hold",
        "apply_delta",
        "usdc_wei_per_base_sz",
        "yearly_borrow_rate_f64",
        "5Users3get",
        "token_display_name",
        "l1_tx_hash",
        "record_ledger_event",
    )
    for tok in stand_in_tokens:
        if tok in sym_name:
            return "stand-in"
    if "_rjem_je_" in sym_name:
        return "jemalloc-abi"
    if sym_name in ("memcpy", "memcmp", "memmove", "memset", "_Unwind_Resume"):
        return "runtime-import"
    if "panicking" in sym_name or "unwrap_failed" in sym_name or "handle_alloc_error" in sym_name:
        return "rust-runtime"
    if "l1_map" in sym_name and "insert" in sym_name:
        return "compiled-helper"
    return "compiled-or-rodata"


def check_callee_body(node, built, sym_name, target_va):
    """When the harness compiles a non-stand-in callee, compare it outside its own relocations."""
    if classify_symbol(sym_name) == "stand-in":
        return "stand-in callee (interface modelled only)"
    end = node.fde_extent(target_va)
    if end is None:
        return "non-FDE target"
    want_len = end - target_va
    recs = built.funcs.get(sym_name, [])
    if not recs:
        return f"external to harness final objects (node FDE {want_len} B)"
    target_bytes = node.read_va(target_va, want_len)
    best = None
    for rec in recs:
        cbody = rec["body"]
        if len(cbody) != want_len:
            best = best or f"compiled {len(cbody)} B vs node {want_len} B"
            continue
        masks = [{"offset": r["offset"], "kind": r["kind"], "width": 4, "addend": r["addend"]} for r in rec["relocations"]]
        try:
            cmp = fixed_compare(cbody, target_bytes, masks)
        except ValueError:
            continue
        diffs = len(cmp["non_relocation_difference_offsets"])
        if diffs == 0:
            return f"compiled body equal outside relocations ({want_len} B)"
        best = f"compiled same length ({want_len} B), {diffs} fixed bytes differ"
    return best or f"external to harness final objects (node FDE {want_len} B)"


def verify_inbound_callers(node, win):
    verified = []
    for entry in win["inbound_callers"]:
        cva = entry["caller"]
        off = entry["offset"]
        end = node.fde_extent(cva)
        need(end is not None, f"caller {cva:#x} has no FDE in node #115")
        cbytes = node.read_va(cva, end - cva)
        need(cbytes is not None and off + 5 <= len(cbytes), f"caller {cva:#x} offset {off:#x} out of bounds")
        want_op = 0xE8 if entry["opcode"] == "call" else 0xE9
        need(cbytes[off] == want_op, f"caller {cva:#x}+{off:#x} opcode mismatch")
        disp = struct.unpack_from("<i", cbytes, off + 1)[0]
        dest = cva + off + 5 + disp
        need(dest == win["start"], f"caller {cva:#x}+{off:#x} calls {dest:#x}, expected {win['start']:#x}")
        verified.append({
            "caller": hex(cva),
            "caller_end": hex(end),
            "offset": hex(off),
            "opcode": entry["opcode"],
            "target": hex(dest),
        })
    return verified


def verify_window(node, win, body, relocations, unwind_rec, built=None, compiled_frame=None):
    va, end = win["start"], win["end"]
    size = end - va
    need(node.fde_extent(va) == end, f"{va:#x}: node FDE end {node.fde_extent(va)} != expected {end:#x}")
    target = node.read_va(va, size)
    need(target is not None and len(target) == size, f"{va:#x}: failed to read {size} bytes")
    need(len(body) == size, f"{va:#x}: compiled body length {len(body)} != {size}")

    masks = []
    for r in relocations:
        need(r["kind"] in ALLOWED_RELOC_KINDS, f"{va:#x}: unsupported relocation kind {r['kind']}")
        need(r.get("width", 4) == 4, f"{va:#x}: unsupported relocation width")
        masks.append({"offset": r["offset"], "kind": r["kind"], "width": 4, "addend": r["addend"]})

    cmp = fixed_compare(body, target, masks)
    need(
        cmp["relocation_qualified"],
        f"{va:#x}: {len(cmp['non_relocation_difference_offsets'])} non-relocation bytes differ, "
        f"first={cmp['non_relocation_difference_offsets'][:8]}",
    )

    # Validate every relocation field target, GOT slot, .rodata constant, panic Location, and symbol consistency.
    seen_sym_target = {}
    checked_rels = []
    for r in relocations:
        off, kind, add = r["offset"], r["kind"], r["addend"]
        sym = r["symbol"]
        sec_rel = bool(r.get("section_rel", False))
        disp = struct.unpack_from("<i", target, off)[0]
        raw_dest = va + off + disp - (-4 if sec_rel else add)
        slot = None
        if kind in GOT_KINDS:
            need(raw_dest in node.rela_dyn, f"{va:#x}+{off:#x}: GOT slot {raw_dest:#x} not in .rela.dyn")
            slot = raw_dest
            dest = node.rela_dyn[raw_dest]
        else:
            dest = raw_dest

        target_str = dest if isinstance(dest, str) else hex(dest)
        out_r = {
            "offset": off,
            "kind": kind,
            "width": 4,
            "addend": add,
            "symbol": sym,
            "section_rel": sec_rel,
            "target": target_str,
        }
        if slot is not None:
            out_r["slot"] = hex(slot)

        # Enforce explicit expected target map for every relocation offset.
        expected_map = EXPECTED_TARGETS[va]
        need(off in expected_map, f"{va:#x}+{off:#x}: unexpected relocation offset")
        need(target_str == expected_map[off], f"{va:#x}+{off:#x}: target {target_str} != expected {expected_map[off]}")

        # If a recorded expected target is present on replay, require exact equality.
        if "target" in r and built is None:
            need(r["target"] == target_str, f"{va:#x}+{off:#x}: target {target_str} != recorded {r['target']}")
        if "slot" in r and built is None:
            need(r["slot"] == (hex(slot) if slot is not None else None), f"{va:#x}+{off:#x}: slot mismatch")

        if "data" in r:
            want_bytes = bytes.fromhex(r["data"])
            need(slot is None and isinstance(dest, int), f"{va:#x}+{off:#x}: .rodata constant cannot use GOT slot")
            node_bytes = node.read_va(dest, len(want_bytes))
            need(node_bytes == want_bytes, f"{va:#x}+{off:#x}: .rodata constant at {dest:#x} ({len(want_bytes)} B) differs")
            out_r["data"] = r["data"]
            out_r["category"] = "rodata-constant"
            out_r["check"] = f"rodata equal ({len(want_bytes)} B)"
        elif "location" in r:
            need(slot is None and isinstance(dest, int), f"{va:#x}+{off:#x}: panic Location cannot use GOT slot")
            node_loc = node.panic_location(dest)
            need(node_loc is not None, f"{va:#x}+{off:#x}: {dest:#x} is not a valid panic Location in node #115")
            need(node_loc["file"].startswith("l1/"), f"{va:#x}+{off:#x}: unexpected node Location {node_loc}")
            out_r["location"] = r["location"]
            out_r["node_location"] = node_loc
            out_r["category"] = "panic-location"
            out_r["check"] = f"first-party Location (node {node_loc['file']}:{node_loc['line']}:{node_loc['column']})"
        elif isinstance(dest, str):
            need(dest == sym or sym.endswith(dest), f"{va:#x}+{off:#x}: dynamic import {dest} != {sym}")
            out_r["category"] = "dynamic-import"
            out_r["check"] = f"same dynamic import ({dest})"
        else:
            cat = classify_symbol(sym)
            out_r["category"] = cat
            if built is not None:
                out_r["check"] = check_callee_body(node, built, sym, dest)
            else:
                out_r["check"] = r.get("check", "bound target verified")

        # One compiler symbol never resolves to two distinct addresses inside the same function.
        if "data" not in r and not sec_rel and not sym.startswith("."):
            key = (sym, add if kind == 2 else 0)
            prev = seen_sym_target.get(key)
            need(prev is None or prev == target_str, f"{va:#x}: symbol {sym} resolved to both {prev} and {target_str}")
            seen_sym_target[key] = target_str

        checked_rels.append(out_r)

    need(len(checked_rels) == len(EXPECTED_TARGETS[va]), f"{va:#x}: relocation count {len(checked_rels)} != {len(EXPECTED_TARGETS[va])}")

    # Validate unwind record against authenticated node #115.
    node_frame = node.image.frame(va)
    want_digest = ur.frame_digest(node_frame)
    want_fde, want_lsda = ur.frame_sizes(node_frame)
    if compiled_frame is not None:
        uw_cause = uc.cause(compiled_frame, node_frame)
        need(uw_cause == "equal", f"{va:#x}: compiled unwind differs from node ({uw_cause})")
        need(ur.frame_digest(compiled_frame) == want_digest, f"{va:#x}: compiled unwind digest mismatch")
        need(compiled_frame["cfa"] == node_frame["cfa"], f"{va:#x}: compiled CFA program bytes differ")
        need(compiled_frame["lsda"] == node_frame["lsda"], f"{va:#x}: compiled LSDA bytes differ")
        uw_out = {
            "result": "equal",
            "record": want_digest,
            "fde_bytes": want_fde,
            "lsda_bytes": want_lsda,
            "personality": compiled_frame["personality"],
            "call_site_count": len(compiled_frame["sites"] or ()),
            "cfa_hex": compiled_frame["cfa"].hex(),
            "lsda_hex": (compiled_frame["lsda"] or b"").hex(),
        }
    else:
        need(unwind_rec is not None, f"{va:#x}: missing unwind record")
        need(unwind_rec["result"] == "equal", f"{va:#x}: unwind result != equal")
        need(unwind_rec["record"] == want_digest, f"{va:#x}: unwind digest mismatch")
        need(unwind_rec["fde_bytes"] == want_fde, f"{va:#x}: unwind fde_bytes mismatch")
        need(unwind_rec["lsda_bytes"] == want_lsda, f"{va:#x}: unwind lsda_bytes mismatch")
        need(bytes.fromhex(unwind_rec["cfa_hex"]) == node_frame["cfa"], f"{va:#x}: stored CFA bytes differ")
        need(bytes.fromhex(unwind_rec["lsda_hex"]) == (node_frame["lsda"] or b""), f"{va:#x}: stored LSDA bytes differ")
        uw_out = dict(unwind_rec)

    reg_uw = {
        "result": uw_out["result"],
        "record": uw_out["record"],
        "fde_bytes": uw_out["fde_bytes"],
        "lsda_bytes": uw_out["lsda_bytes"],
        "evidence": "research/work-items/RE-010-node115-exchange-apply-2a89500/records.json",
    }
    ur.validate_unwind_record(reg_uw, va, node.image)

    callers = verify_inbound_callers(node, win)

    return {
        "id": win["id"],
        "start": va,
        "end": end,
        "address": hex(va),
        "bytes": size,
        "variant": win["variant"],
        "role": win["role"],
        "source_offset": win["source_offset"],
        "source_body_sha256": sha256_bytes(body),
        "target_body_sha256": sha256_bytes(target),
        "comparison": {
            "bytes": cmp["bytes"],
            "raw_equal_bytes": cmp["raw_equal_bytes"],
            "relocation_bytes": cmp["relocation_bytes"],
            "non_relocation_bytes": cmp["non_relocation_bytes"],
            "equal_non_relocation_bytes": cmp["equal_non_relocation_bytes"],
            "raw_equal": cmp["raw_equal"],
            "relocation_qualified": cmp["relocation_qualified"],
        },
        "unwind": uw_out,
        "inbound_callers": callers,
        "relocations": checked_rels,
    }


def build_artifacts(node, deps_dir):
    built = BuiltObjects(deps_dir)
    need(not built.path_leaks, f"built objects leaked host path: {built.path_leaks}")
    noop_rec = built.pick_apply("AuxNoop")
    rec_rec = built.pick_apply("AuxRecording")
    by_var = {"AuxNoop": noop_rec, "AuxRecording": rec_rec}
    bodies = noop_rec["body"] + rec_rec["body"]
    records = []
    referents = {}
    for win in WINDOWS:
        src = by_var[win["variant"]]
        rels = built.attach_cross_cgu_constants(src["relocations"])
        row = verify_window(
            node,
            win,
            src["body"],
            rels,
            unwind_rec=None,
            built=built,
            compiled_frame=src["frame"],
        )
        row["symbol"] = src["symbol"]
        records.append(row)
        for r in row["relocations"]:
            referents[(r["target"], r["symbol"])] = {
                "target": r["target"],
                "symbol": r["symbol"],
                "category": r["category"],
                "check": r["check"],
            }
    rustc_v = subprocess.run(["rustc", "+1.95.0", "--version"], capture_output=True, text=True, check=True).stdout.strip()
    doc = {
        "target_sha256": NODE_SHA256,
        "compiler": rustc_v,
        "target_triple": "x86_64-unknown-linux-gnu",
        "build_profile": {
            "opt_level": 3,
            "overflow_checks": True,
            "lto": "thin",
            "codegen_units": 16,
            "deps_l1_codegen_units": 256,
        },
        "bodies_sha256": sha256_bytes(bodies),
        "bodies_bytes": len(bodies),
        "records": records,
        "referents": [v for _, v in sorted(referents.items())],
    }
    return bodies, (json.dumps(doc, indent=1) + "\n").encode("utf-8")


def replay(node):
    bodies = (HERE / "bodies.bin").read_bytes()
    doc = json.loads((HERE / "records.json").read_text())
    need(doc["target_sha256"] == NODE_SHA256, "records.json target_sha256 mismatch")
    need(len(bodies) == 2 * 2816 and sha256_bytes(bodies) == doc["bodies_sha256"], "bodies.bin length/digest mismatch")
    need(len(doc["records"]) == len(WINDOWS), "records.json window count mismatch")
    for win, rec in zip(WINDOWS, doc["records"]):
        need(rec["start"] == win["start"] and rec["end"] == win["end"], f"window bounds mismatch for {win['id']}")
        need(rec["source_offset"] == win["source_offset"], f"source_offset mismatch for {win['id']}")
        size = win["end"] - win["start"]
        body = bodies[rec["source_offset"]:rec["source_offset"] + size]
        need(sha256_bytes(body) == rec["source_body_sha256"], f"{win['id']}: source_body_sha256 mismatch")
        checked = verify_window(node, win, body, rec["relocations"], rec["unwind"], built=None, compiled_frame=None)
        need(checked["comparison"] == rec["comparison"], f"{win['id']}: comparison metrics drifted")
        need(checked["target_body_sha256"] == rec["target_body_sha256"], f"{win['id']}: target digest drifted")
        need(checked["unwind"] == rec["unwind"], f"{win['id']}: unwind record drifted")
        need(checked["inbound_callers"] == rec["inbound_callers"], f"{win['id']}: callers drifted")
    return doc, bodies


def run_controls(node, include_source_mutations=False):
    doc, bodies = replay(node)
    rejected = 0

    # 1. Exhaustive single-byte flip across every non-relocation byte of all 3 twins (3 x 2,640 = 7,920 flips).
    total_flips = 0
    for win, rec in zip(WINDOWS, doc["records"]):
        va, size = win["start"], win["end"] - win["start"]
        body = bodies[rec["source_offset"]:rec["source_offset"] + size]
        target = node.read_va(va, size)
        masks = [{"offset": r["offset"], "kind": r["kind"], "width": 4, "addend": r["addend"]} for r in rec["relocations"]]
        masked = {m["offset"] + i for m in masks for i in range(4)}
        for pos in range(size):
            if pos in masked:
                continue
            bad = bytearray(body)
            bad[pos] ^= 1
            res = fixed_compare(bytes(bad), target, masks)
            need(not res["relocation_qualified"], f"control failed: byte flip at {va:#x}+{pos:#x} accepted")
            total_flips += 1
    rejected += total_flips

    # 2. Structural, relocation, cross-twin, constant, GOT, and unwind corruption controls.
    def expect_reject(fn, label):
        nonlocal rejected
        try:
            fn()
        except (SystemExit, ValueError):
            rejected += 1
            return
        raise SystemExit(f"FAILED: negative control unexpectedly accepted: {label}")

    for idx, (win, rec) in enumerate(zip(WINDOWS, doc["records"])):
        size = win["end"] - win["start"]
        body = bodies[rec["source_offset"]:rec["source_offset"] + size]
        rels = copy.deepcopy(rec["relocations"])
        uw = copy.deepcopy(rec["unwind"])

        # Extent truncation & extension
        expect_reject(lambda: verify_window(node, win, body[:-1], rels, uw), f"{win['id']}:truncated")
        expect_reject(lambda: verify_window(node, win, body + b"\x90", rels, uw), f"{win['id']}:extended")

        # Cross-twin body swap (AuxNoop <-> AuxRecording)
        other_off = 2816 if rec["source_offset"] == 0 else 0
        other_body = bodies[other_off:other_off + size]
        expect_reject(lambda: verify_window(node, win, other_body, rels, uw), f"{win['id']}:cross-twin-swap")

        # Drop one relocation
        expect_reject(lambda: verify_window(node, win, body, rels[1:], uw), f"{win['id']}:dropped-reloc")

        # Shift one relocation offset by +1
        bad_shift = copy.deepcopy(rels)
        bad_shift[0]["offset"] += 1
        expect_reject(lambda: verify_window(node, win, body, bad_shift, uw), f"{win['id']}:shifted-reloc")

        # Swap two distinct named targets
        bad_swap = copy.deepcopy(rels)
        a_i = next(i for i, r in enumerate(bad_swap) if r["kind"] == 9)
        b_i = next(i for i, r in enumerate(bad_swap) if r["kind"] == 9 and r["target"] != bad_swap[a_i]["target"])
        bad_swap[a_i]["target"], bad_swap[b_i]["target"] = bad_swap[b_i]["target"], bad_swap[a_i]["target"]
        expect_reject(lambda: verify_window(node, win, body, bad_swap, uw), f"{win['id']}:swapped-got-target")

        # Corrupt .rodata constant (POW10 and XMM v2f64)
        for ci, r in enumerate(rels):
            if "data" in r:
                bad_c = copy.deepcopy(rels)
                b0 = int(bad_c[ci]["data"][:2], 16) ^ 1
                bad_c[ci]["data"] = f"{b0:02x}" + bad_c[ci]["data"][2:]
                expect_reject(lambda bc=bad_c: verify_window(node, win, body, bc, uw), f"{win['id']}:rodata-{ci}")

        # Corrupt unwind CFA, LSDA, digest, FDE bytes, LSDA bytes
        bad_cfa = dict(uw, cfa_hex=("00" if uw["cfa_hex"][:2] != "00" else "01") + uw["cfa_hex"][2:])
        expect_reject(lambda: verify_window(node, win, body, rels, bad_cfa), f"{win['id']}:bad-cfa")
        bad_lsda = dict(uw, lsda_hex=("00" if uw["lsda_hex"][:2] != "00" else "01") + uw["lsda_hex"][2:])
        expect_reject(lambda: verify_window(node, win, body, rels, bad_lsda), f"{win['id']}:bad-lsda")
        bad_dig = dict(uw, record=("0" if uw["record"][0] != "0" else "1") + uw["record"][1:])
        expect_reject(lambda: verify_window(node, win, body, rels, bad_dig), f"{win['id']}:bad-uw-digest")
        bad_fde = dict(uw, fde_bytes=uw["fde_bytes"] + 4)
        expect_reject(lambda: verify_window(node, win, body, rels, bad_fde), f"{win['id']}:bad-fde-bytes")

    # 3. Wrong-SHA / LFS-pointer target rejection
    with tempfile.TemporaryDirectory() as td:
        lfs = Path(td) / "hl-node-lfs"
        lfs.write_text("version https://git-lfs.github.com/spec/v1\noid sha256:" + "0" * 64 + "\nsize 123\n")
        expect_reject(lambda: NodeImage(lfs), "lfs-pointer-target")
        wrong = Path(td) / "hl-node-wrong"
        wrong.write_bytes(b"\x7fELF" + b"\x00" * 128)
        expect_reject(lambda: NodeImage(wrong), "wrong-sha-target")

    # 4. Compiled source-mutation controls (offline Rust 1.95.0)
    src_mut_rejected = 0
    if include_source_mutations:
        jem_real = (ROOT / "research/work-items/RE-002-i3929-sysroot-btree-fromiter-census/harness/jem_abi.rs").resolve()
        mutations = (
            (
                "aux-recording-size-0xb70-to-0xb78",
                "deps_l1/src/lib.rs",
                "pub words: [u64; 0xb70 / 8],",
                "pub words: [u64; 0xb78 / 8],",
            ),
            (
                "pow10-base-10.0-to-10.1",
                "deps_l1/src/lib.rs",
                "v *= 10.0;",
                "v *= 10.1;",
            ),
        )
        for mname, rel_file, old, new in mutations:
            with tempfile.TemporaryDirectory() as td:
                tdp = Path(td)
                hcopy = tdp / "harness"
                shutil.copytree(HERE / "harness", hcopy)
                jem_toml = hcopy / "jem/Cargo.toml"
                jem_toml.write_text(re.sub(r'path = ".*"', f'path = "{jem_real}"', jem_toml.read_text()))
                f = hcopy / rel_file
                text = f.read_text()
                need(old in text, f"mutation anchor not found for {mname}")
                f.write_text(text.replace(old, new, 1))
                deps = run_build(tdp / "out", harness_dir=hcopy)
                try:
                    build_artifacts(node, deps)
                except (SystemExit, ValueError):
                    src_mut_rejected += 1
                    rejected += 1
                else:
                    raise SystemExit(f"FAILED: compiled source mutation unexpectedly accepted: {mname}")

    print(
        f"controls: rejected {rejected} corruptions "
        f"(single-byte flips={total_flips}, structural/unwind/target={rejected - total_flips - src_mut_rejected}, "
        f"compiled-source-mutations={src_mut_rejected})"
    )


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--rebuild", action="store_true", help="run two independent offline builds and compare to committed files")
    ap.add_argument("--write", action="store_true", help="rebuild deterministically and overwrite bodies.bin and records.json")
    ap.add_argument("--controls", action="store_true", help="run exhaustive byte-flip and corruption controls")
    ap.add_argument("--source-controls", action="store_true", help="also run offline compiled Rust source-mutation controls")
    args = ap.parse_args()

    node = NodeImage()

    if args.rebuild or args.write:
        with tempfile.TemporaryDirectory() as td1, tempfile.TemporaryDirectory() as td2:
            deps1 = run_build(Path(td1) / "out")
            bodies1, rec1 = build_artifacts(node, deps1)
            deps2 = run_build(Path(td2) / "out")
            bodies2, rec2 = build_artifacts(node, deps2)
            need(bodies1 == bodies2, "non-deterministic bodies.bin across two fresh offline builds")
            need(rec1 == rec2, "non-deterministic records.json across two fresh offline builds")
        if args.write:
            (HERE / "bodies.bin").write_bytes(bodies1)
            (HERE / "records.json").write_bytes(rec1)
            print(f"wrote bodies.bin ({len(bodies1)} B, sha256={sha256_bytes(bodies1)}) and records.json ({len(rec1)} B)")
        else:
            need((HERE / "bodies.bin").read_bytes() == bodies1, "rebuilt bodies.bin differs from committed bodies.bin")
            need((HERE / "records.json").read_bytes() == rec1, "rebuilt records.json differs from committed records.json")
        print(f"two-build deterministic rebuild: 2/2 builds identical (bodies.bin {len(bodies1)} B, sha256={sha256_bytes(bodies1)})")

    doc, _ = replay(node)
    total_bytes = 0
    total_fixed = 0
    total_rels = 0
    for rec in doc["records"]:
        c = rec["comparison"]
        uw = rec["unwind"]
        total_bytes += c["bytes"]
        total_fixed += c["equal_non_relocation_bytes"]
        total_rels += len(rec["relocations"])
        callers = ", ".join(f"{x['caller']}+{x['offset']}" for x in rec["inbound_callers"])
        print(
            f"{rec['address']}..{hex(rec['end'])} [{rec['variant']}]: "
            f"{c['bytes']} B, raw_equal={c['raw_equal_bytes']}/{c['bytes']}, "
            f"fixed={c['equal_non_relocation_bytes']}/{c['non_relocation_bytes']}, "
            f"relocs={len(rec['relocations'])}, unwind={uw['result']}({uw['record']}, "
            f"fde={uw['fde_bytes']}B, lsda={uw['lsda_bytes']}B/{uw['call_site_count']} sites), "
            f"callers=[{callers}]"
        )
    print(
        f"verified {len(doc['records'])} twins: {total_bytes} B total, "
        f"{total_fixed}/{total_fixed} fixed non-reloc bytes equal, {total_rels} relocations verified"
    )

    if args.controls or args.source_controls:
        run_controls(node, include_source_mutations=(args.source_controls or args.rebuild))


if __name__ == "__main__":
    main()
