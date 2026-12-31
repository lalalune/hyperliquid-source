#!/usr/bin/env python3
"""RE-007 / #3920: unwind records (.eh_frame CIE/FDE, .eh_frame_hdr) and exception tables
(.gcc_except_table LSDA) of node #115 `dex-registry` windows across 14 zero-registry
(`0 crates.io`) offline `rustc 1.95.0` harnesses.

Target: artifacts/node/115/hl-node
SHA-256: a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301

Modes:
  verify.py --check       verify committed records.json against node #115 & registry
  verify.py --self-test   --check plus 7 negative corruption controls
  verify.py --rebuild     recompile all 14 zero-registry harnesses offline (empty CARGO_HOME)
                          and assert bit-for-bit agreement with committed records.json
  verify.py --write       --rebuild, then write records.json

Static parsing and offline compilation only; the captured node binary is never executed.
"""
from __future__ import annotations

import argparse
import copy
import hashlib
import json
import os
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = next(p for p in HERE.parents if (p / "tools/byte_progress.py").is_file())
WI = ROOT / "research/work-items"
TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TARGET_SIZE = 105896032

PERSONALITY_OFF = 19
LSDA_OFF = 17
PERSONALITY_SLOT = 0x64EFA28
PERSONALITY_FUNC = 0x5CAD7B0
PC32 = 2
R_X86_64_RELATIVE = 8

sys.path.insert(0, str(ROOT / "tools"))
import byte_progress  # noqa: E402
sys.path.append(str(ROOT / "research/work-items/RE-001-node115-function-owners"))
from moved import restore  # noqa: E402
from elf_index import sections as elf_sections  # noqa: E402


def check(ok: bool, what: str) -> None:
    if not ok:
        raise ValueError(what)


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def i32(data: bytes, at: int) -> int:
    return struct.unpack_from("<i", data, at)[0]


def uleb(data: bytes, at: int) -> tuple[int, int]:
    value = shift = 0
    while True:
        b = data[at]
        at += 1
        value |= (b & 0x7F) << shift
        if not (b & 0x80):
            return value, at
        shift += 7


def sleb(data: bytes, at: int) -> tuple[int, int]:
    value = shift = 0
    while True:
        b = data[at]
        at += 1
        value |= (b & 0x7F) << shift
        shift += 7
        if not (b & 0x80):
            if b & 0x40:
                value |= -(1 << shift)
            return value, at


def cie_augmentation(cie_bytes: bytes) -> str:
    nul = cie_bytes.index(0, 9)
    return cie_bytes[9:nul].decode("ascii")


def parse_lsda(data: bytes, at: int) -> bytes:
    """Parse one DWARF .gcc_except_table LSDA record (cs_enc uleb128 or udata4, optional actions/types)."""
    pos = at
    lp_enc = data[pos]
    pos += 1
    check(lp_enc == 0xFF, f"unexpected LPStart encoding {lp_enc:#x}")
    tt_enc = data[pos]
    pos += 1
    tt_end = None
    if tt_enc != 0xFF:
        tt_off, pos = uleb(data, pos)
        tt_end = pos + tt_off
    cs_enc = data[pos]
    pos += 1
    check(cs_enc in (0x01, 0x03), f"unexpected call-site encoding {cs_enc:#x}")
    cs_len, pos = uleb(data, pos)
    cs_end = pos + cs_len
    p = pos
    max_act = 0
    while p < cs_end:
        if cs_enc == 0x01:
            _, p = uleb(data, p)
            _, p = uleb(data, p)
            _, p = uleb(data, p)
        else:
            p += 12
        act, p = uleb(data, p)
        if act > max_act:
            max_act = act
    end = cs_end
    if max_act:
        q = cs_end + max_act - 1
        while True:
            _, q2 = sleb(data, q)
            nx, q3 = sleb(data, q2)
            if q3 > end:
                end = q3
            if nx == 0:
                break
            q = q2 + nx
    if tt_end is not None and tt_end > end:
        end = tt_end
    return data[at:end]


class Target:
    """Authenticated node #115 ELF image with .eh_frame, .eh_frame_hdr, .gcc_except_table, .rela.dyn."""

    def __init__(self, data: bytes) -> None:
        check(len(data) == TARGET_SIZE, f"target size mismatch: {len(data)}")
        check(sha256(data) == TARGET_SHA256, "target SHA-256 mismatch")
        self.data = data
        self.secs = {s["name"]: s for s in elf_sections(data)}

        # Verify DW.ref.rust_eh_personality slot -> rust_eh_personality VA via .rela.dyn
        rela = self.secs[".rela.dyn"]
        rb, re_ = rela["offset"], rela["offset"] + rela["size"]
        self.personality_func = None
        for r_off, r_info, r_add in struct.iter_unpack("<QQq", data[rb:re_]):
            if r_off == PERSONALITY_SLOT:
                check((r_info & 0xFFFFFFFF) == R_X86_64_RELATIVE, "personality slot reloc type")
                self.personality_func = r_add
                break
        check(self.personality_func == PERSONALITY_FUNC,
              f"personality func mismatch: {self.personality_func}")

        # Parse .eh_frame
        f = self.secs[".eh_frame"]
        base, lim, va = f["offset"], f["offset"] + f["size"], f["address"]
        self.cies: dict[int, bytes] = {}
        self.fdes: dict[int, dict] = {}
        pos = base
        while pos < lim:
            length = struct.unpack_from("<I", data, pos)[0]
            if length == 0:
                break
            check(length != 0xFFFFFFFF, "expected 32-bit DWARF FDEs")
            body, end = pos + 8, pos + 4 + length
            cid = struct.unpack_from("<I", data, pos + 4)[0]
            here = va + pos - base
            if cid == 0:
                self.cies[here] = data[pos:end]
            else:
                begin = va + body - base + i32(data, body)
                check(begin not in self.fdes, f"duplicate FDE for {begin:#x}")
                self.fdes[begin] = {
                    "fde": here,
                    "cie": here + 4 - cid,
                    "range": i32(data, body + 4),
                    "program": data[body + 8:end],
                }
            pos = end

        # Parse .eh_frame_hdr binary search table
        h = self.secs[".eh_frame_hdr"]
        hb, hva = h["offset"], h["address"]
        check(tuple(data[hb:hb + 4]) == (1, 0x1B, 0x03, 0x3B), "unexpected .eh_frame_hdr encodings")
        count = struct.unpack_from("<I", data, hb + 8)[0]
        self.table: dict[int, int] = {}
        for i in range(count):
            loc, fde = struct.unpack_from("<ii", data, hb + 12 + 8 * i)
            self.table[hva + loc] = hva + fde

    def body(self, start: int, size: int) -> bytes:
        t = self.secs[".text"]
        off = t["offset"] + start - t["address"]
        return self.data[off:off + size]

    def record(self, start: int) -> dict:
        check(start in self.fdes, f"no target FDE at {start:#x}")
        fde = self.fdes[start]
        check(self.table.get(start) == fde["fde"], f".eh_frame_hdr mismatch for {start:#x}")
        cie_bytes = self.cies[fde["cie"]]
        aug = cie_augmentation(cie_bytes)
        raw = fde["program"]
        aug_len, prog_start = uleb(raw, 0)
        lsda = None
        pslot = None
        if "P" in aug:
            check(aug == "zPLR", f"unexpected target CIE aug {aug}")
            pslot = (fde["cie"] + PERSONALITY_OFF) + i32(cie_bytes, PERSONALITY_OFF)
            check(aug_len == 4, f"unexpected target aug_len {aug_len}")
            lsda_va = (fde["fde"] + LSDA_OFF) + i32(raw, prog_start)
            ge = self.secs[".gcc_except_table"]
            lsda_off = ge["offset"] + lsda_va - ge["address"]
            lsda = parse_lsda(self.data, lsda_off)
            program = raw[prog_start + 4:]
        else:
            check(aug == "zR" and aug_len == 0, f"unexpected target CIE aug {aug} aug_len={aug_len}")
            program = raw[prog_start:]
        return {
            "fde_va": fde["fde"],
            "range": fde["range"],
            "aug": aug,
            "cie": cie_bytes,
            "personality_slot": pslot,
            "program": program,
            "lsda": lsda,
        }


class ElfObject:
    """Minimal ELF64 relocatable object (.o) reader with SHN_XINDEX support."""

    def __init__(self, data: bytes) -> None:
        check(data[:4] == b"\x7fELF" and data[4] == 2 and data[5] == 1, "expected ELF64 LE")
        self.data = data
        shoff = struct.unpack_from("<Q", data, 40)[0]
        shentsize, shnum, shstrndx = struct.unpack_from("<HHH", data, 58)
        check(shentsize == 64, "expected 64-byte section headers")
        if shnum == 0:
            shnum = struct.unpack_from("<Q", data, shoff + 32)[0]
        if shstrndx == 0xFFFF:
            shstrndx = struct.unpack_from("<I", data, shoff + 44)[0]
        self.sh = [struct.unpack_from("<IIQQQQIIQQ", data, shoff + 64 * i) for i in range(shnum)]
        self.shstr = self.section(shstrndx)

        sym_idx = [i for i, h in enumerate(self.sh) if h[1] == 2]
        check(len(sym_idx) == 1, "expected one SHT_SYMTAB")
        si = sym_idx[0]
        strtab = self.section(self.sh[si][6])
        symdata = self.section(si)
        xtab = None
        for i, h in enumerate(self.sh):
            if h[1] == 18 and h[6] == si:  # SHT_SYMTAB_SHNDX
                xtab = self.section(i)
                break
        self.syms: list[tuple[str, int, int, int, int]] = []
        for idx_sym, (st_name, st_info, _, st_shndx, st_val, st_size) in enumerate(
            struct.iter_unpack("<IBBHQQ", symdata)
        ):
            if st_shndx == 0xFFFF and xtab is not None:
                st_shndx = struct.unpack_from("<I", xtab, 4 * idx_sym)[0]
            end = strtab.index(0, st_name)
            name = strtab[st_name:end].decode("utf-8", "replace")
            self.syms.append((name, st_info & 0xF, st_shndx, st_val, st_size))

        self.rel: dict[int, list[tuple[int, int, int, int]]] = {}
        for i, h in enumerate(self.sh):
            if h[1] == 4:  # SHT_RELA
                target_sec = h[7]
                rels = []
                for r_off, r_info, r_add in struct.iter_unpack("<QQq", self.section(i)):
                    rels.append((r_off, r_info & 0xFFFFFFFF, r_add, r_info >> 32))
                self.rel[target_sec] = rels

    def section(self, idx: int) -> bytes:
        h = self.sh[idx]
        return self.data[h[4]:h[4] + h[5]]

    def section_name(self, idx: int) -> str:
        off = self.sh[idx][0]
        end = self.shstr.index(0, off)
        return self.shstr[off:end].decode("utf-8", "replace")


def extract_frame(obj: ElfObject, sec_idx: int) -> dict:
    eh_idxs = [i for i in range(len(obj.sh)) if obj.section_name(i) == ".eh_frame"]
    check(len(eh_idxs) == 1, "expected one .eh_frame in object")
    eh = eh_idxs[0]
    data = obj.section(eh)
    rels = {r[0]: r for r in obj.rel.get(eh, [])}
    pos, cies, found = 0, {}, []
    while pos < len(data):
        length = struct.unpack_from("<I", data, pos)[0]
        if length == 0:
            break
        end = pos + 4 + length
        cid = struct.unpack_from("<I", data, pos + 4)[0]
        if cid == 0:
            cies[pos] = end
        else:
            _, kind, add, sym = rels[pos + 8]
            _, stype, shndx, value, _ = obj.syms[sym]
            check(kind == PC32, f"unexpected pc_begin reloc kind {kind}")
            if shndx == sec_idx:
                check(add + (0 if stype == 3 else value) == 0, "FDE must start at function offset 0")
                found.append((pos, end, pos + 4 - cid))
        pos = end
    check(len(found) == 1, f"expected 1 FDE for section {sec_idx}, got {len(found)}")
    pos, end, cie_pos = found[0]
    cie_bytes = data[cie_pos:cies[cie_pos]]
    aug = cie_augmentation(cie_bytes)
    fde_range = i32(data, pos + 12)
    aug_len, prog_start = uleb(data, pos + 16)
    lsda_hex = None
    if "P" in aug:
        check(aug == "zPLR", f"unexpected object CIE aug {aug}")
        _, kind, add, sym = rels[cie_pos + PERSONALITY_OFF]
        check((kind, add, obj.syms[sym][0]) == (PC32, 0, "DW.ref.rust_eh_personality"),
              "unexpected personality reloc")
        _, kind, add, sym = rels[pos + LSDA_OFF]
        _, stype, shndx, value, _ = obj.syms[sym]
        check(kind == PC32 and add + (0 if stype == 3 else value) == 0, "unexpected LSDA reloc")
        check(obj.section_name(shndx).startswith(".gcc_except_table.") and not obj.rel.get(shndx),
              "unexpected LSDA section")
        raw_lsda = obj.section(shndx)
        parsed = parse_lsda(raw_lsda, 0)
        pad = raw_lsda[len(parsed):]
        check(len(pad) <= 8 and all(b == 0 for b in pad), f"non-zero LSDA trailing bytes {pad.hex()}")
        lsda_hex = parsed.hex()
        program = data[pos + LSDA_OFF + 4:end]
    else:
        check(aug == "zR" and aug_len == 0, f"unexpected object CIE aug {aug} aug_len={aug_len}")
        program = data[prog_start:end]
    return {
        "aug": aug,
        "fde_range": fde_range,
        "last_in_object": (end == len(data)),
        "cie": cie_bytes.hex(),
        "program": program.hex(),
        "lsda": lsda_hex,
    }


def obj_functions(obj_paths: list[Path]) -> list[tuple[ElfObject, int, str]]:
    out = []
    for p in obj_paths:
        raw = p.read_bytes()
        if raw[:4] != b"\x7fELF":
            continue
        obj = ElfObject(raw)
        for name, kind, idx, value, size in obj.syms:
            if kind == 2 and idx and value == 0 and size == len(obj.section(idx)):
                out.append((obj, idx, name))
    return out


def mask_body(body: bytes, rel_offsets: list[int]) -> bytes:
    m = bytearray(body)
    for off in rel_offsets:
        m[off:off + 4] = b"\x00\x00\x00\x00"
    return bytes(m)


def linked_program(row: dict) -> bytes:
    """LLVM pads the final FDE of a relocatable .o to 8 B; LLD strips the 4-B zero tail unless last in target object."""
    prog = bytes.fromhex(row["program"])
    if row.get("last_in_object") and not row.get("target_last_in_object") and prog.endswith(b"\x00\x00\x00\x00"):
        return prog[:-4]
    return prog


def assert_zero_registry(lock_path: Path) -> None:
    lines = [l for l in lock_path.read_text(encoding="utf-8").splitlines() if "registry+" in l]
    check(len(lines) == 0, f"forbidden crates.io registry entries in {lock_path}: {len(lines)}")


# Ordered list of 14 zero-registry (0 crates.io) source harnesses covering `dex-registry`
HARNESSES: list[tuple[str, str, str | None]] = [
    # Direct rustc (0 external crates)
    ("rustc", "RE-001-node115-first-party-byte-census", None),
    ("rustc", "RE-007-node115-dex-registry-logic-byte-matches", None),
    ("rustc", "RE-001-i3920-hip3-check-and-subdeployers", None),
    ("rustc", "RE-007-node115-dex-registry-register-generic", None),
    ("rustc", "RE-007-node115-dex-registry-user-state-scan", None),
    ("rustc", "RE-007-node115-dex-registry-perp-fold", None),
    ("rustc", "RE-007-node115-dex-registry-name-guard", None),
    ("rustc", "RE-007-node115-dex-registry-pdi-dispatch", None),
    # Zero-registry Cargo ThinLTO + vendored deps (empty CARGO_HOME)
    ("cargo_probe", "RE-007-node115-dex-registry-slot-lifecycle", "-C save-temps"),
    ("cargo_probe", "RE-007-node115-dex-registry-register-asset", "-C save-temps"),
    ("cargo_harness", "RE-007-node115-dex-registry-identity-batch-9",
     "-C save-temps -C symbol-mangling-version=v0 -C llvm-args=-import-instr-limit=70"),
    ("cargo_harness", "RE-007-node115-dex-registry-identity-batch-10",
     "-C save-temps -C symbol-mangling-version=v0 -C llvm-args=-import-instr-limit=70"),
    ("cargo_harness", "RE-007-node115-dex-registry-identity-batch-11",
     "-C save-temps -C symbol-mangling-version=v0"),
    ("cargo_harness", "RE-008-alt-exchange-book-records",
     "-C save-temps -C symbol-mangling-version=v0"),
]


def _harness_digest(kind: str, pkt: str, rflags: str | None) -> str:
    """Content key for one harness build: kind, flags and every input file.

    --cache-dir is persistent, and the save-temps branches below collect
    objects by globbing the build directory. Keying that directory by
    packet name alone kept the previous build's *.rcgu.o beside the new
    ones after a harness source edit (rustc/cargo name save-temps objects
    by a hash that changes with the source and never delete the old set),
    so a rebuild matched windows against stale objects from code that no
    longer exists. A content-addressed directory reuses the cache only
    for identical inputs.
    """
    h = hashlib.sha256()
    h.update(kind.encode())
    h.update(b"\0")
    h.update((rflags or "").encode())
    inputs = [WI / pkt]
    if pkt == "RE-001-node115-first-party-byte-census":
        inputs.append(ROOT / "src/node115-first-party-byte-census/src/lib.rs")
    for base in inputs:
        files = sorted(base.rglob("*")) if base.is_dir() else [base]
        for f in files:
            if f.is_file():
                h.update(str(f.relative_to(ROOT)).encode())
                h.update(b"\0")
                h.update(f.read_bytes())
                h.update(b"\0")
    return h.hexdigest()[:16]


def compile_harness(kind: str, pkt: str, rflags: str | None, work_root: Path) -> list[Path]:
    pdir = WI / pkt
    tdir = work_root / f"{pkt}-{_harness_digest(kind, pkt, rflags)}"
    tdir.mkdir(parents=True, exist_ok=True)
    if kind == "rustc":
        if pkt == "RE-001-node115-first-party-byte-census":
            o = tdir / "fp_bc.o"
            subprocess.run(
                ["rustc", "+1.95.0", "--edition=2021", "--crate-type=rlib",
                 "--crate-name=node115_first_party_byte_census",
                 "-C", "opt-level=3", "-C", "overflow-checks=yes",
                 "--emit=obj", "-o", str(o),
                 str(ROOT / "src/node115-first-party-byte-census/src/lib.rs")],
                check=True, capture_output=True,
            )
            return [o]
        if pkt == "RE-001-node115-first-party-debug-wave1-census":
            subprocess.run(
                ["rustc", "+1.95.0", "--edition=2021", "--crate-name", "fp_debug_w1",
                 "-C", "opt-level=3", "-C", "overflow-checks=yes", "-C", "lto=thin",
                 "-C", "codegen-units=16", "-C", "save-temps",
                 "-o", str(tdir / "fp_debug_w1"), str(pdir / "main.rs")],
                check=True, capture_output=True,
            )
            return sorted(tdir.glob("fp_debug_w1*.rcgu.o"))
        if pkt == "RE-007-node115-dex-registry-logic-byte-matches":
            o = tdir / "logic.o"
            subprocess.run(
                ["rustc", "+1.95.0", "--edition=2021", "--crate-type=bin",
                 "-C", "opt-level=3", "-C", "overflow-checks=yes",
                 "-C", "relocation-model=pie", "-C", "codegen-units=1",
                 "--emit=obj", "-o", str(o), str(pdir / "main.rs")],
                check=True, capture_output=True,
            )
            return [o]
        if pkt == "RE-001-i3920-hip3-check-and-subdeployers":
            flags = ["-C", "opt-level=3", "-C", "overflow-checks=yes",
                     "-C", "relocation-model=pie", "-C", "codegen-units=1"]
            ext = tdir / "libext.rlib"
            subprocess.run(
                ["rustc", "+1.95.0", "--edition=2021", "--crate-name", "ext", "--crate-type=rlib",
                 *flags, "-o", str(ext), str(pdir / "ext.rs")],
                check=True, capture_output=True,
            )
            objs = []
            for stem in ("hip3_check", "subdeployers"):
                o = tdir / f"{stem}.o"
                subprocess.run(
                    ["rustc", "+1.95.0", "--edition=2021", "--crate-type=bin", *flags,
                     "--extern", f"ext={ext}", "--emit=obj", "-o", str(o), str(pdir / f"{stem}.rs")],
                    check=True, capture_output=True,
                )
                objs.append(o)
            return objs
        if pkt == "RE-007-node115-dex-registry-perp-fold":
            base = ["-C", "opt-level=3", "-C", "overflow-checks=yes", "-C", "relocation-model=pie"]
            ext = tdir / "libext.rlib"
            subprocess.run(
                ["rustc", "+1.95.0", "--edition=2021", "--crate-name", "ext", "--crate-type=rlib",
                 *base, "-C", "codegen-units=1", "-o", str(ext), str(pdir / "ext.rs")],
                check=True, capture_output=True,
            )
            subprocess.run(
                ["rustc", "+1.95.0", "--edition=2021", "--crate-name", "main", "--crate-type=bin",
                 *base, "-C", "lto=off", "-C", "codegen-units=16", "-C", "save-temps",
                 "--extern", f"ext={ext}", "-L", str(tdir),
                 "-o", str(tdir / "main"), str(pdir / "main.rs")],
                check=True, capture_output=True,
            )
            return sorted(tdir.glob("*.rcgu.o"))
        flags = ["-C", "opt-level=3", "-C", "overflow-checks=yes",
                 "-C", "relocation-model=pie", "-C", "codegen-units=1"]
        ext = tdir / "libext.rlib"
        subprocess.run(
            ["rustc", "+1.95.0", "--edition=2021", "--crate-name", "ext", "--crate-type=rlib",
             *flags, "-o", str(ext), str(pdir / "ext.rs")],
            check=True, capture_output=True,
        )
        o = tdir / "main.o"
        subprocess.run(
            ["rustc", "+1.95.0", "--edition=2021", "--crate-type=bin", *flags,
             "--extern", f"ext={ext}", "--emit=obj", "-o", str(o), str(pdir / "main.rs")],
            check=True, capture_output=True,
        )
        return [o]

    sub = "probe" if kind == "cargo_probe" else "harness"
    cdir = pdir / sub
    assert_zero_registry(cdir / "Cargo.lock")
    chome = work_root / ("cargo_home_" + pkt)
    chome.mkdir(parents=True, exist_ok=True)
    env = dict(
        os.environ,
        CARGO_TARGET_DIR=str(tdir),
        CARGO_HOME=str(chome),
        RUSTFLAGS=rflags or "",
        CARGO_BUILD_JOBS=os.environ.get("CARGO_BUILD_JOBS", "8"),
    )
    subprocess.run(
        ["cargo", "+1.95.0", "build", "--release", "--offline", "--locked"],
        cwd=cdir, env=env, check=True, capture_output=True,
    )
    return sorted((tdir / "release/deps").glob("*.rcgu.o"))


def build_records(tgt: Target, work_root: Path) -> dict:
    rustc_ver = subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip()
    reg = byte_progress.load_registry(ROOT)
    reg = {**reg, "windows": restore(reg["windows"])}  # owners as when this packet was built
    dex_ws = sorted(
        (w for w in reg["windows"] if w["component"] == "dex-registry"),
        key=lambda w: w["start"],
    )
    matched: dict[int, dict] = {}
    per_harness: list[dict] = []

    for kind, pkt, rflags in HARNESSES:
        objs = compile_harness(kind, pkt, rflags, work_root)
        funcs = obj_functions(objs)
        by_sz: dict[int, list[tuple[ElfObject, int, str, bytes, list[int]]]] = {}
        for obj, idx, name in funcs:
            body = obj.section(idx)
            rels = [r[0] for r in obj.rel.get(idx, [])]
            by_sz.setdefault(len(body), []).append((obj, idx, name, mask_body(body, rels), rels))

        added = zr = zplr = cfa_exact = cfa_pad = lsda_ok = code_b = 0
        for w in dex_ws:
            start, end = w["start"], w["end"]
            if start in matched:
                continue
            sz = end - start
            if sz not in by_sz:
                continue
            tb = tgt.body(start, sz)
            cands = [(obj, idx, name, rels) for obj, idx, name, mo, rels in by_sz[sz] if mask_body(tb, rels) == mo]
            if not cands:
                continue
            tr = tgt.record(start)
            best = None
            for obj, idx, name, rels in cands:
                fr = extract_frame(obj, idx)
                if tr["range"] != sz or tr["aug"] != fr["aug"]:
                    continue
                mine_cie = bytes.fromhex(fr["cie"])
                if fr["aug"] == "zPLR":
                    if tr["personality_slot"] != PERSONALITY_SLOT:
                        continue
                    if (tr["cie"][:PERSONALITY_OFF] + tr["cie"][PERSONALITY_OFF + 4:]
                            != mine_cie[:PERSONALITY_OFF] + mine_cie[PERSONALITY_OFF + 4:]):
                        continue
                    if tr["lsda"] != bytes.fromhex(fr["lsda"]):
                        continue
                else:
                    if tr["cie"] != mine_cie:
                        continue
                prog = bytes.fromhex(fr["program"])
                if tr["program"] == prog:
                    best = (fr, False, name, obj.section(idx))
                    break
                if fr["last_in_object"] and prog.endswith(b"\x00\x00\x00\x00") and tr["program"] == prog[:-4]:
                    best = (fr, False, name, obj.section(idx))
            if best is None:
                continue
            fr, tgt_last, sym_name, compiled_body = best
            row = {
                "start": f"{start:#x}",
                "end": f"{end:#x}",
                "size": sz,
                "window_id": w["id"],
                "harness": pkt,
                "target_body_sha256": sha256(tb),
                "compiled_body_sha256": sha256(compiled_body),
                "fde_va": f"{tr['fde_va']:#x}",
                "fde_range": fr["fde_range"],
                "aug": fr["aug"],
                "last_in_object": fr["last_in_object"],
                "target_last_in_object": tgt_last,
                "cie": fr["cie"],
                "program": fr["program"],
                "lsda": fr["lsda"],
            }
            matched[start] = row
            added += 1
            code_b += sz
            if fr["aug"] == "zR":
                zr += 1
            else:
                zplr += 1
                lsda_ok += 1
            if bytes.fromhex(fr["program"]) == tr["program"]:
                cfa_exact += 1
            else:
                cfa_pad += 1
        per_harness.append({
            "harness": pkt,
            "kind": kind,
            "windows": added,
            "code_bytes": code_b,
            "zr": zr,
            "zplr": zplr,
            "cfa_exact": cfa_exact,
            "cfa_object_end_pad_4b": cfa_pad,
            "lsda_exact": lsda_ok,
        })

    rows = [matched[s] for s in sorted(matched)]
    rec = {
        "schema_version": 1,
        "work_item": "RE-007-node115-dex-registry-cgu-unwind-identity",
        "component": "dex-registry",
        "target": {
            "path": TARGET_REL,
            "size": TARGET_SIZE,
            "sha256": TARGET_SHA256,
            "personality_slot": f"{PERSONALITY_SLOT:#x}",
            "personality_func": f"{PERSONALITY_FUNC:#x}",
        },
        "toolchain": {
            "rustc": rustc_ver,
            "crates_io_registry_entries": 0,
            "harnesses": len(HARNESSES),
        },
        "windows": len(rows),
        "harnesses": per_harness,
        "rows": rows,
    }
    stats = verify_records(rec, tgt)
    rec["summary"] = stats
    return rec


def verify_records(rec: dict, tgt: Target) -> dict:
    check(rec["target"]["sha256"] == TARGET_SHA256, "target digest mismatch")
    check(rec["target"]["size"] == TARGET_SIZE, "target size mismatch")
    check(int(rec["target"]["personality_slot"], 16) == PERSONALITY_SLOT, "personality slot mismatch")
    check(int(rec["target"]["personality_func"], 16) == PERSONALITY_FUNC, "personality func mismatch")
    rows = rec["rows"]
    check(len(rows) == rec["windows"] and len(rows) > 0, "window count mismatch")

    reg = byte_progress.load_registry(ROOT)
    reg = {**reg, "windows": restore(reg["windows"])}  # owners as when this packet was built
    dex_by_start = {w["start"]: w for w in reg["windows"] if w["component"] == "dex-registry"}

    seen: set[int] = set()
    zr = zplr = cfa_raw_exact = cfa_obj_pad = lsda_ok = code_bytes = cfa_bytes = lsda_bytes = 0
    for row in rows:
        start = int(row["start"], 16)
        end = int(row["end"], 16)
        check(start not in seen, f"duplicate window {row['start']}")
        seen.add(start)
        check(start in dex_by_start, f"window {row['start']} not registered under dex-registry")
        w = dex_by_start[start]
        check(w["end"] == end and w["id"] == row["window_id"], f"registry mismatch for {row['start']}")
        tb = tgt.body(start, row["size"])
        check(sha256(tb) == row["target_body_sha256"] == w["target_body_sha256"],
              f"target body SHA-256 mismatch for {row['start']}")

        tr = tgt.record(start)
        check(tr["fde_va"] == int(row["fde_va"], 16), f"FDE VA mismatch for {row['start']}")
        check(tr["range"] == row["size"] == row["fde_range"] == (end - start),
              f"FDE range mismatch for {row['start']}")
        check(tr["aug"] == row["aug"], f"CIE augmentation mismatch for {row['start']}")

        mine_cie = bytes.fromhex(row["cie"])
        if row["aug"] == "zPLR":
            zplr += 1
            check(tr["personality_slot"] == PERSONALITY_SLOT, f"personality slot mismatch for {row['start']}")
            check(
                tr["cie"][:PERSONALITY_OFF] + tr["cie"][PERSONALITY_OFF + 4:]
                == mine_cie[:PERSONALITY_OFF] + mine_cie[PERSONALITY_OFF + 4:],
                f"zPLR CIE mismatch for {row['start']}",
            )
            check(row["lsda"] is not None, f"missing LSDA for zPLR {row['start']}")
            mine_lsda = bytes.fromhex(row["lsda"])
            check(tr["lsda"] == mine_lsda, f"LSDA mismatch for {row['start']}")
            lsda_ok += 1
            lsda_bytes += len(mine_lsda)
        else:
            zr += 1
            check(row["aug"] == "zR" and row["lsda"] is None, f"unexpected zR row {row['start']}")
            check(tr["cie"] == mine_cie, f"zR CIE mismatch for {row['start']}")

        lp = linked_program(row)
        check(tr["program"] == lp, f"CFA program mismatch for {row['start']}")
        if bytes.fromhex(row["program"]) == tr["program"]:
            cfa_raw_exact += 1
        else:
            cfa_obj_pad += 1
        code_bytes += row["size"]
        cfa_bytes += len(lp)

    return {
        "total_windows": len(rows),
        "registry_dex_windows": len(dex_by_start),
        "zr_windows": zr,
        "zplr_windows": zplr,
        "eh_frame_hdr_exact": len(rows),
        "cie_exact": len(rows),
        "cfa_exact_linked": len(rows),
        "cfa_exact_raw_object": cfa_raw_exact,
        "cfa_object_end_pad_4b": cfa_obj_pad,
        "lsda_exact": lsda_ok,
        "code_bytes": code_bytes,
        "cfa_bytes": cfa_bytes,
        "lsda_bytes": lsda_bytes,
    }


def run_controls(rec: dict, tgt: Target) -> int:
    rejected = 0

    def expect_fail(mut: dict, label: str) -> None:
        nonlocal rejected
        try:
            verify_records(mut, tgt)
        except ValueError:
            rejected += 1
            return
        raise AssertionError(f"negative control {label} was not rejected")

    m = copy.deepcopy(rec); m["target"]["sha256"] = "0" * 64; expect_fail(m, "target_sha256")
    m = copy.deepcopy(rec); m["rows"][0]["fde_range"] += 1; expect_fail(m, "fde_range")
    m = copy.deepcopy(rec); p = bytearray.fromhex(m["rows"][0]["program"]); p[0] ^= 1; m["rows"][0]["program"] = p.hex(); expect_fail(m, "cfa_byte")
    m = copy.deepcopy(rec); c = bytearray.fromhex(m["rows"][0]["cie"]); c[-1] ^= 1; m["rows"][0]["cie"] = c.hex(); expect_fail(m, "cie_byte")
    zplr_i = next(i for i, r in enumerate(rec["rows"]) if r["aug"] == "zPLR")
    zr_i = next(i for i, r in enumerate(rec["rows"]) if r["aug"] == "zR" and linked_program(r) != linked_program(rec["rows"][zplr_i]))
    m = copy.deepcopy(rec); l = bytearray.fromhex(m["rows"][zplr_i]["lsda"]); l[-1] ^= 1; m["rows"][zplr_i]["lsda"] = l.hex(); expect_fail(m, "lsda_byte")
    m = copy.deepcopy(rec); m["rows"][zplr_i]["lsda"] = "ffff0100"; expect_fail(m, "lsda_truncate")
    m = copy.deepcopy(rec); m["rows"][zr_i]["program"], m["rows"][zplr_i]["program"] = m["rows"][zplr_i]["program"], m["rows"][zr_i]["program"]; expect_fail(m, "cfa_swap")
    return rejected


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument("--rebuild", action="store_true")
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--cache-dir", type=Path, default=None, help="Optional persistent build directory for --rebuild/--write")
    args = ap.parse_args()
    if not (args.check or args.self_test or args.rebuild or args.write):
        args.check = True

    tgt = Target((ROOT / TARGET_REL).read_bytes())
    rec_path = HERE / "records.json"

    if args.write or args.rebuild:
        if args.cache_dir is not None:
            args.cache_dir.mkdir(parents=True, exist_ok=True)
            built = build_records(tgt, args.cache_dir)
        else:
            with tempfile.TemporaryDirectory() as td:
                built = build_records(tgt, Path(td))
        if args.write:
            rec_path.write_text(json.dumps(built, indent=2, sort_keys=True) + "\n", encoding="utf-8")
            rec = built
        else:
            rec = json.loads(rec_path.read_text(encoding="utf-8"))
            check(built["rows"] == rec["rows"], "fresh rebuild rows differ from committed records.json")
            check(built["summary"] == rec["summary"], "fresh rebuild summary differs from committed records.json")
    else:
        rec = json.loads(rec_path.read_text(encoding="utf-8"))

    stats = verify_records(rec, tgt)
    msg = (
        f"PASS: {stats['total_windows']}/{stats['registry_dex_windows']} dex-registry windows "
        f"({stats['code_bytes']} B code; {stats['zr_windows']} zR + {stats['zplr_windows']} zPLR; "
        f"eh_frame_hdr={stats['eh_frame_hdr_exact']}/{stats['total_windows']}, "
        f"cie={stats['cie_exact']}/{stats['total_windows']}, "
        f"cfa={stats['cfa_exact_linked']}/{stats['total_windows']} "
        f"[raw={stats['cfa_exact_raw_object']}, obj_end_4b_pad={stats['cfa_object_end_pad_4b']}], "
        f"cfa_bytes={stats['cfa_bytes']} B, "
        f"lsda={stats['lsda_exact']}/{stats['zplr_windows']} [{stats['lsda_bytes']} B])"
    )
    if args.self_test:
        rej = run_controls(rec, tgt)
        msg += f" | negative_controls={rej}/7"
    print(msg)


if __name__ == "__main__":
    main()
