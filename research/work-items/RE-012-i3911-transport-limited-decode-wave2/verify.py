#!/usr/bin/env python3
"""RE-012 #3911: Build, place, and verify transport limited_decode wave 2.

Reconstructs three first-party `net_utils::tcp::typed` limited-decode wrappers
in Linux x86-64 node #115 (`a6e2897c...`):
  - `0x26fe940..0x26ff205` (2,245 B): 160 B 6-variant Drop enum (Err niche 0x80000000_00000005)
  - `0x26ff210..0x26ff830` (1,568 B):  48 B 5-variant Drop enum (Err niche 5)
  - `0x27005e0..0x2700cb6` (1,750 B): 400 B 8-variant Drop enum (Err niche 0x80000000_00000007)

All 149 shared relocations (including 4x3 = 12 R_X86_64_GOTTPOFF IE->LE TLS
relaxations) are predicted strictly zero-peeking from:
  1. Pure ELF `.rela.dyn` (`memcpy@GOT`) and `.rela.plt` (`_Unwind_Resume@plt`).
  2. One untouched, disjoint held-out sibling FDE (`0x26ff830..0x270000c`, not
     in this packet and not used by `RE-012-node115-transport-limited-decode`).

A GuardedImage wrapper forbids reading any byte inside any of the three target
FDE ranges during oracle extraction / prediction.
"""
from __future__ import annotations

import argparse
import glob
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
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(ROOT / "research/work-items/RE-012-node115-ip-admission"))

import byte_progress as bp
import elf_index
from replay import Object, load_image, read

TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TARGET_PATH = ROOT / "artifacts/node/115/hl-node"

# Untouched disjoint sibling limited_decode FDE (not in this packet, not used by 0x2700010).
SIBLING_FDE = (0x26FF830, 0x270000C)

TARGETS = [
    {
        "id": "node115-i3911-limited-decode-26fe940",
        "feature": "s2245",
        "label": "net_utils::tcp::typed limited_decode (160 B 6-variant Drop enum)",
        "start": 0x26FE940,
        "end": 0x26FF205,
        "size": 2245,
        "expected_relocs": 56,
        "expected_placed": 48,
    },
    {
        "id": "node115-i3911-limited-decode-26ff210",
        "feature": "s1568",
        "label": "net_utils::tcp::typed limited_decode (48 B 5-variant Drop enum)",
        "start": 0x26FF210,
        "end": 0x26FF830,
        "size": 1568,
        "expected_relocs": 55,
        "expected_placed": 47,
    },
    {
        "id": "node115-i3911-limited-decode-27005e0",
        "feature": "s1750",
        "label": "net_utils::tcp::typed limited_decode (400 B 8-variant Drop enum)",
        "start": 0x27005E0,
        "end": 0x2700CB6,
        "size": 1750,
        "expected_relocs": 62,
        "expected_placed": 54,
    },
]

# Shared operand sites inside untouched held-out sibling 0x26ff830..0x270000c.
SIBLING_SITES = {
    "Timespec::now": (0x26FF855, "call"),
    "loc_64375a8": (0x26FF878, "lea"),
    "tls_context": (0x26FF8A7, "tls"),
    "loc_6443cf0": (0x26FF8DB, "lea"),
    "panic_access_error": (0x26FF8E2, "got"),
    "Timespec::sub_timespec": (0x26FFC59, "call"),
    "ARGUMENTS": (0x26FFCCE, "lea"),
    "Display::fmt": (0x26FFCA9, "lea"),
    "ro_43b857": (0x26FFCB5, "lea"),
    "panic_fmt": (0x26FFCC8, "got"),
    "ro_63fe250": (0x26FFCE6, "lea"),
    "ro_63fe278": (0x26FFCED, "lea"),
    "Once::call": (0x26FFCFE, "got"),
    "tls_destroy": (0x26FFD09, "lea"),
    "linux_like_register": (0x26FFD13, "got"),
    "call_once_tokio": (0x26FFEAF, "call"),
    "Scoped::with": (0x26FFF27, "call"),
    "loc_6444230": (0x26FFF36, "lea"),
    "ro_6021e8": (0x26FFF42, "lea"),
    "loc_64c5bc0": (0x26FFF4B, "lea"),
    "ro_94cd2d": (0x26FFF57, "lea"),
    "loc_bincode_171": (0x26FFF66, "lea"),
    "panic_const_sub_overflow": (0x26FFF6D, "got"),
    "loc_64c58d0": (0x26FFF75, "lea"),
    "Reset::drop": (0x26FFFCD, "got"),
    "panic_in_cleanup": (0x26FFFD5, "got"),
    "bip_Reset::drop": (0x26FFFF8, "got"),
}

# Deterministic order of anonymous PC32 LEA relocations in limited_decode<D>.
ANON_ORDER = [
    "loc_64375a8",
    "loc_6443cf0",
    "loc_bincode_171",
    "ro_43b857",
    "loc_64375a8",
    "ro_63fe250",
    "ro_63fe278",
    "loc_6444230",
    "ro_6021e8",
    "loc_64c5bc0",
    "ro_94cd2d",
    "loc_bincode_171",
    "loc_64c58d0",
    "loc_bincode_171",
]

MANIFEST_FILES = [
    "Cargo.toml",
    "Cargo.lock",
    "src/main.rs",
    "verify.py",
    "README.md",
    "unlinked.bin",
    "placed.bin",
    "comparison.json",
]

_HASH_SUFFIX = re.compile(r"17h[0-9a-f]{16}E(?:\.llvm\.\d+)?$")
_LLVM_SUFFIX = re.compile(r"\.llvm\.\d+$")
_ANON_HASH = re.compile(r"(?:\.L)?anon\.[0-9a-f]{32}\.\d+")


def require(cond: bool, msg: str) -> None:
    if not cond:
        raise AssertionError(msg)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def stable_sym(sym: str) -> str:
    s = _ANON_HASH.sub("anon.<hash>", sym)
    s = _HASH_SUFFIX.sub("17h<hash>E", s)
    s = _LLVM_SUFFIX.sub(".llvm.<id>", s)
    return s


class GuardedImage:
    """Forbids reading any byte inside forbidden target ranges during prediction."""

    def __init__(self, img, forbidden: list[tuple[int, int]]):
        self._img = img
        self._forbidden = forbidden

    def read(self, va: int, size: int) -> bytes:
        end = va + size
        for fs, fe in self._forbidden:
            if va < fe and end > fs:
                raise AssertionError(
                    f"zero-peeking violation: read {va:#x}..{end:#x} overlaps forbidden {fs:#x}..{fe:#x}"
                )
        return read(self._img, va, size)


def parse_elf_dynsym_oracles(path: Path) -> dict[str, int]:
    """Extract memcpy@GOT and _Unwind_Resume@plt strictly from ELF headers/tables."""
    blob = path.read_bytes()
    secs = {s["name"]: s for s in elf_index.sections(blob)}

    dynsym_s = secs[".dynsym"]
    dynstr_s = secs[".dynstr"]
    dynstr = blob[dynstr_s["offset"] : dynstr_s["offset"] + dynstr_s["size"]]

    def sym_name(idx: int) -> str:
        ent_off = dynsym_s["offset"] + idx * 24
        st_name = struct.unpack_from("<I", blob, ent_off)[0]
        end = dynstr.index(b"\x00", st_name)
        return dynstr[st_name:end].decode("ascii", errors="replace")

    out: dict[str, int] = {}

    rela_dyn = secs[".rela.dyn"]
    for off in range(rela_dyn["offset"], rela_dyn["offset"] + rela_dyn["size"], 24):
        r_offset, r_info, _r_addend = struct.unpack_from("<QQq", blob, off)
        r_sym = r_info >> 32
        r_type = r_info & 0xFFFFFFFF
        if r_type == 6 and r_sym != 0:  # R_X86_64_GLOB_DAT
            name = sym_name(r_sym)
            if name == "memcpy":
                out["memcpy@got"] = r_offset

    rela_plt = secs[".rela.plt"]
    plt_s = secs[".plt"]
    plt_base = plt_s["address"]
    # Standard x86-64 .plt: 16-byte PLT0 header + 16-byte entries matching .rela.plt order.
    for idx, off in enumerate(range(rela_plt["offset"], rela_plt["offset"] + rela_plt["size"], 24)):
        _r_offset, r_info, _r_addend = struct.unpack_from("<QQq", blob, off)
        r_sym = r_info >> 32
        if r_sym != 0 and sym_name(r_sym) == "_Unwind_Resume":
            out["_Unwind_Resume@plt"] = plt_base + 16 * (idx + 1)
            break

    require("memcpy@got" in out, "memcpy@got not found in .rela.dyn")
    require("_Unwind_Resume@plt" in out, "_Unwind_Resume@plt not found in .rela.plt/.plt")
    return out


def decode_sibling_operand(gimg: GuardedImage, pc: int, expected_class: str) -> int:
    require(SIBLING_FDE[0] <= pc < SIBLING_FDE[1], f"sibling site {pc:#x} outside {SIBLING_FDE}")
    code = gimg.read(pc, 7)
    if code[0] == 0xE8:
        op_cls, val = "call", pc + 5 + struct.unpack_from("<i", code, 1)[0]
    elif code[:2] == b"\xff\x15":
        op_cls, val = "got", pc + 6 + struct.unpack_from("<i", code, 2)[0]
    elif code[:2] == b"\x8b\x05":
        op_cls, val = "load", pc + 6 + struct.unpack_from("<i", code, 2)[0]
    elif code[:2] == b"\x48\xc7" and (code[2] & 0xF8) == 0xC0:
        op_cls, val = "tls", struct.unpack_from("<i", code, 3)[0]
    else:
        require(
            code[0] in (0x48, 0x4C) and code[1] == 0x8D and (code[2] & 0xC7) == 5,
            f"unexpected sibling opcode at {pc:#x}: {code.hex()}",
        )
        op_cls, val = "lea", pc + 7 + struct.unpack_from("<i", code, 3)[0]
    require(op_cls == expected_class, f"sibling {pc:#x}: expected {expected_class}, got {op_cls}")
    return val


def predict_shared_oracles(img) -> dict[str, tuple[int, str]]:
    """Build all shared relocation oracles strictly without touching target FDEs."""
    forbidden = [(t["start"], t["end"]) for t in TARGETS]
    gimg = GuardedImage(img, forbidden)
    elf_oracles = parse_elf_dynsym_oracles(TARGET_PATH)
    oracles: dict[str, tuple[int, str]] = {
        "memcpy": (elf_oracles["memcpy@got"], "elf:.rela.dyn:memcpy"),
        "_Unwind_Resume": (elf_oracles["_Unwind_Resume@plt"], "elf:.rela.plt:_Unwind_Resume"),
    }
    for key, (pc, op_cls) in SIBLING_SITES.items():
        val = decode_sibling_operand(gimg, pc, op_cls)
        oracles[key] = (val, f"heldout_sibling:{SIBLING_FDE[0]:#x}@{pc:#x}")
    return oracles


def source_op_class(body: bytes, off: int, kind: int) -> str:
    if kind == 22:
        require(
            body[off - 3 : off - 1] == b"\x48\x8b" and (body[off - 1] & 0xC7) == 5,
            f"expected GOTTPOFF mov at {off:#x}",
        )
        return "tls"
    if body[off - 1] == 0xE8:
        return "call"
    if body[off - 2 : off] == b"\xff\x15":
        return "got"
    if body[off - 2 : off] == b"\x8b\x05":
        return "load"
    require(
        body[off - 3] in (0x48, 0x4C) and body[off - 2] == 0x8D and (body[off - 1] & 0xC7) == 5,
        f"unexpected source opcode before {off:#x}",
    )
    return "lea"


def classify_reloc(sym: str, kind: int, anon_cursor: list[int]) -> str | None:
    """Map an object relocation symbol to a shared oracle key, or None if per-type."""
    if "exit_runtime..Reset" in sym:
        return "Reset::drop"
    if "block_in_place..Reset" in sym:
        return "bip_Reset::drop"
    if (
        "decode_value" in sym
        or "with_scheduler" in sym
        or "drop_in_place" in sym
        or "core..ops..drop..Drop$GT$4drop" in sym
    ):
        return None
    if kind == 22 and "CONTEXT" in sym:
        return "tls_context"
    if sym == "memcpy":
        return "memcpy"
    if sym == "_Unwind_Resume":
        return "_Unwind_Resume"
    if "Timespec3now" in sym:
        return "Timespec::now"
    if "Timespec12sub_timespec" in sym:
        return "Timespec::sub_timespec"
    if "ARGUMENTS" in sym:
        return "ARGUMENTS"
    if "Display" in sym and "3fmt" in sym:
        return "Display::fmt"
    if "panic_access_error" in sym:
        return "panic_access_error"
    if "panic_const_sub_overflow" in sym:
        return "panic_const_sub_overflow"
    if "panic_fmt" in sym:
        return "panic_fmt"
    if "panic_in_cleanup" in sym:
        return "panic_in_cleanup"
    if "Once4call" in sym:
        return "Once::call"
    if "eager7destroy" in sym:
        return "tls_destroy"
    if "linux_like" in sym:
        return "linux_like_register"
    if "FnOnce9call_once" in sym:
        return "call_once_tokio"
    if "Scoped" in sym and "4with" in sym:
        return "Scoped::with"
    if "anon." in sym or ".Lanon." in sym:
        idx = anon_cursor[0]
        require(idx < len(ANON_ORDER), f"unexpected extra anon reloc #{idx}: {sym}")
        anon_cursor[0] += 1
        return ANON_ORDER[idx]
    raise AssertionError(f"unclassified relocation: kind={kind} sym={sym}")


def build_feature(feature: str, target_dir: Path, expected_size: int) -> tuple[str, bytes, list[dict]]:
    env = os.environ.copy()
    env["CARGO_TARGET_DIR"] = str(target_dir)
    env["RUSTFLAGS"] = "-C save-temps"
    # Clean crate's own rcgu artifacts so only this feature's build is present.
    deps_dir = target_dir / "release/deps"
    if deps_dir.exists():
        for p in deps_dir.glob("transport_limited_decode_wave2*"):
            if p.is_file():
                p.unlink()
    cmd = [
        "cargo",
        "+1.95.0",
        "build",
        "--release",
        "--offline",
        "--locked",
        "--manifest-path",
        str(HERE / "Cargo.toml"),
        "--features",
        feature,
    ]
    res = subprocess.run(cmd, env=env, capture_output=True, text=True)
    require(res.returncode == 0, f"cargo build --features {feature} failed:\n{res.stderr}")

    objs = sorted(deps_dir.glob("transport_limited_decode_wave2-*.transport_limited_decode_wave2.*.rcgu.o"))
    matches = []
    for obj_path in objs:
        obj = Object(obj_path)
        for name, sec, val, sz, _bind in obj.symbols:
            if "limited_decode" in name and sz > 500:
                body = obj.data[sec][val : val + sz]
                relocs = []
                for roff, rkind, radd, rsym in sorted(obj.rela(sec)):
                    if val <= roff < val + sz:
                        sname = rsym[0] if isinstance(rsym, tuple) else str(rsym)
                        relocs.append(
                            {
                                "offset": roff - val,
                                "size": 4,
                                "kind": rkind,
                                "addend": radd,
                                "symbol": sname,
                            }
                        )
                matches.append((name, body, relocs))

    require(len(matches) == 1, f"expected 1 limited_decode for {feature}, found {len(matches)}")
    sym, body, relocs = matches[0]
    require(
        len(body) == expected_size,
        f"{feature}: rebuilt size {len(body)} != expected {expected_size}",
    )
    return sym, body, relocs


def apply_placement(
    start: int,
    unlinked: bytes,
    relocs: list[dict],
    oracles: dict[str, tuple[int, str]],
) -> tuple[bytes, list[dict], list[dict]]:
    placed = bytearray(unlinked)
    placed_info: list[dict] = []
    surviving: list[dict] = []
    anon_cursor = [0]

    for r in relocs:
        off, kind, addend, sym = r["offset"], r["kind"], r["addend"], r["symbol"]
        require(unlinked[off : off + 4] == b"\x00\x00\x00\x00", f"non-zero unlinked reloc at {off:#x}")
        op_cls = source_op_class(unlinked, off, kind)
        key = classify_reloc(sym, kind, anon_cursor)
        if key is None:
            surviving.append(
                {
                    "offset": off,
                    "size": 4,
                    "kind": kind,
                    "addend": addend,
                    "symbol": stable_sym(sym),
                }
            )
            continue

        dest, basis = oracles[key]
        if kind == 22:
            require(op_cls == "tls" and addend == -4, f"invalid GOTTPOFF at {off:#x}")
            # x86-64 psABI IE->LE relaxation: mov r, [rip+disp] -> mov r, imm32.
            placed[off - 2 : off] = bytes((0xC7, 0xC0 | ((unlinked[off - 1] >> 3) & 7)))
            struct.pack_into("<i", placed, off, dest)
        else:
            require(kind in (2, 4, 9), f"unexpected reloc kind {kind} at {off:#x}")
            disp = dest + addend - (start + off)
            struct.pack_into("<i", placed, off, disp)
        placed_info.append(
            {
                "offset": off,
                "kind": kind,
                "addend": addend,
                "key": key,
                "destination": dest,
                "destination_hex": hex(dest),
                "oracle": basis,
            }
        )

    require(
        anon_cursor[0] == len(ANON_ORDER),
        f"consumed {anon_cursor[0]} anon relocs, expected {len(ANON_ORDER)}",
    )
    return bytes(placed), placed_info, surviving


def check_target_match(placed: bytes, target: bytes, surviving: list[dict]) -> tuple[int, int]:
    require(len(placed) == len(target), f"len mismatch {len(placed)} vs {len(target)}")
    masked = bytearray(len(placed))
    for r in surviving:
        for i in range(r["size"]):
            masked[r["offset"] + i] = 1
    non_reloc_diffs = 0
    raw_equal = 0
    for i, (a, b) in enumerate(zip(placed, target)):
        if a == b:
            raw_equal += 1
        elif not masked[i]:
            non_reloc_diffs += 1
    return non_reloc_diffs, raw_equal


def run_negative_controls(
    img,
    records: list[dict],
    unlinked_bodies: list[bytes],
    placed_bodies: list[bytes],
    oracles: dict[str, tuple[int, str]],
) -> dict[str, str]:
    results: dict[str, str] = {}

    # 1. Exhaustive single-bit flip across EVERY unmasked byte of ALL 3 FDEs.
    tested_bytes = 0
    for rec, placed in zip(records, placed_bodies):
        tgt = read(img, rec["start"], rec["bytes"])
        masked = {r["offset"] + i for r in rec["relocations"] for i in range(r["size"])}
        for i in range(len(placed)):
            if i in masked:
                continue
            tested_bytes += 1
            mut = bytearray(placed)
            mut[i] ^= 0x01
            nd, _ = check_target_match(bytes(mut), tgt, rec["relocations"])
            require(nd == 1, f"unmasked bitflip at {rec['id']}+{i} gave nd={nd}")
    results["bitflip_unmasked_exhaustive"] = f"PASS ({tested_bytes}/{tested_bytes} unmasked bytes)"

    # 2. Wrong target VA shift (+1 byte) must fail.
    rec0 = records[0]
    tgt_shifted = read(img, rec0["start"] + 1, rec0["bytes"])
    nd_shift, _ = check_target_match(placed_bodies[0], tgt_shifted, rec0["relocations"])
    require(nd_shift > 0, "wrong VA shift (+1) unexpectedly matched")
    results["wrong_va_shift"] = f"PASS (nd={nd_shift} > 0)"

    # 3. Corrupted shared relocation destination (+0x100) must fail.
    bad_oracles = dict(oracles)
    dest_now, basis_now = bad_oracles["Timespec::now"]
    bad_oracles["Timespec::now"] = (dest_now + 0x100, basis_now)
    # Re-run placement with corrupted oracle on first record's saved relocations.
    mut_placed = bytearray(placed_bodies[0])
    p0 = rec0["placed_relocations"][0]
    struct.pack_into("<i", mut_placed, p0["offset"], struct.unpack_from("<i", mut_placed, p0["offset"])[0] + 0x100)
    tgt0 = read(img, rec0["start"], rec0["bytes"])
    nd_reloc, _ = check_target_match(bytes(mut_placed), tgt0, rec0["relocations"])
    require(nd_reloc > 0, "corrupted placed relocation unexpectedly matched")
    results["wrong_reloc_dest"] = f"PASS (nd={nd_reloc} > 0)"

    # 4. GuardedImage zero-peeking enforcement must reject reads inside any target FDE.
    forbidden = [(t["start"], t["end"]) for t in TARGETS]
    gimg = GuardedImage(img, forbidden)
    for t in TARGETS:
        caught = False
        try:
            gimg.read(t["start"], 4)
        except AssertionError:
            caught = True
        require(caught, f"GuardedImage failed to block read at {t['start']:#x}")
    results["zero_peeking_guard"] = "PASS (3/3 target FDE reads blocked)"

    return results


def run_rust_tests(target_dir: Path) -> None:
    env = os.environ.copy()
    env["CARGO_TARGET_DIR"] = str(target_dir)
    cmd = [
        "cargo",
        "+1.95.0",
        "test",
        "--offline",
        "--locked",
        "--manifest-path",
        str(HERE / "Cargo.toml"),
    ]
    res = subprocess.run(cmd, env=env, capture_output=True, text=True)
    require(res.returncode == 0, f"cargo test failed:\n{res.stdout}\n{res.stderr}")


def write_manifest() -> None:
    lines = []
    for rel in MANIFEST_FILES:
        p = HERE / rel
        require(p.exists(), f"missing manifest file: {rel}")
        lines.append(f"{sha256_file(p)}  {rel}\n")
    (HERE / "MANIFEST.sha256").write_text("".join(lines), encoding="utf-8")


def run_build(target_dir: Path, img, oracles: dict[str, tuple[int, str]]) -> tuple[bytes, bytes, list[dict], list[bytes], list[bytes]]:
    unlinked_chunks: list[bytes] = []
    placed_chunks: list[bytes] = []
    records: list[dict] = []
    offset = 0

    for spec in TARGETS:
        sym, unlinked, relocs = build_feature(spec["feature"], target_dir, spec["size"])
        require(
            len(relocs) == spec["expected_relocs"],
            f"{spec['id']}: relocs={len(relocs)} != {spec['expected_relocs']}",
        )
        placed, placed_info, surviving = apply_placement(spec["start"], unlinked, relocs, oracles)
        require(
            len(placed_info) == spec["expected_placed"],
            f"{spec['id']}: placed={len(placed_info)} != {spec['expected_placed']}",
        )
        tgt = read(img, spec["start"], spec["size"])
        nd, raw_eq = check_target_match(placed, tgt, surviving)
        require(nd == 0, f"{spec['id']}: non_reloc_diffs={nd} != 0")

        # Also verify raw-equal BEFORE placement (on unlinked) for delta reporting.
        unlinked_raw_eq = sum(1 for a, b in zip(unlinked, tgt) if a == b)

        records.append(
            {
                "id": spec["id"],
                "label": spec["label"],
                "component": "transport",
                "feature": spec["feature"],
                "symbol": stable_sym(sym),
                "start": spec["start"],
                "end": spec["end"],
                "start_hex": hex(spec["start"]),
                "end_hex": hex(spec["end"]),
                "bytes": spec["size"],
                "unlinked_offset": offset,
                "unlinked_body_sha256": sha256_bytes(unlinked),
                "source_offset": offset,
                "source_body_sha256": sha256_bytes(placed),
                "target_body_sha256": sha256_bytes(tgt),
                "non_relocation_diffs": nd,
                "unlinked_raw_equal_bytes": unlinked_raw_eq,
                "placed_raw_equal_bytes": raw_eq,
                "placed_relocations_count": len(placed_info),
                "surviving_relocations_count": len(surviving),
                "relocations": surviving,
                "placed_relocations": placed_info,
            }
        )
        unlinked_chunks.append(unlinked)
        placed_chunks.append(placed)
        offset += spec["size"]

    return b"".join(unlinked_chunks), b"".join(placed_chunks), records, unlinked_chunks, placed_chunks


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--write", action="store_true", help="Write unlinked.bin, placed.bin, comparison.json, MANIFEST.sha256")
    ap.add_argument("--verify", action="store_true", help="Rebuild and verify against committed artifacts and hl-node #115")
    ap.add_argument("--double-build", action="store_true", help="Rebuild twice into separate target dirs and verify bit-exact determinism")
    ap.add_argument("--test-rust", action="store_true", help="Run cargo +1.95.0 test --offline --locked")
    ap.add_argument("--target-dir", type=Path, default=None, help="Optional Cargo target directory")
    args = ap.parse_args()

    if not (args.write or args.verify or args.double_build or args.test_rust):
        args.verify = True

    require(TARGET_PATH.exists(), f"missing target binary: {TARGET_PATH}")
    actual_sha = sha256_file(TARGET_PATH)
    require(actual_sha == TARGET_SHA256, f"target SHA mismatch: {actual_sha} != {TARGET_SHA256}")

    img = load_image(TARGET_PATH)
    oracles = predict_shared_oracles(img)

    tmp_ctx = None
    if args.target_dir is None:
        work_base = ROOT / "work/i3911"
        work_base.mkdir(parents=True, exist_ok=True)
        tmp_ctx = tempfile.TemporaryDirectory(prefix="limited-decode-wave2-", dir=str(work_base))
        target_dir = Path(tmp_ctx.name)
    else:
        target_dir = args.target_dir
        target_dir.mkdir(parents=True, exist_ok=True)

    try:
        unlinked_bin, placed_bin, records, unlinked_chunks, placed_chunks = run_build(target_dir, img, oracles)
        neg = run_negative_controls(img, records, unlinked_chunks, placed_chunks, oracles)

        if args.double_build:
            work_base = ROOT / "work/i3911"
            work_base.mkdir(parents=True, exist_ok=True)
            with tempfile.TemporaryDirectory(prefix="limited-decode-wave2-b-", dir=str(work_base)) as td2:
                u2, p2, _, _, _ = run_build(Path(td2), img, oracles)
                require(u2 == unlinked_bin, "double-build unlinked.bin mismatch")
                require(p2 == placed_bin, "double-build placed.bin mismatch")

        if args.test_rust:
            run_rust_tests(target_dir)

        total_bytes = sum(r["bytes"] for r in records)
        total_unlinked_eq = sum(r["unlinked_raw_equal_bytes"] for r in records)
        total_placed_eq = sum(r["placed_raw_equal_bytes"] for r in records)
        total_placed_relocs = sum(r["placed_relocations_count"] for r in records)
        total_surviving_relocs = sum(r["surviving_relocations_count"] for r in records)

        doc = {
            "schema_version": 1,
            "work_item": HERE.name,
            "issue": 3911,
            "component": "transport",
            "target_release": "node-115",
            "target_path": "artifacts/node/115/hl-node",
            "target_sha256": TARGET_SHA256,
            "toolchain": "rustc +1.95.0 (opt-level=3, lto=thin, overflow-checks=true, cgu=5, dep-cgu=64, #![forbid(unsafe_code)])",
            "oracle_policy": {
                "zero_target_text_peeking": True,
                "heldout_sibling_fde": [hex(SIBLING_FDE[0]), hex(SIBLING_FDE[1])],
                "elf_tables": [".rela.dyn (memcpy@GOT)", ".rela.plt/.plt (_Unwind_Resume@plt)"],
            },
            "summary": {
                "matched_windows": len(records),
                "matched_bytes": total_bytes,
                "non_relocation_diffs": 0,
                "unlinked_raw_equal_bytes": total_unlinked_eq,
                "placed_raw_equal_bytes": total_placed_eq,
                "raw_equal_gain_bytes": total_placed_eq - total_unlinked_eq,
                "placed_relocations": total_placed_relocs,
                "surviving_relocations": total_surviving_relocs,
                "unlinked_bin_sha256": sha256_bytes(unlinked_bin),
                "placed_bin_sha256": sha256_bytes(placed_bin),
            },
            "negative_controls": neg,
            "records": records,
        }

        if args.write:
            (HERE / "unlinked.bin").write_bytes(unlinked_bin)
            (HERE / "placed.bin").write_bytes(placed_bin)
            (HERE / "comparison.json").write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
            write_manifest()

        if args.verify:
            require((HERE / "unlinked.bin").read_bytes() == unlinked_bin, "unlinked.bin drift")
            require((HERE / "placed.bin").read_bytes() == placed_bin, "placed.bin drift")
            committed = json.loads((HERE / "comparison.json").read_text(encoding="utf-8"))
            require(committed == doc, "comparison.json drift")

        print(
            f"OK {HERE.name}: {len(records)} FDEs, {total_bytes} B, 0 non-reloc diffs, "
            f"{total_placed_relocs}/{total_placed_relocs + total_surviving_relocs} relocs placed, "
            f"{total_placed_eq}/{total_bytes} B ({100.0 * total_placed_eq / total_bytes:.2f}%) raw-equal "
            f"(+{total_placed_eq - total_unlinked_eq} B gain)"
        )
    finally:
        if tmp_ctx is not None:
            tmp_ctx.cleanup()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
