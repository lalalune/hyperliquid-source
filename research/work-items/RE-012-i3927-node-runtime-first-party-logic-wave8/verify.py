#!/usr/bin/env python3
"""Clean-room verification for RE-012-i3927-node-runtime-first-party-logic-wave8 (Issue #3927).

Target: Linux x86-64 hl-node #115, 105,896,032 bytes, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Reconstructs 45 brand-new, strictly disjoint first-party `node-runtime` FDEs (+9,572 B)
across 9 clean-room `#![forbid(unsafe_code)]` Rust 1.95.0 templates (`opt-level = 3`,
`overflow-checks = true`, `lto = "thin"`, `codegen-units = 16`, `tikv-jemallocator = "=0.6.0"`):
  - `Tag0OrOptBoxDyn` (15x169 B = 2,535 B, 2x 100% raw-equal)
  - `Vec48OrBTree` (7x202 B = 1,414 B)
  - `Vec40OrBTreeOptVec24` (4x322 B = 1,288 B)
  - `Str2Vec168Str` (3x297 B = 891 B)
  - `EnumVecUnw248` (4x206 B = 824 B) + `EnumVecUnw200` (4x206 B = 824 B)
  - `Vec304OrBTree` (4x200 B = 800 B)
  - `OptPairUnw176Vec248` (2x249 B = 498 B) + `OptPairUnw176Vec200` (2x249 B = 498 B)

Strictly zero-peeking relocation placement (Phase 1 freezes all destination VAs BEFORE
reading a single byte of target `node-runtime` `.text`):
  - Pure ELF `.rela.plt`+`.plt` (`_Unwind_Resume@plt`);
  - Held-out non-`node-runtime` (`foundation`) windows inverted uniquely via `.rela.dyn` into `.got`:
    `_rjem_sdallocx`, `panic_in_cleanup`;
  - Direct registered non-`node-runtime` (`foundation`) callees (`2a9bad0`, `2ab0860`,
    `2481490`, `2481f00`, `5253450`, `5255eb0`, `2444fa0`, `51e06d0`).
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

PACKET_DIR = Path(__file__).resolve().parent
REPO_ROOT = PACKET_DIR.parents[2]
PACKET_REL = "research/work-items/RE-012-i3927-node-runtime-first-party-logic-wave8"
sys.path.insert(0, str(REPO_ROOT / "tools"))

import byte_progress  # noqa: E402
from elf_index import sections  # noqa: E402

TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TARGET_SIZE = 105_896_032

HELDOUT_GOT_WITNESSES = {
    "sdallocx@got": "node115-native-w3-tls-0320",
    "panic_in_cleanup@got": "node115-std-1680cab",
}

HELDOUT_DIRECT_WITNESSES = {
    "dir:unattr_2a9bad0": "node115-w20-unattributed-a-2a9bad0",
    "dir:thinlto_2ab0860": "node115-w2-thinlto-2ab0860",
    "dir:rsc_2481490": "node115-rsc-2481490",
    "dir:rsc_2481f00": "node115-rsc-2481f00",
    "dir:rsc_5253450": "node115-rsc-5253450",
    "dir:rsc_5255eb0": "node115-rsc-5255eb0",
    "dir:sysroot_2444fa0": "node115-w20-sysroot-mono-2444fa0",
    "dir:sysroot_51e06d0": "node115-w20-sysroot-mono-51e06d0",
}

SLOT_SPECS = {
    "drop_tag0_box": {
        "size": 169,
        "relocs": [
            (92, 41, -4, "sdallocx@got"),
            (112, 4, -4, None),
            (157, 41, -4, "sdallocx@got"),
            (165, 4, -4, "plt:_Unwind_Resume"),
        ],
    },
    "drop_enum_vec248": {
        "size": 206,
        "relocs": [
            (65, 4, -4, None),
            (107, 41, -4, "sdallocx@got"),
            (160, 4, -4, None),
            (188, 41, -4, "sdallocx@got"),
            (196, 4, -4, "plt:_Unwind_Resume"),
            (202, 41, -4, "panic_in_cleanup@got"),
        ],
    },
    "drop_enum_vec200": {
        "size": 206,
        "relocs": [
            (65, 4, -4, None),
            (107, 41, -4, "sdallocx@got"),
            (160, 4, -4, None),
            (188, 41, -4, "sdallocx@got"),
            (196, 4, -4, "plt:_Unwind_Resume"),
            (202, 41, -4, "panic_in_cleanup@got"),
        ],
    },
    "drop_vec48_btree": {
        "size": 202,
        "relocs": [
            (89, 4, -4, None),
            (123, 41, -4, "sdallocx@got"),
            (152, 4, -4, None),
            (190, 41, -4, "sdallocx@got"),
            (198, 4, -4, "plt:_Unwind_Resume"),
        ],
    },
    "drop_vec304_btree": {
        "size": 200,
        "relocs": [
            (89, 4, -4, None),
            (122, 41, -4, "sdallocx@got"),
            (151, 4, -4, None),
            (188, 41, -4, "sdallocx@got"),
            (196, 4, -4, "plt:_Unwind_Resume"),
        ],
    },
    "drop_str2_vec168_str": {
        "size": 297,
        "relocs": [
            (30, 41, -4, "sdallocx@got"),
            (51, 41, -4, "sdallocx@got"),
            (97, 4, -4, None),
            (129, 41, -4, "sdallocx@got"),
            (164, 41, -4, "sdallocx@got"),
            (209, 4, -4, None),
            (240, 4, -4, "plt:_Unwind_Resume"),
            (258, 41, -4, "sdallocx@got"),
            (279, 41, -4, "sdallocx@got"),
            (287, 4, -4, "plt:_Unwind_Resume"),
            (293, 41, -4, "panic_in_cleanup@got"),
        ],
    },
    "drop_opt_pair176_248": {
        "size": 249,
        "relocs": [
            (20, 4, -4, None),
            (81, 4, -4, None),
            (129, 41, -4, "sdallocx@got"),
            (157, 4, -4, None),
            (165, 41, -4, "panic_in_cleanup@got"),
            (192, 4, -4, None),
            (231, 41, -4, "sdallocx@got"),
            (239, 4, -4, "plt:_Unwind_Resume"),
            (245, 41, -4, "panic_in_cleanup@got"),
        ],
    },
    "drop_opt_pair176_200": {
        "size": 249,
        "relocs": [
            (20, 4, -4, None),
            (81, 4, -4, None),
            (129, 41, -4, "sdallocx@got"),
            (157, 4, -4, None),
            (165, 41, -4, "panic_in_cleanup@got"),
            (192, 4, -4, None),
            (231, 41, -4, "sdallocx@got"),
            (239, 4, -4, "plt:_Unwind_Resume"),
            (245, 41, -4, "panic_in_cleanup@got"),
        ],
    },
    "drop_vec40_btree": {
        "size": 322,
        "relocs": [
            (91, 4, -4, None),
            (131, 41, -4, "sdallocx@got"),
            (165, 4, -4, None),
            (202, 2, -4, "sdallocx@got"),
            (215, 4, -4, None),
            (310, 41, -4, "sdallocx@got"),
            (318, 4, -4, "plt:_Unwind_Resume"),
        ],
    },
}

BODY_ORDER = (
    "drop_tag0_box",
    "drop_enum_vec248",
    "drop_enum_vec200",
    "drop_vec48_btree",
    "drop_vec304_btree",
    "drop_str2_vec168_str",
    "drop_opt_pair176_248",
    "drop_opt_pair176_200",
    "drop_vec40_btree",
)


def _w(slug: str, label: str, start: int, slot_key: str, overrides: dict[int, str] | None = None) -> dict:
    sz = SLOT_SPECS[slot_key]["size"]
    d = {
        "id": f"node115-fp-i3927-w8-{slug}-{start:x}",
        "label": f"{label} (#3927 wave8)",
        "start": start,
        "end": start + sz,
        "size": sz,
        "slot_key": slot_key,
    }
    if overrides:
        d["reloc_overrides"] = overrides
    return d


WINDOWS = (
    # 15x Tag0OrOptBoxDyn (169 B = 2,535 B)
    _w("drop-tag0-box", "core::ptr::drop_in_place::<Tag0OrOptBoxDyn>", 0x2AA3380, "drop_tag0_box", {112: "dir:unattr_2a9bad0"}),
    _w("drop-tag0-box", "core::ptr::drop_in_place::<Tag0OrOptBoxDyn>", 0x2AA7C10, "drop_tag0_box"),
    _w("drop-tag0-box", "core::ptr::drop_in_place::<Tag0OrOptBoxDyn>", 0x2AA8D90, "drop_tag0_box"),
    _w("drop-tag0-box", "core::ptr::drop_in_place::<Tag0OrOptBoxDyn>", 0x2AAC1B0, "drop_tag0_box"),
    _w("drop-tag0-box", "core::ptr::drop_in_place::<Tag0OrOptBoxDyn>", 0x2AAD520, "drop_tag0_box"),
    _w("drop-tag0-box", "core::ptr::drop_in_place::<Tag0OrOptBoxDyn>", 0x2AB2050, "drop_tag0_box", {112: "dir:thinlto_2ab0860"}),
    _w("drop-tag0-box", "core::ptr::drop_in_place::<Tag0OrOptBoxDyn>", 0x2AB3B40, "drop_tag0_box"),
    _w("drop-tag0-box", "core::ptr::drop_in_place::<Tag0OrOptBoxDyn>", 0x2AB6510, "drop_tag0_box"),
    _w("drop-tag0-box", "core::ptr::drop_in_place::<Tag0OrOptBoxDyn>", 0x2AB89F0, "drop_tag0_box"),
    _w("drop-tag0-box", "core::ptr::drop_in_place::<Tag0OrOptBoxDyn>", 0x5A41470, "drop_tag0_box"),
    _w("drop-tag0-box", "core::ptr::drop_in_place::<Tag0OrOptBoxDyn>", 0x5A427C0, "drop_tag0_box"),
    _w("drop-tag0-box", "core::ptr::drop_in_place::<Tag0OrOptBoxDyn>", 0x5A42D10, "drop_tag0_box"),
    _w("drop-tag0-box", "core::ptr::drop_in_place::<Tag0OrOptBoxDyn>", 0x5A43560, "drop_tag0_box"),
    _w("drop-tag0-box", "core::ptr::drop_in_place::<Tag0OrOptBoxDyn>", 0x5A43D10, "drop_tag0_box"),
    _w("drop-tag0-box", "core::ptr::drop_in_place::<Tag0OrOptBoxDyn>", 0x5A44BB0, "drop_tag0_box"),
    # 4x EnumVecUnw248 (206 B = 824 B)
    _w("drop-enum-vec248", "core::ptr::drop_in_place::<EnumVecUnw248>", 0x2ABC950, "drop_enum_vec248"),
    _w("drop-enum-vec248", "core::ptr::drop_in_place::<EnumVecUnw248>", 0x2CA08C0, "drop_enum_vec248"),
    _w("drop-enum-vec248", "core::ptr::drop_in_place::<EnumVecUnw248>", 0x563BE00, "drop_enum_vec248"),
    _w("drop-enum-vec248", "core::ptr::drop_in_place::<EnumVecUnw248>", 0x5A525C0, "drop_enum_vec248"),
    # 4x EnumVecUnw200 (206 B = 824 B)
    _w("drop-enum-vec200", "core::ptr::drop_in_place::<EnumVecUnw200>", 0x2ABF700, "drop_enum_vec200"),
    _w("drop-enum-vec200", "core::ptr::drop_in_place::<EnumVecUnw200>", 0x2CA34E0, "drop_enum_vec200"),
    _w("drop-enum-vec200", "core::ptr::drop_in_place::<EnumVecUnw200>", 0x563DE90, "drop_enum_vec200"),
    _w("drop-enum-vec200", "core::ptr::drop_in_place::<EnumVecUnw200>", 0x5A55150, "drop_enum_vec200"),
    # 7x Vec48OrBTree (202 B = 1,414 B)
    _w("drop-vec48-btree", "core::ptr::drop_in_place::<Vec48OrBTree>", 0x2ABE610, "drop_vec48_btree", {152: "dir:rsc_2481490"}),
    _w("drop-vec48-btree", "core::ptr::drop_in_place::<Vec48OrBTree>", 0x2AA4710, "drop_vec48_btree", {152: "dir:rsc_2481f00"}),
    _w("drop-vec48-btree", "core::ptr::drop_in_place::<Vec48OrBTree>", 0x2C8FA40, "drop_vec48_btree", {152: "dir:rsc_2481f00"}),
    _w("drop-vec48-btree", "core::ptr::drop_in_place::<Vec48OrBTree>", 0x2CA22C0, "drop_vec48_btree", {152: "dir:rsc_2481490"}),
    _w("drop-vec48-btree", "core::ptr::drop_in_place::<Vec48OrBTree>", 0x563CD20, "drop_vec48_btree", {152: "dir:rsc_5253450"}),
    _w("drop-vec48-btree", "core::ptr::drop_in_place::<Vec48OrBTree>", 0x5A44C60, "drop_vec48_btree", {152: "dir:rsc_5255eb0"}),
    _w("drop-vec48-btree", "core::ptr::drop_in_place::<Vec48OrBTree>", 0x5A54250, "drop_vec48_btree", {152: "dir:rsc_5253450"}),
    # 4x Vec304OrBTree (200 B = 800 B)
    _w("drop-vec304-btree", "core::ptr::drop_in_place::<Vec304OrBTree>", 0x2ABE6E0, "drop_vec304_btree"),
    _w("drop-vec304-btree", "core::ptr::drop_in_place::<Vec304OrBTree>", 0x2CA2390, "drop_vec304_btree"),
    _w("drop-vec304-btree", "core::ptr::drop_in_place::<Vec304OrBTree>", 0x563CDF0, "drop_vec304_btree"),
    _w("drop-vec304-btree", "core::ptr::drop_in_place::<Vec304OrBTree>", 0x5A54320, "drop_vec304_btree"),
    # 3x Str2Vec168Str (297 B = 891 B)
    _w("drop-str2-vec168-str", "core::ptr::drop_in_place::<Str2Vec168Str>", 0x2C98F10, "drop_str2_vec168_str"),
    _w("drop-str2-vec168-str", "core::ptr::drop_in_place::<Str2Vec168Str>", 0x5634390, "drop_str2_vec168_str"),
    _w("drop-str2-vec168-str", "core::ptr::drop_in_place::<Str2Vec168Str>", 0x5A4C4F0, "drop_str2_vec168_str"),
    # 2x OptPairUnw176Vec248 (249 B = 498 B) + 2x OptPairUnw176Vec200 (249 B = 498 B)
    _w("drop-opt-pair176-248", "core::ptr::drop_in_place::<OptPairUnw176Vec248>", 0x5643DD0, "drop_opt_pair176_248"),
    _w("drop-opt-pair176-248", "core::ptr::drop_in_place::<OptPairUnw176Vec248>", 0x5A5B920, "drop_opt_pair176_248"),
    _w("drop-opt-pair176-200", "core::ptr::drop_in_place::<OptPairUnw176Vec200>", 0x2C82E30, "drop_opt_pair176_200"),
    _w("drop-opt-pair176-200", "core::ptr::drop_in_place::<OptPairUnw176Vec200>", 0x5A3B460, "drop_opt_pair176_200"),
    # 4x Vec40OrBTreeOptVec24 (322 B = 1,288 B)
    _w("drop-vec40-btree", "core::ptr::drop_in_place::<Vec40OrBTreeOptVec24>", 0x2AB8090, "drop_vec40_btree", {165: "dir:sysroot_2444fa0", 215: "dir:sysroot_2444fa0"}),
    _w("drop-vec40-btree", "core::ptr::drop_in_place::<Vec40OrBTreeOptVec24>", 0x2C9C3F0, "drop_vec40_btree", {165: "dir:sysroot_2444fa0", 215: "dir:sysroot_2444fa0"}),
    _w("drop-vec40-btree", "core::ptr::drop_in_place::<Vec40OrBTreeOptVec24>", 0x5638180, "drop_vec40_btree", {165: "dir:sysroot_51e06d0", 215: "dir:sysroot_51e06d0"}),
    _w("drop-vec40-btree", "core::ptr::drop_in_place::<Vec40OrBTreeOptVec24>", 0x5A4F680, "drop_vec40_btree", {165: "dir:sysroot_51e06d0", 215: "dir:sysroot_51e06d0"}),
)


def _require(cond: bool, msg: str) -> None:
    if not cond:
        raise RuntimeError(msg)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def parse_eh_frame_fdes(img: bytes, smap: dict[str, dict]) -> dict[int, int]:
    eh = smap[".eh_frame"]
    eh_va, eh_off, eh_sz = eh["address"], eh["offset"], eh["size"]
    data = img[eh_off : eh_off + eh_sz]
    fdes: dict[int, int] = {}
    pos = 0
    while pos + 4 <= eh_sz:
        length = struct.unpack_from("<I", data, pos)[0]
        if length == 0:
            break
        rec_start = pos + 4
        cie_id = struct.unpack_from("<I", data, rec_start)[0]
        if cie_id != 0:
            pc_rel, pc_range = struct.unpack_from("<iI", data, rec_start + 4)
            fdes[(eh_va + rec_start + 4) + pc_rel] = pc_range
        pos = rec_start + length
    return fdes


def build_zero_peeking_oracle(img: bytes, smap: dict[str, dict], reg: dict) -> dict[str, int]:
    """Derive all placed destination VAs without reading a single byte of target `.text`."""
    oracle: dict[str, int] = {}
    rela_dyn = smap[".rela.dyn"]
    rela_plt = smap[".rela.plt"]
    dynsym = smap[".dynsym"]
    dynstr = smap[".dynstr"]
    got_sec = smap[".got"]
    plt_sec = smap[".plt"]

    by_addend: dict[int, list[int]] = {}
    for off in range(rela_dyn["offset"], rela_dyn["offset"] + rela_dyn["size"], 24):
        r_off, r_info, r_add = struct.unpack_from("<QQq", img, off)
        if (r_info & 0xFFFFFFFF) == 8:
            by_addend.setdefault(r_add, []).append(r_off)

    # 1. Pure ELF .plt + .rela.plt (_Unwind_Resume@plt)
    got_plt_slot = None
    for off in range(rela_plt["offset"], rela_plt["offset"] + rela_plt["size"], 24):
        r_off, r_info, _ = struct.unpack_from("<QQq", img, off)
        sym_idx = r_info >> 32
        st_name = struct.unpack_from("<I", img, dynsym["offset"] + sym_idx * 24)[0]
        end = img.index(b"\x00", dynstr["offset"] + st_name)
        name = img[dynstr["offset"] + st_name : end].decode("ascii", "replace")
        if name == "_Unwind_Resume":
            got_plt_slot = r_off
            break
    _require(got_plt_slot is not None, "Missing _Unwind_Resume JUMP_SLOT")
    pbytes = img[plt_sec["offset"] : plt_sec["offset"] + plt_sec["size"]]
    plt_hits = []
    for i in range(0, len(pbytes) - 6):
        if pbytes[i : i + 2] == b"\xff\x25":
            disp = struct.unpack_from("<i", pbytes, i + 2)[0]
            if plt_sec["address"] + i + 6 + disp == got_plt_slot:
                plt_hits.append(plt_sec["address"] + i)
    _require(len(plt_hits) == 1, f"Expected unique _Unwind_Resume@plt stub, got {plt_hits}")
    oracle["plt:_Unwind_Resume"] = plt_hits[0]

    # 2. Held-out non-node-runtime windows -> unique .got inversions and direct starts
    reg_by_id = {w["id"]: w for w in reg["windows"]}
    for key, wid in HELDOUT_GOT_WITNESSES.items():
        w = reg_by_id.get(wid)
        _require(w is not None, f"Missing GOT witness {wid}")
        _require(w.get("component") != "node-runtime", f"Witness {wid} must be non-node-runtime")
        gots = [
            slot
            for slot in by_addend.get(w["start"], [])
            if got_sec["address"] <= slot < got_sec["address"] + got_sec["size"]
        ]
        _require(len(gots) == 1, f"Expected unique .got for {key} ({wid}), got {gots}")
        oracle[key] = gots[0]

    for key, wid in HELDOUT_DIRECT_WITNESSES.items():
        w = reg_by_id.get(wid)
        _require(w is not None, f"Missing direct witness {wid}")
        _require(w.get("component") != "node-runtime", f"Witness {wid} must be non-node-runtime")
        oracle[key] = w["start"]

    return oracle


def compile_harness(harness_dir: Path, target_dir: Path, cargo_home: str | None = None) -> bytes:
    env = os.environ.copy()
    if cargo_home:
        env["CARGO_HOME"] = cargo_home
    env["CARGO_TARGET_DIR"] = str(target_dir)
    subprocess.run(
        ["cargo", "+1.95.0", "build", "--release", "--offline", "--locked"],
        cwd=harness_dir,
        env=env,
        check=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    bin_path = target_dir / "release" / "node_runtime_wave8_harness"
    _require(bin_path.is_file(), f"Missing built binary: {bin_path}")

    nm_out = subprocess.check_output(["nm", "-nS", "--defined-only", str(bin_path)], text=True)
    syms: list[tuple[str, int, int]] = []
    for line in nm_out.splitlines():
        parts = line.split()
        if len(parts) >= 4:
            syms.append((parts[3], int(parts[0], 16), int(parts[1], 16)))

    c_img = bin_path.read_bytes()
    c_text = [s for s in sections(c_img) if s["name"] == ".text"][0]

    def pick(pred, label: str) -> bytes:
        hits = [(n, a, s) for n, a, s in syms if pred(n)]
        _require(len(hits) >= 1, f"Expected >=1 symbol for {label}, got {hits}")
        want_sz = SLOT_SPECS[label]["size"]
        for _, _, sz in hits:
            _require(sz == want_sz, f"{label} size mismatch: {sz} vs {want_sz}")
        _, va, sz = hits[0]
        off = c_text["offset"] + (va - c_text["address"])
        return c_img[off : off + sz]

    bodies_map = {
        "drop_tag0_box": pick(lambda n: "drop_in_place" in n and "Tag0OrOptBoxDyn" in n and "boxed3Box" not in n, "drop_tag0_box"),
        "drop_enum_vec248": pick(lambda n: "drop_in_place" in n and "EnumVecUnw248" in n and "boxed3Box" not in n, "drop_enum_vec248"),
        "drop_enum_vec200": pick(lambda n: "drop_in_place" in n and "EnumVecUnw200" in n and "boxed3Box" not in n, "drop_enum_vec200"),
        "drop_vec48_btree": pick(lambda n: "drop_in_place" in n and "Vec48OrBTree" in n and "boxed3Box" not in n, "drop_vec48_btree"),
        "drop_vec304_btree": pick(lambda n: "drop_in_place" in n and "Vec304OrBTree" in n and "boxed3Box" not in n, "drop_vec304_btree"),
        "drop_str2_vec168_str": pick(lambda n: "drop_in_place" in n and "Str2Vec168Str" in n and "boxed3Box" not in n, "drop_str2_vec168_str"),
        "drop_opt_pair176_248": pick(lambda n: "drop_in_place" in n and "OptPairUnw176Vec248" in n and "boxed3Box" not in n, "drop_opt_pair176_248"),
        "drop_opt_pair176_200": pick(lambda n: "drop_in_place" in n and "OptPairUnw176Vec200" in n and "boxed3Box" not in n, "drop_opt_pair176_200"),
        "drop_vec40_btree": pick(lambda n: "drop_in_place" in n and "Vec40OrBTreeOptVec24" in n and "boxed3Box" not in n, "drop_vec40_btree"),
    }
    return b"".join(bodies_map[k] for k in BODY_ORDER)


def run_rust_unit_tests(harness_dir: Path, target_dir: Path, cargo_home: str | None = None) -> int:
    env = os.environ.copy()
    if cargo_home:
        env["CARGO_HOME"] = cargo_home
    env["CARGO_TARGET_DIR"] = str(target_dir)
    out = subprocess.check_output(
        ["cargo", "+1.95.0", "test", "--offline", "--locked"],
        cwd=harness_dir,
        env=env,
        text=True,
        stderr=subprocess.STDOUT,
    )
    _require("test result: ok. 3 passed; 0 failed" in out, f"Unexpected cargo test output:\n{out}")
    return 3


def unpack_bodies(bodies_blob: bytes) -> dict[str, tuple[int, bytes]]:
    out: dict[str, tuple[int, bytes]] = {}
    off = 0
    for key in BODY_ORDER:
        sz = SLOT_SPECS[key]["size"]
        chunk = bodies_blob[off : off + sz]
        _require(len(chunk) == sz, f"bodies.bin truncated for {key}")
        out[key] = (off, chunk)
        off += sz
    _require(off == len(bodies_blob), f"bodies.bin length mismatch: {len(bodies_blob)} vs {off}")
    return out


def verify_and_build_records(repo_root: Path, bodies_blob: bytes) -> tuple[bytes, dict, dict]:
    img = (repo_root / TARGET_REL).read_bytes()
    _require(len(img) == TARGET_SIZE, f"Target size mismatch: {len(img)} vs {TARGET_SIZE}")
    _require(sha256_bytes(img) == TARGET_SHA256, "Target SHA-256 mismatch")

    smap = {s["name"]: s for s in sections(img)}
    text_sec = smap[".text"]
    reg = byte_progress.load_registry(repo_root)

    # Phase 1: Zero-peeking oracle construction (BEFORE reading target .text)
    oracle = build_zero_peeking_oracle(img, smap, reg)

    # Phase 2: Exact .eh_frame FDE boundaries & partial-overlap rejection (post-promotion safe)
    fdes = parse_eh_frame_fdes(img, smap)
    self_ids = {w["id"] for w in WINDOWS}
    existing_spans = [(w["start"], w["end"], w["id"]) for w in reg["windows"] if w["id"] not in self_ids]
    for w in WINDOWS:
        _require(
            fdes.get(w["start"]) == w["size"],
            f"FDE extent mismatch for {w['id']} at {hex(w['start'])}: got {fdes.get(w['start'])}, want {w['size']}",
        )
        for es, ee, eid in existing_spans:
            if es == w["start"] and ee == w["end"]:
                continue
            _require(
                ee <= w["start"] or es >= w["end"],
                f"Partial overlap detected between {w['id']} and existing {eid}",
            )

    # Phase 3: Apply zero-peeking placements & verify against target .text
    body_map = unpack_bodies(bodies_blob)
    placed_chunks: list[bytes] = []
    placed_offset = 0
    records: list[dict] = []
    delta_windows: list[dict] = []

    total_bytes = 0
    unlinked_raw_equal = 0
    placed_raw_equal = 0
    total_relocs = 0
    placed_relocs_total = 0
    surviving_relocs_total = 0
    non_reloc_bytes_total = 0
    raw_equal_windows = 0
    raw_equal_window_bytes = 0

    ctrl_bitflip_rejected = 0
    ctrl_reloc_shift_rejected = 0
    ctrl_start_shift_rejected = 0
    ctrl_bad_kind_rejected = 0
    ctrl_truncation_rejected = 0

    for rec_idx, w in enumerate(WINDOWS):
        key = w["slot_key"]
        raw_off, unlinked = body_map[key]
        slot_relocs = SLOT_SPECS[key]["relocs"]
        overrides = w.get("reloc_overrides", {})
        all_relocs = [{"offset": off, "width": 4, "kind": kind, "addend": addend} for off, kind, addend, _ in slot_relocs]

        placed = bytearray(unlinked)
        placed_entries = []
        surviving_relocs = []
        for off, kind, addend, default_key in slot_relocs:
            oracle_key = overrides.get(off, default_key)
            if oracle_key is not None:
                target_va = oracle[oracle_key]
                disp = target_va + addend - (w["start"] + off)
                struct.pack_into("<i", placed, off, disp)
                placed_entries.append(
                    {
                        "offset": off,
                        "kind": kind,
                        "addend": addend,
                        "oracle": oracle_key,
                        "target_va": f"0x{target_va:x}",
                        "disp32": disp,
                    }
                )
            else:
                surviving_relocs.append({"offset": off, "width": 4, "kind": kind, "addend": addend})
        placed_bytes = bytes(placed)

        t_off = text_sec["offset"] + (w["start"] - text_sec["address"])
        tgt = img[t_off : t_off + w["size"]]
        cmp_unlinked = byte_progress.compare(unlinked, tgt, all_relocs)
        cmp_placed = byte_progress.compare(placed_bytes, tgt, surviving_relocs)
        _require(cmp_unlinked["relocation_qualified"], f"Unlinked compare failed for {w['id']}")
        _require(cmp_placed["relocation_qualified"], f"Placed compare failed for {w['id']}")
        _require(
            cmp_placed["non_relocation_difference_offsets"] == [],
            f"Non-reloc diffs for {w['id']}: {cmp_placed['non_relocation_difference_offsets']}",
        )

        # Negative controls (5 classes)
        rel_bytes = set()
        for r in all_relocs:
            rel_bytes.update(range(r["offset"], r["offset"] + 4))
        flip_idx = next(i for i in range(w["size"]) if i not in rel_bytes)
        bad_flip = bytearray(placed_bytes)
        bad_flip[flip_idx] ^= 0x01
        _require(not byte_progress.compare(bytes(bad_flip), tgt, surviving_relocs)["relocation_qualified"], f"bitflip passed {w['id']}")
        ctrl_bitflip_rejected += 1

        for pe in placed_entries:
            bad_s = bytearray(placed_bytes)
            struct.pack_into("<i", bad_s, pe["offset"], pe["disp32"] + 8)
            _require(not byte_progress.compare(bytes(bad_s), tgt, surviving_relocs)["relocation_qualified"], f"shift+8 passed {w['id']}")
            ctrl_reloc_shift_rejected += 1

        bad_start = bytearray(unlinked)
        for pe in placed_entries:
            t_va = int(pe["target_va"], 16)
            struct.pack_into("<i", bad_start, pe["offset"], t_va + pe["addend"] - (w["start"] + 4 + pe["offset"]))
        _require(not byte_progress.compare(bytes(bad_start), tgt, surviving_relocs)["relocation_qualified"], f"start+4 passed {w['id']}")
        ctrl_start_shift_rejected += 1

        try:
            byte_progress.compare(placed_bytes, tgt, [{"offset": 0, "width": 4, "kind": 999, "addend": -4}])
        except ValueError:
            ctrl_bad_kind_rejected += 1
        else:
            raise RuntimeError(f"bad kind passed {w['id']}")

        try:
            byte_progress.compare(placed_bytes[:-1], tgt, surviving_relocs)
        except ValueError:
            ctrl_truncation_rejected += 1
        else:
            raise RuntimeError(f"truncation passed {w['id']}")

        placed_chunks.append(placed_bytes)
        records.append(
            {
                "id": w["id"],
                "label": w["label"],
                "component": "node-runtime",
                "start": w["start"],
                "end": w["end"],
                "size": w["size"],
                "slot_key": key,
                "unlinked_offset": raw_off,
                "unlinked_body_sha256": sha256_bytes(unlinked),
                "source_offset": placed_offset,
                "source_body_sha256": sha256_bytes(placed_bytes),
                "placed_offset": placed_offset,
                "placed_body_sha256": sha256_bytes(placed_bytes),
                "target_body_sha256": sha256_bytes(tgt),
                "unlinked_raw_equal_bytes": cmp_unlinked["raw_equal_bytes"],
                "placed_raw_equal_bytes": cmp_placed["raw_equal_bytes"],
                "non_relocation_bytes": cmp_unlinked["non_relocation_bytes"],
                "non_relocation_diffs": 0,
                "raw_equal": cmp_placed["raw_equal"],
                "relocation_qualified": True,
                "total_relocations": len(all_relocs),
                "placed_relocations": placed_entries,
                "relocations": surviving_relocs,
            }
        )

        delta_windows.append(
            {
                "id": w["id"],
                "label": w["label"],
                "component": "node-runtime",
                "target": "node115",
                "start": w["start"],
                "end": w["end"],
                "target_body_sha256": sha256_bytes(tgt),
                "source": {
                    "path": f"{PACKET_REL}/placed.bin",
                    "encoding": "binary",
                    "offset": placed_offset,
                    "length": w["size"],
                    "body_sha256": sha256_bytes(placed_bytes),
                },
                "source_kind": "compiled-rust-1.95.0-clean-room",
                "boundary_basis": "eh_frame_fde",
                "evidence": f"{PACKET_REL}/records.json",
                "relocations": (
                    {"path": f"{PACKET_REL}/records.json", "pointer": ["records", rec_idx, "relocations"]}
                    if surviving_relocs
                    else None
                ),
            }
        )

        placed_offset += w["size"]
        total_bytes += w["size"]
        unlinked_raw_equal += cmp_unlinked["raw_equal_bytes"]
        placed_raw_equal += cmp_placed["raw_equal_bytes"]
        total_relocs += len(all_relocs)
        placed_relocs_total += len(placed_entries)
        surviving_relocs_total += len(surviving_relocs)
        non_reloc_bytes_total += cmp_unlinked["non_relocation_bytes"]
        if cmp_placed["raw_equal"]:
            raw_equal_windows += 1
            raw_equal_window_bytes += w["size"]

    placed_blob = b"".join(placed_chunks)
    doc = {
        "packet": "RE-012-i3927-node-runtime-first-party-logic-wave8",
        "issue": 3927,
        "component": "node-runtime",
        "target": TARGET_REL,
        "target_sha256": TARGET_SHA256,
        "target_size": TARGET_SIZE,
        "compiler": "rustc 1.95.0 (opt-level=3, overflow-checks=true, lto=thin, codegen-units=16, forbid(unsafe_code))",
        "bodies_sha256": sha256_bytes(bodies_blob),
        "placed_sha256": sha256_bytes(placed_blob),
        "oracle_addresses": {k: f"0x{v:x}" for k, v in sorted(oracle.items())},
        "summary": {
            "window_count": len(records),
            "total_bytes": total_bytes,
            "unlinked_raw_equal_bytes": unlinked_raw_equal,
            "placed_raw_equal_bytes": placed_raw_equal,
            "raw_equal_bytes_gain": placed_raw_equal - unlinked_raw_equal,
            "raw_equal_windows": raw_equal_windows,
            "raw_equal_window_bytes": raw_equal_window_bytes,
            "non_relocation_bytes": non_reloc_bytes_total,
            "non_relocation_diffs": 0,
            "total_relocations": total_relocs,
            "placed_relocations": placed_relocs_total,
            "surviving_relocations": surviving_relocs_total,
        },
        "negative_controls": {
            "bitflip_rejected": ctrl_bitflip_rejected,
            "reloc_shift_plus8_rejected": ctrl_reloc_shift_rejected,
            "window_start_shift_plus4_rejected": ctrl_start_shift_rejected,
            "bad_kind_rejected": ctrl_bad_kind_rejected,
            "truncation_rejected": ctrl_truncation_rejected,
        },
        "records": records,
    }
    delta = {
        "windows": delta_windows,
        "evidence_sha256": {
            f"{PACKET_REL}/placed.bin": sha256_bytes(placed_blob),
        },
    }
    return placed_blob, doc, delta


def stage_check(repo_root: Path, placed_blob: bytes, rec_bytes: bytes, delta: dict) -> dict:
    bw = byte_progress.load_registry(repo_root)
    bw.pop("shards", None)
    components = json.loads((repo_root / "research/components.json").read_text(encoding="utf-8"))["components"]

    delta_by_id = {w["id"]: w for w in delta["windows"]}
    delta_by_span = {(w["start"], w["end"]): w for w in delta["windows"]}
    nr_windows = [w for w in bw["windows"] if w.get("component") == "node-runtime"]
    seen_spans: set[tuple[int, int]] = set()
    merged: list[dict] = []
    for w in nr_windows:
        span = (w["start"], w["end"])
        if w["id"] in delta_by_id:
            merged.append(delta_by_id[w["id"]])
            seen_spans.add(span)
        elif span in delta_by_span:
            merged.append(delta_by_span[span])
            seen_spans.add(span)
        else:
            merged.append(w)
    for w in delta["windows"]:
        if (w["start"], w["end"]) not in seen_spans:
            merged.append(w)

    needed_ev: set[str] = set()
    for w in merged:
        if w.get("evidence"):
            needed_ev.add(w["evidence"])
        if isinstance(w.get("source"), dict) and w["source"].get("path"):
            needed_ev.add(w["source"]["path"])
        if isinstance(w.get("relocations"), dict) and w["relocations"].get("path"):
            needed_ev.add(w["relocations"]["path"])

    ev_map = {k: v for k, v in bw.get("evidence_sha256", {}).items() if k in needed_ev}
    ev_map[f"{PACKET_REL}/placed.bin"] = sha256_bytes(placed_blob)
    ev_map[f"{PACKET_REL}/records.json"] = sha256_bytes(rec_bytes)
    bw["windows"] = merged
    bw["evidence_sha256"] = ev_map

    work_dir = repo_root / "work"
    work_dir.mkdir(exist_ok=True)
    with tempfile.NamedTemporaryFile("w", suffix=".json", dir=work_dir, delete=True) as tf:
        json.dump(bw, tf, sort_keys=True)
        tf.flush()
        rel_tmp = str(Path(tf.name).relative_to(repo_root))
        return byte_progress.load_coverage(repo_root, rel_tmp, components)


def write_manifest(packet_dir: Path) -> None:
    rows = []
    for p in sorted(packet_dir.rglob("*")):
        if not p.is_file():
            continue
        rel = p.relative_to(packet_dir).as_posix()
        if rel == "MANIFEST.sha256" or rel.startswith("harness/target/"):
            continue
        rows.append(f"{sha256_bytes(p.read_bytes())}  {rel}\n")
    (packet_dir / "MANIFEST.sha256").write_text("".join(rows), encoding="utf-8")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--double-build", action="store_true")
    ap.add_argument("--rust-tests", action="store_true")
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument("--cargo-home", default=None)
    args = ap.parse_args()

    cargo_home = args.cargo_home
    if cargo_home is None and Path("/srv/cargo").is_dir():
        cargo_home = "/srv/cargo"

    harness_dir = PACKET_DIR / "harness"
    work_dir = REPO_ROOT / "work"
    work_dir.mkdir(exist_ok=True)

    if args.write:
        with tempfile.TemporaryDirectory(prefix="nr_w8_build_", dir=work_dir) as td:
            bodies = compile_harness(harness_dir, Path(td), cargo_home)
        placed, doc, delta = verify_and_build_records(REPO_ROOT, bodies)
        rec_bytes = (json.dumps(doc, indent=2, sort_keys=True) + "\n").encode("utf-8")
        (PACKET_DIR / "bodies.bin").write_bytes(bodies)
        (PACKET_DIR / "placed.bin").write_bytes(placed)
        (PACKET_DIR / "records.json").write_bytes(rec_bytes)
        cov = stage_check(REPO_ROOT, placed, rec_bytes, delta)
        _require(cov["components"]["node-runtime"]["windows"] >= 45, "Staged node-runtime check failed")
        write_manifest(PACKET_DIR)
        print("SUMMARY:", json.dumps(doc["summary"], sort_keys=True))
        print("NEG:", json.dumps(doc["negative_controls"], sort_keys=True))
        return 0

    if args.double_build:
        with tempfile.TemporaryDirectory(prefix="nr_w8_db1_", dir=work_dir) as td1, \
             tempfile.TemporaryDirectory(prefix="nr_w8_db2_", dir=work_dir) as td2:
            b1 = compile_harness(harness_dir, Path(td1), cargo_home)
            b2 = compile_harness(harness_dir, Path(td2), cargo_home)
            _require(b1 == b2, "Double-build non-determinism across fresh target dirs")
            if args.rust_tests:
                run_rust_unit_tests(harness_dir, Path(td1), cargo_home)
        _require(b1 == (PACKET_DIR / "bodies.bin").read_bytes(), "Fresh bodies.bin differs from committed")
        placed, doc, delta = verify_and_build_records(REPO_ROOT, b1)
        rec_bytes = (json.dumps(doc, indent=2, sort_keys=True) + "\n").encode("utf-8")
        _require(placed == (PACKET_DIR / "placed.bin").read_bytes(), "Fresh placed.bin differs from committed")
        _require(rec_bytes == (PACKET_DIR / "records.json").read_bytes(), "Fresh records.json differs from committed")
        stage_check(REPO_ROOT, placed, rec_bytes, delta)
        print(json.dumps({"double_build": "ok", "summary": doc["summary"]}, indent=2, sort_keys=True))
        return 0

    if args.self_test:
        bodies = (PACKET_DIR / "bodies.bin").read_bytes()
        placed, doc, delta = verify_and_build_records(REPO_ROOT, bodies)
        rec_bytes = (json.dumps(doc, indent=2, sort_keys=True) + "\n").encode("utf-8")
        _require(placed == (PACKET_DIR / "placed.bin").read_bytes(), "Recomputed placed.bin differs")
        _require(rec_bytes == (PACKET_DIR / "records.json").read_bytes(), "Recomputed records.json differs")
        stage_check(REPO_ROOT, placed, rec_bytes, delta)
        print(json.dumps(doc, indent=2, sort_keys=True))
        return 0

    ap.print_help()
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
