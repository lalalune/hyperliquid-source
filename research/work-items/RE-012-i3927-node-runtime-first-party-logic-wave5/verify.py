#!/usr/bin/env python3
"""Clean-room verification for RE-012-i3927-node-runtime-first-party-logic-wave5 (Issue #3927).

Target: Linux x86-64 hl-node #115, 105,896,032 bytes, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Reconstructs 11 brand-new, strictly disjoint first-party `node-runtime` FDEs (+1,231 B)
using 100% `#![forbid(unsafe_code)]` Rust compiled with `rustc +1.95.0` (`opt-level = 3`,
`overflow-checks = true`, `lto = "thin"`, `codegen-units = 16`, `tikv-jemallocator = "=0.6.0"`):
  - `0x56568c0..0x56569b9` (249 B): `Duration` RMP deserialize missing-field/non-negative-f64 guard (100% raw-equal)
  - `0x564b460..0x564b4cd` (109 B): `Vec<Big192>::push` with indirect vtable cleanup (100% raw-equal)
  - `0x56569c0..0x5656a16` (86 B):  `<Overflow as core::fmt::Debug>::fmt`
  - `0x5a4be80`, `0x2c977f0`, `0x2ab1ac0` (3x140 B = 420 B): `drop_in_place::<Option<Vec<(Box<[u8]>, Box<[u8]>)>>>` (all 3 100% raw-equal)
  - `0x5a4fc10`, `0x2c9cbb0` (2x64 B = 128 B): `drop_in_place::<(Vec<[u64; 9]>, Vec<[u64; 9]>)>` (both 100% raw-equal)
  - `0x5a505e0..0x5a50644` (100 B): `drop_in_place::<(Option<EnumDrop152>, String)>` (1-to-1 unique)
  - `0x5a4f080..0x5a4f0dc` (92 B):  `drop_in_place::<Vec<Elem400>>`
  - `0x5a4bb50..0x5a4bb7f` (47 B):  `drop_in_place::<TriEnum>`

Strictly zero-peeking relocation placement (Phase 1 freezes all destination VAs BEFORE
reading a single byte of target `node-runtime` `.text`):
  - Pure ELF `.dynsym` GLOB_DAT (`memcpy`) and `.rela.plt`+`.plt` (`_Unwind_Resume@plt`);
  - Held-out non-`node-runtime` windows inverted uniquely via `.rela.dyn` into `.got`:
    `_rjem_sdallocx`, `panic_in_cleanup`, `RawVec::grow_one`, `Formatter::debug_tuple_field3_finish`;
  - Direct registered non-`node-runtime` callees (`abci-display-str-5616320`, `ser-w14-4892290`, `rmp-json-w13-4891b10`);
  - Unique `.rodata` literals (`count == 1`): `b"\\x0fmissing field `\\xc0\\x01`\\x00"` and `b"invalid Duration"`.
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
PACKET_REL = "research/work-items/RE-012-i3927-node-runtime-first-party-logic-wave5"
sys.path.insert(0, str(REPO_ROOT / "tools"))

import byte_progress  # noqa: E402
from elf_index import sections  # noqa: E402

TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TARGET_SIZE = 105_896_032

HELDOUT_GOT_WITNESSES = {
    "sdallocx@got": "node115-native-w3-tls-0320",
    "panic_in_cleanup@got": "node115-std-1680cab",
    "debug_tuple_field3@got": "node115-std-167f570",
}

HELDOUT_DIRECT_WITNESSES = {
    "dir:display_str_5616320": "node115-abci-display-str-5616320",
    "dir:rmp_err_custom_args": "node115-ser-w14-4892290",
    "dir:rmp_err_custom_str": "node115-rmp-json-w13-4891b10",
}

UNIQUE_RODATA_STRINGS = {
    "ro:missing_field_fmt": b"\x0fmissing field `\xc0\x01`\x00",
    "ro:invalid_duration": b"invalid Duration",
}

SLOT_SPECS = {
    "deser_duration_field": {
        "size": 249,
        "relocs": [
            (31, 2, -4, "dir:display_str_5616320"),
            (43, 2, -4, "ro:missing_field_fmt"),
            (56, 4, -4, "dir:rmp_err_custom_args"),
            (223, 2, -4, "ro:invalid_duration"),
            (236, 4, -4, "dir:rmp_err_custom_str"),
        ],
    },
    "push_big192": {
        "size": 109,
        "relocs": [
            (25, 41, -4, None),
            (51, 41, -4, "glob:memcpy"),
            (99, 4, -4, "plt:_Unwind_Resume"),
            (105, 41, -4, "panic_in_cleanup@got"),
        ],
    },
    "overflow_debug_fmt": {
        "size": 86,
        "relocs": [
            (31, 2, -4, None),
            (43, 2, -4, None),
            (50, 2, -4, None),
            (57, 2, -4, None),
            (76, 41, -4, "debug_tuple_field3@got"),
        ],
    },
    "drop_opt_vec_pair_slice": {
        "size": 140,
        "relocs": [
            (40, 2, -4, "sdallocx@got"),
            (126, 41, -4, "sdallocx@got"),
        ],
    },
    "drop_two_vec72": {
        "size": 64,
        "relocs": [
            (28, 41, -4, "sdallocx@got"),
            (58, 41, -4, "sdallocx@got"),
        ],
    },
    "drop_pair_enum_str": {
        "size": 100,
        "relocs": [
            (16, 4, -4, None),
            (50, 41, -4, "sdallocx@got"),
            (88, 41, -4, "sdallocx@got"),
            (96, 4, -4, "plt:_Unwind_Resume"),
        ],
    },
    "drop_wrap_vec400": {
        "size": 92,
        "relocs": [
            (8, 4, -4, None),
            (42, 41, -4, "sdallocx@got"),
            (80, 41, -4, "sdallocx@got"),
            (88, 4, -4, "plt:_Unwind_Resume"),
        ],
    },
    "drop_tri_enum": {
        "size": 47,
        "relocs": [
            (16, 4, -4, None),
            (42, 41, -4, "sdallocx@got"),
        ],
    },
}

BODY_ORDER = (
    "deser_duration_field",
    "push_big192",
    "overflow_debug_fmt",
    "drop_opt_vec_pair_slice",
    "drop_two_vec72",
    "drop_pair_enum_str",
    "drop_wrap_vec400",
    "drop_tri_enum",
)

WINDOWS = (
    {
        "id": "node115-fp-i3927-w5-deser-duration-56568c0",
        "label": "Duration RMP deserialize missing-field/non-negative-f64 guard (#3927 wave5)",
        "start": 0x56568C0,
        "end": 0x56568C0 + 249,
        "size": 249,
        "slot_key": "deser_duration_field",
    },
    {
        "id": "node115-fp-i3927-w5-push-big192-564b460",
        "label": "Vec<Big192>::push with indirect vtable cleanup (#3927 wave5)",
        "start": 0x564B460,
        "end": 0x564B460 + 109,
        "size": 109,
        "slot_key": "push_big192",
    },
    {
        "id": "node115-fp-i3927-w5-overflow-debug-56569c0",
        "label": "<Overflow as core::fmt::Debug>::fmt (3-field tuple struct, #3927 wave5)",
        "start": 0x56569C0,
        "end": 0x56569C0 + 86,
        "size": 86,
        "slot_key": "overflow_debug_fmt",
    },
    {
        "id": "node115-fp-i3927-w5-drop-opt-vec-pair-5a4be80",
        "label": "core::ptr::drop_in_place::<Option<Vec<(Box<[u8]>, Box<[u8]>)>>> (node-runtime CGU 3, #3927 wave5)",
        "start": 0x5A4BE80,
        "end": 0x5A4BE80 + 140,
        "size": 140,
        "slot_key": "drop_opt_vec_pair_slice",
    },
    {
        "id": "node115-fp-i3927-w5-drop-opt-vec-pair-2c977f0",
        "label": "core::ptr::drop_in_place::<Option<Vec<(Box<[u8]>, Box<[u8]>)>>> (node-runtime CGU 2, #3927 wave5)",
        "start": 0x2C977F0,
        "end": 0x2C977F0 + 140,
        "size": 140,
        "slot_key": "drop_opt_vec_pair_slice",
    },
    {
        "id": "node115-fp-i3927-w5-drop-opt-vec-pair-2ab1ac0",
        "label": "core::ptr::drop_in_place::<Option<Vec<(Box<[u8]>, Box<[u8]>)>>> (node-runtime CGU 1, #3927 wave5)",
        "start": 0x2AB1AC0,
        "end": 0x2AB1AC0 + 140,
        "size": 140,
        "slot_key": "drop_opt_vec_pair_slice",
    },
    {
        "id": "node115-fp-i3927-w5-drop-two-vec72-5a4fc10",
        "label": "core::ptr::drop_in_place::<(Vec<[u64; 9]>, Vec<[u64; 9]>)> (node-runtime CGU 2, #3927 wave5)",
        "start": 0x5A4FC10,
        "end": 0x5A4FC10 + 64,
        "size": 64,
        "slot_key": "drop_two_vec72",
    },
    {
        "id": "node115-fp-i3927-w5-drop-two-vec72-2c9cbb0",
        "label": "core::ptr::drop_in_place::<(Vec<[u64; 9]>, Vec<[u64; 9]>)> (node-runtime CGU 1, #3927 wave5)",
        "start": 0x2C9CBB0,
        "end": 0x2C9CBB0 + 64,
        "size": 64,
        "slot_key": "drop_two_vec72",
    },
    {
        "id": "node115-fp-i3927-w5-drop-pair-enum-str-5a505e0",
        "label": "core::ptr::drop_in_place::<(Option<EnumDrop152>, String)> (1-to-1 unique, #3927 wave5)",
        "start": 0x5A505E0,
        "end": 0x5A505E0 + 100,
        "size": 100,
        "slot_key": "drop_pair_enum_str",
    },
    {
        "id": "node115-fp-i3927-w5-drop-vec400-5a4f080",
        "label": "core::ptr::drop_in_place::<Vec<Elem400>> (#3927 wave5)",
        "start": 0x5A4F080,
        "end": 0x5A4F080 + 92,
        "size": 92,
        "slot_key": "drop_wrap_vec400",
    },
    {
        "id": "node115-fp-i3927-w5-drop-tri-enum-5a4bb50",
        "label": "core::ptr::drop_in_place::<TriEnum> (#3927 wave5)",
        "start": 0x5A4BB50,
        "end": 0x5A4BB50 + 47,
        "size": 47,
        "slot_key": "drop_tri_enum",
    },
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
    ro_sec = smap[".rodata"]
    plt_sec = smap[".plt"]

    by_addend: dict[int, list[int]] = {}
    glob_dat: dict[str, list[int]] = {}
    for off in range(rela_dyn["offset"], rela_dyn["offset"] + rela_dyn["size"], 24):
        r_off, r_info, r_add = struct.unpack_from("<QQq", img, off)
        rtype = r_info & 0xFFFFFFFF
        sym_idx = r_info >> 32
        if rtype == 8:
            by_addend.setdefault(r_add, []).append(r_off)
        elif rtype == 6:
            st_name = struct.unpack_from("<I", img, dynsym["offset"] + sym_idx * 24)[0]
            end = img.index(b"\x00", dynstr["offset"] + st_name)
            name = img[dynstr["offset"] + st_name : end].decode("ascii", "replace")
            glob_dat.setdefault(name, []).append(r_off)

    # 1. Pure ELF GLOB_DAT (memcpy)
    mc = glob_dat.get("memcpy", [])
    _require(len(mc) == 1, f"Expected unique GLOB_DAT memcpy, got {mc}")
    oracle["glob:memcpy"] = mc[0]

    # 2. Pure ELF .plt + .rela.plt (_Unwind_Resume@plt)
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

    # 3. Held-out non-node-runtime windows -> unique .got inversions and direct starts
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

    # 4. Unique .rodata literal strings (count == 1)
    ro_bytes = img[ro_sec["offset"] : ro_sec["offset"] + ro_sec["size"]]
    for key, needle in UNIQUE_RODATA_STRINGS.items():
        pos = ro_bytes.find(needle)
        _require(pos >= 0, f"Missing .rodata literal {needle!r}")
        _require(ro_bytes.find(needle, pos + 1) == -1, f"Non-unique .rodata literal {needle!r}")
        oracle[key] = ro_sec["address"] + pos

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
    bin_path = target_dir / "release" / "node_runtime_wave5_harness"
    _require(bin_path.is_file(), f"Missing built binary: {bin_path}")

    nm_out = subprocess.check_output(["nm", "-nS", "--defined-only", str(bin_path)], text=True)
    syms: list[tuple[str, int, int]] = []
    for line in nm_out.splitlines():
        parts = line.split()
        if len(parts) >= 4:
            syms.append((parts[3], int(parts[0], 16), int(parts[1], 16)))

    c_img = bin_path.read_bytes()
    c_text = [s for s in sections(c_img) if s["name"] == ".text"][0]

    def pick(pred, label: str, allow_multi: bool = False) -> bytes:
        hits = [(n, a, s) for n, a, s in syms if pred(n)]
        if allow_multi:
            _require(len(hits) >= 1, f"Expected >=1 symbol for {label}, got {hits}")
        else:
            _require(len(hits) == 1, f"Expected 1 symbol for {label}, got {hits}")
        want_sz = SLOT_SPECS[label]["size"]
        for _, _, sz in hits:
            _require(sz == want_sz, f"{label} size mismatch: {sz} vs {want_sz}")
        _, va, sz = hits[0]
        off = c_text["offset"] + (va - c_text["address"])
        return c_img[off : off + sz]

    bodies_map = {
        "deser_duration_field": pick(lambda n: "deser_duration_field" in n, "deser_duration_field"),
        "push_big192": pick(lambda n: "push_big192" in n, "push_big192"),
        "overflow_debug_fmt": pick(lambda n: "Overflow" in n and "fmt" in n, "overflow_debug_fmt"),
        "drop_opt_vec_pair_slice": pick(
            lambda n: "drop_in_place" in n and "OptVecPairSlice" in n and "boxed3Box" not in n,
            "drop_opt_vec_pair_slice",
            allow_multi=True,
        ),
        "drop_two_vec72": pick(
            lambda n: "drop_in_place" in n and "TwoVec72" in n and "boxed3Box" not in n,
            "drop_two_vec72",
            allow_multi=True,
        ),
        "drop_pair_enum_str": pick(
            lambda n: "drop_in_place" in n and "PairEnumStr" in n and "boxed3Box" not in n,
            "drop_pair_enum_str",
            allow_multi=True,
        ),
        "drop_wrap_vec400": pick(
            lambda n: "drop_in_place" in n and "WrapVec400" in n and "boxed3Box" not in n,
            "drop_wrap_vec400",
            allow_multi=True,
        ),
        "drop_tri_enum": pick(
            lambda n: "drop_in_place" in n and "TriEnum" in n and "boxed3Box" not in n,
            "drop_tri_enum",
            allow_multi=True,
        ),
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
        all_relocs = [{"offset": off, "width": 4, "kind": kind, "addend": addend} for off, kind, addend, _ in slot_relocs]

        placed = bytearray(unlinked)
        placed_entries = []
        surviving_relocs = []
        for off, kind, addend, oracle_key in slot_relocs:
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
        "packet": "RE-012-i3927-node-runtime-first-party-logic-wave5",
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
        with tempfile.TemporaryDirectory(prefix="nr_w5_build_", dir=work_dir) as td:
            bodies = compile_harness(harness_dir, Path(td), cargo_home)
        placed, doc, delta = verify_and_build_records(REPO_ROOT, bodies)
        rec_bytes = (json.dumps(doc, indent=2, sort_keys=True) + "\n").encode("utf-8")
        (PACKET_DIR / "bodies.bin").write_bytes(bodies)
        (PACKET_DIR / "placed.bin").write_bytes(placed)
        (PACKET_DIR / "records.json").write_bytes(rec_bytes)
        cov = stage_check(REPO_ROOT, placed, rec_bytes, delta)
        _require(cov["components"]["node-runtime"]["windows"] >= 11, "Staged node-runtime check failed")
        write_manifest(PACKET_DIR)
        print("SUMMARY:", json.dumps(doc["summary"], sort_keys=True))
        print("NEG:", json.dumps(doc["negative_controls"], sort_keys=True))
        return 0

    if args.double_build:
        with tempfile.TemporaryDirectory(prefix="nr_w5_db1_", dir=work_dir) as td1, \
             tempfile.TemporaryDirectory(prefix="nr_w5_db2_", dir=work_dir) as td2:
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
