#!/usr/bin/env python3
"""Clean-room verification for RE-012-i3927-node-runtime-first-party-logic-wave4 (Issue #3927).

Target: Linux x86-64 hl-node #115, 105,896,032 bytes, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Reconstructs 7 previously unmatched first-party `node-runtime` FDEs (+1,413 B) using
100% `#![forbid(unsafe_code)]` Rust compiled with `rustc +1.95.0` (`opt-level = 3`,
`overflow-checks = true`, `lto = "thin"`, `codegen-units = 16`):
  - `0x564a410..0x564a676` (614 B): `node::hl_node::load_wallet` (`node/src/hl_node.rs:493..494`)
  - `0x2c95a80..0x2c95b02` (130 B): `drop_in_place::<error::NodeError>` (16-CGU ThinLTO `bt 0x70003`)
  - `0x2c83130..0x2c831bf` (143 B): `drop_in_place::<Result<InnerDrop, error::NodeError>>`
  - `0x2c91250..0x2c91347` (247 B): `drop_in_place::<Result<OkC, error::NodeError>>`
  - `0x2c9dc80..0x2c9dcdd` (93 B):  `drop_in_place::<InnerPair>` (CGU 1; called by `0x2c91250`)
  - `0x2abaac0..0x2abab1d` (93 B):  `drop_in_place::<InnerPair>` (CGU 2)
  - `0x5a50e20..0x5a50e7d` (93 B):  `drop_in_place::<InnerPair>` (CGU 3)

Also performs strictly zero-peeking relocation placement (never reading a single byte of
target `node-runtime` `.text` before freezing all destination VAs) from:
  - ELF `.rela.dyn` `.got` inversions of held-out `foundation` windows (`component != "node-runtime"`):
    `_rjem_sdallocx`, `panic_in_cleanup`, `core::result::unwrap_failed`,
    `core::option::expect_failed`, `<primitive_types::H256 as FromStr>::from_str`;
  - ELF `.rela.plt` + `.plt` resolution of `_Unwind_Resume@plt`;
  - Unique `.rodata` string occurrences (`count == 1`);
  - Unique `.data.rel.ro` `core::panic::Location` structs pointing to `"node/src/hl_node.rs"`;
  - Internal sibling FDE `0x2c9dc80` called by `0x2c91250`.

All genuinely unresolvable internal/multi-copy relocations (11 of 45) remain honestly masked.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

PACKET_DIR = Path(__file__).resolve().parent
REPO_ROOT = PACKET_DIR.parents[2]
PACKET_REL = "research/work-items/RE-012-i3927-node-runtime-first-party-logic-wave4"
sys.path.insert(0, str(REPO_ROOT / "tools"))

import byte_progress  # noqa: E402
from elf_index import sections  # noqa: E402

TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TARGET_SIZE = 105_896_032

# Held-out non-node-runtime (`foundation`) window IDs for .rela.dyn GOT inversion.
HELDOUT_GOT_WITNESSES = {
    "sdallocx@got": "node115-native-w3-tls-0320",
    "panic_in_cleanup@got": "node115-std-1680cab",
    "unwrap_failed@got": "node115-std-1680c30",
    "expect_failed@got": "node115-std-1680bd0",
    "h256_from_str@got": "node115-vendor-5bb89f0",
}

UNIQUE_RODATA_STRINGS = {
    "str_no_wallet_key": b"no wallet key provided",
    "str_parse_wallet_key": b"could not parse wallet key",
    "str_invalid_wallet_key": b"invalid wallet key",
}

HL_NODE_FILE_STR = b"node/src/hl_node.rs"
HL_NODE_LOCATIONS = {
    "loc_493_21": (493, 21),
    "loc_493_62": (493, 62),
    "loc_494_10": (494, 10),
}

# Exact candidate relocation slot semantics (derived purely from our compiled Rust harness).
# Unmapped slots stay honestly masked.
SLOT_SPECS = {
    "load_wallet": {
        "size": 614,
        "relocs": [
            (50, 41, -4, "h256_from_str@got"),
            (105, 4, -4, None),
            (236, 41, -4, None),
            (360, 41, -4, "sdallocx@got"),
            (385, 2, -4, "str_no_wallet_key"),
            (392, 2, -4, "loc_493_21"),
            (403, 41, -4, "expect_failed@got"),
            (423, 2, -4, "str_parse_wallet_key"),
            (430, 2, -4, None),
            (437, 2, -4, "loc_493_62"),
            (456, 41, -4, "unwrap_failed@got"),
            (471, 4, -4, None),
            (483, 2, -4, "str_invalid_wallet_key"),
            (490, 2, -4, None),
            (497, 2, -4, "loc_494_10"),
            (513, 41, -4, "unwrap_failed@got"),
            (536, 41, -4, "panic_in_cleanup@got"),
            (602, 41, -4, "sdallocx@got"),
            (610, 4, -4, "unwind_resume@plt"),
        ],
    },
    "drop_node_error": {
        "size": 130,
        "relocs": [
            (62, 41, -4, "sdallocx@got"),
            (99, 41, -4, "sdallocx@got"),
        ],
    },
    "drop_result_inner_drop_node_error": {
        "size": 143,
        "relocs": [
            (15, 4, -4, None),
            (75, 41, -4, "sdallocx@got"),
            (112, 41, -4, "sdallocx@got"),
        ],
    },
    "drop_result_okc_node_error": {
        "size": 247,
        "relocs": [
            (20, 4, -4, None),
            (40, 41, -4, None),
            (121, 41, -4, "sdallocx@got"),
            (152, 41, -4, "sdallocx@got"),
            (206, 41, -4, "sdallocx@got"),
            (214, 4, -4, "unwind_resume@plt"),
            (229, 4, -4, "sibling_drop_inner_pair_cgu1"),
            (237, 4, -4, "unwind_resume@plt"),
            (243, 41, -4, "panic_in_cleanup@got"),
        ],
    },
    "drop_inner_pair": {
        "size": 93,
        "relocs": [
            (23, 41, -4, None),
            (50, 41, -4, "sdallocx@got"),
            (81, 41, -4, "sdallocx@got"),
            (89, 4, -4, "unwind_resume@plt"),
        ],
    },
}

WINDOWS = (
    {
        "id": "node115-fp-i3927-w4-load-wallet-564a410",
        "label": "node::hl_node::load_wallet (node/src/hl_node.rs:493..494, #3927 wave4)",
        "start": 0x564A410,
        "end": 0x564A410 + 614,
        "size": 614,
        "slot_key": "load_wallet",
        "global_fde_matches": 1,
    },
    {
        "id": "node115-fp-i3927-w4-drop-node-error-2c95a80",
        "label": "core::ptr::drop_in_place::<error::NodeError> (16-CGU ThinLTO bt 0x70003, #3927 wave4)",
        "start": 0x2C95A80,
        "end": 0x2C95A80 + 130,
        "size": 130,
        "slot_key": "drop_node_error",
        "global_fde_matches": 1,
    },
    {
        "id": "node115-fp-i3927-w4-drop-result-inner-2c83130",
        "label": "core::ptr::drop_in_place::<Result<InnerDrop, error::NodeError>> (#3927 wave4)",
        "start": 0x2C83130,
        "end": 0x2C83130 + 143,
        "size": 143,
        "slot_key": "drop_result_inner_drop_node_error",
        "global_fde_matches": 1,
    },
    {
        "id": "node115-fp-i3927-w4-drop-result-okc-2c91250",
        "label": "core::ptr::drop_in_place::<Result<OkC, error::NodeError>> (#3927 wave4)",
        "start": 0x2C91250,
        "end": 0x2C91250 + 247,
        "size": 247,
        "slot_key": "drop_result_okc_node_error",
        "global_fde_matches": 1,
    },
    {
        "id": "node115-fp-i3927-w4-drop-inner-pair-2c9dc80",
        "label": "core::ptr::drop_in_place::<InnerPair> (node-runtime CGU 1 callee of 0x2c91250, #3927 wave4)",
        "start": 0x2C9DC80,
        "end": 0x2C9DC80 + 93,
        "size": 93,
        "slot_key": "drop_inner_pair",
        "global_fde_matches": 3,
    },
    {
        "id": "node115-fp-i3927-w4-drop-inner-pair-2abaac0",
        "label": "core::ptr::drop_in_place::<InnerPair> (node-runtime CGU 2, #3927 wave4)",
        "start": 0x2ABAAC0,
        "end": 0x2ABAAC0 + 93,
        "size": 93,
        "slot_key": "drop_inner_pair",
        "global_fde_matches": 3,
    },
    {
        "id": "node115-fp-i3927-w4-drop-inner-pair-5a50e20",
        "label": "core::ptr::drop_in_place::<InnerPair> (node-runtime CGU 3, #3927 wave4)",
        "start": 0x5A50E20,
        "end": 0x5A50E20 + 93,
        "size": 93,
        "slot_key": "drop_inner_pair",
        "global_fde_matches": 3,
    },
)

BODY_ORDER = (
    "load_wallet",
    "drop_node_error",
    "drop_result_inner_drop_node_error",
    "drop_result_okc_node_error",
    "drop_inner_pair",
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
        rec_end = rec_start + length
        cie_id = struct.unpack_from("<I", data, rec_start)[0]
        if cie_id != 0:
            pc_rel, pc_range = struct.unpack_from("<iI", data, rec_start + 4)
            pc_begin = (eh_va + rec_start + 4) + pc_rel
            fdes[pc_begin] = pc_range
        pos = rec_end
    return fdes


def build_zero_peeking_oracle(img: bytes, smap: dict[str, dict], reg: dict) -> dict[str, int]:
    """Derive all placed destination VAs without reading a single byte of target `.text`."""
    oracle: dict[str, int] = {}

    # 1. Parse .rela.dyn R_X86_64_RELATIVE entries
    rela_dyn = smap[".rela.dyn"]
    got_sec = smap[".got"]
    dr_sec = smap[".data.rel.ro"]
    by_addend: dict[int, list[int]] = {}
    for off in range(rela_dyn["offset"], rela_dyn["offset"] + rela_dyn["size"], 24):
        r_off, r_info, r_add = struct.unpack_from("<QQq", img, off)
        if (r_info & 0xFFFFFFFF) == 8:
            by_addend.setdefault(r_add, []).append(r_off)

    # 2. Invert held-out foundation windows (component != "node-runtime") into unique .got slots
    reg_by_id = {w["id"]: w for w in reg["windows"]}
    for key, wid in HELDOUT_GOT_WITNESSES.items():
        w = reg_by_id.get(wid)
        _require(w is not None, f"Missing held-out witness window {wid}")
        _require(
            w.get("component") != "node-runtime",
            f"Witness {wid} must be non-node-runtime, got {w.get('component')}",
        )
        got_hits = [
            slot
            for slot in by_addend.get(w["start"], [])
            if got_sec["address"] <= slot < got_sec["address"] + got_sec["size"]
        ]
        _require(len(got_hits) == 1, f"Expected unique .got slot for {key} ({wid}), got {got_hits}")
        oracle[key] = got_hits[0]

    # 3. Resolve _Unwind_Resume@plt from .rela.plt + .dynsym + .dynstr + .plt
    rela_plt = smap[".rela.plt"]
    dynsym = smap[".dynsym"]
    dynstr = smap[".dynstr"]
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
    _require(got_plt_slot is not None, "Missing _Unwind_Resume R_X86_64_JUMP_SLOT in .rela.plt")

    plt = smap[".plt"]
    pbytes = img[plt["offset"] : plt["offset"] + plt["size"]]
    plt_hits = []
    for i in range(0, len(pbytes) - 6):
        if pbytes[i : i + 2] == b"\xff\x25":
            disp = struct.unpack_from("<i", pbytes, i + 2)[0]
            if plt["address"] + i + 6 + disp == got_plt_slot:
                plt_hits.append(plt["address"] + i)
    _require(len(plt_hits) == 1, f"Expected unique _Unwind_Resume@plt stub, got {plt_hits}")
    oracle["unwind_resume@plt"] = plt_hits[0]

    # 4. Unique .rodata literal strings (count == 1)
    ro = smap[".rodata"]
    ro_bytes = img[ro["offset"] : ro["offset"] + ro["size"]]

    def find_unique_rodata(needle: bytes) -> int:
        pos = ro_bytes.find(needle)
        _require(pos >= 0, f"Missing .rodata literal {needle!r}")
        _require(ro_bytes.find(needle, pos + 1) == -1, f"Non-unique .rodata literal {needle!r}")
        return ro["address"] + pos

    for key, needle in UNIQUE_RODATA_STRINGS.items():
        oracle[key] = find_unique_rodata(needle)

    # 5. Unique .data.rel.ro core::panic::Location records pointing to "node/src/hl_node.rs"
    hl_file_va = find_unique_rodata(HL_NODE_FILE_STR)
    loc_hits: dict[tuple[int, int], list[int]] = {lc: [] for lc in HL_NODE_LOCATIONS.values()}
    for slot in by_addend.get(hl_file_va, []):
        if dr_sec["address"] <= slot and slot + 24 <= dr_sec["address"] + dr_sec["size"]:
            foff = dr_sec["offset"] + (slot - dr_sec["address"])
            _, length, line_no, col_no = struct.unpack_from("<QQII", img, foff)
            if length == len(HL_NODE_FILE_STR) and (line_no, col_no) in loc_hits:
                loc_hits[(line_no, col_no)].append(slot)
    for key, lc in HL_NODE_LOCATIONS.items():
        hits = loc_hits[lc]
        _require(len(hits) == 1, f"Expected unique Location for {key} {lc}, got {hits}")
        oracle[key] = hits[0]

    # 6. Internal sibling FDE inside this packet (0x2c9dc80 called by 0x2c91250)
    oracle["sibling_drop_inner_pair_cgu1"] = 0x2C9DC80
    return oracle


def compile_harness(harness_dir: Path, target_dir: Path, cargo_home: str | None = None) -> bytes:
    """Compile the Rust harness with rustc +1.95.0 offline/locked and return packed `bodies.bin`."""
    env = os.environ.copy()
    if cargo_home:
        env["CARGO_HOME"] = cargo_home
    env["CARGO_TARGET_DIR"] = str(target_dir)
    cmd = ["cargo", "+1.95.0", "build", "--release", "--offline", "--locked"]
    subprocess.run(cmd, cwd=harness_dir, env=env, check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    bin_path = target_dir / "release" / "node_runtime_wave4_harness"
    _require(bin_path.is_file(), f"Missing built harness binary: {bin_path}")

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
        "load_wallet": pick(lambda n: "load_wallet" in n and "node_runtime_wave4_harness" in n, "load_wallet"),
        "drop_node_error": pick(
            lambda n: "drop_in_place" in n and "NodeError" in n and "Result" not in n and "Box" not in n,
            "drop_node_error",
        ),
        "drop_result_inner_drop_node_error": pick(
            lambda n: "drop_in_place" in n and "InnerDrop" in n and "Result" in n,
            "drop_result_inner_drop_node_error",
        ),
        "drop_result_okc_node_error": pick(
            lambda n: "drop_in_place" in n and "OkC" in n and "Result" in n,
            "drop_result_okc_node_error",
        ),
        "drop_inner_pair": pick(
            lambda n: "drop_in_place" in n and "InnerPair" in n and "Result" not in n and "OkC" not in n,
            "drop_inner_pair",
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
    elf_path = repo_root / TARGET_REL
    img = elf_path.read_bytes()
    _require(len(img) == TARGET_SIZE, f"Target size mismatch: {len(img)} vs {TARGET_SIZE}")
    actual_sha = sha256_bytes(img)
    _require(actual_sha == TARGET_SHA256, f"Target SHA-256 mismatch: {actual_sha}")

    smap = {s["name"]: s for s in sections(img)}
    text_sec = smap[".text"]
    reg = byte_progress.load_registry(repo_root)

    # Phase 1: Zero-peeking oracle construction (BEFORE reading target .text)
    oracle = build_zero_peeking_oracle(img, smap, reg)

    # Phase 2: Exact .eh_frame FDE extent check & zero-overlap check (post-promotion safe)
    fdes = parse_eh_frame_fdes(img, smap)
    self_ids = {w["id"] for w in WINDOWS}
    existing_spans = [
        (w["start"], w["end"], w["id"])
        for w in reg["windows"]
        if w["id"] not in self_ids
    ]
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

    # Phase 3: Apply zero-peeking relocation placement & compare against target .text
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
    non_reloc_diffs_total = 0
    raw_equal_windows = 0

    ctrl_bitflip_rejected = 0
    ctrl_reloc_shift_rejected = 0
    ctrl_start_shift_rejected = 0
    ctrl_bad_kind_rejected = 0
    ctrl_truncation_rejected = 0

    for rec_idx, w in enumerate(WINDOWS):
        key = w["slot_key"]
        raw_off, unlinked = body_map[key]
        slot_relocs = SLOT_SPECS[key]["relocs"]
        all_relocs = [
            {"offset": off, "width": 4, "kind": kind, "addend": addend}
            for off, kind, addend, _ in slot_relocs
        ]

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

        # Read target .text ONLY now (Phase 3 verification)
        t_off = text_sec["offset"] + (w["start"] - text_sec["address"])
        tgt = img[t_off : t_off + w["size"]]
        _require(len(tgt) == w["size"], f"Target slice length mismatch for {w['id']}")

        cmp_unlinked = byte_progress.compare(unlinked, tgt, all_relocs)
        _require(cmp_unlinked["relocation_qualified"], f"Unlinked body failed compare for {w['id']}")
        _require(
            cmp_unlinked["non_relocation_difference_offsets"] == [],
            f"Unlinked body had non-reloc diffs for {w['id']}: {cmp_unlinked['non_relocation_difference_offsets']}",
        )

        cmp_placed = byte_progress.compare(placed_bytes, tgt, surviving_relocs)
        _require(cmp_placed["relocation_qualified"], f"Placed body failed compare for {w['id']}")
        _require(
            cmp_placed["non_relocation_difference_offsets"] == [],
            f"Placed body had non-reloc diffs for {w['id']}: {cmp_placed['non_relocation_difference_offsets']}",
        )

        # Negative control 1: 1-bit flip in non-reloc opcode byte must fail compare
        reloc_byte_set = set()
        for r in all_relocs:
            reloc_byte_set.update(range(r["offset"], r["offset"] + 4))
        non_reloc_idx = next(i for i in range(w["size"]) if i not in reloc_byte_set)
        bad_flip = bytearray(placed_bytes)
        bad_flip[non_reloc_idx] ^= 0x01
        if not byte_progress.compare(bytes(bad_flip), tgt, surviving_relocs)["relocation_qualified"]:
            ctrl_bitflip_rejected += 1
        else:
            raise RuntimeError(f"Negative control bitflip unexpectedly passed for {w['id']}")

        # Negative control 2: +8B shift on every placed relocation must fail compare
        for pe in placed_entries:
            bad_shift = bytearray(placed_bytes)
            struct.pack_into("<i", bad_shift, pe["offset"], pe["disp32"] + 8)
            if not byte_progress.compare(bytes(bad_shift), tgt, surviving_relocs)["relocation_qualified"]:
                ctrl_reloc_shift_rejected += 1
            else:
                raise RuntimeError(f"Negative control reloc shift+8 unexpectedly passed for {w['id']}")

        # Negative control 3: +4B window start shift must fail compare
        bad_start = bytearray(unlinked)
        for pe in placed_entries:
            t_va = int(pe["target_va"], 16)
            bad_disp = t_va + pe["addend"] - (w["start"] + 4 + pe["offset"])
            struct.pack_into("<i", bad_start, pe["offset"], bad_disp)
        if not byte_progress.compare(bytes(bad_start), tgt, surviving_relocs)["relocation_qualified"]:
            ctrl_start_shift_rejected += 1
        else:
            raise RuntimeError(f"Negative control start+4 unexpectedly passed for {w['id']}")

        # Negative control 4: unsupported relocation kind must raise ValueError
        bad_kind_rels = [{"offset": 0, "width": 4, "kind": 999, "addend": -4}]
        try:
            byte_progress.compare(placed_bytes, tgt, bad_kind_rels)
        except ValueError:
            ctrl_bad_kind_rejected += 1
        else:
            raise RuntimeError(f"Negative control bad kind unexpectedly passed for {w['id']}")

        # Negative control 5: truncated body must raise ValueError
        try:
            byte_progress.compare(placed_bytes[:-1], tgt, surviving_relocs)
        except ValueError:
            ctrl_truncation_rejected += 1
        else:
            raise RuntimeError(f"Negative control truncation unexpectedly passed for {w['id']}")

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
                "global_fde_matches": w["global_fde_matches"],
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
                    {
                        "path": f"{PACKET_REL}/records.json",
                        "pointer": ["records", rec_idx, "relocations"],
                    }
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

    placed_blob = b"".join(placed_chunks)
    doc = {
        "packet": "RE-012-i3927-node-runtime-first-party-logic-wave4",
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
            "non_relocation_bytes": non_reloc_bytes_total,
            "non_relocation_diffs": non_reloc_diffs_total,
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
    """Component-scoped staged byte_progress.load_coverage check (post-promotion safe)."""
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
        src = w.get("source")
        if isinstance(src, dict) and src.get("path"):
            needed_ev.add(src["path"])
        rel = w.get("relocations")
        if isinstance(rel, dict) and rel.get("path"):
            needed_ev.add(rel["path"])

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
    ap.add_argument("--write", action="store_true", help="Compile harness and write bodies.bin, placed.bin, records.json, MANIFEST.sha256")
    ap.add_argument("--double-build", action="store_true", help="Compile harness twice in two fresh target dirs and verify bit-identical output")
    ap.add_argument("--rust-tests", action="store_true", help="Run cargo +1.95.0 test --offline --locked on the harness")
    ap.add_argument("--self-test", action="store_true", help="Verify committed bodies.bin, placed.bin, records.json, negative controls, and staged coverage")
    ap.add_argument("--cargo-home", default=None, help="Optional CARGO_HOME override (auto-detects /srv/cargo if present)")
    args = ap.parse_args()

    cargo_home = args.cargo_home
    if cargo_home is None and Path("/srv/cargo").is_dir():
        cargo_home = "/srv/cargo"

    harness_dir = PACKET_DIR / "harness"
    work_dir = REPO_ROOT / "work"
    work_dir.mkdir(exist_ok=True)

    if args.write:
        with tempfile.TemporaryDirectory(prefix="nr_w4_build_", dir=work_dir) as td:
            bodies = compile_harness(harness_dir, Path(td), cargo_home)
        placed, doc, delta = verify_and_build_records(REPO_ROOT, bodies)
        rec_bytes = (json.dumps(doc, indent=2, sort_keys=True) + "\n").encode("utf-8")
        (PACKET_DIR / "bodies.bin").write_bytes(bodies)
        (PACKET_DIR / "placed.bin").write_bytes(placed)
        (PACKET_DIR / "records.json").write_bytes(rec_bytes)
        cov = stage_check(REPO_ROOT, placed, rec_bytes, delta)
        _require(cov["components"]["node-runtime"]["windows"] >= 7, "Staged node-runtime windows check failed")
        write_manifest(PACKET_DIR)
        print(json.dumps(doc["summary"], indent=2, sort_keys=True))
        return 0

    if args.double_build:
        with tempfile.TemporaryDirectory(prefix="nr_w4_db1_", dir=work_dir) as td1, \
             tempfile.TemporaryDirectory(prefix="nr_w4_db2_", dir=work_dir) as td2:
            b1 = compile_harness(harness_dir, Path(td1), cargo_home)
            b2 = compile_harness(harness_dir, Path(td2), cargo_home)
            _require(b1 == b2, "Double-build non-determinism: bodies.bin differed across fresh target dirs")
            if args.rust_tests:
                run_rust_unit_tests(harness_dir, Path(td1), cargo_home)
        _require(b1 == (PACKET_DIR / "bodies.bin").read_bytes(), "Fresh double-build bodies.bin differs from committed")
        placed, doc, delta = verify_and_build_records(REPO_ROOT, b1)
        rec_bytes = (json.dumps(doc, indent=2, sort_keys=True) + "\n").encode("utf-8")
        _require(placed == (PACKET_DIR / "placed.bin").read_bytes(), "Fresh placed.bin differs from committed")
        _require(rec_bytes == (PACKET_DIR / "records.json").read_bytes(), "Fresh records.json differs from committed")
        stage_check(REPO_ROOT, placed, rec_bytes, delta)
        print(json.dumps({"double_build": "ok", "summary": doc["summary"]}, indent=2, sort_keys=True))
        return 0

    if args.rust_tests:
        with tempfile.TemporaryDirectory(prefix="nr_w4_test_", dir=work_dir) as td:
            n = run_rust_unit_tests(harness_dir, Path(td), cargo_home)
        print(json.dumps({"rust_tests_passed": n}, sort_keys=True))
        return 0

    if args.self_test:
        bodies = (PACKET_DIR / "bodies.bin").read_bytes()
        placed, doc, delta = verify_and_build_records(REPO_ROOT, bodies)
        rec_bytes = (json.dumps(doc, indent=2, sort_keys=True) + "\n").encode("utf-8")
        _require(placed == (PACKET_DIR / "placed.bin").read_bytes(), "Recomputed placed.bin differs from committed")
        _require(rec_bytes == (PACKET_DIR / "records.json").read_bytes(), "Recomputed records.json differs from committed")
        stage_check(REPO_ROOT, placed, rec_bytes, delta)
        print(json.dumps(doc, indent=2, sort_keys=True))
        return 0

    ap.print_help()
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
