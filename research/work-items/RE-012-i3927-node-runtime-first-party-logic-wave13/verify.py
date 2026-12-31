#!/usr/bin/env python3
"""Clean-room verification for RE-012-i3927-node-runtime-first-party-logic-wave13 (Issue #3927).

Target: Linux x86-64 hl-node #115, 105,896,032 bytes, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Reconstructs 15 brand-new, strictly disjoint first-party `node-runtime` FDEs
(+5,041 B, 0 non-relocation diffs) across 11 clean-room `#![forbid(unsafe_code)]`
Rust 1.95.0 templates (`opt-level = 3`, `overflow-checks = true`, `lto = "thin"`,
`codegen-units = 16`, 100% offline path-vendored dependencies with 0 `crates.io` registry entries).

Strictly zero-peeking relocation placement (Phase 1 freezes all destination VAs BEFORE
reading a single byte of target `node-runtime` `.text`):
  - Pure ELF `.rela.plt`+`.plt` (`_Unwind_Resume@plt`);
  - Held-out non-`node-runtime` registered windows inverted uniquely via `.rela.dyn` into `.got`;
  - Registered non-`node-runtime` direct callees from the sharded registry (`HELDOUT_DIRECT_WITNESSES`).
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
PACKET_REL = "research/work-items/RE-012-i3927-node-runtime-first-party-logic-wave13"
sys.path.insert(0, str(REPO_ROOT / "tools"))

import byte_progress  # noqa: E402
from elf_index import sections  # noqa: E402

TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TARGET_SIZE = 105_896_032

HELDOUT_GOT_WITNESSES = {
    "got:1680bd0": "node115-std-1680bd0",
    "got:1680cab": "node115-std-1680cab",
    "got:1680e60": "node115-std-1680e60",
    "got:5bb1a60": "node115-rust-tls-rt-vendored-crates-5bb1a60",
    "got:5bb2110": "node115-thinlto-5bb2110",
    "got:5bb9850": "node115-zforks-w3-vendored-crates-5bb9850",
    "got:5bb99c0": "node115-rand-5bb99c0",
    "got:5bba800": "node115-vendor-5bba800",
    "got:5c9d1c0": "node115-held-identity-5c9d1c0",
    "got:635de30": "node115-native-w3-tls-0320"
}

HELDOUT_DIRECT_WITNESSES = {
    "dir:2c9a120": "node115-fp-re008-nested-future-drop-2c9a120",
    "dir:4da6c80": "node115-w20-fp-base-node-forks-foundation-4da6c80",
    "dir:4da86a0": "node115-fp-foundation-map-removal-4da86a0",
    "dir:4dccf20": "node115-l1map-entry-global-4dccf20",
    "dir:5963a10": "node115-coll-w12-5963a10",
    "dir:5a4d200": "node115-fp-rejection-task-5a4d200",
    "dir:5bb9340": "node115-w2-thinlto-5bb9340"
}

SLOT_ORDER = [
    "dbg_btreeset_181",
    "drop_opt_inner188",
    "cond_read_79",
    "read_count_108",
    "acquire_permit_203",
    "drop_permit_341",
    "contains_ip_362",
    "val_replica_cmd_369",
    "gen_range_652",
    "shuffle_deque_408",
    "dbg_tuple2_opt_451"
]

SLOT_SPECS = {
    'dbg_btreeset_181': {
        'size': 181,
        'sym_needle': '<alloc::collections::btree::set::BTreeSet<T,A> as core::fmt::Debug>::fmt',
        'relocs': [
            (23, 2, -4, None),
            (134, 4, -4, None),
            (161, 2, -4, None),
        ],
    },
    'drop_opt_inner188': {
        'size': 188,
        'sym_needle': 'core::ptr::drop_in_place<core::option::Option<node_runtime_first_party_logic_wave13::Inner188>>',
        'relocs': [
            (23, 4, -4, 'dir:2c9a120'),
            (65, 2, -4, None),
            (146, 41, -4, 'got:635de30'),
            (176, 4, -4, None),
            (184, 4, -4, 'plt:_Unwind_Resume'),
        ],
    },
    'cond_read_79': {
        'size': 79,
        'sym_needle': 'node_runtime_first_party_logic_wave13::cond_read_79',
        'relocs': [
            (54, 41, -4, 'got:5bb1a60'),
        ],
    },
    'read_count_108': {
        'size': 108,
        'sym_needle': 'node_runtime_first_party_logic_wave13::read_count_108',
        'relocs': [
            (40, 41, -4, 'got:5bb1a60'),
            (99, 41, -4, 'got:5bb2110'),
        ],
    },
    'acquire_permit_203': {
        'size': 203,
        'sym_needle': 'node_runtime_first_party_logic_wave13::acquire_permit_203',
        'relocs': [
            (49, 4, -4, 'dir:4dccf20'),
            (59, 4, -4, 'dir:4da6c80'),
            (138, 41, -4, None),
            (151, 41, -4, None),
            (180, 4, -4, 'plt:_Unwind_Resume'),
            (191, 41, -4, None),
            (199, 41, -4, 'got:1680cab'),
        ],
    },
    'drop_permit_341': {
        'size': 341,
        'sym_needle': '<node_runtime_first_party_logic_wave13::Permit341 as core::ops::drop::Drop>::drop',
        'relocs': [
            (48, 4, -4, 'dir:4dccf20'),
            (191, 4, -4, 'dir:4da86a0'),
            (235, 41, -4, None),
            (266, 41, -4, None),
            (273, 2, -4, None),
            (280, 2, -4, None),
            (291, 41, -4, 'got:1680bd0'),
            (318, 4, -4, 'plt:_Unwind_Resume'),
            (329, 41, -4, None),
            (337, 41, -4, 'got:1680cab'),
        ],
    },
    'contains_ip_362': {
        'size': 362,
        'sym_needle': 'node_runtime_first_party_logic_wave13::contains_ip_362',
        'relocs': [
            (50, 41, -4, 'got:5bb1a60'),
            (243, 4, -4, None),
            (298, 41, -4, 'got:5bb2110'),
            (341, 4, -4, 'plt:_Unwind_Resume'),
            (350, 41, -4, 'got:5bb2110'),
            (358, 41, -4, 'got:1680cab'),
        ],
    },
    'val_replica_cmd_369': {
        'size': 369,
        'sym_needle': 'node_runtime_first_party_logic_wave13::main::{{closure}}',
        'relocs': [
            (156, 4, -4, 'dir:5963a10'),
            (173, 2, -4, None),
            (185, 2, -4, None),
            (232, 41, -4, 'got:635de30'),
            (262, 2, -4, None),
            (270, 2, -4, None),
            (338, 41, -4, 'got:635de30'),
            (357, 41, -4, 'got:635de30'),
            (365, 4, -4, 'plt:_Unwind_Resume'),
        ],
    },
    'gen_range_652': {
        'size': 652,
        'sym_needle': 'rand::rng::Rng::gen_range',
        'relocs': [
            (179, 2, -4, None),
            (233, 41, -4, 'got:5bba800'),
            (243, 2, -4, None),
            (297, 41, -4, 'got:5bba800'),
            (311, 41, -4, 'got:5bb9850'),
            (357, 41, -4, 'got:5bb9850'),
            (431, 2, -4, None),
            (483, 41, -4, 'got:5bba800'),
            (500, 2, -4, None),
            (552, 41, -4, 'got:5bba800'),
            (563, 41, -4, 'got:5bb9850'),
            (601, 41, -4, 'got:5bb9850'),
            (630, 2, -4, None),
            (637, 2, -4, None),
            (648, 41, -4, 'got:1680e60'),
        ],
    },
    'shuffle_deque_408': {
        'size': 408,
        'sym_needle': 'node_runtime_first_party_logic_wave13::shuffle_deque_408',
        'relocs': [
            (18, 23, 0, None),
            (41, 23, 0, None),
            (159, 4, -4, None),
            (250, 41, -4, 'got:5bb99c0'),
            (277, 2, -4, None),
            (284, 2, -4, None),
            (293, 2, -4, None),
            (300, 2, -4, None),
            (311, 41, -4, 'got:1680e60'),
            (329, 23, 0, None),
            (342, 4, -4, 'dir:5bb9340'),
            (361, 2, -4, None),
            (367, 41, -4, 'got:5c9d1c0'),
            (390, 41, -4, 'got:5bb99c0'),
            (398, 4, -4, 'plt:_Unwind_Resume'),
            (404, 41, -4, 'got:1680cab'),
        ],
    },
    'dbg_tuple2_opt_451': {
        'size': 451,
        'sym_needle': '<(U,T) as core::fmt::Debug>::fmt',
        'relocs': [
            (85, 2, -4, None),
            (113, 4, -4, None),
            (129, 2, -4, None),
            (194, 2, -4, None),
            (214, 4, -4, None),
            (239, 2, -4, None),
            (276, 2, -4, None),
            (305, 4, -4, None),
            (357, 2, -4, None),
            (377, 4, -4, None),
            (402, 2, -4, None),
            (432, 2, -4, None),
        ],
    },
}

WINDOWS = [
    ('node115-fp-node-runtime-w13-5431a50', '<BTreeSet<Ipv4Addr> as Debug>::fmt (0x5431a50)', 0x5431a50, 0x5431b05, 'dbg_btreeset_181', {}),
    ('node115-fp-node-runtime-w13-2c83070', 'drop_in_place::<Option<Inner188>> (0x2c83070)', 0x2c83070, 0x2c8312c, 'drop_opt_inner188', {}),
    ('node115-fp-node-runtime-w13-5a3b6a0', 'drop_in_place::<Option<Inner188>> (0x5a3b6a0)', 0x5a3b6a0, 0x5a3b75c, 'drop_opt_inner188', {23: 'dir:5a4d200'}),
    ('node115-fp-node-runtime-w13-5646000', 'connections::cond_read (0x5646000)', 0x5646000, 0x564604f, 'cond_read_79', {}),
    ('node115-fp-node-runtime-w13-4fac6a0', 'connections::read_count (0x4fac6a0)', 0x4fac6a0, 0x4fac70c, 'read_count_108', {}),
    ('node115-fp-node-runtime-w13-4fac710', 'connections::acquire_permit (0x4fac710)', 0x4fac710, 0x4fac7db, 'acquire_permit_203', {}),
    ('node115-fp-node-runtime-w13-4fb52e0', 'connections::<Permit as Drop>::drop (0x4fb52e0)', 0x4fb52e0, 0x4fb5435, 'drop_permit_341', {}),
    ('node115-fp-node-runtime-w13-4fac7e0', 'connections::contains_ip (0x4fac7e0)', 0x4fac7e0, 0x4fac94a, 'contains_ip_362', {}),
    ('node115-fp-node-runtime-w13-5659830', 'startup_output::validate_replica_cmd (0x5659830)', 0x5659830, 0x56599a1, 'val_replica_cmd_369', {}),
    ('node115-fp-node-runtime-w13-2933eb0', '<ThreadRng as Rng>::gen_range (0x2933eb0)', 0x2933eb0, 0x293413c, 'gen_range_652', {}),
    ('node115-fp-node-runtime-w13-5a8a350', '<ThreadRng as Rng>::gen_range (0x5a8a350)', 0x5a8a350, 0x5a8a5dc, 'gen_range_652', {}),
    ('node115-fp-node-runtime-w13-2cad810', 'candidates::shuffle_deque (0x2cad810)', 0x2cad810, 0x2cad9a8, 'shuffle_deque_408', {}),
    ('node115-fp-node-runtime-w13-5646050', 'candidates::shuffle_deque (0x5646050)', 0x5646050, 0x56461e8, 'shuffle_deque_408', {}),
    ('node115-fp-node-runtime-w13-4e00690', '<(Option<T>, Option<T>) as Debug>::fmt (0x4e00690)', 0x4e00690, 0x4e00853, 'dbg_tuple2_opt_451', {}),
    ('node115-fp-node-runtime-w13-4e00860', '<(Option<T>, Option<T>) as Debug>::fmt (0x4e00860)', 0x4e00860, 0x4e00a23, 'dbg_tuple2_opt_451', {}),
]


def sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def parse_target_elf_metadata(img: bytes) -> dict:
    secs = {s["name"]: s for s in sections(img)}
    text = secs[".text"]
    rela_dyn = secs[".rela.dyn"]
    rela_plt = secs[".rela.plt"]
    plt = secs[".plt"]
    dynsym = secs[".dynsym"]
    dynstr = secs[".dynstr"]

    def sym_name(idx: int) -> str:
        st_name = struct.unpack_from("<I", img, dynsym["offset"] + idx * 24)[0]
        end = img.find(b"\x00", dynstr["offset"] + st_name)
        return img[dynstr["offset"] + st_name : end].decode("utf-8", errors="replace")

    got_by_addend: dict[int, list[int]] = {}
    rd_off, rd_end = rela_dyn["offset"], rela_dyn["offset"] + rela_dyn["size"]
    for pos in range(rd_off, rd_end, 24):
        r_off, r_info, r_add = struct.unpack_from("<QQq", img, pos)
        if (r_info & 0xFFFFFFFF) == 8:
            got_by_addend.setdefault(r_add, []).append(r_off)

    plt_stubs: dict[str, int] = {}
    rp_off, rp_end = rela_plt["offset"], rela_plt["offset"] + rela_plt["size"]
    for idx, pos in enumerate(range(rp_off, rp_end, 24)):
        _, r_info, _ = struct.unpack_from("<QQq", img, pos)
        name = sym_name(r_info >> 32)
        plt_stubs[name] = plt["address"] + 16 * (idx + 1)

    return {
        "text_addr": text["address"],
        "text_off": text["offset"],
        "text_size": text["size"],
        "got_by_addend": got_by_addend,
        "plt_stubs": plt_stubs,
    }


def resolve_zero_peeking_destinations(root: Path, elf_meta: dict) -> dict[str, int]:
    """Phase 1: freeze EVERY placed destination VA strictly from ELF + held-out non-node-runtime windows."""
    reg = byte_progress.load_registry(root)
    by_id = {w["id"]: w for w in reg["windows"]}
    dests: dict[str, int] = {}

    if "_Unwind_Resume" not in elf_meta["plt_stubs"]:
        raise RuntimeError("Missing _Unwind_Resume in .plt")
    dests["plt:_Unwind_Resume"] = elf_meta["plt_stubs"]["_Unwind_Resume"]

    for key, wid in HELDOUT_GOT_WITNESSES.items():
        if wid not in by_id:
            raise RuntimeError(f"Missing held-out GOT witness: {wid}")
        w = by_id[wid]
        if w.get("component") == "node-runtime":
            raise RuntimeError(f"Held-out GOT witness {wid} must not belong to node-runtime")
        slots = elf_meta["got_by_addend"].get(w["start"], [])
        if len(slots) != 1:
            raise RuntimeError(f"Expected unique .rela.dyn GOT slot for {wid}, got {slots}")
        dests[key] = slots[0]

    for key, wid in HELDOUT_DIRECT_WITNESSES.items():
        if wid not in by_id:
            raise RuntimeError(f"Missing held-out direct witness: {wid}")
        w = by_id[wid]
        if w.get("component") == "node-runtime":
            raise RuntimeError(f"Held-out direct witness {wid} must not belong to node-runtime")
        dests[key] = w["start"]

    return dests


def build_harness_bodies(harness_dir: Path, target_dir: Path, run_tests: bool = False) -> bytes:
    lock_text = (harness_dir / "Cargo.lock").read_text(encoding="utf-8")
    if "registry+" in lock_text:
        raise RuntimeError("Harness Cargo.lock must contain zero registry+ entries")
    with tempfile.TemporaryDirectory(prefix="nr-w13-ch-") as empty_ch:
        env = os.environ.copy()
        env["CARGO_HOME"] = empty_ch
        if run_tests:
            subprocess.run(
                ["cargo", "+1.95.0", "test", "--offline", "--locked", "--manifest-path", str(harness_dir / "Cargo.toml"), "--target-dir", str(target_dir)],
                check=True,
                env=env,
            )
        subprocess.run(
            ["cargo", "+1.95.0", "build", "--release", "--offline", "--locked", "--manifest-path", str(harness_dir / "Cargo.toml"), "--target-dir", str(target_dir)],
            check=True,
            env=env,
        )
    bin_p = target_dir / "release/node-runtime-first-party-logic-wave13"
    img = bin_p.read_bytes()
    text = [s for s in sections(img) if s["name"] == ".text"][0]
    sshift = text["offset"] - text["address"]
    nm = subprocess.check_output(["nm", "-S", "-C", "--defined-only", str(bin_p)], text=True)

    found: dict[str, tuple[int, int]] = {}
    for line in nm.splitlines():
        parts = line.split(None, 3)
        if len(parts) == 4 and parts[2].lower() == "t":
            va, sz, sym = int(parts[0], 16), int(parts[1], 16), parts[3]
            for slot in SLOT_ORDER:
                if sym.endswith(SLOT_SPECS[slot]["sym_needle"]):
                    if slot in found:
                        raise RuntimeError(f"Duplicate symbol match for slot {slot}")
                    found[slot] = (va, sz)

    blob = bytearray()
    for slot in SLOT_ORDER:
        if slot not in found:
            raise RuntimeError(f"Missing compiled slot symbol: {slot}")
        va, sz = found[slot]
        spec = SLOT_SPECS[slot]
        if sz != spec["size"]:
            raise RuntimeError(f"Slot {slot} compiled size {sz} != expected {spec['size']}")
        raw = bytearray(img[va + sshift : va + sshift + sz])
        for o, _, _, _ in spec["relocs"]:
            raw[o : o + 4] = b"\x00\x00\x00\x00"
        blob.extend(raw)
    return bytes(blob)


def unpack_slot_bodies(bodies: bytes) -> dict[str, tuple[int, bytes]]:
    out: dict[str, tuple[int, bytes]] = {}
    pos = 0
    for slot in SLOT_ORDER:
        sz = SLOT_SPECS[slot]["size"]
        chunk = bodies[pos : pos + sz]
        if len(chunk) != sz:
            raise RuntimeError(f"Truncated bodies.bin at slot {slot}")
        out[slot] = (pos, chunk)
        pos += sz
    if pos != len(bodies):
        raise RuntimeError(f"Unexpected trailing bytes in bodies.bin: {len(bodies) - pos}")
    return out


def verify_and_build_records(root: Path, bodies: bytes) -> tuple[bytes, dict, list[dict]]:
    target_path = root / TARGET_REL
    img = target_path.read_bytes()
    if len(img) != TARGET_SIZE or sha256_bytes(img) != TARGET_SHA256:
        raise RuntimeError("Target node #115 digest or size mismatch")

    elf_meta = parse_target_elf_metadata(img)
    dests = resolve_zero_peeking_destinations(root, elf_meta)
    slots = unpack_slot_bodies(bodies)

    tshift = elf_meta["text_off"] - elf_meta["text_addr"]
    placed_blob = bytearray()
    records = []
    delta_windows = []

    tot_bytes = 0
    unlinked_raw_eq = 0
    placed_raw_eq = 0
    raw_eq_windows = 0
    raw_eq_window_bytes = 0
    tot_non_reloc = 0
    tot_non_reloc_diffs = 0
    tot_relocs = 0
    tot_placed_relocs = 0
    tot_surviving = 0

    for idx, (wid, label, start, end, slot_key, overrides) in enumerate(WINDOWS):
        spec = SLOT_SPECS[slot_key]
        sz = end - start
        if sz != spec["size"]:
            raise RuntimeError(f"Window {wid} size {sz} != slot size {spec['size']}")

        unlinked_off, unlinked_body = slots[slot_key]
        tgt = img[start + tshift : end + tshift]
        placed_body = bytearray(unlinked_body)

        placed_offsets = []
        surviving = []
        for o, k, a, base_tk in spec["relocs"]:
            tk = overrides.get(o, base_tk)
            if tk is not None:
                dest_va = dests[tk]
                disp = dest_va + a - (start + o)
                placed_body[o : o + 4] = struct.pack("<i", disp)
                placed_offsets.append(o)
            else:
                surviving.append({"offset": o, "width": 4, "kind": k, "addend": a})

        placed_bytes = bytes(placed_body)
        cmp = byte_progress.compare(placed_bytes, tgt, surviving)
        if not cmp["relocation_qualified"] or cmp["non_relocation_difference_offsets"]:
            raise RuntimeError(
                f"Comparison failed for {wid} ({start:#x}): diffs={cmp['non_relocation_difference_offsets']}"
            )

        rev = bytearray(placed_bytes)
        for o in placed_offsets:
            rev[o : o + 4] = b"\x00\x00\x00\x00"
        if bytes(rev) != unlinked_body:
            raise RuntimeError(f"Reversibility failed for {wid}")

        placed_off = len(placed_blob)
        placed_blob.extend(placed_bytes)

        u_eq = sum(a == b for a, b in zip(unlinked_body, tgt))
        p_eq = cmp["raw_equal_bytes"]
        non_reloc = sz - 4 * len(spec["relocs"])
        is_raw = cmp["raw_equal"]

        tot_bytes += sz
        unlinked_raw_eq += u_eq
        placed_raw_eq += p_eq
        if is_raw:
            raw_eq_windows += 1
            raw_eq_window_bytes += sz
        tot_non_reloc += non_reloc
        tot_non_reloc_diffs += len(cmp["non_relocation_difference_offsets"])
        tot_relocs += len(spec["relocs"])
        tot_placed_relocs += len(placed_offsets)
        tot_surviving += len(surviving)

        placed_sha = sha256_bytes(placed_bytes)
        tgt_sha = sha256_bytes(tgt)
        rec = {
            "id": wid,
            "label": label,
            "component": "node-runtime",
            "start": start,
            "end": end,
            "size": sz,
            "slot_key": slot_key,
            "unlinked_offset": unlinked_off,
            "unlinked_body_sha256": sha256_bytes(unlinked_body),
            "source_offset": placed_off,
            "source_body_sha256": placed_sha,
            "placed_offset": placed_off,
            "placed_body_sha256": placed_sha,
            "target_body_sha256": tgt_sha,
            "unlinked_raw_equal_bytes": u_eq,
            "placed_raw_equal_bytes": p_eq,
            "non_relocation_bytes": non_reloc,
            "non_relocation_diffs": len(cmp["non_relocation_difference_offsets"]),
            "raw_equal": is_raw,
            "relocation_qualified": cmp["relocation_qualified"],
            "total_relocations": len(spec["relocs"]),
            "placed_relocations": placed_offsets,
            "relocations": surviving,
        }
        records.append(rec)

        delta_windows.append({
            "id": wid,
            "label": label,
            "component": "node-runtime",
            "target": "node115",
            "start": start,
            "end": end,
            "target_body_sha256": tgt_sha,
            "source": {
                "path": f"{PACKET_REL}/placed.bin",
                "encoding": "binary",
                "offset": placed_off,
                "body_sha256": placed_sha,
            },
            "source_kind": "clean-room-rust-1.95.0",
            "boundary_basis": "eh_frame_fde",
            "evidence": f"{PACKET_REL}/records.json",
            "relocations": None if is_raw else {"path": f"{PACKET_REL}/records.json", "pointer": ["records", idx, "relocations"]},
        })

    placed_all = bytes(placed_blob)
    doc = {
        "work_item": "RE-012-i3927-node-runtime-first-party-logic-wave13",
        "issue": 3927,
        "component": "node-runtime",
        "target_binary": TARGET_REL,
        "target_sha256": TARGET_SHA256,
        "bodies_sha256": sha256_bytes(bodies),
        "placed_sha256": sha256_bytes(placed_all),
        "heldout_got_witnesses": HELDOUT_GOT_WITNESSES,
        "heldout_direct_witnesses": HELDOUT_DIRECT_WITNESSES,
        "summary": {
            "window_count": len(records),
            "total_bytes": tot_bytes,
            "unlinked_raw_equal_bytes": unlinked_raw_eq,
            "placed_raw_equal_bytes": placed_raw_eq,
            "raw_equal_bytes_gain": placed_raw_eq - unlinked_raw_eq,
            "raw_equal_windows": raw_eq_windows,
            "raw_equal_window_bytes": raw_eq_window_bytes,
            "non_relocation_bytes": tot_non_reloc,
            "non_relocation_diffs": tot_non_reloc_diffs,
            "total_relocations": tot_relocs,
            "placed_relocations": tot_placed_relocs,
            "surviving_relocations": tot_surviving,
        },
        "records": records,
    }
    return placed_all, doc, delta_windows


def run_negative_controls(root: Path, placed: bytes, doc: dict) -> dict:
    img = (root / TARGET_REL).read_bytes()
    t = [s for s in sections(img) if s["name"] == ".text"][0]
    tshift = t["offset"] - t["address"]

    rec0 = doc["records"][0]
    src0 = bytearray(placed[rec0["placed_offset"] : rec0["placed_offset"] + rec0["size"]])
    tgt0 = img[rec0["start"] + tshift : rec0["end"] + tshift]

    src0[0] ^= 0x01
    c1 = byte_progress.compare(bytes(src0), tgt0, rec0["relocations"])
    if c1["relocation_qualified"] or not c1["non_relocation_difference_offsets"]:
        raise RuntimeError("Negative control 1 failed: flipped opcode byte not rejected")

    raw_rec = [r for r in doc["records"] if r["raw_equal"]][0]
    src_r = bytearray(placed[raw_rec["placed_offset"] : raw_rec["placed_offset"] + raw_rec["size"]])
    tgt_r = img[raw_rec["start"] + tshift : raw_rec["end"] + tshift]
    po = raw_rec["placed_relocations"][0]
    src_r[po] ^= 0xFF
    c2 = byte_progress.compare(bytes(src_r), tgt_r, raw_rec["relocations"])
    if c2["raw_equal"] or c2["relocation_qualified"]:
        raise RuntimeError("Negative control 2 failed: corrupted placed relocation not rejected")

    c3_rejected = False
    try:
        byte_progress.compare(bytes(src0[:-1]), tgt0, rec0["relocations"])
    except Exception:
        c3_rejected = True
    if not c3_rejected:
        raise RuntimeError("Negative control 3 failed: truncated body not rejected")

    return {
        "opcode_flip_rejected": True,
        "placed_reloc_corrupt_rejected": True,
        "truncated_body_rejected": True,
    }


def write_manifest(pkt_dir: Path) -> None:
    files = sorted(
        p.relative_to(pkt_dir).as_posix()
        for p in pkt_dir.rglob("*")
        if p.is_file() and p.name != "MANIFEST.sha256" and "__pycache__" not in p.parts
    )
    lines = [f"{sha256_bytes((pkt_dir / rel).read_bytes())}  {rel}\n" for rel in files]
    (pkt_dir / "MANIFEST.sha256").write_text("".join(lines), encoding="utf-8")


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument("--double-build", action="store_true")
    ap.add_argument("--rust-tests", action="store_true")
    args = ap.parse_args()

    if args.write:
        with tempfile.TemporaryDirectory(prefix="nr-w13-write-") as td:
            bodies = build_harness_bodies(PACKET_DIR / "harness", Path(td), run_tests=args.rust_tests)
        placed, doc, _ = verify_and_build_records(REPO_ROOT, bodies)
        neg = run_negative_controls(REPO_ROOT, placed, doc)
        rec_bytes = (json.dumps(doc, indent=2, sort_keys=True) + "\n").encode("utf-8")
        (PACKET_DIR / "bodies.bin").write_bytes(bodies)
        (PACKET_DIR / "placed.bin").write_bytes(placed)
        (PACKET_DIR / "records.json").write_bytes(rec_bytes)
        write_manifest(PACKET_DIR)
        print("SUMMARY:", json.dumps(doc["summary"], sort_keys=True))
        print("NEG:", json.dumps(neg, sort_keys=True))
        return

    if args.double_build:
        with tempfile.TemporaryDirectory(prefix="nr-w13-db1-") as td1, tempfile.TemporaryDirectory(prefix="nr-w13-db2-") as td2:
            b1 = build_harness_bodies(PACKET_DIR / "harness", Path(td1), run_tests=args.rust_tests)
            b2 = build_harness_bodies(PACKET_DIR / "harness", Path(td2), run_tests=False)
        if b1 != b2:
            raise RuntimeError("Non-deterministic double-build bodies.bin")
        if b1 != (PACKET_DIR / "bodies.bin").read_bytes():
            raise RuntimeError("Rebuilt bodies.bin differs from committed bodies.bin")
        placed, doc, _ = verify_and_build_records(REPO_ROOT, b1)
        if placed != (PACKET_DIR / "placed.bin").read_bytes():
            raise RuntimeError("Rebuilt placed.bin differs from committed placed.bin")
        rec_bytes = (json.dumps(doc, indent=2, sort_keys=True) + "\n").encode("utf-8")
        if rec_bytes != (PACKET_DIR / "records.json").read_bytes():
            raise RuntimeError("Rebuilt records.json differs from committed records.json")
        run_negative_controls(REPO_ROOT, placed, doc)
        print(json.dumps({"double_build": "ok", "summary": doc["summary"]}, indent=2, sort_keys=True))
        return

    bodies = (PACKET_DIR / "bodies.bin").read_bytes()
    placed, doc, _ = verify_and_build_records(REPO_ROOT, bodies)
    if placed != (PACKET_DIR / "placed.bin").read_bytes():
        raise RuntimeError("placed.bin mismatch")
    rec_bytes = (json.dumps(doc, indent=2, sort_keys=True) + "\n").encode("utf-8")
    if rec_bytes != (PACKET_DIR / "records.json").read_bytes():
        raise RuntimeError("records.json mismatch")
    neg = run_negative_controls(REPO_ROOT, placed, doc)
    print(json.dumps({
        "target_sha256": TARGET_SHA256,
        "summary": doc["summary"],
        "negative_controls": neg,
    }, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
