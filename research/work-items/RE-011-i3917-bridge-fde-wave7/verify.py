#!/usr/bin/env python3
"""Clean-room rustc 1.95.0 ThinLTO + tikv-jemallocator reconstruction and zero-peeking
relocation placement for 7 previously uncompared first-party bridge (#3917) FDEs
(L1Map<u64, EpochEntry>::split_off and its 6 companion partition/drop FDEs) in Node #115.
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

ROOT = Path(__file__).resolve().parents[3]
PACKET_DIR = Path(__file__).resolve().parent
PACKET_REL = PACKET_DIR.relative_to(ROOT).as_posix()
HARNESS_DIR = PACKET_DIR / "bridge_w7_harness"
TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

if str(ROOT / "tools") not in sys.path:
    sys.path.insert(0, str(ROOT / "tools"))
import byte_progress  # noqa: E402

# Strictly disjoint foundation witnesses already registered in research/byte-windows/
WITNESS_IDS = {
    "btree_split_off_3537310": "node115-rust-vendor-w8-rust-alloc-3537310",
    "btree_calc_split_3535930": "node115-w3-thinlto-rust-alloc-3535930",
    "vec_from_iter_3dd9230": "node115-alt-l1map-rows-3dd9230",
    "drop_l1map_3d03da0": "node115-alt-l1map-ops-3d03da0",
    "dying_next_390c0c0": "node115-w20-sysroot-mono-390c0c0",
    "inner64a_intoiter_drop_393a980": "node115-rsc-393a980",
    "inner64a_vecdeque_drop_458c2b0": "node115-rsc-458c2b0",
    "rjem_malloc_fn": "node115-native-w3-tls-0315",
    "rjem_sdallocx_fn": "node115-native-w3-tls-0320",
    "handle_error_fn": "node115-std-141e264",
    "panic_in_cleanup_fn": "node115-std-1680cab",
    "panic_fmt_fn": "node115-std-1680e80",
    "unwrap_failed_fn": "node115-std-1680c10",
}

GOT_FROM_FN = {
    "rjem_malloc_got": "rjem_malloc_fn",
    "rjem_sdallocx_got": "rjem_sdallocx_fn",
    "handle_error_got": "handle_error_fn",
    "panic_in_cleanup_got": "panic_in_cleanup_fn",
    "panic_fmt_got": "panic_fmt_fn",
    "unwrap_failed_got": "unwrap_failed_fn",
}

# Each target lists its exact ordered relocation plan: (expected_sym_substr, expected_kind, witness_key_or_None)
TARGETS = [
    {
        "id": "node115-i3917-bridge-w7-3cecbf0",
        "start": 0x3CECBF0,
        "end": 0x3CED0EC,
        "cgu": 16,
        "bin": "w7_split",
        "sym_substr": "L1Map$LT$K$C$V$GT$9split_off",
        "role": "L1Map<u64, EpochEntry>::split_off (prune_before cutoff split + <32 demotion)",
        "reloc_plan": [
            ("split_off", 4, "btree_split_off_3537310"),
            ("calc_split_length", 4, "btree_calc_split_3535930"),
            ("partition_point", 4, None),
            ("handle_error", 9, "handle_error_got"),
            ("_rjem_malloc", 9, "rjem_malloc_got"),
            ("SpecFromIter", 4, "vec_from_iter_3dd9230"),
            ("IntoIter", 4, None),
            ("SpecFromIter", 4, "vec_from_iter_3dd9230"),
            ("IntoIter", 4, None),
            ("memcpy", 9, "memcpy_got"),
            ("memcpy", 9, "memcpy_got"),
            ("", 2, None),
            ("", 2, None),
            ("panic_fmt", 9, "panic_fmt_got"),
            ("", 2, None),
            ("unwrap_failed", 9, "unwrap_failed_got"),
            ("handle_error", 9, "handle_error_got"),
            ("", 4, "drop_l1map_3d03da0"),
            ("_Unwind_Resume", 4, "unwind_resume_plt"),
            ("panic_in_cleanup", 9, "panic_in_cleanup_got"),
        ],
    },
    {
        "id": "node115-i3917-bridge-w7-393f900",
        "start": 0x393F900,
        "end": 0x393FA48,
        "cgu": 16,
        "bin": "w7_split",
        "sym_substr": "IntoIter$LT$K$C$V$C$A$GT$$u20$as$u20$core..ops..drop..Drop$GT$4drop",
        "role": "<btree_map::IntoIter<u64, EpochEntry> as Drop>::drop",
        "reloc_plan": [
            ("dying_next", 4, "dying_next_390c0c0"),
            ("_rjem_sdallocx", 9, "rjem_sdallocx_got"),
            ("IntoIter", 4, "inner64a_intoiter_drop_393a980"),
            ("dying_next", 4, "dying_next_390c0c0"),
            ("VecDeque", 4, "inner64a_vecdeque_drop_458c2b0"),
            ("_rjem_sdallocx", 9, "rjem_sdallocx_got"),
            ("DropGuard", 4, None),
            ("_Unwind_Resume", 4, "unwind_resume_plt"),
            ("panic_in_cleanup", 9, "panic_in_cleanup_got"),
        ],
    },
    {
        "id": "node115-i3917-bridge-w7-38f6030",
        "start": 0x38F6030,
        "end": 0x38F6165,
        "cgu": 16,
        "bin": "w7_split",
        "sym_substr": "DropGuard$LT$u64$C$w7_split..Entry40",
        "role": "core::ptr::drop_in_place<btree_map::IntoIter::drop::DropGuard<u64, EpochEntry>>",
        "reloc_plan": [
            ("dying_next", 4, "dying_next_390c0c0"),
            ("_rjem_sdallocx", 9, "rjem_sdallocx_got"),
            ("IntoIter", 4, "inner64a_intoiter_drop_393a980"),
            ("dying_next", 4, "dying_next_390c0c0"),
            ("VecDeque", 4, "inner64a_vecdeque_drop_458c2b0"),
            ("_rjem_sdallocx", 9, "rjem_sdallocx_got"),
            ("_Unwind_Resume", 4, "unwind_resume_plt"),
        ],
    },
    {
        "id": "node115-i3917-bridge-w7-4532250",
        "start": 0x4532250,
        "end": 0x4532364,
        "cgu": 16,
        "bin": "w7_split",
        "sym_substr": "drop_in_place$LT$$u5b$$LP$u64$C$w7_split..Entry40$RP$$u5d$$GT$",
        "role": "core::ptr::drop_in_place<[(u64, EpochEntry)]>",
        "reloc_plan": [
            ("_rjem_sdallocx", 9, "rjem_sdallocx_got"),
            ("IntoIter", 4, "inner64a_intoiter_drop_393a980"),
            ("VecDeque", 4, "inner64a_vecdeque_drop_458c2b0"),
            ("_rjem_sdallocx", 9, "rjem_sdallocx_got"),
            ("drop_in_place", 4, None),
            ("_Unwind_Resume", 4, "unwind_resume_plt"),
            ("panic_in_cleanup", 9, "panic_in_cleanup_got"),
        ],
    },
    {
        "id": "node115-i3917-bridge-w7-4550fd0",
        "start": 0x4550FD0,
        "end": 0x45510CA,
        "cgu": 16,
        "bin": "w7_split",
        "sym_substr": "VecDeque$LT$T$C$A$GT$15partition_point",
        "role": "VecDeque<(u64, EpochEntry)>::partition_point<L1Map::split_off::{closure}>",
        "reloc_plan": [],
    },
    {
        "id": "node115-i3917-bridge-w7-36d9080",
        "start": 0x36D9080,
        "end": 0x36D9172,
        "cgu": 16,
        "bin": "w7_split",
        "sym_substr": "drop_in_place$LT$base_stub..IntoIter$LT$u64$C$w7_split..Entry40$GT$$GT$",
        "role": "core::ptr::drop_in_place<L1MapIntoIter<u64, EpochEntry>>",
        "reloc_plan": [
            ("IntoIter", 4, None),
            ("drop_in_place", 4, None),
            ("drop_in_place", 4, None),
            ("_rjem_sdallocx", 9, "rjem_sdallocx_got"),
            ("drop_in_place", 4, None),
            ("_rjem_sdallocx", 9, "rjem_sdallocx_got"),
            ("_Unwind_Resume", 4, "unwind_resume_plt"),
            ("panic_in_cleanup", 9, "panic_in_cleanup_got"),
        ],
    },
    {
        "id": "node115-i3917-bridge-w7-4531830",
        "start": 0x4531830,
        "end": 0x45318FA,
        "cgu": 16,
        "bin": "w7_split",
        "sym_substr": "drop_in_place$LT$$LP$u64$C$w7_split..Entry40$RP$$GT$",
        "role": "core::ptr::drop_in_place<(u64, EpochEntry)>",
        "reloc_plan": [
            ("VecDeque", 4, "inner64a_vecdeque_drop_458c2b0"),
            ("_rjem_sdallocx", 9, "rjem_sdallocx_got"),
            ("IntoIter", 4, "inner64a_intoiter_drop_393a980"),
            ("_rjem_sdallocx", 9, "rjem_sdallocx_got"),
            ("_Unwind_Resume", 4, "unwind_resume_plt"),
        ],
    },
]


def check(cond: bool, msg: str) -> None:
    if not cond:
        raise RuntimeError(msg)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def parse_elf_sections(elf: bytes) -> dict[str, tuple[int, int, int, int, int]]:
    e_shoff = struct.unpack_from("<Q", elf, 40)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", elf, 58)
    shstr_off = struct.unpack_from("<Q", elf, e_shoff + e_shstrndx * e_shentsize + 24)[0]
    out: dict[str, tuple[int, int, int, int, int]] = {}
    for i in range(e_shnum):
        o = e_shoff + i * e_shentsize
        nm_i, _st, _sf, va, off, sz, link, _info, _align, esz = struct.unpack_from("<IIQQQQIIQQ", elf, o)
        end = elf.index(b"\0", shstr_off + nm_i)
        out[elf[shstr_off + nm_i : end].decode("utf-8")] = (va, off, sz, link, esz)
    return out


def resolve_witnesses(elf: bytes, secs: dict[str, tuple[int, int, int, int, int]], windows: list[dict]) -> dict[str, int]:
    by_id = {w["id"]: w for w in windows if w.get("target") == "node115"}
    self_ids = {t["id"] for t in TARGETS}
    target_vas = {t["start"] for t in TARGETS}
    w_vas: dict[str, int] = {}
    for key, wid in WITNESS_IDS.items():
        check(wid in by_id, f"Missing registered witness {wid}")
        check(wid not in self_ids, f"Witness {wid} must not be self")
        va = int(by_id[wid]["start"])
        check(va not in target_vas, f"Witness {wid} VA {hex(va)} must be disjoint from targets")
        w_vas[key] = va

    # Resolve GOT slots from .rela.dyn (R_X86_64_RELATIVE and R_X86_64_GLOB_DAT)
    _, roff, rsz, _, _ = secs[".rela.dyn"]
    _, dynsym_off, _, _, _ = secs[".dynsym"]
    _, dynstr_off, _, _, _ = secs[".dynstr"]
    rel_by_addend: dict[int, list[int]] = {}
    memcpy_got: int | None = None
    for p in range(0, rsz, 24):
        r_off, r_info, r_add = struct.unpack_from("<QQq", elf, roff + p)
        rtype = r_info & 0xFFFFFFFF
        if rtype == 8:  # R_X86_64_RELATIVE
            rel_by_addend.setdefault(r_add, []).append(r_off)
        elif rtype == 6:  # R_X86_64_GLOB_DAT
            sym_i = r_info >> 32
            st_name = struct.unpack_from("<I", elf, dynsym_off + sym_i * 24)[0]
            sname = elf[dynstr_off + st_name : elf.index(b"\0", dynstr_off + st_name)].decode("utf-8")
            if sname == "memcpy":
                memcpy_got = r_off

    check(memcpy_got is not None, "Failed to resolve memcpy@got from .rela.dyn")
    w_vas["memcpy_got"] = int(memcpy_got)

    for got_key, fn_key in GOT_FROM_FN.items():
        slots = rel_by_addend.get(w_vas[fn_key], [])
        check(len(slots) == 1, f"Expected unique .rela.dyn GOT slot for {fn_key}, got {slots}")
        w_vas[got_key] = slots[0]

    # Resolve _Unwind_Resume@plt from .rela.plt + .dynsym + .dynstr + .plt
    _, poff, psz, _, _ = secs[".rela.plt"]
    plt_va = secs[".plt"][0]
    unwind_plt: int | None = None
    for idx, p in enumerate(range(0, psz, 24)):
        _r_off, r_info, _r_add = struct.unpack_from("<QQq", elf, poff + p)
        sym_i = r_info >> 32
        st_name = struct.unpack_from("<I", elf, dynsym_off + sym_i * 24)[0]
        sname = elf[dynstr_off + st_name : elf.index(b"\0", dynstr_off + st_name)].decode("utf-8")
        if sname == "_Unwind_Resume":
            unwind_plt = plt_va + 16 * (idx + 1)
            break
    check(unwind_plt is not None, "Failed to resolve _Unwind_Resume@plt from .rela.plt")
    w_vas["unwind_resume_plt"] = int(unwind_plt)
    return w_vas


def cargo_env() -> dict[str, str]:
    env = dict(os.environ)
    if "CARGO_HOME" not in env and Path("/srv/cargo/registry").is_dir():
        env["CARGO_HOME"] = "/srv/cargo"
    return env


def compile_objects(build_dir: Path, bin_name: str, cgu: int) -> list[tuple[str, bytes, list[dict]]]:
    deps_dir = build_dir / "release" / "deps"
    if deps_dir.is_dir():
        for stale in deps_dir.glob(f"{bin_name}*"):
            if stale.is_file():
                stale.unlink()
    env = cargo_env()
    cmd = [
        "cargo",
        "+1.95.0",
        "rustc",
        "--release",
        "--offline",
        "--locked",
        "--manifest-path",
        str(HARNESS_DIR / "Cargo.toml"),
        "--target-dir",
        str(build_dir),
        "-p",
        "main_stub",
        "--bin",
        bin_name,
        "--",
        "-C",
        f"codegen-units={cgu}",
        "-C",
        "llvm-args=-inline-threshold=225",
        "-C",
        "llvm-args=-import-instr-limit=72",
        "-C",
        "save-temps",
    ]
    proc = subprocess.run(cmd, cwd=str(ROOT), env=env, capture_output=True, text=True)
    check(proc.returncode == 0, f"cargo rustc ({bin_name}, cgu={cgu}) failed:\n{proc.stdout}\n{proc.stderr}")

    deps = build_dir / "release" / "deps"
    objs = sorted(deps.glob(f"{bin_name}-*.{bin_name}.*.rcgu.o"))
    check(len(objs) > 0, f"No {bin_name} CGU objects found in {deps}")

    funcs: list[tuple[str, bytes, list[dict]]] = []
    for obj_p in objs:
        data = obj_p.read_bytes()
        shoff = struct.unpack_from("<Q", data, 40)[0]
        shentsize, shnum, shstrndx = struct.unpack_from("<HHH", data, 58)
        s_shstr = struct.unpack_from("<Q", data, shoff + shstrndx * shentsize + 24)[0]
        secs = []
        for i in range(shnum):
            o = shoff + i * shentsize
            nm_i, stype, _sflags, _saddr, soff, ssize, slink, sinfo = struct.unpack_from("<IIQQQQII", data, o)
            end = data.index(b"\0", s_shstr + nm_i)
            secs.append((data[s_shstr + nm_i : end].decode("utf-8"), stype, soff, ssize, slink, sinfo))

        sym_entries: list[tuple[str, int, int, int, int]] = []
        sym_sec_idx = -1
        for idx, (_nm, stype, soff, ssize, slink, _sinfo) in enumerate(secs):
            if stype == 2:
                sym_sec_idx = idx
                str_off = secs[slink][2]
                for p in range(0, ssize, 24):
                    st_name, st_info, _st_other, st_shndx, st_val, st_size = struct.unpack_from("<IBBHQQ", data, soff + p)
                    end = data.index(b"\0", str_off + st_name)
                    sname = data[str_off + st_name : end].decode("utf-8")
                    sym_entries.append((sname, st_info & 0xF, st_shndx, st_val, st_size))
                break
        check(sym_sec_idx >= 0, f"No symtab in {obj_p}")

        relas: dict[int, list[tuple[int, int, int, int]]] = {}
        for _nm, stype, soff, ssize, _slink, sinfo in secs:
            if stype == 4:
                rs = []
                for p in range(0, ssize, 24):
                    ro, ri, ra = struct.unpack_from("<QQq", data, soff + p)
                    rs.append((ro, ri & 0xFFFFFFFF, ri >> 32, ra))
                relas[sinfo] = rs

        for sname, stype, shndx, val, sz in sym_entries:
            if stype == 2 and sz > 0 and shndx < len(secs):
                sec_off = secs[shndx][2]
                body = data[sec_off + val : sec_off + val + sz]
                f_rels = []
                for ro, rtype, rsym_i, radd in relas.get(shndx, []):
                    if val <= ro < val + sz:
                        w = 4 if rtype in (2, 4, 9, 41, 42) else 8
                        rsym_name = sym_entries[rsym_i][0] if rsym_i < len(sym_entries) else ""
                        f_rels.append(
                            {
                                "offset": ro - val,
                                "kind": rtype,
                                "width": w,
                                "addend": radd,
                                "symbol": rsym_name,
                            }
                        )
                f_rels.sort(key=lambda r: r["offset"])
                funcs.append((sname, body, f_rels))
    return funcs


def build_and_verify(write: bool = False, double_build: bool = False, test_rust: bool = False) -> dict:
    elf = (ROOT / TARGET_REL).read_bytes()
    check(sha256_bytes(elf) == TARGET_SHA, "Target Node #115 SHA-256 mismatch")
    secs = parse_elf_sections(elf)
    text_va, text_off, _, _, _ = secs[".text"]

    registry = byte_progress.load_registry(ROOT)
    windows = registry["windows"]
    witnesses = resolve_witnesses(elf, secs, windows)

    work_dir = ROOT / "work"
    work_dir.mkdir(exist_ok=True)

    builds_needed = sorted({(spec["bin"], spec["cgu"]) for spec in TARGETS})
    funcs_by_key1: dict[tuple[str, int], list[tuple[str, bytes, list[dict]]]] = {}
    funcs_by_key2: dict[tuple[str, int], list[tuple[str, bytes, list[dict]]]] | None = {} if double_build else None

    with tempfile.TemporaryDirectory(dir=work_dir, prefix="bridge-w7-b1-") as td1:
        for bin_name, cgu in builds_needed:
            funcs_by_key1[(bin_name, cgu)] = compile_objects(Path(td1), bin_name, cgu)
        if test_rust:
            proc = subprocess.run(
                [
                    "cargo",
                    "+1.95.0",
                    "test",
                    "--release",
                    "--offline",
                    "--locked",
                    "--manifest-path",
                    str(HARNESS_DIR / "Cargo.toml"),
                    "--target-dir",
                    td1,
                ],
                cwd=str(ROOT),
                env=cargo_env(),
                capture_output=True,
                text=True,
            )
            check(proc.returncode == 0, f"cargo test --release failed:\n{proc.stdout}\n{proc.stderr}")

    if funcs_by_key2 is not None:
        with tempfile.TemporaryDirectory(dir=work_dir, prefix="bridge-w7-b2-") as td2:
            for bin_name, cgu in builds_needed:
                funcs_by_key2[(bin_name, cgu)] = compile_objects(Path(td2), bin_name, cgu)

    def select_target(funcs: list[tuple[str, bytes, list[dict]]], spec: dict) -> tuple[str, bytes, list[dict]]:
        sz = spec["end"] - spec["start"]
        matches = [
            (sn, body, rels)
            for sn, body, rels in funcs
            if len(body) == sz and spec["sym_substr"] in sn
        ]
        uniq: dict[bytes, tuple[str, bytes, list[dict]]] = {}
        for m in matches:
            uniq.setdefault(m[1], m)
        check(
            len(uniq) == 1,
            f"Expected unique compiled match for {spec['id']} ({sz} B, {spec['sym_substr']}), found {len(uniq)}",
        )
        return next(iter(uniq.values()))

    unlinked_chunks: list[bytes] = []
    placed_chunks: list[bytes] = []
    records: list[dict] = []
    unlinked_off = 0
    placed_off = 0
    total_bytes = 0
    total_raw_eq = 0
    total_placed_relocs = 0
    total_remaining_relocs = 0

    for spec in TARGETS:
        va = spec["start"]
        end = spec["end"]
        sz = end - va
        cgu = spec["cgu"]
        bkey = (spec["bin"], cgu)
        tbody = elf[text_off + va - text_va : text_off + end - text_va]
        sn, body, rels = select_target(funcs_by_key1[bkey], spec)
        if funcs_by_key2 is not None:
            _sn2, body2, rels2 = select_target(funcs_by_key2[bkey], spec)
            check(body == body2 and rels == rels2, f"Non-deterministic double-build on {spec['id']}")

        # Check 0 non-relocation diffs BEFORE placing any relocations
        rel_mask: set[int] = set()
        for r in rels:
            for k in range(r["width"]):
                rel_mask.add(r["offset"] + k)
        non_reloc_diffs = [i for i in range(sz) if i not in rel_mask and body[i] != tbody[i]]
        check(len(non_reloc_diffs) == 0, f"{spec['id']} has {len(non_reloc_diffs)} non-reloc diffs: {non_reloc_diffs[:10]}")

        # Zero-peeking positional relocation placement
        plan = spec["reloc_plan"]
        check(len(rels) == len(plan), f"{spec['id']} reloc count {len(rels)} != plan {len(plan)}")
        placed = bytearray(body)
        placements = []
        remaining_relocs = []
        for r, (want_sym, want_kind, wkey) in zip(rels, plan):
            check(r["kind"] == want_kind, f"{spec['id']}@{r['offset']} kind {r['kind']} != {want_kind}")
            check(want_sym in r["symbol"], f"{spec['id']}@{r['offset']} sym {r['symbol']!r} missing {want_sym!r}")
            if wkey is not None:
                check(r["width"] == 4 and r["kind"] in (2, 4, 9, 41, 42), f"Unexpected reloc kind {r}")
                target_va = witnesses[wkey]
                disp = target_va + r["addend"] - (va + r["offset"])
                packed = struct.pack("<i", disp)
                placed[r["offset"] : r["offset"] + 4] = packed
                shifted = struct.pack("<i", disp + 8)
                check(shifted != tbody[r["offset"] : r["offset"] + 4], f"+8B shift control failed on {spec['id']}@{r['offset']}")
                placements.append(
                    {
                        "offset": r["offset"],
                        "kind": r["kind"],
                        "width": r["width"],
                        "addend": r["addend"],
                        "witness": wkey,
                        "target_va": target_va,
                    }
                )
            else:
                remaining_relocs.append(
                    {
                        "offset": r["offset"],
                        "kind": r["kind"],
                        "width": r["width"],
                        "addend": r["addend"],
                    }
                )

        placed_bytes = bytes(placed)
        rem_mask: set[int] = set()
        for r in remaining_relocs:
            for k in range(r["width"]):
                rem_mask.add(r["offset"] + k)
        post_diffs = [i for i in range(sz) if i not in rem_mask and placed_bytes[i] != tbody[i]]
        check(len(post_diffs) == 0, f"{spec['id']} post-placement diffs: {post_diffs}")

        # Negative controls: 1-bit flip and reversal must break match
        flipped = bytearray(placed_bytes)
        flipped[0] ^= 1
        check(bytes(flipped) != tbody, f"1-bit flip control failed on {spec['id']}")
        check(placed_bytes[::-1] != tbody, f"reversal control failed on {spec['id']}")

        raw_eq = sum(1 for i in range(sz) if placed_bytes[i] == tbody[i])
        unlinked_raw_eq = sum(1 for i in range(sz) if body[i] == tbody[i])
        unlinked_chunks.append(body)
        placed_chunks.append(placed_bytes)
        total_bytes += sz
        total_raw_eq += raw_eq
        total_placed_relocs += len(placements)
        total_remaining_relocs += len(remaining_relocs)

        records.append(
            {
                "id": spec["id"],
                "start": va,
                "end": end,
                "size": sz,
                "cgu": cgu,
                "role": spec["role"],
                "compiled_symbol": sn,
                "target_body_sha256": sha256_bytes(tbody),
                "unlinked_offset": unlinked_off,
                "unlinked_sha256": sha256_bytes(body),
                "source_offset": placed_off,
                "source_body_sha256": sha256_bytes(placed_bytes),
                "unlinked_raw_equal_bytes": unlinked_raw_eq,
                "placed_raw_equal_bytes": raw_eq,
                "relocations_placed": len(placements),
                "relocations_remaining": len(remaining_relocs),
                "placements": placements,
                "relocations": remaining_relocs,
            }
        )
        unlinked_off += sz
        placed_off += sz

    unlinked_blob = b"".join(unlinked_chunks)
    placed_blob = b"".join(placed_chunks)
    comparison = {
        "schema_version": 1,
        "packet": "RE-011-i3917-bridge-fde-wave7",
        "component": "bridge",
        "issue": 3917,
        "target": TARGET_REL,
        "target_sha256": TARGET_SHA,
        "witnesses": {k: {"va": v, "window_id": WITNESS_IDS.get(k)} for k, v in sorted(witnesses.items())},
        "summary": {
            "window_count": len(records),
            "total_bytes": total_bytes,
            "total_raw_equal_bytes": total_raw_eq,
            "raw_equal_windows": sum(1 for r in records if r["placed_raw_equal_bytes"] == r["size"]),
            "relocations_placed": total_placed_relocs,
            "relocations_remaining": total_remaining_relocs,
            "non_reloc_diffs": 0,
            "unlinked_bin_sha256": sha256_bytes(unlinked_blob),
            "placed_bin_sha256": sha256_bytes(placed_blob),
        },
        "records": records,
    }

    if write:
        (PACKET_DIR / "unlinked.bin").write_bytes(unlinked_blob)
        (PACKET_DIR / "placed.bin").write_bytes(placed_blob)
        (PACKET_DIR / "comparison.json").write_text(json.dumps(comparison, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    else:
        check((PACKET_DIR / "unlinked.bin").read_bytes() == unlinked_blob, "unlinked.bin mismatch on rebuild")
        check((PACKET_DIR / "placed.bin").read_bytes() == placed_blob, "placed.bin mismatch on rebuild")
        disk_comp = json.loads((PACKET_DIR / "comparison.json").read_text(encoding="utf-8"))
        check(disk_comp == comparison, "comparison.json mismatch on rebuild")

    # Zero partial-overlap check against sharded registry (exact-span post-promotion safe)
    existing_spans = [
        (w["start"], w["end"], w["id"])
        for w in windows
        if w.get("target") == "node115" and not w["id"].startswith("node115-i3917-bridge-w7-")
    ]
    for r in records:
        for es, ee, eid in existing_spans:
            if (es, ee) == (r["start"], r["end"]):
                continue
            check(r["end"] <= es or r["start"] >= ee, f"{r['id']} overlaps registered window {eid}")

    # Component-scoped staged byte_progress.load_coverage verification in ignored work/
    staged_windows = []
    for idx, r in enumerate(records):
        w_entry = {
            "id": r["id"],
            "label": r["role"],
            "component": "bridge",
            "target": "node115",
            "start": r["start"],
            "end": r["end"],
            "target_body_sha256": r["target_body_sha256"],
            "source": {
                "path": f"{PACKET_REL}/placed.bin",
                "encoding": "binary",
                "offset": r["source_offset"],
                "length": r["size"],
                "body_sha256": r["source_body_sha256"],
            },
            "source_kind": "first-party clean-room rebuild",
            "boundary_basis": "Exact node #115 .text FDE matched by rustc 1.95.0 ThinLTO + tikv-jemallocator clean-room rebuild",
            "evidence": f"{PACKET_REL}/comparison.json",
            "relocations": (
                None
                if r["relocations_remaining"] == 0
                else {
                    "path": f"{PACKET_REL}/comparison.json",
                    "pointer": ["records", idx, "relocations"],
                }
            ),
        }
        staged_windows.append(w_entry)

    staged_reg = {
        "schema_version": 1,
        "targets": {"node115": registry["targets"]["node115"]},
        "evidence_sha256": {
            f"{PACKET_REL}/placed.bin": comparison["summary"]["placed_bin_sha256"],
            f"{PACKET_REL}/comparison.json": sha256_bytes((PACKET_DIR / "comparison.json").read_bytes()),
        },
        "windows": staged_windows,
    }
    with tempfile.NamedTemporaryFile(dir=work_dir, prefix="bridge-w7-reg-", suffix=".json", mode="w", delete=False) as tf:
        tf_path = Path(tf.name)
        json.dump(staged_reg, tf, sort_keys=True)
    try:
        cov = byte_progress.load_coverage(
            ROOT, tf_path.relative_to(ROOT).as_posix(),
            json.loads((ROOT / "research/components.json").read_text(encoding="utf-8"))["components"],
        )
    finally:
        tf_path.unlink(missing_ok=True)

    bcov = cov["components"]["bridge"]
    check(bcov["windows"] == len(records), f"Unexpected staged window count: {bcov}")
    check(bcov["bytes"] == total_bytes, f"Unexpected staged bytes: {bcov}")
    check(bcov["raw_equal_bytes"] == total_raw_eq, f"Unexpected staged raw_equal_bytes: {bcov}")
    check(bcov["equal_non_relocation_bytes"] == bcov["non_relocation_bytes"], f"Non-reloc diffs in staged coverage: {bcov}")
    check(bcov["relocation_qualified_windows"] == len(records), f"Unqualified windows in staged coverage: {bcov}")
    return comparison


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--double-build", action="store_true")
    ap.add_argument("--test-rust", action="store_true")
    args = ap.parse_args()
    comp = build_and_verify(write=args.write, double_build=args.double_build, test_rust=args.test_rust)
    s = comp["summary"]
    pct = 100.0 * s["total_raw_equal_bytes"] / s["total_bytes"]
    print(
        f"VERIFIED: {s['window_count']} FDEs, "
        f"{s['total_raw_equal_bytes']}/{s['total_bytes']} B ({pct:.2f}% raw-equal), "
        f"{s['relocations_placed']}/{s['relocations_placed'] + s['relocations_remaining']} relocs placed, "
        f"{s['raw_equal_windows']}/{s['window_count']} 100% raw-equal, "
        f"{s['non_reloc_diffs']} diffs"
    )


if __name__ == "__main__":
    main()
