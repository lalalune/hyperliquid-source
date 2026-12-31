#!/usr/bin/env python3
"""Clean-room rustc 1.95.0 ThinLTO reconstruction and strict zero-peeking
relocation placement for 6 previously unregistered first-party bridge (#3917)
FDEs (+19,749 B) in Linux x86-64 Node #115:
  - 0x34c8cd0 (5,568 B): btree::node::Handle::insert_recursing (EthEventId -> DepositVotes72)
  - 0x34e97b0 (5,086 B): btree::node::Handle::insert_recursing (WithdrawalKey -> VotesUnit)
  - 0x34f1740 (5,061 B): btree::node::Handle::insert_recursing (WithdrawalKey -> VotesSig)
  - 0x4d1f5f0 (3,385 B): btree::remove::Handle::fix_node_through_parent (EthEventId -> DepositVotes72)
  - 0x57f2610 (  534 B): VecDeque<Elem80>::pop_front_if_expired (bridge delayed queue)
  - 0x4c2cf60 (  115 B): core::ptr::drop_in_place<(EthEventId, DepositVotes72)>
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
HARNESS_DIR = PACKET_DIR / "bridge_w8_harness"
TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
WINDOW_PREFIX = "node115-i3917-bridge-w8-"

if str(ROOT / "tools") not in sys.path:
    sys.path.insert(0, str(ROOT / "tools"))
import byte_progress  # noqa: E402

# Strictly disjoint already-registered Node #115 witnesses resolved by ID via load_registry(ROOT)
WITNESS_IDS = {
    # Foundation runtime/allocator/panic/chrono targets for unique .rela.dyn GOT slot lookup
    "rjem_malloc_fn": "node115-native-w3-tls-0315",
    "handle_alloc_error_fn": "node115-reserve-failure-141e251",
    "rjem_sdallocx_fn": "node115-native-w3-tls-0320",
    "panic_in_cleanup_fn": "node115-std-1680cab",
    "slice_index_fn": "node115-std-16817e0",
    "panic_fmt_fn": "node115-std-1680e80",
    "panic_fn": "node115-std-1680e60",
    "unwrap_failed_fn": "node115-std-1680c10",
    "duration_from_seconds_fn": "node115-fp-foundation-cadence-15ed960",
    "naive_time_add_fn": "node115-ovf-vendor-162a9a0",
    "naive_date_add_fn": "node115-ovf-vendor-16290d0",
    # Direct callee witnesses (strictly disjoint from Wave 8 targets)
    "drop_votes_unit_34a5c20": "node115-alt-l1map-ops-34a5c20",
    "drop_votes_unit_row_34a6ad0": "node115-i3917-bridge-map-removal-34a6ad0",
    "drop_votes_sig_34a6790": "node115-fde-comptwin-34a6790",
    "drop_votes_sig_row_34a76d0": "node115-i3917-bridge-map-removal-34a76d0",
    "btree_stride_4c8ee80": "node115-btree-stride-4c8ee80",
    "btree_stride_4c9cc30": "node115-btree-stride-4c9cc30",
    "btreemap_drop_5250060": "node115-upper-l1map-ops-5250060",
    "vecdeque_drop_585b2c0": "node115-deps-wave-copies-585b2c0",
}

GOT_FROM_FN = {
    "rjem_malloc_got": "rjem_malloc_fn",
    "handle_alloc_error_got": "handle_alloc_error_fn",
    "rjem_sdallocx_got": "rjem_sdallocx_fn",
    "panic_in_cleanup_got": "panic_in_cleanup_fn",
    "slice_index_got": "slice_index_fn",
    "panic_fmt_got": "panic_fmt_fn",
    "panic_got": "panic_fn",
    "unwrap_failed_got": "unwrap_failed_fn",
    "duration_from_seconds_got": "duration_from_seconds_fn",
    "naive_time_add_got": "naive_time_add_fn",
    "naive_date_add_got": "naive_date_add_fn",
}

# Pure symbol-substring -> witness key mapping for R_X86_64_GOTPCREL (kind == 9)
GOT_SYMBOL_RULES = [
    ("_rjem_malloc", "rjem_malloc_got"),
    ("_rjem_sdallocx", "rjem_sdallocx_got"),
    ("handle_alloc_error", "handle_alloc_error_got"),
    ("panic_in_cleanup", "panic_in_cleanup_got"),
    ("slice5index", "slice_index_got"),
    ("panic_fmt", "panic_fmt_got"),
    ("panicking5panic", "panic_got"),
    ("unwrap_failed", "unwrap_failed_got"),
    ("memcpy", "memcpy_got"),
    ("memmove", "memmove_got"),
    ("duration_from_seconds", "duration_from_seconds_got"),
    ("overflowing_add_signed", "naive_time_add_got"),
    ("NaiveDate8add_days", "naive_date_add_got"),
]

TARGETS = [
    {
        "id": "node115-i3917-bridge-w8-34c8cd0",
        "start": 0x34C8CD0,
        "end": 0x34CA290,
        "pkg": "btree_probe",
        "bin": "w8_btree",
        "sym_substr": "insert_recursing",
        "role": "btree::node::Handle::insert_recursing (BTreeMap<EthEventId, DepositVotes72>)",
        "direct_callees": {
            "drop_in_place": None,  # 0x34a6100 currently unregistered on origin/main
            "": [None],             # 0x34a6e70 currently unregistered on origin/main
        },
        "allow_unique_rodata": False,
    },
    {
        "id": "node115-i3917-bridge-w8-34e97b0",
        "start": 0x34E97B0,
        "end": 0x34EAB8E,
        "pkg": "btree_probe",
        "bin": "w8_btree",
        "sym_substr": "insert_recursing",
        "role": "btree::node::Handle::insert_recursing (BTreeMap<WithdrawalKey, VotesUnit>)",
        "direct_callees": {
            "drop_in_place": "drop_votes_unit_34a5c20",
            "": ["drop_votes_unit_row_34a6ad0"],
        },
        "allow_unique_rodata": False,
    },
    {
        "id": "node115-i3917-bridge-w8-34f1740",
        "start": 0x34F1740,
        "end": 0x34F2B05,
        "pkg": "btree_probe",
        "bin": "w8_btree",
        "sym_substr": "insert_recursing",
        "role": "btree::node::Handle::insert_recursing (BTreeMap<WithdrawalKey, VotesSig>)",
        "direct_callees": {
            "drop_in_place": "drop_votes_sig_34a6790",
            "": ["drop_votes_sig_row_34a76d0"],
        },
        "allow_unique_rodata": False,
    },
    {
        "id": "node115-i3917-bridge-w8-4d1f5f0",
        "start": 0x4D1F5F0,
        "end": 0x4D20329,
        "pkg": "btree_probe",
        "bin": "w8_btree",
        "sym_substr": "btree6remove",
        "role": "btree::remove::Handle::fix_node_through_parent (BTreeMap<EthEventId, DepositVotes72>)",
        "direct_callees": {
            "": [
                "btree_stride_4c8ee80",
                "btree_stride_4c9cc30",
                "btree_stride_4c8ee80",
                "btree_stride_4c9cc30",
                "self_drop_eth_dv_4c2cf60",
            ],
        },
        "allow_unique_rodata": False,
    },
    {
        "id": "node115-i3917-bridge-w8-57f2610",
        "start": 0x57F2610,
        "end": 0x57F2826,
        "pkg": "pop_probe",
        "bin": "w8_pop",
        "sym_substr": "pop_front_if_expired",
        "role": "VecDeque<Elem80>::pop_front_if_expired (bridge delayed queue expiration pop)",
        "direct_callees": {},
        "allow_unique_rodata": True,
    },
    {
        "id": "node115-i3917-bridge-w8-4c2cf60",
        "start": 0x4C2CF60,
        "end": 0x4C2CFD3,
        "pkg": "btree_probe",
        "bin": "w8_btree",
        "sym_substr": "EthEventId",
        "role": "core::ptr::drop_in_place<(EthEventId, DepositVotes72)>",
        "direct_callees": {
            "BTreeMap": "btreemap_drop_5250060",
            "VecDeque": "vecdeque_drop_585b2c0",
        },
        "allow_unique_rodata": False,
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

    # Internal same-wave callee (target VA of our own 0x4c2cf60 FDE in this wave)
    w_vas["self_drop_eth_dv_4c2cf60"] = 0x4C2CF60

    # Resolve GOT slots purely from .rela.dyn (R_X86_64_RELATIVE and R_X86_64_GLOB_DAT)
    _, roff, rsz, _, _ = secs[".rela.dyn"]
    _, dynsym_off, _, _, _ = secs[".dynsym"]
    _, dynstr_off, _, _, _ = secs[".dynstr"]
    rel_by_addend: dict[int, list[int]] = {}
    glob_dat: dict[str, int] = {}
    for p in range(0, rsz, 24):
        r_off, r_info, r_add = struct.unpack_from("<QQq", elf, roff + p)
        rtype = r_info & 0xFFFFFFFF
        if rtype == 8:  # R_X86_64_RELATIVE
            rel_by_addend.setdefault(r_add, []).append(r_off)
        elif rtype == 6:  # R_X86_64_GLOB_DAT
            sym_i = r_info >> 32
            st_name = struct.unpack_from("<I", elf, dynsym_off + sym_i * 24)[0]
            sname = elf[dynstr_off + st_name : elf.index(b"\0", dynstr_off + st_name)].decode("utf-8")
            if sname in ("memcpy", "memmove"):
                glob_dat[sname] = r_off

    check("memcpy" in glob_dat and "memmove" in glob_dat, f"Missing memcpy/memmove GLOB_DAT: {glob_dat}")
    w_vas["memcpy_got"] = int(glob_dat["memcpy"])
    w_vas["memmove_got"] = int(glob_dat["memmove"])

    for got_key, fn_key in GOT_FROM_FN.items():
        slots = rel_by_addend.get(w_vas[fn_key], [])
        check(len(slots) == 1, f"Expected unique .rela.dyn GOT slot for {fn_key}, got {slots}")
        w_vas[got_key] = slots[0]

    # Resolve _Unwind_Resume@plt purely from .rela.plt + .dynsym + .dynstr + .plt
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

    # Resolve unique chrono::NaiveDateTime::MAX constant purely from .rodata
    ro_va, ro_off, ro_sz, _, _ = secs[".rodata"]
    ro = elf[ro_off : ro_off + ro_sz]
    needle = struct.pack("<III", 0x7FFFD6DE, 86399, 999999999)
    hits: list[int] = []
    pos = 0
    while True:
        idx = ro.find(needle, pos)
        if idx == -1:
            break
        hits.append(ro_va + idx)
        pos = idx + 1
    check(len(hits) == 1, f"Expected unique NaiveDateTime::MAX in .rodata, found {[hex(h) for h in hits]}")
    w_vas["naive_datetime_max_rodata"] = hits[0]
    return w_vas


def cargo_env() -> dict[str, str]:
    env = dict(os.environ)
    if "CARGO_HOME" not in env and Path("/srv/cargo/registry").is_dir():
        env["CARGO_HOME"] = "/srv/cargo"
    return env


def compile_objects(build_dir: Path, pkg: str, bin_name: str) -> list[tuple[str, bytes, list[dict]]]:
    deps_dir = build_dir / "release" / "deps"
    if deps_dir.is_dir():
        for stale in deps_dir.glob(f"{bin_name}*"):
            if stale.is_file():
                stale.unlink()
    env = cargo_env()
    extra = ["-C", "codegen-units=16", "-C", "save-temps"]
    if pkg == "btree_probe":
        extra = [
            "-C",
            "codegen-units=16",
            "-C",
            "llvm-args=-inline-threshold=225",
            "-C",
            "llvm-args=-import-instr-limit=72",
            "-C",
            "save-temps",
        ]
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
        pkg,
        "--bin",
        bin_name,
        "--",
        *extra,
    ]
    proc = subprocess.run(cmd, cwd=str(ROOT), env=env, capture_output=True, text=True)
    check(proc.returncode == 0, f"cargo rustc ({pkg}/{bin_name}) failed:\n{proc.stdout}\n{proc.stderr}")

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


def predict_reloc_witness(spec: dict, rel: dict, anon_idx: list[int]) -> str | None:
    """Strictly zero-peeking relocation predictor (uses compiled reloc metadata only)."""
    kind = rel["kind"]
    sym = rel["symbol"]
    if kind == 9:  # R_X86_64_GOTPCREL
        for substr, wkey in GOT_SYMBOL_RULES:
            if substr in sym:
                return wkey
        raise RuntimeError(f"Unmapped GOT symbol {sym!r} in {spec['id']}@{rel['offset']}")
    if kind == 4:  # R_X86_64_PLT32
        if sym == "_Unwind_Resume":
            return "unwind_resume_plt"
        dmap = spec["direct_callees"]
        if sym == "":
            seq = dmap.get("", [])
            idx = anon_idx[0]
            anon_idx[0] += 1
            check(idx < len(seq), f"Unexpected anonymous PLT32 reloc #{idx} in {spec['id']}@{rel['offset']}")
            return seq[idx]
        for substr, wkey in dmap.items():
            if substr and substr in sym:
                return wkey
        raise RuntimeError(f"Unmapped PLT32 symbol {sym!r} in {spec['id']}@{rel['offset']}")
    if kind == 2:  # R_X86_64_PC32
        if spec["allow_unique_rodata"] and sym.startswith("anon."):
            return "naive_datetime_max_rodata"
        return None  # Non-unique CGU-local Location or assertion string -> keep as surviving reloc
    raise RuntimeError(f"Unexpected reloc kind {kind} in {spec['id']}@{rel['offset']}")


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

    builds_needed = sorted({(spec["pkg"], spec["bin"]) for spec in TARGETS})
    funcs_by_key1: dict[tuple[str, str], list[tuple[str, bytes, list[dict]]]] = {}
    funcs_by_key2: dict[tuple[str, str], list[tuple[str, bytes, list[dict]]]] | None = {} if double_build else None

    with tempfile.TemporaryDirectory(dir=work_dir, prefix="bridge-w8-b1-") as td1:
        for pkg, bin_name in builds_needed:
            funcs_by_key1[(pkg, bin_name)] = compile_objects(Path(td1), pkg, bin_name)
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
        with tempfile.TemporaryDirectory(dir=work_dir, prefix="bridge-w8-b2-") as td2:
            for pkg, bin_name in builds_needed:
                funcs_by_key2[(pkg, bin_name)] = compile_objects(Path(td2), pkg, bin_name)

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
        bkey = (spec["pkg"], spec["bin"])
        tbody = elf[text_off + va - text_va : text_off + end - text_va]
        sn, body, rels = select_target(funcs_by_key1[bkey], spec)
        if funcs_by_key2 is not None:
            _sn2, body2, rels2 = select_target(funcs_by_key2[bkey], spec)
            check(body == body2 and rels == rels2, f"Non-deterministic double-build on {spec['id']}")

        rel_mask: set[int] = set()
        for r in rels:
            for k in range(r["width"]):
                rel_mask.add(r["offset"] + k)
        non_reloc_diffs = [i for i in range(sz) if i not in rel_mask and body[i] != tbody[i]]
        check(len(non_reloc_diffs) == 0, f"{spec['id']} has {len(non_reloc_diffs)} non-reloc diffs: {non_reloc_diffs[:10]}")

        placed = bytearray(body)
        placements = []
        remaining_relocs = []
        anon_idx = [0]
        for r in rels:
            wkey = predict_reloc_witness(spec, r, anon_idx)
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
        expected_anons = len(spec["direct_callees"].get("", []))
        check(anon_idx[0] == expected_anons, f"{spec['id']} consumed {anon_idx[0]} anon PLT32 relocs, expected {expected_anons}")

        placed_bytes = bytes(placed)
        rem_mask: set[int] = set()
        for r in remaining_relocs:
            for k in range(r["width"]):
                rem_mask.add(r["offset"] + k)
        post_diffs = [i for i in range(sz) if i not in rem_mask and placed_bytes[i] != tbody[i]]
        check(len(post_diffs) == 0, f"{spec['id']} post-placement diffs: {post_diffs[:10]}")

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
                "cgu": 16,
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
        "packet": "RE-011-i3917-bridge-fde-wave8",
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

    # Zero partial-overlap check strictly against registered research/byte-windows/ (exact-span post-promotion safe)
    existing_spans = [
        (w["start"], w["end"], w["id"])
        for w in windows
        if w.get("target") == "node115" and not w["id"].startswith(WINDOW_PREFIX)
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
            "boundary_basis": "Exact node #115 .text FDE matched by rustc 1.95.0 ThinLTO clean-room rebuild",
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
    with tempfile.NamedTemporaryFile(dir=work_dir, prefix="bridge-w8-reg-", suffix=".json", mode="w", delete=False) as tf:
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
