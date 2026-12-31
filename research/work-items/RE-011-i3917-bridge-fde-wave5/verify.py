#!/usr/bin/env python3
"""Clean-room rustc 1.95.0 ThinLTO + tikv-jemallocator reconstruction and zero-peeking
relocation placement for 4 previously uncompared first-party bridge (#3917) FDEs
(L1Map::remove, L1Map::retain twins, and Vec::spec_from_iter_nested from BTreeMap::IntoIter)
in Node #115.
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
HARNESS_DIR = PACKET_DIR / "bridge_w5_harness"
TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

if str(ROOT / "tools") not in sys.path:
    sys.path.insert(0, str(ROOT / "tools"))
import byte_progress  # noqa: E402

# Already-registered witnesses in research/byte-windows/ (non-bridge + prior merged Bridge Wave 2)
WITNESS_IDS = {
    "jemalloc_malloc_fn": "node115-native-w3-tls-0315",
    "raw_vec_handle_error_fn": "node115-std-141e264",
    "panic_in_cleanup_fn": "node115-std-1680cab",
    "vec_from_btree_addr_val32_5b739c0": "node115-foundation-map-lookup-5b739c0",
    "btree_dying_next_addr_val32_51df810": "node115-w20-sysroot-mono-51df810",
    "btree_dying_next_eth_dv_51dde40": "node115-w20-sysroot-mono-51dde40",
    "drop_dv_51ba1d0": "node115-alt-decode3-51ba1d0",
    "raw_vec_reserve_5963a10": "node115-coll-w12-5963a10",
    "vecdeque_wrap_copy_580d730": "node115-w20-sysroot-mono-580d730",
    "drop_opt_dv_4df1300": "node115-i3917-bridge-w2-4df1300",
    "drop_btree_into_iter_dv_5255360": "node115-i3917-bridge-w2-5255360",
}

GOT_FROM_FN = {
    "jemalloc_malloc_got": "jemalloc_malloc_fn",
    "raw_vec_handle_error_got": "raw_vec_handle_error_fn",
    "panic_in_cleanup_got": "panic_in_cleanup_fn",
}

# Each target lists its exact ordered relocation plan: (expected_sym_substr, expected_kind, witness_key_or_None)
TARGETS = [
    {
        "id": "node115-i3917-bridge-w5-4de0010",
        "start": 0x4DE0010,
        "end": 0x4DE02C3,
        "cgu": 16,
        "bin": "w5_b",
        "sym_substr": "4w5_b13remove_eth_dv",
        "role": "L1Map<EthEventId, DepositVotes72>::remove with < 32 Large->Small demotion",
        "reloc_plan": [
            ("", 4, None),
            ("binary_search_by", 4, None),
            ("SpecFromIterNested", 4, "self_vec_from_btree_5b9ccf0"),
            ("BTreeMap", 4, None),
            ("wrap_copy", 4, "vecdeque_wrap_copy_580d730"),
            ("", 4, "drop_opt_dv_4df1300"),
            ("_Unwind_Resume", 4, "unwind_resume_plt"),
            ("panic_in_cleanup", 9, "panic_in_cleanup_got"),
        ],
    },
    {
        "id": "node115-i3917-bridge-w5-4de15e0",
        "start": 0x4DE15E0,
        "end": 0x4DE1989,
        "cgu": 16,
        "bin": "w5_a",
        "sym_substr": "4w5_a12retain_l1map",
        "role": "L1Map<Address, Val32>::retain(|k, _| keep.contains(k)) with < 32 demotion",
        "reloc_plan": [
            ("retain_mut", 4, None),
            ("SpecFromIterNested", 4, "vec_from_btree_addr_val32_5b739c0"),
            ("dying_next", 4, "btree_dying_next_addr_val32_51df810"),
            ("ExtractIf", 4, None),
            ("SpecFromIterNested", 4, "vec_from_btree_addr_val32_5b739c0"),
            ("dying_next", 4, "btree_dying_next_addr_val32_51df810"),
            ("_Unwind_Resume", 4, "unwind_resume_plt"),
        ],
    },
    {
        "id": "node115-i3917-bridge-w5-4de2a50",
        "start": 0x4DE2A50,
        "end": 0x4DE2DF9,
        "cgu": 16,
        "bin": "w5_a",
        "sym_substr": "4w5_a12retain_l1map",
        "role": "L1Map<Address, Val32>::retain(|k, _| !drop_set.contains(k)) with < 32 demotion",
        "reloc_plan": [
            ("retain_mut", 4, None),
            ("SpecFromIterNested", 4, "vec_from_btree_addr_val32_5b739c0"),
            ("dying_next", 4, "btree_dying_next_addr_val32_51df810"),
            ("ExtractIf", 4, None),
            ("SpecFromIterNested", 4, "vec_from_btree_addr_val32_5b739c0"),
            ("dying_next", 4, "btree_dying_next_addr_val32_51df810"),
            ("_Unwind_Resume", 4, "unwind_resume_plt"),
        ],
    },
    {
        "id": "node115-i3917-bridge-w5-5b9ccf0",
        "start": 0x5B9CCF0,
        "end": 0x5B9CFF5,
        "cgu": 16,
        "bin": "w5_a",
        "sym_substr": "SpecFromIterNested$LT$T$C$I$GT$$GT$9from_iter",
        "role": "Vec<(EthEventId, DepositVotes72)>::spec_from_iter_nested(btree_map::IntoIter)",
        "reloc_plan": [
            ("handle_error", 9, "raw_vec_handle_error_got"),
            ("_rjem_malloc", 9, "jemalloc_malloc_got"),
            ("dying_next", 4, "btree_dying_next_eth_dv_51dde40"),
            ("dying_next", 4, "btree_dying_next_eth_dv_51dde40"),
            ("", 4, "drop_dv_51ba1d0"),
            ("dying_next", 4, "btree_dying_next_eth_dv_51dde40"),
            ("do_reserve_and_handle", 4, "raw_vec_reserve_5963a10"),
            ("IntoIter", 4, "drop_btree_into_iter_dv_5255360"),
            ("panic_in_cleanup", 9, "panic_in_cleanup_got"),
            ("IntoIter", 4, "drop_btree_into_iter_dv_5255360"),
            ("panic_in_cleanup", 9, "panic_in_cleanup_got"),
            ("DropGuard", 4, None),
            ("panic_in_cleanup", 9, "panic_in_cleanup_got"),
            ("drop_in_place", 4, None),
            ("IntoIter", 4, "drop_btree_into_iter_dv_5255360"),
            ("_Unwind_Resume", 4, "unwind_resume_plt"),
            ("panic_in_cleanup", 9, "panic_in_cleanup_got"),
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
    w_vas: dict[str, int] = {}
    for key, wid in WITNESS_IDS.items():
        check(wid in by_id, f"Missing registered witness {wid}")
        check(wid not in self_ids, f"Witness {wid} must not be self")
        w = by_id[wid]
        w_vas[key] = int(w["start"])

    # Resolve GOT slots from unique R_X86_64_RELATIVE (.rela.dyn) entries matching registered function VAs
    _, roff, rsz, _, _ = secs[".rela.dyn"]
    rel_by_addend: dict[int, list[int]] = {}
    for p in range(0, rsz, 24):
        r_off, r_info, r_add = struct.unpack_from("<QQq", elf, roff + p)
        if (r_info & 0xFFFFFFFF) == 8:  # R_X86_64_RELATIVE
            rel_by_addend.setdefault(r_add, []).append(r_off)

    for got_key, fn_key in GOT_FROM_FN.items():
        slots = rel_by_addend.get(w_vas[fn_key], [])
        check(len(slots) == 1, f"Expected unique .rela.dyn GOT slot for {fn_key}, got {slots}")
        w_vas[got_key] = slots[0]

    # Resolve _Unwind_Resume@plt from .rela.plt + .dynsym + .dynstr + .plt
    _, poff, psz, _, _ = secs[".rela.plt"]
    plt_va = secs[".plt"][0]
    _, dynsym_off, _, _, _ = secs[".dynsym"]
    _, dynstr_off, _, _, _ = secs[".dynstr"]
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

    # Intra-packet witness: 0x4de0010 calls our own Wave 5 0x5b9ccf0 FDE
    w_vas["self_vec_from_btree_5b9ccf0"] = 0x5B9CCF0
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

    with tempfile.TemporaryDirectory(dir=work_dir, prefix="bridge-w5-b1-") as td1:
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
        with tempfile.TemporaryDirectory(dir=work_dir, prefix="bridge-w5-b2-") as td2:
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
        check(len(uniq) == 1, f"Expected unique compiled match for {spec['id']} ({sz} B, {spec['sym_substr']}), found {len(uniq)}")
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
        "packet": "RE-011-i3917-bridge-fde-wave5",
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
        if w.get("target") == "node115" and not w["id"].startswith("node115-i3917-bridge-w5-")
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
    with tempfile.NamedTemporaryFile(dir=work_dir, prefix="bridge-w5-reg-", suffix=".json", mode="w", delete=False) as tf:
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
