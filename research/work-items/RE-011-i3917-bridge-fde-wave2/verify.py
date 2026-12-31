#!/usr/bin/env python3
"""Clean-room rustc 1.95.0 ThinLTO + tikv-jemallocator reconstruction and zero-peeking
relocation placement for 5 previously uncompared first-party bridge (#3917) drop FDEs
in Linux x86-64 Node #115.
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

ROOT = Path(__file__).resolve().parents[3]
PACKET_DIR = Path(__file__).resolve().parent
PACKET_REL = PACKET_DIR.relative_to(ROOT).as_posix()
HARNESS_DIR = PACKET_DIR / "bridge_w2_harness"
TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

if str(ROOT / "tools") not in sys.path:
    sys.path.insert(0, str(ROOT / "tools"))
import byte_progress  # noqa: E402

# Non-bridge registered witnesses (all in foundation)
RETIRED_WITNESS_VAS = {"btreemap_drop_5250060": 0x5250060}
WITNESS_IDS = {
    "jemalloc_sdallocx_fn": "node115-native-w3-tls-0320",
    "panic_in_cleanup_fn": "node115-std-1680cab",
    "btreemap_drop_5250060": "node115-upper-twin-5250060",
    "dying_next_51dde40": "node115-w20-sysroot-mono-51dde40",
    "into_iter_drop_393cba0": "node115-rsc-393cba0",
    "vecdeque_drop_4590880": "node115-rsc-4590880",
    "into_iter_drop_393b100": "node115-rsc-393b100",
}

TARGETS = [
    {
        "id": "node115-i3917-bridge-w2-53d9300",
        "start": 0x53D9300,
        "end": 0x53D9373,
        "sym_substr": "main_stub7drop_dv",
        "role": "drop_in_place::<DepositVotes72> (L1Map at +0x28, 96B VecDeque stride)",
        "callee_map": {
            "BTreeMap": "btreemap_drop_5250060",
            "_rjem_sdallocx": "jemalloc_sdallocx_got",
            "_Unwind_Resume": "unwind_resume_plt",
        },
    },
    {
        "id": "node115-i3917-bridge-w2-4df1300",
        "start": 0x4DF1300,
        "end": 0x4DF1378,
        "sym_substr": "main_stub11drop_opt_dv",
        "role": "drop_in_place::<Option<DepositVotes72>> (tag==2 None niche, outlined BTreeMap::drop)",
        "callee_map": {
            "BTreeMap": "btreemap_drop_5250060",
            "_rjem_sdallocx": "jemalloc_sdallocx_got",
            "_Unwind_Resume": "unwind_resume_plt",
        },
    },
    {
        "id": "node115-i3917-bridge-w2-5255360",
        "start": 0x5255360,
        "end": 0x52553DE,
        "sym_substr": "IntoIter$LT$K$C$V$C$A$GT$$u20$as$u20$core..ops..drop..Drop$GT$4drop",
        "role": "btree_map::IntoIter::<EthEventId, DepositVotes72>::drop",
        "callee_map": {
            "dying_next": "dying_next_51dde40",
            "panic_in_cleanup": "panic_in_cleanup_got",
            "_Unwind_Resume": "unwind_resume_plt",
        },
    },
    {
        "id": "node115-i3917-bridge-w2-3d02a90",
        "start": 0x3D02A90,
        "end": 0x3D02B65,
        "sym_substr": "main_stub18drop_opt_dv_single",
        "role": "drop_in_place::<Option<DepositVotes72>> (inlined BTreeMap::drop calling IntoIter::drop)",
        "callee_map": {
            "IntoIter": "into_iter_drop_393cba0",
            "_rjem_sdallocx": "jemalloc_sdallocx_got",
            "_Unwind_Resume": "unwind_resume_plt",
        },
    },
    {
        "id": "node115-i3917-bridge-w2-3d00060",
        "start": 0x3D00060,
        "end": 0x3D0013A,
        "sym_substr": "main_stub21drop_opt_l1map_single",
        "role": "drop_in_place::<Option<L1Map<BridgeReqKey, InnerVal64>>> (0x8000000000000001 None niche)",
        "callee_map": {
            "VecDeque": "vecdeque_drop_4590880",
            "IntoIter": "into_iter_drop_393b100",
            "_rjem_sdallocx": "jemalloc_sdallocx_got",
            "_Unwind_Resume": "unwind_resume_plt",
        },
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
        nm_i, st, _sf, va, off, sz, link, _info, _align, esz = struct.unpack_from("<IIQQQQIIQQ", elf, o)
        end = elf.index(b"\0", shstr_off + nm_i)
        out[elf[shstr_off + nm_i : end].decode("utf-8")] = (va, off, sz, link, esz)
    return out


def resolve_witnesses(elf: bytes, secs: dict[str, tuple[int, int, int, int, int]], windows: list[dict]) -> dict[str, int]:
    by_id = {w["id"]: w for w in windows if w.get("target") == "node115"}
    w_vas: dict[str, int] = {}
    for key, wid in WITNESS_IDS.items():
        if wid not in by_id and key in RETIRED_WITNESS_VAS:
            # The twin window was retired under rule (h); only the callee VA is needed here.
            w_vas[key] = RETIRED_WITNESS_VAS[key]
            continue
        check(wid in by_id, f"Missing registered witness {wid}")
        w = by_id[wid]
        check(w.get("component") != "bridge", f"Witness {wid} must be non-bridge")
        w_vas[key] = int(w["start"])

    # Resolve GOT slots from unique R_X86_64_RELATIVE (.rela.dyn) entries matching registered function VAs
    _, roff, rsz, _, _ = secs[".rela.dyn"]
    rel_by_addend: dict[int, list[int]] = {}
    for p in range(0, rsz, 24):
        r_off, r_info, r_add = struct.unpack_from("<QQq", elf, roff + p)
        if (r_info & 0xFFFFFFFF) == 8:  # R_X86_64_RELATIVE
            rel_by_addend.setdefault(r_add, []).append(r_off)

    sd_slots = rel_by_addend.get(w_vas["jemalloc_sdallocx_fn"], [])
    check(len(sd_slots) == 1, f"Expected unique .rela.dyn GOT slot for _rjem_sdallocx, got {sd_slots}")
    w_vas["jemalloc_sdallocx_got"] = sd_slots[0]

    pic_slots = rel_by_addend.get(w_vas["panic_in_cleanup_fn"], [])
    check(len(pic_slots) == 1, f"Expected unique .rela.dyn GOT slot for panic_in_cleanup, got {pic_slots}")
    w_vas["panic_in_cleanup_got"] = pic_slots[0]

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
    return w_vas


def cargo_env() -> dict[str, str]:
    env = dict(os.environ)
    if "CARGO_HOME" not in env and Path("/srv/cargo/registry").is_dir():
        env["CARGO_HOME"] = "/srv/cargo"
    return env


def compile_objects(build_dir: Path) -> list[tuple[str, bytes, list[dict]]]:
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
        "--",
        "-C",
        "save-temps",
    ]
    proc = subprocess.run(cmd, cwd=str(ROOT), env=env, capture_output=True, text=True)
    check(proc.returncode == 0, f"cargo rustc failed:\n{proc.stdout}\n{proc.stderr}")

    deps = build_dir / "release" / "deps"
    objs = sorted(deps.glob("main_stub-*.main_stub.*.rcgu.o"))
    check(len(objs) > 0, f"No main_stub CGU objects found in {deps}")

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

        # Parse symtab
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

    if test_rust:
        with tempfile.TemporaryDirectory(dir=work_dir, prefix="bridge-w2-test-") as td:
            proc = subprocess.run(
                [
                    "cargo",
                    "+1.95.0",
                    "test",
                    "--offline",
                    "--locked",
                    "--manifest-path",
                    str(HARNESS_DIR / "Cargo.toml"),
                    "--target-dir",
                    td,
                ],
                cwd=str(ROOT),
                env=cargo_env(),
                capture_output=True,
                text=True,
            )
            check(proc.returncode == 0, f"cargo test failed:\n{proc.stdout}\n{proc.stderr}")

    with tempfile.TemporaryDirectory(dir=work_dir, prefix="bridge-w2-b1-") as td1:
        funcs1 = compile_objects(Path(td1))

    funcs2 = None
    if double_build:
        with tempfile.TemporaryDirectory(dir=work_dir, prefix="bridge-w2-b2-") as td2:
            funcs2 = compile_objects(Path(td2))

    def select_target(funcs: list[tuple[str, bytes, list[dict]]], spec: dict) -> tuple[str, bytes, list[dict]]:
        sz = spec["end"] - spec["start"]
        matches = [
            (sn, body, rels)
            for sn, body, rels in funcs
            if len(body) == sz and spec["sym_substr"] in sn
        ]
        # Deduplicate identical compiled bodies across CGUs if any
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
        tbody = elf[text_off + va - text_va : text_off + end - text_va]
        sn, body, rels = select_target(funcs1, spec)
        if funcs2 is not None:
            _sn2, body2, rels2 = select_target(funcs2, spec)
            check(body == body2 and rels == rels2, f"Non-deterministic double-build on {spec['id']}")

        # Check 0 non-relocation diffs BEFORE placing any relocations
        rel_mask: set[int] = set()
        for r in rels:
            for k in range(r["width"]):
                rel_mask.add(r["offset"] + k)
        non_reloc_diffs = [i for i in range(sz) if i not in rel_mask and body[i] != tbody[i]]
        check(len(non_reloc_diffs) == 0, f"{spec['id']} has {len(non_reloc_diffs)} non-reloc diffs: {non_reloc_diffs[:10]}")

        # Zero-peeking relocation placement
        placed = bytearray(body)
        placements = []
        remaining_relocs = []
        for r in rels:
            matched_wkey = None
            for substr, wkey in spec["callee_map"].items():
                if substr in r["symbol"]:
                    matched_wkey = wkey
                    break
            if matched_wkey is not None:
                check(r["width"] == 4 and r["kind"] in (2, 4, 9, 41, 42), f"Unexpected reloc kind {r}")
                target_va = witnesses[matched_wkey]
                disp = target_va + r["addend"] - (va + r["offset"])
                packed = struct.pack("<i", disp)
                placed[r["offset"] : r["offset"] + 4] = packed
                # Negative control: +8 B target-VA shift must NOT match target bytes
                shifted = struct.pack("<i", disp + 8)
                check(shifted != tbody[r["offset"] : r["offset"] + 4], f"+8B shift control failed on {spec['id']}@{r['offset']}")
                placements.append(
                    {
                        "offset": r["offset"],
                        "kind": r["kind"],
                        "width": r["width"],
                        "addend": r["addend"],
                        "witness": matched_wkey,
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
        # Every placed relocation must match target bytes strictly (zero peeking!)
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
        "packet": "RE-011-i3917-bridge-fde-wave2",
        "component": "bridge",
        "issue": 3917,
        "target": TARGET_REL,
        "target_sha256": TARGET_SHA,
        "witnesses": {k: {"va": v, "window_id": WITNESS_IDS.get(k)} for k, v in sorted(witnesses.items())},
        "summary": {
            "window_count": len(records),
            "total_bytes": total_bytes,
            "total_raw_equal_bytes": total_raw_eq,
            "raw_equal_pct": round(100.0 * total_raw_eq / total_bytes, 2),
            "raw_equal_windows": sum(1 for r in records if r["relocations_remaining"] == 0),
            "relocations_placed": total_placed_relocs,
            "relocations_remaining": total_remaining_relocs,
            "non_reloc_diffs": 0,
            "unlinked_bin_sha256": sha256_bytes(unlinked_blob),
            "placed_bin_sha256": sha256_bytes(placed_blob),
        },
        "records": records,
    }
    comp_bytes = (json.dumps(comparison, indent=2, sort_keys=True) + "\n").encode("utf-8")

    if write:
        (PACKET_DIR / "unlinked.bin").write_bytes(unlinked_blob)
        (PACKET_DIR / "placed.bin").write_bytes(placed_blob)
        (PACKET_DIR / "comparison.json").write_bytes(comp_bytes)
    else:
        check((PACKET_DIR / "unlinked.bin").read_bytes() == unlinked_blob, "unlinked.bin mismatch")
        check((PACKET_DIR / "placed.bin").read_bytes() == placed_blob, "placed.bin mismatch")
        check((PACKET_DIR / "comparison.json").read_bytes() == comp_bytes, "comparison.json mismatch")

    # Verify zero overlap against every non-self registered node115 window in the sharded registry (post-promotion safe)
    for rec in records:
        rs, re_ = rec["start"], rec["end"]
        for w in windows:
            if w.get("target") != "node115" or w["id"].startswith("node115-i3917-bridge-w2-"):
                continue
            ws, we = w["start"], w["end"]
            check(re_ <= ws or rs >= we, f"Wave 2 window {rec['id']} overlaps {w['id']} ({ws:#x}..{we:#x})")

    # Staged byte_progress.load_coverage verification inside ignored work/
    with tempfile.TemporaryDirectory(dir=work_dir, prefix="bridge-w2-cov-") as td:
        staged_wins = []
        for idx, rec in enumerate(records):
            win = {
                "id": rec["id"],
                "target": "node115",
                "component": "bridge",
                "evidence": f"{PACKET_REL}/comparison.json",
                "start": rec["start"],
                "end": rec["end"],
                "target_body_sha256": rec["target_body_sha256"],
                "source": {
                    "path": f"{PACKET_REL}/placed.bin",
                    "encoding": "binary",
                    "offset": rec["source_offset"],
                    "body_sha256": rec["source_body_sha256"],
                },
            }
            if rec["relocations"]:
                win["relocations"] = {
                    "path": f"{PACKET_REL}/comparison.json",
                    "pointer": ["records", idx, "relocations"],
                }
            staged_wins.append(win)
        staged = {
            "schema_version": 1,
            "targets": {"node115": registry["targets"]["node115"]},
            "evidence_sha256": {
                f"{PACKET_REL}/placed.bin": sha256_bytes(placed_blob),
                f"{PACKET_REL}/comparison.json": sha256_bytes(comp_bytes),
            },
            "windows": staged_wins,
        }
        reg_path = Path(td) / "staged-byte-windows.json"
        reg_path.write_text(json.dumps(staged, sort_keys=True), encoding="utf-8")
        cov = byte_progress.load_coverage(
            ROOT,
            str(reg_path.relative_to(ROOT)),
            json.loads((ROOT / "research/components.json").read_text(encoding="utf-8"))["components"],
        )
        bcov = cov["components"]["bridge"]
        check(bcov["windows"] == len(records), f"Expected {len(records)} staged windows, got {bcov['windows']}")
        check(bcov["bytes"] == total_bytes, f"Expected {total_bytes} staged B, got {bcov['bytes']}")
        check(bcov["raw_equal_bytes"] == total_raw_eq, f"Expected {total_raw_eq} raw-equal B, got {bcov['raw_equal_bytes']}")
        check(
            bcov["equal_non_relocation_bytes"] == bcov["non_relocation_bytes"],
            f"Expected equal_non_reloc == non_reloc, got {bcov['equal_non_relocation_bytes']} vs {bcov['non_relocation_bytes']}",
        )
        check(
            bcov["relocation_qualified_windows"] == len(records),
            f"Expected {len(records)} relocation-qualified windows, got {bcov['relocation_qualified_windows']}",
        )

    return comparison


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--double-build", action="store_true")
    parser.add_argument("--test-rust", action="store_true")
    args = parser.parse_args()
    comp = build_and_verify(write=args.write, double_build=args.double_build, test_rust=args.test_rust)
    s = comp["summary"]
    print(
        f"VERIFIED RE-011-i3917-bridge-fde-wave2: {s['window_count']} FDEs, "
        f"{s['total_raw_equal_bytes']}/{s['total_bytes']} B ({s['raw_equal_pct']}% raw-equal), "
        f"{s['relocations_placed']}/{s['relocations_placed'] + s['relocations_remaining']} relocs placed, 0 diffs"
    )


if __name__ == "__main__":
    main()
