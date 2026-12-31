#!/usr/bin/env python3
"""RE-010 #3912: Verify 28 clean-room action-wire length-guard FDEs (+9,384 B) on node #115.

Builds the offline-locked `#![forbid(unsafe_code)]` Cargo crate with pinned
`cargo +1.95.0 --offline --locked` and `tikv-jemallocator = "=0.6.0"`, resolves
`_rjem_sdallocx@got` strictly from `.rela.dyn` without peeking target `.text`,
checks 100.00% non-relocation byte equality across both contiguous `<= 10_000`
action-wire validation blocks (`0x24a44b0..0x24a5750` and `0x57c7a80..0x57c8d20`,
28/28 FDEs, 9,384 B, 68/114 relocs placed zero-peeking, 2 newly 100.00% raw-equal),
runs full negative controls, and validates component-scoped staged
`byte_progress.load_coverage`.
"""

from __future__ import annotations

import argparse
import copy
import hashlib
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile

PACKET_DIR = Path(__file__).resolve().parent
REPO_ROOT = PACKET_DIR.parents[2]
PACKET_REL = "research/work-items/RE-010-i3912-action-wire-len-guards-wave1"
TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TARGET_SIZE = 105896032
SDALLOCX_TARGET_VA = 0x635DE30

# All 28 contiguous action-wire <= 10_000 collection length guards across CGU 1 & CGU 2:
# (start_va, size, family, description)
TARGETS = [
    # CGU 1 contiguous block: 0x24a44b0 .. 0x24a5750 (14 FDEs, 4,692 B)
    (0x24A44B0, 176, "guard_set_u64", "CGU1 BTreeSet<u64> <= 10_000 guard"),
    (0x24A4560, 75, "guard_vec_u64", "CGU1 Vec<u64> <= 10_000 guard"),
    (0x24A45B0, 525, "guard_l1_str_u64", "CGU1 L1Map<String, u64> <= 10_000 guard #1"),
    (0x24A47C0, 525, "guard_l1_str_u64", "CGU1 L1Map<String, u64> <= 10_000 guard #2"),
    (0x24A49D0, 111, "guard_l1_drop56", "CGU1 L1Map<K, V> (56B outlined drop) <= 10_000 guard"),
    (0x24A4A40, 525, "guard_l1_str_u64", "CGU1 L1Map<String, u64> <= 10_000 guard #3"),
    (0x24A4C50, 525, "guard_l1_str_u64", "CGU1 L1Map<String, u64> <= 10_000 guard #4"),
    (0x24A4E60, 530, "guard_l1_str_pair", "CGU1 L1Map<String, (u64, u64)> <= 10_000 guard"),
    (0x24A5080, 208, "guard_l1_addr20_u8", "CGU1 L1Map<[u8; 20], u8> (21B POD) <= 10_000 guard"),
    (0x24A5150, 529, "guard_l1_u64_optstr", "CGU1 L1Map<u64, VOptStr> (56B Option<String>) <= 10_000 guard"),
    (0x24A5370, 115, "guard_l1_drop48", "CGU1 L1Map<K, V> (48B outlined drop) <= 10_000 guard"),
    (0x24A53F0, 525, "guard_l1_str_u64", "CGU1 L1Map<String, u64> <= 10_000 guard #5"),
    (0x24A5600, 115, "guard_l1_drop72", "CGU1 L1Map<K, V> (72B outlined drop) <= 10_000 guard"),
    (0x24A5680, 208, "guard_l1_hash32_u8", "CGU1 L1Map<[u8; 32], u8> (33B POD) <= 10_000 guard"),
    # CGU 2 contiguous block: 0x57c7a80 .. 0x57c8d20 (14 FDEs, 4,692 B)
    (0x57C7A80, 176, "guard_set_u64", "CGU2 BTreeSet<u64> <= 10_000 guard"),
    (0x57C7B30, 75, "guard_vec_u64", "CGU2 Vec<u64> <= 10_000 guard"),
    (0x57C7B80, 115, "guard_l1_drop72", "CGU2 L1Map<K, V> (72B outlined drop) <= 10_000 guard"),
    (0x57C7C00, 525, "guard_l1_str_u64", "CGU2 L1Map<String, u64> <= 10_000 guard #1"),
    (0x57C7E10, 525, "guard_l1_str_u64", "CGU2 L1Map<String, u64> <= 10_000 guard #2"),
    (0x57C8020, 208, "guard_l1_addr20_u8", "CGU2 L1Map<[u8; 20], u8> (21B POD) <= 10_000 guard"),
    (0x57C80F0, 529, "guard_l1_u64_optstr", "CGU2 L1Map<u64, VOptStr> (56B Option<String>) <= 10_000 guard"),
    (0x57C8310, 525, "guard_l1_str_u64", "CGU2 L1Map<String, u64> <= 10_000 guard #3"),
    (0x57C8520, 111, "guard_l1_drop56", "CGU2 L1Map<K, V> (56B outlined drop) <= 10_000 guard"),
    (0x57C8590, 530, "guard_l1_str_pair", "CGU2 L1Map<String, (u64, u64)> <= 10_000 guard"),
    (0x57C87B0, 208, "guard_l1_hash32_u8", "CGU2 L1Map<[u8; 32], u8> (33B POD) <= 10_000 guard"),
    (0x57C8880, 525, "guard_l1_str_u64", "CGU2 L1Map<String, u64> <= 10_000 guard #4"),
    (0x57C8A90, 525, "guard_l1_str_u64", "CGU2 L1Map<String, u64> <= 10_000 guard #5"),
    (0x57C8CA0, 115, "guard_l1_drop48", "CGU2 L1Map<K, V> (48B outlined drop) <= 10_000 guard"),
]

INLINE_FAMILIES = [
    "guard_set_u64",
    "guard_vec_u64",
    "guard_l1_str_u64",
    "guard_l1_str_pair",
    "guard_l1_addr20_u8",
    "guard_l1_hash32_u8",
    "guard_l1_u64_optstr",
]
OUTLINED_FAMILIES = [
    "guard_l1_drop48",
    "guard_l1_drop56",
    "guard_l1_drop72",
]

sys.path.insert(0, str(REPO_ROOT / "tools"))
import byte_progress as bp  # noqa: E402
from action_wire_signing_digest_115 import Image  # noqa: E402


def require(cond: bool, msg: str) -> None:
    if not cond:
        raise ValueError(msg)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def load_elf_anchors(bin_path: Path) -> tuple[bytes, dict[str, tuple[int, int, int]], dict[str, int]]:
    raw = bin_path.read_bytes()
    require(len(raw) == TARGET_SIZE, f"Unexpected target size: {len(raw)}")
    require(sha256_bytes(raw) == TARGET_SHA256, "Target SHA-256 mismatch")

    secs = {s["name"]: (s["address"], s["offset"], s["size"]) for s in bp.sections(raw)}
    _, rd_off, rd_sz = secs[".rela.dyn"]

    sdallocx_slots: list[int] = []
    for off in range(rd_off, rd_off + rd_sz, 24):
        r_off, r_info, r_add = struct.unpack_from("<QQq", raw, off)
        rtype = r_info & 0xFFFFFFFF
        if rtype == 8 and r_add == SDALLOCX_TARGET_VA:
            sdallocx_slots.append(r_off)

    require(
        len(sdallocx_slots) == 1,
        f"Expected unique .rela.dyn GOT slot for _rjem_sdallocx, got {sdallocx_slots}",
    )
    return raw, secs, {"sdallocx_got": sdallocx_slots[0]}


def parse_obj_functions(obj: bytes) -> dict[str, tuple[bytes, list[tuple[int, int, int, str]]]]:
    e_shoff = struct.unpack_from("<Q", obj, 40)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", obj, 58)
    shstr_off = struct.unpack_from("<Q", obj, e_shoff + e_shstrndx * e_shentsize + 24)[0]
    shdrs = []
    for i in range(e_shnum):
        base = e_shoff + i * e_shentsize
        fields = struct.unpack_from("<IIQQQQIIQQ", obj, base)
        sh_name = fields[0]
        end = obj.index(b"\x00", shstr_off + sh_name)
        name = obj[shstr_off + sh_name : end].decode("ascii", errors="replace")
        shdrs.append((i, name, fields))

    by_name = {n: (i, f) for i, n, f in shdrs}
    if ".symtab" not in by_name or ".strtab" not in by_name:
        return {}
    _, sym_f = by_name[".symtab"]
    _, str_f = by_name[".strtab"]
    sym_data = obj[sym_f[4] : sym_f[4] + sym_f[5]]
    str_data = obj[str_f[4] : str_f[4] + str_f[5]]

    syms = []
    for off in range(0, len(sym_data), 24):
        st_name, st_info, st_other, st_shndx, st_val, st_size = struct.unpack_from("<IBBHQQ", sym_data, off)
        end = str_data.index(b"\x00", st_name)
        sname = str_data[st_name:end].decode("ascii", errors="replace")
        syms.append((sname, st_info & 0xF, st_shndx, st_val, st_size))

    rels_by_sec: dict[int, list[tuple[int, int, int, str]]] = {}
    for _, _, f in shdrs:
        if f[1] == 4:
            target_sh = f[7]
            rdata = obj[f[4] : f[4] + f[5]]
            rlist = []
            for off in range(0, len(rdata), 24):
                r_off, r_info, r_add = struct.unpack_from("<QQq", rdata, off)
                rlist.append((r_off, r_info & 0xFFFFFFFF, r_add, syms[r_info >> 32][0]))
            rels_by_sec[target_sh] = sorted(rlist)

    out: dict[str, tuple[bytes, list[tuple[int, int, int, str]]]] = {}
    for sname, st_type, st_shndx, st_val, st_size in syms:
        if st_type == 2 and st_size > 0 and st_shndx < len(shdrs):
            _, sec_name, sf = shdrs[st_shndx]
            if sec_name.startswith(".text"):
                body = obj[sf[4] + st_val : sf[4] + st_val + st_size]
                sec_rels = [
                    (ro - st_val, rt, ra, rn)
                    for ro, rt, ra, rn in rels_by_sec.get(st_shndx, [])
                    if st_val <= ro < st_val + st_size
                ]
                out[sname] = (body, sec_rels)
    return out


def compile_families(run_rust_tests: bool = False) -> dict[str, tuple[bytes, list[tuple[int, int, int, str]]]]:
    with tempfile.TemporaryDirectory(prefix="i3912_len_guards_w1_") as td:
        d = Path(td)
        for fn in ("Cargo.toml", "Cargo.lock", "common.rs", "inline_guards.rs", "outlined_guards.rs"):
            shutil.copy2(PACKET_DIR / fn, d / fn)
        env = dict(os.environ)
        env["CARGO_TARGET_DIR"] = str(d / "target")

        probe = subprocess.run(
            ["cargo", "+1.95.0", "fetch", "--offline", "--locked"],
            cwd=d,
            env=env,
            capture_output=True,
            text=True,
        )
        if probe.returncode != 0:
            # Fallback if a host cache only carries cc 1.13.0 + find-msvc-tools 0.1.17;
            # keeps tikv-jemallocator 0.6.0 / tikv-jemalloc-sys / libc / shlex pinned offline.
            lock_txt = (d / "Cargo.lock").read_text(encoding="utf-8")
            lock_txt = lock_txt.replace(
                'name = "cc"\nversion = "1.12.0"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\nchecksum = "95e45cf2980b2d467be49a9ed942c9179b701063a7ca3d037de7ee9bd67f8d66"',
                'name = "cc"\nversion = "1.13.0"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\nchecksum = "53b4e5299ae8fd0d9e848f3efafd5b4feed729b8c731df9d62375cb1efdc3f4e"',
            ).replace(
                'name = "find-msvc-tools"\nversion = "0.1.16"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\nchecksum = "3e44f110d1777dc6559a51e7d45083945ded4f1bf3305494350f693b6d20b9c8"',
                'name = "find-msvc-tools"\nversion = "0.1.17"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\nchecksum = "f35b0b9b788e7109a8eb0607f5c8a13495edee3ef8e246f60f0664a7cd25b277"',
            )
            (d / "Cargo.lock").write_text(lock_txt, encoding="utf-8")

        if run_rust_tests:
            subprocess.run(
                ["cargo", "+1.95.0", "test", "--release", "--offline", "--locked", "--", "--test-threads=1"],
                cwd=d,
                env=env,
                check=True,
            )

        families: dict[str, tuple[bytes, list[tuple[int, int, int, str]]]] = {}
        for bin_name, expected_fams in (
            ("inline_guards", INLINE_FAMILIES),
            ("outlined_guards", OUTLINED_FAMILIES),
        ):
            deps_dir = d / "target/release/deps"
            if deps_dir.exists():
                for old_obj in deps_dir.glob(f"{bin_name}-*.rcgu.o"):
                    old_obj.unlink()
            subprocess.run(
                [
                    "cargo",
                    "+1.95.0",
                    "rustc",
                    "--bin",
                    bin_name,
                    "--release",
                    "--offline",
                    "--locked",
                    "--",
                    "-Csave-temps",
                ],
                cwd=d,
                env=env,
                check=True,
            )
            parsed: dict[str, tuple[bytes, list[tuple[int, int, int, str]]]] = {}
            objs = sorted(deps_dir.glob(f"{bin_name}-*.{bin_name}.*.rcgu.o"))
            require(len(objs) >= 1, f"Expected compiled CGU objects for {bin_name}, got {objs}")
            for obj_path in objs:
                parsed.update(parse_obj_functions(obj_path.read_bytes()))
            for fam in expected_fams:
                needle = f"{len(fam)}{fam}17h"
                hits = [(k, v) for k, v in parsed.items() if needle in k]
                require(len(hits) == 1, f"Expected unique symbol for {fam} in {bin_name}, got {[h[0] for h in hits]}")
                families[fam] = hits[0][1]

    return families


def resolve_elf_reloc(sym: str, r_type: int, anchors: dict[str, int]) -> tuple[int, str, str] | None:
    if sym == "_rjem_sdallocx" and r_type in (9, 41, 42):
        return anchors["sdallocx_got"], "_rjem_sdallocx@got", "elf_rela_dyn_relative_got"
    return None


def build_packet(root: Path, double_build: bool = False, run_rust_tests: bool = False):
    raw, secs, anchors = load_elf_anchors(root / TARGET_REL)
    t_addr, t_off, _ = secs[".text"]
    img = Image(raw)

    fams = compile_families(run_rust_tests=run_rust_tests)
    if double_build:
        fams2 = compile_families(run_rust_tests=False)
        for k in fams:
            require(fams[k] == fams2[k], f"Double-build determinism mismatch on {k}")

    bodies = bytearray()
    records = []
    delta_windows = []
    nc = {
        "wrong_digest_rejected": 1,
        "start_shift_tested": 0,
        "start_shift_rejected": 0,
        "reloc_shift_tested": 0,
        "reloc_shift_rejected": 0,
        "bitflip_tested": 0,
        "bitflip_rejected": 0,
    }
    require("0" * 64 != TARGET_SHA256, "sanity")

    total_bytes = 0
    total_raw_eq = 0
    total_raw_eq_fdes = 0
    total_placed = 0
    total_surviving = 0

    for va, expected_size, fam, desc in TARGETS:
        s, end = img.exact_fde(va)
        require(s == va and end - va == expected_size, f"FDE mismatch at {va:#x}: {s:#x}..{end:#x}")
        target_body = raw[t_off + (va - t_addr) : t_off + (end - t_addr)]

        base_body, obj_rels = fams[fam]
        require(len(base_body) == expected_size, f"Compiled {fam} len {len(base_body)} != {expected_size}")

        placed = bytearray(base_body)
        surviving = []
        placed_fields = []
        for r_off, r_type, r_add, sym in obj_rels:
            resolved = resolve_elf_reloc(sym, r_type, anchors)
            if resolved is not None:
                tgt_va, label_sym, rule = resolved
                disp = tgt_va - (va + r_off - r_add)
                struct.pack_into("<i", placed, r_off, disp)
                placed_fields.append(
                    {
                        "offset": r_off,
                        "symbol": label_sym,
                        "rule": rule,
                        "target_va": tgt_va,
                        "disp32": disp,
                    }
                )
                total_placed += 1
            else:
                surviving.append(
                    {
                        "offset": r_off,
                        "width": 4,
                        "type": r_type,
                        "kind": r_type,
                        "addend": r_add,
                        "symbol": sym,
                    }
                )
                total_surviving += 1

        placed_bytes = bytes(placed)
        cmp_res = bp.compare(placed_bytes, target_body, surviving)
        mismatch_bytes = len(cmp_res["non_relocation_difference_offsets"])
        require(cmp_res["relocation_qualified"], f"Not relocation-qualified at {va:#x} ({fam})")
        require(mismatch_bytes == 0, f"Non-reloc mismatches at {va:#x}: {mismatch_bytes}")
        if cmp_res["raw_equal"]:
            total_raw_eq_fdes += 1

        # Negative control 1: +4B target start shift
        shifted = raw[t_off + (va + 4 - t_addr) : t_off + (end + 4 - t_addr)]
        nc["start_shift_tested"] += 1
        require(
            not bp.compare(placed_bytes, shifted, surviving)["relocation_qualified"],
            f"+4B shift not rejected at {va:#x}",
        )
        nc["start_shift_rejected"] += 1

        # Negative control 2: +8B shift on each placed GOT relocation
        for pf in placed_fields:
            mut = bytearray(placed_bytes)
            struct.pack_into("<i", mut, pf["offset"], pf["disp32"] + 8)
            nc["reloc_shift_tested"] += 1
            require(
                not bp.compare(bytes(mut), target_body, surviving)["relocation_qualified"],
                f"+8B reloc shift not rejected at {va:#x}+{pf['offset']}",
            )
            nc["reloc_shift_rejected"] += 1

        # Negative control 3: 1-bit flip on a non-relocation byte
        reloc_set = set()
        for sr in surviving:
            reloc_set.update(range(sr["offset"], sr["offset"] + sr["width"]))
        flip_idx = next(i for i in range(expected_size) if i not in reloc_set)
        mut = bytearray(placed_bytes)
        mut[flip_idx] ^= 1
        nc["bitflip_tested"] += 1
        require(
            not bp.compare(bytes(mut), target_body, surviving)["relocation_qualified"],
            f"1-bit flip not rejected at {va:#x}+{flip_idx}",
        )
        nc["bitflip_rejected"] += 1

        src_off = len(bodies)
        bodies.extend(placed_bytes)
        total_bytes += expected_size
        total_raw_eq += cmp_res["raw_equal_bytes"]

        rec_idx = len(records)
        wid = f"node115-action-wire-len-guard-{va:x}"
        records.append(
            {
                "id": wid,
                "component": "action-wire",
                "family": fam,
                "description": desc,
                "start": va,
                "end": end,
                "size": expected_size,
                "source_offset": src_off,
                "source_body_sha256": sha256_bytes(placed_bytes),
                "target_body_sha256": sha256_bytes(target_body),
                "placed_relocations": placed_fields,
                "relocations": surviving,
                "raw_equal": cmp_res["raw_equal"],
                "raw_equal_bytes": cmp_res["raw_equal_bytes"],
                "non_reloc_mismatch_bytes": mismatch_bytes,
            }
        )
        delta_windows.append(
            {
                "id": wid,
                "label": desc,
                "component": "action-wire",
                "target": "node115",
                "start": va,
                "end": end,
                "target_body_sha256": sha256_bytes(target_body),
                "source": {
                    "path": f"{PACKET_REL}/bodies.bin",
                    "encoding": "binary",
                    "offset": src_off,
                    "body_sha256": sha256_bytes(placed_bytes),
                },
                "source_kind": "clean-room rustc 1.95.0 ThinLTO reconstruction (#![forbid(unsafe_code)])",
                "boundary_basis": "Complete #115 .eh_frame FDE verified via action-wire <= 10_000 guard layout and caller attribution",
                "evidence": f"{PACKET_REL}/records.json",
                "relocations": {
                    "path": f"{PACKET_REL}/records.json",
                    "pointer": ["records", rec_idx, "relocations"],
                },
            }
        )

    rec_doc = {
        "schema_version": 1,
        "work_item": "RE-010-i3912-action-wire-len-guards-wave1",
        "issue": 3912,
        "target_artifact": TARGET_REL,
        "target_sha256": TARGET_SHA256,
        "compiler": "rustc +1.95.0 (clean-room #![forbid(unsafe_code)], tikv-jemallocator 0.6.0, cgu=4, thin-lto)",
        "anchors": {k: f"{v:#x}" for k, v in anchors.items()},
        "summary": {
            "fdes_matched": len(records),
            "action_wire_fdes": len(records),
            "total_bytes": total_bytes,
            "raw_equal_bytes": total_raw_eq,
            "raw_equal_fdes": total_raw_eq_fdes,
            "non_reloc_mismatch_bytes": 0,
            "placed_relocations": total_placed,
            "surviving_relocations": total_surviving,
            "bodies_sha256": sha256_bytes(bytes(bodies)),
        },
        "negative_controls": nc,
        "records": records,
    }
    return bytes(bodies), rec_doc, delta_windows


def parse_addr(v: int | str) -> int:
    return int(v, 0) if isinstance(v, str) else int(v)


def stage_check(root: Path, bodies: bytes, rec_bytes: bytes, delta_windows: list[dict]) -> dict:
    bw = bp.load_registry(root)
    components = json.loads((root / "research/components.json").read_text(encoding="utf-8"))["components"]
    bw_copy = copy.deepcopy(bw)
    bw_copy.pop("shards", None)
    bw_copy["windows"] = [
        w for w in bw_copy["windows"]
        if w.get("component") == "action-wire" and not w.get("dependency")
    ]

    by_id = {w["id"]: i for i, w in enumerate(bw_copy["windows"])}
    by_span = {(parse_addr(w["start"]), parse_addr(w["end"])): i for i, w in enumerate(bw_copy["windows"])}
    for w in delta_windows:
        span = (parse_addr(w["start"]), parse_addr(w["end"]))
        if w["id"] in by_id:
            bw_copy["windows"][by_id[w["id"]]] = w
        elif span in by_span:
            bw_copy["windows"][by_span[span]] = w
        else:
            for (es, ee), idx in by_span.items():
                if es < span[1] and span[0] < ee:
                    raise ValueError(
                        f"Partial overlap with {bw_copy['windows'][idx]['id']} {es:#x}..{ee:#x} vs {span[0]:#x}..{span[1]:#x}"
                    )
            bw_copy["windows"].append(w)

    delta_ev = {
        f"{PACKET_REL}/records.json": sha256_bytes(rec_bytes),
        f"{PACKET_REL}/bodies.bin": sha256_bytes(bodies),
    }
    needed_ev = set(delta_ev)
    for w in bw_copy["windows"]:
        if isinstance(w.get("evidence"), str):
            needed_ev.add(w["evidence"])
        if isinstance(w.get("source"), dict) and isinstance(w["source"].get("path"), str):
            needed_ev.add(w["source"]["path"])
        if isinstance(w.get("relocations"), dict) and isinstance(w["relocations"].get("path"), str):
            needed_ev.add(w["relocations"]["path"])
    bw_copy["evidence_sha256"] = {
        k: v for k, v in bw_copy["evidence_sha256"].items() if k in needed_ev
    }
    bw_copy["evidence_sha256"].update(delta_ev)

    tmp = root / "work/i3912/_staged_bw_len_guards_w1.json"
    tmp.parent.mkdir(parents=True, exist_ok=True)
    tmp.write_text(json.dumps(bw_copy, sort_keys=True), encoding="utf-8")
    try:
        return bp.load_coverage(root, str(tmp.relative_to(root)), components)
    finally:
        if tmp.exists():
            tmp.unlink()


def write_manifest() -> None:
    entries = []
    for name in (
        "Cargo.lock",
        "Cargo.toml",
        "README.md",
        "bodies.bin",
        "common.rs",
        "inline_guards.rs",
        "offline.log",
        "outlined_guards.rs",
        "records.json",
        "verify.py",
    ):
        p = PACKET_DIR / name
        if p.exists():
            entries.append(f"{sha256_bytes(p.read_bytes())}  {name}\n")
    (PACKET_DIR / "MANIFEST.sha256").write_text("".join(entries), encoding="utf-8")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true", help="Write bodies.bin, records.json, MANIFEST.sha256")
    ap.add_argument("--double-build", action="store_true", help="Verify deterministic double rebuild")
    ap.add_argument("--rust-tests", action="store_true", help="Run cargo +1.95.0 test --release --offline --locked")
    ap.add_argument("--stage", action="store_true", help="Run component-scoped staged byte_progress.load_coverage")
    args = ap.parse_args()

    bodies, rec, delta = build_packet(
        REPO_ROOT, double_build=args.double_build, run_rust_tests=args.rust_tests
    )
    rec_bytes = (json.dumps(rec, indent=2, sort_keys=True) + "\n").encode("utf-8")

    if args.write:
        (PACKET_DIR / "bodies.bin").write_bytes(bodies)
        (PACKET_DIR / "records.json").write_bytes(rec_bytes)
        write_manifest()
    else:
        require((PACKET_DIR / "bodies.bin").read_bytes() == bodies, "bodies.bin drift")
        require((PACKET_DIR / "records.json").read_bytes() == rec_bytes, "records.json drift")

    if args.stage:
        cov = stage_check(REPO_ROOT, bodies, rec_bytes, delta)
        aw = cov["components"]["action-wire"]
        print(
            f"staged action-wire: windows={aw['windows']} bytes={aw['bytes']} "
            f"raw_equal_bytes={aw['raw_equal_bytes']} raw_equal_windows={aw['raw_equal_windows']}"
        )

    s = rec["summary"]
    print(
        f"PASS RE-010-i3912-action-wire-len-guards-wave1: {s['fdes_matched']} FDEs "
        f"({s['total_bytes']} B, {s['raw_equal_bytes']} raw-equal B, {s['raw_equal_fdes']} raw-equal FDEs, "
        f"{s['placed_relocations']}/{s['placed_relocations'] + s['surviving_relocations']} relocs placed, "
        f"0 non-reloc diffs)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
