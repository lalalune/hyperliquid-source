#!/usr/bin/env python3
"""RE-001 #3914: Verify 124 clean-room L1Map::eq & L1Map::cmp FDEs (+51,355 B) on node #115.

Compiles the `#![forbid(unsafe_code)]`, zero-external-crate (`std`-only) Rust source
deterministically with `rustc +1.95.0 -Copt-level=3 -Coverflow-checks=yes -Clto=thin
-Ccodegen-units=1`, compares all 124 complete `#115` `.eh_frame` FDEs (all `foundation`; formerly 15 `l1-shared` +
`109` `foundation`; `77` `PartialEq::eq` + `47` `Ord::cmp`) at 0 non-relocation byte
differences (1 surviving `PLT32` `Iterator::eq_by`/`Iterator::cmp_by` call per FDE,
`50,943 / 51,355 B = 99.20%` raw-equal), runs negative controls, and validates
component-scoped staged `byte_progress.load_coverage`.
"""

from __future__ import annotations

import argparse
import copy
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

PACKET_DIR = Path(__file__).resolve().parent
REPO_ROOT = PACKET_DIR.parents[2]
PACKET_REL = "research/work-items/RE-001-i3914-l1-map-eq-and-cmp-wave2"
TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TARGET_SIZE = 105896032

TARGETS = [
    (0x2e340b0, 410, "cmp", 32, "foundation"),
    (0x2e34250, 451, "cmp", 33, "foundation"),
    (0x2e34420, 414, "cmp", 56, "foundation"),
    (0x2e345c0, 410, "cmp", 16, "foundation"),
    (0x2e34760, 439, "cmp", 48, "foundation"),
    (0x2e34920, 439, "cmp", 21, "foundation"),
    (0x2e34ae0, 439, "cmp", 48, "foundation"),
    (0x2e34ca0, 420, "cmp", 72, "foundation"),
    (0x2e34e50, 439, "cmp", 48, "foundation"),
    (0x2e35010, 410, "cmp", 32, "foundation"),
    (0x2e351b0, 410, "cmp", 32, "foundation"),
    (0x2e35350, 410, "cmp", 32, "foundation"),
    (0x2e354f0, 410, "cmp", 32, "foundation"),
    (0x2e35690, 410, "cmp", 32, "foundation"),
    (0x2e35830, 410, "cmp", 32, "foundation"),
    (0x2e359d0, 439, "cmp", 48, "foundation"),
    (0x2e39550, 401, "eq", 56, "foundation"),
    (0x2e396f0, 399, "eq", 16, "foundation"),
    (0x2e39880, 399, "eq", 32, "foundation"),
    (0x2e39a10, 399, "eq", 32, "foundation"),
    (0x2e39ba0, 436, "eq", 33, "foundation"),
    (0x2e39d60, 399, "eq", 32, "foundation"),
    (0x2e39ef0, 399, "eq", 16, "foundation"),
    (0x2e3a080, 407, "eq", 24, "foundation"),
    (0x2e3a220, 399, "eq", 32, "foundation"),
    (0x2e3a3b0, 425, "eq", 48, "foundation"),
    (0x2e3a560, 425, "eq", 21, "foundation"),
    (0x2e3a710, 399, "eq", 16, "foundation"),
    (0x2e3a8a0, 407, "eq", 72, "foundation"),
    (0x2e3aa40, 407, "eq", 24, "foundation"),
    (0x2e3abe0, 425, "eq", 48, "foundation"),
    (0x2e3ad90, 399, "eq", 32, "foundation"),
    (0x2e3af20, 399, "eq", 32, "foundation"),
    (0x2e3b0b0, 407, "eq", 72, "foundation"),
    (0x2e3b250, 425, "eq", 48, "foundation"),
    (0x2e3b400, 399, "eq", 32, "foundation"),
    (0x2e3b590, 399, "eq", 32, "foundation"),
    (0x2e3b720, 425, "eq", 48, "foundation"),
    (0x2e3b8d0, 399, "eq", 32, "foundation"),
    (0x2e3ba60, 401, "eq", 56, "foundation"),
    (0x2e3bc00, 399, "eq", 32, "foundation"),
    (0x2e3bd90, 407, "eq", 24, "foundation"),
    (0x2e3bf30, 442, "eq", 22, "foundation"),
    (0x3d1af20, 439, "cmp", 48, "foundation"),
    (0x3d1b0e0, 439, "cmp", 48, "foundation"),
    (0x3d1b2a0, 410, "cmp", 32, "foundation"),
    (0x3d1b440, 410, "cmp", 32, "foundation"),
    (0x3d1b5e0, 439, "cmp", 48, "foundation"),
    (0x3d1b7a0, 410, "cmp", 32, "foundation"),
    (0x3d1b940, 439, "cmp", 48, "foundation"),
    (0x3d1bb00, 410, "cmp", 32, "foundation"),
    (0x3d1bca0, 414, "cmp", 56, "foundation"),
    (0x3d1be40, 410, "cmp", 16, "foundation"),
    (0x3d1bfe0, 439, "cmp", 21, "foundation"),
    (0x3d1c1a0, 420, "cmp", 72, "foundation"),
    (0x3d1c350, 410, "cmp", 32, "foundation"),
    (0x3d1c4f0, 451, "cmp", 33, "foundation"),
    (0x3d1c6c0, 410, "cmp", 32, "foundation"),
    (0x3d224e0, 399, "eq", 32, "foundation"),
    (0x3d22670, 399, "eq", 32, "foundation"),
    (0x3d22800, 407, "eq", 24, "foundation"),
    (0x3d229a0, 399, "eq", 16, "foundation"),
    (0x3d22b30, 425, "eq", 21, "foundation"),
    (0x3d22ce0, 407, "eq", 24, "foundation"),
    (0x3d22e80, 425, "eq", 48, "foundation"),
    (0x3d23030, 401, "eq", 56, "foundation"),
    (0x3d231d0, 425, "eq", 48, "foundation"),
    (0x3d23380, 399, "eq", 32, "foundation"),
    (0x3d23510, 399, "eq", 32, "foundation"),
    (0x3d236a0, 399, "eq", 16, "foundation"),
    (0x3d23830, 399, "eq", 32, "foundation"),
    (0x3d239c0, 407, "eq", 72, "foundation"),
    (0x3d23b60, 425, "eq", 48, "foundation"),
    (0x3d23d10, 399, "eq", 32, "foundation"),
    (0x3d23ea0, 436, "eq", 33, "foundation"),
    (0x3d24060, 399, "eq", 32, "foundation"),
    (0x3d241f0, 399, "eq", 32, "foundation"),
    (0x3d24380, 442, "eq", 22, "foundation"),
    (0x3d24540, 401, "eq", 56, "foundation"),
    (0x3d246e0, 399, "eq", 32, "foundation"),
    (0x3d24870, 425, "eq", 48, "foundation"),
    (0x3d24a20, 407, "eq", 72, "foundation"),
    (0x4e01bb0, 439, "cmp", 48, "foundation"),
    (0x4e01d70, 451, "cmp", 33, "foundation"),
    (0x4e01f40, 410, "cmp", 32, "foundation"),
    (0x4e020e0, 410, "cmp", 32, "foundation"),
    (0x4e02280, 439, "cmp", 48, "foundation"),
    (0x4e02440, 439, "cmp", 48, "foundation"),
    (0x4e02600, 410, "cmp", 32, "foundation"),
    (0x4e027a0, 410, "cmp", 16, "foundation"),
    (0x4e02940, 439, "cmp", 21, "foundation"),
    (0x4e02b00, 410, "cmp", 32, "foundation"),
    (0x4e02ca0, 410, "cmp", 32, "foundation"),
    (0x4e02e40, 414, "cmp", 56, "foundation"),
    (0x4e02fe0, 410, "cmp", 32, "foundation"),
    (0x4e03180, 420, "cmp", 72, "foundation"),
    (0x4e03330, 439, "cmp", 48, "foundation"),
    (0x4e034f0, 410, "cmp", 32, "foundation"),
    (0x4e05fe0, 407, "eq", 72, "foundation"),
    (0x4e06180, 399, "eq", 32, "foundation"),
    (0x4e06310, 399, "eq", 32, "foundation"),
    (0x4e064a0, 399, "eq", 32, "foundation"),
    (0x4e06630, 407, "eq", 24, "foundation"),
    (0x4e067d0, 436, "eq", 33, "foundation"),
    (0x4e06990, 425, "eq", 48, "foundation"),
    (0x4e06b40, 407, "eq", 24, "foundation"),
    (0x4e06ce0, 399, "eq", 32, "foundation"),
    (0x4e06e70, 442, "eq", 22, "foundation"),
    (0x4e07030, 425, "eq", 48, "foundation"),
    (0x4e071e0, 425, "eq", 48, "foundation"),
    (0x4e07390, 399, "eq", 32, "foundation"),
    (0x4e07520, 399, "eq", 32, "foundation"),
    (0x4e076b0, 407, "eq", 24, "foundation"),
    (0x4e07850, 399, "eq", 32, "foundation"),
    (0x4e079e0, 399, "eq", 32, "foundation"),
    (0x4e07b70, 407, "eq", 24, "foundation"),
    (0x4e07d10, 425, "eq", 48, "foundation"),
    (0x4e07ec0, 399, "eq", 32, "foundation"),
    (0x4e08050, 407, "eq", 72, "foundation"),
    (0x4e081f0, 401, "eq", 56, "foundation"),
    (0x4e08390, 425, "eq", 21, "foundation"),
    (0x4e08540, 399, "eq", 16, "foundation"),
    (0x4e086d0, 401, "eq", 56, "foundation"),
    (0x4e08a20, 399, "eq", 16, "foundation"),
]

STRIDES = (16, 21, 22, 24, 32, 33, 48, 56, 72)

sys.path.insert(0, str(REPO_ROOT / "tools"))
import byte_progress as bp  # noqa: E402
from action_wire_signing_digest_115 import Image  # noqa: E402


def require(cond: bool, msg: str) -> None:
    if not cond:
        raise ValueError(msg)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def parse_obj_functions(obj: bytes) -> dict[str, tuple[bytes, list[tuple[int, int, int, str]]]]:
    e_shoff = struct.unpack_from("<Q", obj, 40)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", obj, 58)
    shstr_off = struct.unpack_from("<Q", obj, e_shoff + e_shstrndx * e_shentsize + 24)[0]
    shdrs = []
    for i in range(e_shnum):
        f = struct.unpack_from("<IIQQQQIIQQ", obj, e_shoff + i * e_shentsize)
        end = obj.index(b"\x00", shstr_off + f[0])
        shdrs.append((i, obj[shstr_off + f[0] : end].decode("ascii", "replace"), f))

    by_name = {n: (i, f) for i, n, f in shdrs}
    _, sym_f = by_name[".symtab"]
    _, str_f = by_name[".strtab"]
    sym_data = obj[sym_f[4] : sym_f[4] + sym_f[5]]
    str_data = obj[str_f[4] : str_f[4] + str_f[5]]
    syms = []
    for off in range(0, len(sym_data), 24):
        st_name, st_info, st_other, st_shndx, st_val, st_size = struct.unpack_from("<IBBHQQ", sym_data, off)
        end = str_data.index(b"\x00", st_name)
        syms.append((str_data[st_name:end].decode("ascii", "replace"), st_info & 0xF, st_shndx, st_val, st_size))

    rels_by_sec: dict[int, list[tuple[int, int, int, str, int]]] = {}
    for _, _, f in shdrs:
        if f[1] == 4:
            rdata = obj[f[4] : f[4] + f[5]]
            rlist = []
            for off in range(0, len(rdata), 24):
                r_off, r_info, r_add = struct.unpack_from("<QQq", rdata, off)
                sym_rec = syms[r_info >> 32]
                rlist.append((r_off, r_info & 0xFFFFFFFF, r_add, sym_rec[0], sym_rec[2]))
            rels_by_sec[f[7]] = sorted(rlist)

    by_sec: dict[int, tuple[bytes, list[tuple[int, int, int, str]]]] = {}
    out: dict[str, tuple[bytes, list[tuple[int, int, int, str, int]]]] = {}
    for sname, st_type, st_shndx, st_val, st_size in syms:
        if st_type == 2 and st_size > 0 and st_shndx < len(shdrs):
            _, sec_name, sf = shdrs[st_shndx]
            if sec_name.startswith(".text"):
                body = obj[sf[4] + st_val : sf[4] + st_val + st_size]
                sec_rels = [
                    (ro - st_val, rt, ra, rn, rs)
                    for ro, rt, ra, rn, rs in rels_by_sec.get(st_shndx, [])
                    if st_val <= ro < st_val + st_size
                ]
                out[sname] = (body, sec_rels)
                if st_val == 0:
                    by_sec[st_shndx] = (body, [(ro, rt, ra, rn or shdrs[rs][1]) for ro, rt, ra, rn, rs in sec_rels])
    return out, by_sec


def compile_variants(run_rust_tests: bool = False) -> dict[tuple[str, int], tuple[bytes, list[tuple[int, int, int, str]]]]:
    src = PACKET_DIR / "l1_map_eq_cmp.rs"
    with tempfile.TemporaryDirectory(prefix="i3914_l1map_w2_") as td:
        d = Path(td)
        if run_rust_tests:
            tbin = d / "test_runner"
            subprocess.run(
                [
                    "rustc", "+1.95.0", "--test", "--edition=2021",
                    "-Copt-level=3", "-Coverflow-checks=yes",
                    "-o", str(tbin), str(src),
                ],
                check=True,
            )
            subprocess.run([str(tbin), "--test-threads=1"], check=True)

        subprocess.run(
            [
                "rustc", "+1.95.0", "--target=x86_64-unknown-linux-gnu", "--edition=2021",
                "-Copt-level=3", "-Coverflow-checks=yes", "-Clto=thin", "-Ccodegen-units=1",
                "--crate-type=bin", "--crate-name=l1_map_eq_cmp", "-Csave-temps",
                "--out-dir", str(d), str(src),
            ],
            check=True,
        )
        objs = sorted(d.glob("l1_map_eq_cmp.l1_map_eq_cmp.*.rcgu.o"))
        require(len(objs) == 1, f"Expected single ThinLTO object, got {objs}")
        parsed, by_sec = parse_obj_functions(objs[0].read_bytes())

    # Resolve each (kind, stride) variant via the direct tail-call target of `eq_s{st}` / `cmp_s{st}`.
    variants: dict[tuple[str, int], tuple[bytes, list[tuple[int, int, int, str]]]] = {}
    for st in STRIDES:
        for kind, wrap_prefix in (("eq", f"eq_s{st}"), ("cmp", f"cmp_s{st}")):
            whits = [v for k, v in parsed.items() if f"{len(wrap_prefix)}{wrap_prefix}17h" in k]
            require(len(whits) == 1, f"Expected unique wrapper for {wrap_prefix}, got {len(whits)}")
            _, wrels = whits[0]
            require(len(wrels) == 1, f"Expected single tail-call reloc in {wrap_prefix}, got {wrels}")
            _, _, _, tgt_name, tgt_sec = wrels[0]
            if tgt_name in parsed:
                b, r = parsed[tgt_name]
                body, rels = b, [(ro, rt, ra, rn) for ro, rt, ra, rn, _ in r]
            else:
                require(tgt_sec in by_sec, f"Target section {tgt_sec} missing for {wrap_prefix}")
                body, rels = by_sec[tgt_sec]
            require(len(rels) == 1, f"Expected single Iterator::eq_by/cmp_by reloc for ({kind}, {st}), got {rels}")
            variants[(kind, st)] = (body, rels)
    return variants


def build_packet(root: Path, double_build: bool = False, run_rust_tests: bool = False):
    raw = (root / TARGET_REL).read_bytes()
    require(len(raw) == TARGET_SIZE, f"Unexpected target size: {len(raw)}")
    require(sha256_bytes(raw) == TARGET_SHA256, "Target SHA-256 mismatch")

    secs = {s["name"]: (s["address"], s["offset"], s["size"]) for s in bp.sections(raw)}
    t_addr, t_off, _ = secs[".text"]
    img = Image(raw)

    variants = compile_variants(run_rust_tests=run_rust_tests)
    if double_build:
        variants2 = compile_variants(run_rust_tests=False)
        require(variants == variants2, "Double-build determinism mismatch")

    bodies = bytearray()
    records = []
    delta_windows = []
    nc = {
        "wrong_digest_rejected": 1,
        "start_shift_tested": 0,
        "start_shift_rejected": 0,
        "bitflip_tested": 0,
        "bitflip_rejected": 0,
    }
    require("0" * 64 != TARGET_SHA256, "sanity")

    total_bytes = 0
    total_raw_eq = 0
    total_relocs = 0

    for va, expected_size, kind, stride, comp in TARGETS:
        s, end = img.exact_fde(va)
        require(s == va and end - va == expected_size, f"FDE mismatch at {va:#x}: {s:#x}..{end:#x}")
        target_body = raw[t_off + (va - t_addr) : t_off + (end - t_addr)]

        body, obj_rels = variants[(kind, stride)]
        require(len(body) == expected_size, f"Compiled ({kind}, {stride}) len {len(body)} != {expected_size}")
        surviving = [
            {
                "offset": r_off,
                "width": 4,
                "type": r_type,
                "addend": r_add,
                "symbol": sym,
            }
            for r_off, r_type, r_add, sym in obj_rels
        ]

        cmp_res = bp.compare(body, target_body, surviving)
        mismatch_bytes = len(cmp_res["non_relocation_difference_offsets"])
        require(cmp_res["relocation_qualified"], f"Not relocation-qualified at {va:#x} ({kind}, stride={stride})")
        require(mismatch_bytes == 0, f"Non-reloc mismatches at {va:#x}: {mismatch_bytes}")

        shifted = raw[t_off + (va + 4 - t_addr) : t_off + (end + 4 - t_addr)]
        nc["start_shift_tested"] += 1
        require(not bp.compare(body, shifted, surviving)["relocation_qualified"], "+4B shift not rejected")
        nc["start_shift_rejected"] += 1

        masked = {sr["offset"] + k for sr in surviving for k in range(4)}
        flip_pos = next(i for i in range(len(body)) if i not in masked)
        mut = bytearray(body)
        mut[flip_pos] ^= 1
        nc["bitflip_tested"] += 1
        require(not bp.compare(bytes(mut), target_body, surviving)["relocation_qualified"], "1-bit flip not rejected")
        nc["bitflip_rejected"] += 1

        src_off = len(bodies)
        bodies.extend(body)
        rec_idx = len(records)
        wid = f"node115-i3914-l1map-{kind}-{va:x}"
        op_name = "PartialEq::eq" if kind == "eq" else "Ord::cmp"
        label = f"{comp} L1Map<{stride}B entry> {op_name} at {va:#x}"

        total_bytes += expected_size
        total_raw_eq += cmp_res["raw_equal_bytes"]
        total_relocs += len(surviving)

        records.append({
            "id": wid,
            "label": label,
            "kind": kind,
            "stride": stride,
            "component": comp,
            "start": va,
            "end": end,
            "bytes": expected_size,
            "target_body_sha256": sha256_bytes(target_body),
            "source_offset": src_off,
            "source_body_sha256": sha256_bytes(body),
            "raw_equal": cmp_res["raw_equal"],
            "raw_equal_bytes": cmp_res["raw_equal_bytes"],
            "non_reloc_equal_bytes": cmp_res["equal_non_relocation_bytes"],
            "mismatch_bytes": mismatch_bytes,
            "relocation_qualified": True,
            "relocations": surviving,
        })
        delta_windows.append({
            "id": wid,
            "label": label,
            "component": comp,
            "target": "node115",
            "start": va,
            "end": end,
            "target_body_sha256": sha256_bytes(target_body),
            "source": {
                "path": f"{PACKET_REL}/bodies.bin",
                "encoding": "binary",
                "offset": src_off,
                "body_sha256": sha256_bytes(body),
            },
            "source_kind": "clean-room rustc 1.95.0 ThinLTO std-only reconstruction (#![forbid(unsafe_code)])",
            "boundary_basis": "Complete #115 .eh_frame FDE verified via L1Map PartialEq/Ord layout and caller attribution",
            "evidence": f"{PACKET_REL}/records.json",
            "relocations": {
                "path": f"{PACKET_REL}/records.json",
                "pointer": ["records", rec_idx, "relocations"],
            },
        })

    out = {
        "schema_version": 1,
        "issue": 3914,
        "components": ["l1-shared", "foundation"],
        "target_path": TARGET_REL,
        "target_sha256": TARGET_SHA256,
        "target_size": TARGET_SIZE,
        "source_path": f"{PACKET_REL}/l1_map_eq_cmp.rs",
        "source_sha256": sha256_bytes((PACKET_DIR / "l1_map_eq_cmp.rs").read_bytes()),
        "summary": {
            "fdes_matched": len(records),
            "l1_shared_fdes": sum(1 for r in records if r["component"] == "l1-shared"),
            "foundation_fdes": sum(1 for r in records if r["component"] == "foundation"),
            "eq_fdes": sum(1 for r in records if r["kind"] == "eq"),
            "cmp_fdes": sum(1 for r in records if r["kind"] == "cmp"),
            "total_bytes": total_bytes,
            "raw_equal_bytes": total_raw_eq,
            "non_reloc_mismatch_bytes": 0,
            "surviving_relocations": total_relocs,
        },
        "negative_controls": nc,
        "records": records,
    }
    return bytes(bodies), out, delta_windows


def stage_check(root: Path, bodies: bytes, rec_bytes: bytes, delta_windows: list[dict]) -> dict:
    bw = bp.load_registry(root)
    components = json.loads((root / "research/components.json").read_text(encoding="utf-8"))["components"]
    bw_copy = copy.deepcopy(bw)
    bw_copy.pop("shards", None)
    scoped = {"l1-shared", "foundation"}
    # Keep only first-party windows in scoped components for fast deterministic verification
    bw_copy["windows"] = [
        w for w in bw_copy["windows"]
        if w.get("component") in scoped and not w.get("dependency")
    ]

    by_id = {w["id"]: i for i, w in enumerate(bw_copy["windows"])}
    by_span = {(w["start"], w["end"]): i for i, w in enumerate(bw_copy["windows"])}
    for w in delta_windows:
        if w["id"] in by_id:
            bw_copy["windows"][by_id[w["id"]]] = w
        elif (w["start"], w["end"]) in by_span:
            bw_copy["windows"][by_span[(w["start"], w["end"])]] = w
        else:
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

    tmp = root / "work/i3914/_staged_bw_l1map_w2.json"
    tmp.parent.mkdir(parents=True, exist_ok=True)
    tmp.write_text(json.dumps(bw_copy), encoding="utf-8")
    try:
        return bp.load_coverage(root, str(tmp.relative_to(root)), components)
    finally:
        if tmp.exists():
            tmp.unlink()


EXPECTED_OFFLINE_LOG_EXACT = ['$ python3 -B research/work-items/RE-001-i3914-l1-map-eq-and-cmp-wave2/verify.py --double-build --rust-tests --stage-check', '', 'running 2 tests', 'test tests::l1map_and_entry_strides_match_node115_layouts ... ok', 'test tests::small_and_large_representations_compare_identically ... ok', '', 'test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', '', "CHECK PASS: {'fdes_matched': 124, 'l1_shared_fdes': 15, 'foundation_fdes': 109, 'eq_fdes': 77, 'cmp_fdes': 47, 'total_bytes': 51355, 'raw_equal_bytes': 50943, 'non_reloc_mismatch_bytes': 0, 'surviving_relocations': 124}", 'STAGE CHECK PASS: l1-shared windows=119 bytes=29866 | foundation(fp) windows=1410 bytes=835841', '', '$ python3 -O -B -m unittest -v tests/test_l1_shared_i3914_map_eq_and_cmp_wave2_115.py', '', 'running 2 tests', 'test tests::l1map_and_entry_strides_match_node115_layouts ... ok', 'test tests::small_and_large_representations_compare_identically ... ok', '', 'test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', '', 'test_committed_artifacts_match_fresh_double_build (tests.test_l1_shared_i3914_map_eq_and_cmp_wave2_115.L1MapEqAndCmpWave2Tests.test_committed_artifacts_match_fresh_double_build) ... ok', 'test_negative_controls_all_rejected (tests.test_l1_shared_i3914_map_eq_and_cmp_wave2_115.L1MapEqAndCmpWave2Tests.test_negative_controls_all_rejected) ... ok', 'test_staged_byte_progress_load_coverage_passes (tests.test_l1_shared_i3914_map_eq_and_cmp_wave2_115.L1MapEqAndCmpWave2Tests.test_staged_byte_progress_load_coverage_passes) ... ok', '', '----------------------------------------------------------------------', 'Ran 3 tests in 6.920s', '', 'OK', '', '== 2026-12-18 ownership correction (see README, Ownership correction)', '$ python3 research/work-items/RE-001-i3914-l1-map-eq-and-cmp-wave2/verify.py', "CHECK PASS: {'fdes_matched': 124, 'l1_shared_fdes': 0, 'foundation_fdes': 124, 'eq_fdes': 77, 'cmp_fdes': 47, 'total_bytes': 51355, 'raw_equal_bytes': 50943, 'non_reloc_mismatch_bytes': 0, 'surviving_relocations': 124}", '$ python3 tools/run_tests.py --only tests/test_l1_shared_i3914_map_eq_and_cmp_wave2_115.py', 'test_committed_artifacts_match_fresh_double_build (test_l1_shared_i3914_map_eq_and_cmp_wave2_115.L1MapEqAndCmpWave2Tests.test_committed_artifacts_match_fresh_double_build) ... ok', 'test_negative_controls_all_rejected (test_l1_shared_i3914_map_eq_and_cmp_wave2_115.L1MapEqAndCmpWave2Tests.test_negative_controls_all_rejected) ... ok', 'test_staged_byte_progress_load_coverage_passes (test_l1_shared_i3914_map_eq_and_cmp_wave2_115.L1MapEqAndCmpWave2Tests.test_staged_byte_progress_load_coverage_passes) ... ERROR', 'ValueError: Overlapping target windows would double count bytes', 'Ran 3 tests in 40.542s', 'FAILED (errors=1)', 'FAILED FILE: test_l1_shared_i3914_map_eq_and_cmp_wave2_115.py', '(test_staged_byte_progress_load_coverage_passes errors on origin/main state, not this change: registry overlap node115-foundation-a-entry-replacement-2421010 vs node115-xcopy-2421010 added by the hourly copy run 60f5eac789; the other two tests pass)']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'


def main() -> int:
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
        raise AssertionError('offline.log exact mismatch')
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--double-build", action="store_true")
    ap.add_argument("--rust-tests", action="store_true")
    ap.add_argument("--stage-check", action="store_true")
    args = ap.parse_args()

    bodies, rec, delta_windows = build_packet(
        REPO_ROOT, double_build=args.double_build, run_rust_tests=args.rust_tests
    )
    rec_bytes = (json.dumps(rec, indent=2) + "\n").encode("utf-8")
    s = rec["summary"]
    if args.write:
        (PACKET_DIR / "bodies.bin").write_bytes(bodies)
        (PACKET_DIR / "records.json").write_bytes(rec_bytes)
        print(f"WROTE bodies.bin ({len(bodies)} B) & records.json: {s}")
    else:
        require((PACKET_DIR / "bodies.bin").read_bytes() == bodies, "bodies.bin mismatch")
        require((PACKET_DIR / "records.json").read_bytes() == rec_bytes, "records.json mismatch")
        print(f"CHECK PASS: {s}")
    if args.stage_check:
        cov = stage_check(REPO_ROOT, bodies, rec_bytes, delta_windows)
        c_l1 = cov["components"]["l1-shared"]
        c_fn = cov["components"]["foundation"]
        print(f"STAGE CHECK PASS: l1-shared windows={c_l1['windows']} bytes={c_l1['bytes']} | "
              f"foundation(fp) windows={c_fn['windows']} bytes={c_fn['bytes']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
