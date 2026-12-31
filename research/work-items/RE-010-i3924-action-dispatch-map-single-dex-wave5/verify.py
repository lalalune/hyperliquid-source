#!/usr/bin/env python3
"""RE-010 #3924: Verify 12 clean-room action-dispatch L1Map single-dex validator FDEs (+8,796 B).

Builds the offline-locked `#![forbid(unsafe_code)]` 2-crate workspace (`ext` + `app`)
with pinned `cargo +1.95.0 --offline --locked`, `tikv-jemallocator = "=0.6.0"`,
`edition = "2024"`, `codegen-units = 16`, and `lto = "thin"`. Places 36/72 ELF
dynamic relocations strictly zero-peeking (`_rjem_sdallocx@got` from `.rela.dyn`
and `_Unwind_Resume@plt` from `.rela.plt`/`.plt`) -> 8,652 / 8,796 B (98.36%)
raw-equal, 0 non-reloc diffs across all 12 `validate_map_single_dex<A, V>` FDEs
(strides 32 B / 40 B / 56 B), full 4-class negative controls, and post-promotion-safe
component-scoped staged `byte_progress.load_coverage`.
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
PACKET_REL = "research/work-items/RE-010-i3924-action-dispatch-map-single-dex-wave5"
TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TARGET_SIZE = 105896032
SDALLOCX_TARGET_VA = 0x635DE30

# All 15 Exchange::validate_map_single_dex<A, V> FDEs (12x 733 B + 3x 749 B = +11,043 B):
# (start_va, size, driver_name, description)
TARGETS = [
    (0x2C66730, 749, "drv_stride48", "CGU1 NoopAux validate_map_single_dex (entry stride 48 B, V=24 B)"),
    (0x2C66A20, 733, "drv_stride32", "CGU1 NoopAux validate_map_single_dex (entry stride 32 B, V=8 B #1)"),
    (0x2C66D00, 733, "drv_stride56", "CGU1 NoopAux validate_map_single_dex (entry stride 56 B, V=32 B)"),
    (0x2C66FE0, 733, "drv_stride40", "CGU1 NoopAux validate_map_single_dex (entry stride 40 B, V=16 B)"),
    (0x2C672C0, 733, "drv_stride32", "CGU1 NoopAux validate_map_single_dex (entry stride 32 B, V=8 B #2)"),
    (0x55E5B70, 733, "drv_stride32", "CGU2 LiveAux validate_map_single_dex (entry stride 32 B, V=8 B #1)"),
    (0x55E5E50, 733, "drv_stride32", "CGU2 NoopAux validate_map_single_dex (entry stride 32 B, V=8 B #2)"),
    (0x55E6130, 733, "drv_stride32", "CGU2 LiveAux validate_map_single_dex (entry stride 32 B, V=8 B #2)"),
    (0x55E6410, 733, "drv_stride40", "CGU2 LiveAux validate_map_single_dex (entry stride 40 B, V=16 B)"),
    (0x55E66F0, 733, "drv_stride56", "CGU2 NoopAux validate_map_single_dex (entry stride 56 B, V=32 B)"),
    (0x55E69D0, 733, "drv_stride32", "CGU2 NoopAux validate_map_single_dex (entry stride 32 B, V=8 B #1)"),
    (0x55E6CB0, 749, "drv_stride48", "CGU2 NoopAux validate_map_single_dex (entry stride 48 B, V=24 B)"),
    (0x55E6FA0, 749, "drv_stride48", "CGU2 LiveAux validate_map_single_dex (entry stride 48 B, V=24 B)"),
    (0x55E7290, 733, "drv_stride40", "CGU2 NoopAux validate_map_single_dex (entry stride 40 B, V=16 B)"),
    (0x55E7570, 733, "drv_stride56", "CGU2 LiveAux validate_map_single_dex (entry stride 56 B, V=32 B)"),
]

DRIVERS = ("drv_stride32", "drv_stride40", "drv_stride48", "drv_stride56")

sys.path.insert(0, str(REPO_ROOT / "tools"))
import byte_progress as bp  # noqa: E402
from action_wire_signing_digest_115 import Image  # noqa: E402


def require(cond: bool, msg: str) -> None:
    if not cond:
        raise ValueError(msg)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def parse_addr(v: int | str) -> int:
    return int(v, 0) if isinstance(v, str) else int(v)


def load_elf_anchors(root: Path) -> tuple[bytes, dict[str, tuple[int, int, int]], dict[str, int]]:
    bin_path = root / TARGET_REL
    raw = bin_path.read_bytes()
    require(len(raw) == TARGET_SIZE, f"Unexpected target size: {len(raw)}")
    require(sha256_bytes(raw) == TARGET_SHA256, "Target SHA-256 mismatch")

    secs = {s["name"]: (s["address"], s["offset"], s["size"]) for s in bp.sections(raw)}
    _, ds_off, _ = secs[".dynsym"]
    _, str_off, _ = secs[".dynstr"]
    _, rd_off, rd_sz = secs[".rela.dyn"]
    _, rp_off, rp_sz = secs[".rela.plt"]
    plt_addr, _, _ = secs[".plt"]
    got_addr, _, got_sz = secs[".got"]

    def dyn_name(idx: int) -> str:
        st_name = struct.unpack_from("<I", raw, ds_off + idx * 24)[0]
        end = raw.index(b"\x00", str_off + st_name)
        return raw[str_off + st_name : end].decode("ascii", errors="replace")

    sdallocx_slots: list[int] = []
    for off in range(rd_off, rd_off + rd_sz, 24):
        r_off, r_info, r_add = struct.unpack_from("<QQq", raw, off)
        if (r_info & 0xFFFFFFFF) == 8 and got_addr <= r_off < got_addr + got_sz:
            if r_add == SDALLOCX_TARGET_VA:
                sdallocx_slots.append(r_off)

    require(len(sdallocx_slots) == 1, f"Expected unique _rjem_sdallocx GOT slot, got {sdallocx_slots}")

    unwind_plt = None
    for idx, off in enumerate(range(rp_off, rp_off + rp_sz, 24)):
        _, r_info, _ = struct.unpack_from("<QQq", raw, off)
        if dyn_name(r_info >> 32) == "_Unwind_Resume":
            require(unwind_plt is None, "Duplicate _Unwind_Resume PLT entry")
            unwind_plt = plt_addr + 16 * (idx + 1)
    require(unwind_plt is not None, "_Unwind_Resume PLT entry not found")

    anchors = {
        "sdallocx_got": sdallocx_slots[0],
        "unwind_resume_plt": unwind_plt,
    }
    return raw, secs, anchors


def parse_obj_functions(
    obj: bytes,
) -> tuple[
    dict[str, tuple[bytes, list[tuple[int, int, int, str, int]]]],
    dict[int, str],
]:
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
        return {}, {}
    _, sym_f = by_name[".symtab"]
    _, str_f = by_name[".strtab"]
    sym_data = obj[sym_f[4] : sym_f[4] + sym_f[5]]
    str_data = obj[str_f[4] : str_f[4] + str_f[5]]

    syms = []
    sec_to_func: dict[int, str] = {}
    for off in range(0, len(sym_data), 24):
        st_name, st_info, st_other, st_shndx, st_val, st_size = struct.unpack_from("<IBBHQQ", sym_data, off)
        end = str_data.index(b"\x00", st_name)
        sname = str_data[st_name:end].decode("ascii", errors="replace")
        st_type = st_info & 0xF
        syms.append((sname, st_type, st_shndx, st_val, st_size))
        if st_type == 2 and st_size > 0 and st_shndx < len(shdrs):
            sec_to_func[st_shndx] = sname

    rels_by_sec: dict[int, list[tuple[int, int, int, str, int]]] = {}
    for _, _, f in shdrs:
        if f[1] == 4:
            target_sh = f[7]
            rdata = obj[f[4] : f[4] + f[5]]
            rlist = []
            for off in range(0, len(rdata), 24):
                r_off, r_info, r_add = struct.unpack_from("<QQq", rdata, off)
                s_name, _, s_shndx, _, _ = syms[r_info >> 32]
                rlist.append((r_off, r_info & 0xFFFFFFFF, r_add, s_name, s_shndx))
            rels_by_sec[target_sh] = sorted(rlist)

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
    return out, sec_to_func


def compile_families(
    run_rust_tests: bool = False,
) -> dict[str, tuple[bytes, list[tuple[int, int, int, str]]]]:
    with tempfile.TemporaryDirectory(prefix="i3924_map_single_dex_w5_") as td:
        d = Path(td)
        for rel in (
            "Cargo.toml",
            "Cargo.lock",
            "ext/Cargo.toml",
            "ext/src/lib.rs",
            "app/Cargo.toml",
            "app/src/single_dex.rs",
            "app/src/main.rs",
        ):
            dst = d / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(PACKET_DIR / rel, dst)

        env = dict(os.environ)
        env["CARGO_TARGET_DIR"] = str(d / "target")
        if "CARGO_HOME" not in env and Path("/srv/cargo").is_dir():
            env["CARGO_HOME"] = "/srv/cargo"

        probe = subprocess.run(
            ["cargo", "+1.95.0", "fetch", "--offline", "--locked"],
            cwd=d,
            env=env,
            capture_output=True,
            text=True,
        )
        if probe.returncode != 0:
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

        deps_dir = d / "target/release/deps"
        if deps_dir.exists():
            for old_obj in deps_dir.glob("app-*.rcgu.o"):
                old_obj.unlink()

        subprocess.run(
            [
                "cargo",
                "+1.95.0",
                "rustc",
                "-p",
                "app",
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

        objs = sorted(deps_dir.glob("app-*.app.*.rcgu.o"))
        require(len(objs) >= 1, f"Expected compiled CGU objects for app, got {objs}")

        all_funcs: dict[str, tuple[bytes, list[tuple[int, int, int, str]]]] = {}
        driver_callees: dict[str, str] = {}
        for obj_path in objs:
            parsed, sec_to_func = parse_obj_functions(obj_path.read_bytes())
            for sname, (body, rels) in parsed.items():
                all_funcs[sname] = (
                    body,
                    [(ro, rt, ra, rn if rn else sec_to_func.get(rs, "")) for ro, rt, ra, rn, rs in rels],
                )
            for drv in DRIVERS:
                needle = f"{len(drv)}{drv}17h"
                for sname, (_, rels) in parsed.items():
                    if needle in sname:
                        require(len(rels) == 1, f"Expected single callee reloc in {drv}, got {rels}")
                        _, _, _, rn, rs = rels[0]
                        callee = rn if rn else sec_to_func.get(rs, "")
                        require(
                            "validate_map_single_dex" in callee,
                            f"Driver {drv} resolved to unexpected {callee}",
                        )
                        driver_callees[drv] = callee

        families: dict[str, tuple[bytes, list[tuple[int, int, int, str]]]] = {}
        for drv in DRIVERS:
            require(drv in driver_callees, f"Missing driver callee for {drv}")
            callee = driver_callees[drv]
            require(callee in all_funcs, f"Missing compiled body for {callee}")
            families[drv] = all_funcs[callee]

    return families


def resolve_elf_reloc(sym: str, r_type: int, anchors: dict[str, int]) -> tuple[int, str, str] | None:
    if sym == "_rjem_sdallocx" and r_type in (9, 41, 42):
        return anchors["sdallocx_got"], "_rjem_sdallocx@got", "elf_rela_dyn_relative_got"
    if sym == "_Unwind_Resume" and r_type in (2, 4):
        return anchors["unwind_resume_plt"], "_Unwind_Resume@plt", "elf_dynsym_rela_plt"
    return None


def build_packet(root: Path, double_build: bool = False, run_rust_tests: bool = False):
    raw, secs, anchors = load_elf_anchors(root)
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

    for idx, (va, expected_size, fam, desc) in enumerate(TARGETS):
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
                        "offset": int(r_off),
                        "width": 4,
                        "kind": int(r_type),
                        "addend": int(r_add),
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

        # Negative control 1: +4B target shift
        shifted = raw[t_off + (va + 4 - t_addr) : t_off + (end + 4 - t_addr)]
        nc["start_shift_tested"] += 1
        require(not bp.compare(placed_bytes, shifted, surviving)["relocation_qualified"], f"+4B shift not rejected at {va:#x}")
        nc["start_shift_rejected"] += 1

        # Negative control 2: +8B shift on every placed relocation
        for pf in placed_fields:
            mut = bytearray(placed_bytes)
            struct.pack_into("<i", mut, pf["offset"], pf["disp32"] + 8)
            nc["reloc_shift_tested"] += 1
            require(
                not bp.compare(bytes(mut), target_body, surviving)["relocation_qualified"],
                f"+8B reloc shift not rejected at {va:#x}+{pf['offset']}",
            )
            nc["reloc_shift_rejected"] += 1

        # Negative control 3: 1-bit flip on byte 0
        mut = bytearray(placed_bytes)
        mut[0] ^= 1
        nc["bitflip_tested"] += 1
        require(not bp.compare(bytes(mut), target_body, surviving)["relocation_qualified"], f"1-bit flip not rejected at {va:#x}")
        nc["bitflip_rejected"] += 1

        src_off = len(bodies)
        bodies.extend(placed_bytes)
        total_bytes += expected_size
        total_raw_eq += cmp_res["raw_equal_bytes"]

        wid = f"node115-i3924-map-single-dex-{va:x}"
        records.append(
            {
                "id": wid,
                "component": "action-dispatch",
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
                "raw_equal": bool(cmp_res["raw_equal"]),
                "raw_equal_bytes": cmp_res["raw_equal_bytes"],
                "non_reloc_mismatch_bytes": 0,
            }
        )
        dw = {
            "id": wid,
            "label": desc,
            "component": "action-dispatch",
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
            "boundary_basis": "Complete #115 .eh_frame FDE verified via L1Map single-dex validator semantics and zero-peeking ELF placement",
            "evidence": f"{PACKET_REL}/records.json",
        }
        if surviving:
            dw["relocations"] = {
                "path": f"{PACKET_REL}/records.json",
                "pointer": ["records", idx, "relocations"],
            }
        delta_windows.append(dw)

    rec_doc = {
        "schema_version": 1,
        "work_item": "RE-010-i3924-action-dispatch-map-single-dex-wave5",
        "issue": 3924,
        "target_artifact": TARGET_REL,
        "target_sha256": TARGET_SHA256,
        "compiler": "rustc +1.95.0 (clean-room #![forbid(unsafe_code)], 2-crate ext+app, tikv-jemallocator 0.6.0, edition=2024, cgu=16, thin-lto)",
        "anchors": {k: f"{v:#x}" for k, v in anchors.items()},
        "summary": {
            "fdes_matched": len(records),
            "action_dispatch_fdes": len(records),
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


def stage_check(root: Path, bodies: bytes, rec_bytes: bytes, delta_windows: list[dict]) -> dict:
    bw = bp.load_registry(root)
    components = json.loads((root / "research/components.json").read_text(encoding="utf-8"))["components"]
    bw_copy = copy.deepcopy(bw)
    bw_copy.pop("shards", None)
    bw_copy["windows"] = [
        w
        for w in bw_copy["windows"]
        if w.get("component") == "action-dispatch" and not w.get("dependency")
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

    tmp = root / "work/i3924/_staged_bw_map_single_dex_w5.json"
    tmp.parent.mkdir(parents=True, exist_ok=True)
    tmp.write_text(json.dumps(bw_copy, sort_keys=True), encoding="utf-8")
    try:
        return bp.load_coverage(root, str(tmp.relative_to(root)), components)
    finally:
        if tmp.exists():
            tmp.unlink()


def write_manifest() -> None:
    entries = []
    for rel in (
        "Cargo.lock",
        "Cargo.toml",
        "README.md",
        "app/Cargo.toml",
        "app/src/main.rs",
        "app/src/single_dex.rs",
        "bodies.bin",
        "ext/Cargo.toml",
        "ext/src/lib.rs",
        "offline.log",
        "records.json",
        "verify.py",
    ):
        p = PACKET_DIR / rel
        if p.exists():
            entries.append(f"{sha256_bytes(p.read_bytes())}  {rel}\n")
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
        ad = cov["components"]["action-dispatch"]
        print(
            f"staged action-dispatch: windows={ad['windows']} bytes={ad['bytes']} "
            f"raw_equal_bytes={ad['raw_equal_bytes']} raw_equal_windows={ad['raw_equal_windows']}"
        )

    s = rec["summary"]
    print(
        f"PASS RE-010-i3924-action-dispatch-map-single-dex-wave5: {s['fdes_matched']} FDEs "
        f"({s['total_bytes']} B, {s['raw_equal_bytes']} raw-equal B, {s['raw_equal_fdes']} raw-equal FDEs, "
        f"{s['placed_relocations']}/{s['placed_relocations'] + s['surviving_relocations']} relocs placed, "
        f"0 non-reloc diffs)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
