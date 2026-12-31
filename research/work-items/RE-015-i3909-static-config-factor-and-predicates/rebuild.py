#!/usr/bin/env python3
"""RE-015 (Issue #3909): Reconstruct and fully link 2 unmatched STATIC_CONFIG.aws_name consumer FDEs.

Target: Linux x86-64 hl-node #115
SHA-256: a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301

Reconstructs from pure dependency-free `#![forbid(unsafe_code)]` Rust (`rustc +1.95.0`)
and independently resolves ALL 9 four-byte relocations -> 100.00% raw-equal (`relocations: null`):
  - `0x15474d0..0x1547529` (89 B): `aws_name_scheduled_factor` (`.rodata` `0x4671d0` 79-entry `f64` table)
  - `0x1568d80..0x1568dd6` (86 B): `aws_name_is_not_scratch` (`!matches!(aws_name, ScratchDummy | ScratchCron)`)
"""

from __future__ import annotations

import argparse
from collections import defaultdict
import hashlib
import json
from pathlib import Path
import runpy
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
PACKETS = HERE.parent
ROOT = PACKETS.parents[1]

sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare, load_registry  # noqa: E402
from elf_index import sections  # noqa: E402
from fde_extents import fde_extents  # noqa: E402

TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TARGET_SIZE = 105_896_032

STATIC_CONFIG_NEW_VA = 0x17785F0
LAZYLOCK_CALL_ONCE_FORCE_VA = 0x1774BF0
LAZYLOCK_FNONCE_SHIM_VA = 0x1774C80
CGU_RELRO_LO = 0x64111D8
CGU_RELRO_HI = 0x6411450

TARGETS = [
    (
        "node115-fp-i3909-constants-15474d0",
        "constants STATIC_CONFIG.aws_name scheduled factor lookup (0x15474d0)",
        0x15474D0,
        0x1547529,
        "aws_name_scheduled_factor",
    ),
    (
        "node115-fp-i3909-constants-1568d80",
        "constants STATIC_CONFIG.aws_name non-scratch predicate (0x1568d80)",
        0x1568D80,
        0x1568DD6,
        "aws_name_is_not_scratch",
    ),
]


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def require(ok: bool, msg: str) -> None:
    if not ok:
        raise AssertionError(msg)


class NodeImage:
    def __init__(self) -> None:
        raw = (ROOT / TARGET_REL).read_bytes()
        require(len(raw) == TARGET_SIZE and digest(raw) == TARGET_SHA256, "target node #115 digest mismatch")
        self.raw = raw
        self.secs = {s["name"]: s for s in sections(raw)}
        text = self.secs[".text"]
        self.text_shift = text["offset"] - text["address"]
        self.ro = raw[self.secs[".rodata"]["offset"] : self.secs[".rodata"]["offset"] + self.secs[".rodata"]["size"]]
        self.ro_va = self.secs[".rodata"]["address"]
        self.relro = raw[
            self.secs[".data.rel.ro"]["offset"] : self.secs[".data.rel.ro"]["offset"] + self.secs[".data.rel.ro"]["size"]
        ]
        self.relro_va = self.secs[".data.rel.ro"]["address"]
        self.data_va = self.secs[".data"]["address"]
        self.data_end = self.data_va + self.secs[".data"]["size"]
        self.got_va = self.secs[".got"]["address"]
        self.got_end = self.got_va + self.secs[".got"]["size"]

        self.frames: dict[int, int] = {}
        for frame in fde_extents(raw)[1]:
            if frame["section"] == ".text":
                self.frames[frame["start"]] = frame["end"]

        rela = self.secs[".rela.dyn"]
        self.got_by_target: dict[int, list[int]] = defaultdict(list)
        self.data_relocs: dict[int, int] = {}
        self.relro_relocs: dict[int, int] = {}
        for off in range(rela["offset"], rela["offset"] + rela["size"], 24):
            r_off, r_info, r_add = struct.unpack_from("<QQq", raw, off)
            if (r_info & 0xFFFFFFFF) != 8:
                continue
            if self.got_va <= r_off < self.got_end:
                self.got_by_target[r_add].append(r_off)
            if self.data_va <= r_off < self.data_end:
                self.data_relocs[r_off] = r_add
            if self.relro_va <= r_off < self.relro_va + len(self.relro):
                self.relro_relocs[r_off] = r_add

    def text_slice(self, start: int, end: int) -> bytes:
        require(self.frames.get(start) == end, f"FDE extent mismatch {hex(start)}..{hex(end)}")
        return self.raw[start + self.text_shift : end + self.text_shift]


def compile_object() -> tuple[bytes, str]:
    ver = subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip()
    with tempfile.TemporaryDirectory() as td:
        out_o = Path(td) / "lib.o"
        subprocess.run(
            [
                "rustc",
                "+1.95.0",
                "--edition=2021",
                "--crate-type=rlib",
                "--crate-name=node115_constants_consumers",
                "-C",
                "opt-level=3",
                "-C",
                "overflow-checks=yes",
                "--emit=obj",
                "-o",
                str(out_o),
                str(HERE / "lib.rs"),
            ],
            check=True,
        )
        return out_o.read_bytes(), ver


def discover_anchors(img: NodeImage, registry_path: Path) -> dict[str, int]:
    """Derive all 5 relocation targets strictly from ELF metadata and pinned outside windows."""
    # 1. STATIC_CONFIG cell in .data: unique R_X86_64_RELATIVE -> 0x17785f0 (StaticConfig::new), plus unique GOT slot
    sc_cells = [va for va, dst in img.data_relocs.items() if dst == STATIC_CONFIG_NEW_VA]
    require(len(sc_cells) == 1, f"expected 1 STATIC_CONFIG cell, found {[hex(x) for x in sc_cells]}")
    sc_cell = sc_cells[0]
    sc_gots = img.got_by_target[sc_cell]
    require(len(sc_gots) == 1, f"expected 1 GOT slot for STATIC_CONFIG, found {[hex(x) for x in sc_gots]}")
    sc_got = sc_gots[0]

    # 2. LazyLock<StaticConfig> vtable in .data.rel.ro: unique [None, 8, 8, 0x1774c80, 0x1774bf0]
    vt_hits = [
        img.relro_va + o
        for o in range(0, len(img.relro) - 40 + 1, 8)
        if img.relro_relocs.get(img.relro_va + o) is None
        and struct.unpack_from("<QQ", img.relro, o + 8) == (8, 8)
        and img.relro_relocs.get(img.relro_va + o + 24) == LAZYLOCK_FNONCE_SHIM_VA
        and img.relro_relocs.get(img.relro_va + o + 32) == LAZYLOCK_CALL_ONCE_FORCE_VA
    ]
    require(len(vt_hits) == 1, f"expected 1 LazyLock<StaticConfig> vtable, found {[hex(x) for x in vt_hits]}")
    lazylock_vtable = vt_hits[0]

    # 3. once.rs:219:20 Location in anchored CGU .data.rel.ro block [0x64111d8, 0x6411450)
    p_once = b"/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/std/src/sync/once.rs"
    suf = struct.pack("<QII", len(p_once), 219, 20)
    loc_hits = [
        site
        for site in range(CGU_RELRO_LO, CGU_RELRO_HI, 8)
        if (ptr := img.relro_relocs.get(site)) is not None
        and img.ro_va <= ptr < img.ro_va + len(img.ro)
        and img.relro[site - img.relro_va + 8 : site - img.relro_va + 24] == suf
        and img.ro[ptr - img.ro_va : ptr - img.ro_va + len(p_once)] == p_once
    ]
    require(len(loc_hits) == 1, f"expected 1 once.rs:219:20 in CGU relro block, found {[hex(x) for x in loc_hits]}")
    once_loc = loc_hits[0]

    # 4. std::sys::sync::once::futex::Once::call GOT slot from pinned std window in byte-windows.json
    reg = load_registry(ROOT, registry_path)
    once_rows = [
        w
        for w in reg["windows"]
        if w["target"] == "node115"
        and "4once5futexNtB5_4Once4call" in w.get("label", "")
    ]
    require(len(once_rows) == 1, f"expected 1 Once::call window in registry, found {len(once_rows)}")
    once_gots = img.got_by_target[once_rows[0]["start"]]
    require(len(once_gots) == 1, "expected 1 GOT slot for Once::call")
    once_call_got = once_gots[0]

    return {
        "static_config_cell": sc_cell,
        "static_config_got": sc_got,
        "lazylock_vtable": lazylock_vtable,
        "once_loc_219_20": once_loc,
        "once_call_va": once_rows[0]["start"],
        "once_call_got": once_call_got,
    }


def build_and_verify(img: NodeImage, registry_path: Path) -> tuple[dict, bytes, list[dict]]:
    Obj = runpy.run_path(str(PACKETS / "RE-002-node115-sysroot-imports-link/rebuild.py"))["V"]["Obj"]
    obj_bytes, rustc_ver = compile_object()
    obj = Obj("rlib", "lib.o", obj_bytes)
    anchors = discover_anchors(img, registry_path)

    # Confirm both target FDEs do not conflict with any other registered window in byte-windows.json
    reg = load_registry(ROOT, registry_path)
    existing_by_start = {w["start"]: (w["id"], w["end"]) for w in reg["windows"] if w["target"] == "node115"}

    blob = bytearray()
    records = []
    delta_windows = []
    shift_failed = 0
    bitflip_failed = 0

    for wid, label, va, end, fn_token in TARGETS:
        if va in existing_by_start:
            ex_id, ex_end = existing_by_start[va]
            require(ex_id == wid or ex_end == end, f"{hex(va)} conflicts with {ex_id} (end {hex(ex_end)} != {hex(end)})")
        tb = img.text_slice(va, end)
        sh = next(
            s
            for s, fs in obj.func_of.items()
            if fn_token in (obj.syms[fs]["name"] if isinstance(fs, int) else fs)
        )
        sname = obj.syms[obj.func_of[sh]]["name"] if isinstance(obj.func_of[sh], int) else obj.func_of[sh]
        raw = obj.section(sh)
        rels = obj.rel.get(sh, [])
        orig_rd = [{"offset": a, "kind": k, "width": 4, "addend": d} for a, k, _, d in rels]
        cmp_before = compare(raw, tb, orig_rd)
        require(cmp_before["relocation_qualified"] and not cmp_before["non_relocation_difference_offsets"], f"raw mismatch at {hex(va)}")

        placed = bytearray(raw)
        placed_fields = []
        for at, k, ix, add in rels:
            sym = obj.syms[ix]
            secname = obj.secname[sym["shndx"]] if sym["shndx"] else "<UND>"
            symname = sym["name"]
            dst = None
            basis = None
            if k == 9 and "STATIC_CONFIG" in symname:
                dst, basis = anchors["static_config_got"], "static_config_got_unique"
            elif k == 9 and "4Once4call" in symname:
                dst, basis = anchors["once_call_got"], "pinned_std_once_call_got"
            elif k == 2 and secname.startswith(".rodata"):
                payload = obj.section(sym["shndx"])[sym["value"] : sym["value"] + (sym["size"] or len(obj.section(sym["shndx"])) - sym["value"])]
                hits = []
                pos = 0
                while True:
                    i = img.ro.find(payload, pos)
                    if i == -1:
                        break
                    hits.append(img.ro_va + i)
                    pos = i + 1
                require(len(hits) == 1, f"expected unique .rodata match for {hex(va)}+{at}, got {len(hits)}")
                dst, basis = hits[0], "rodata_f64_table_unique"
            elif k == 2 and secname.startswith(".data.rel.ro"):
                sbytes = obj.section(sym["shndx"])
                if len(sbytes) == 40:
                    dst, basis = anchors["lazylock_vtable"], "relro_lazylock_vtable_unique"
                elif len(sbytes) == 24:
                    dst, basis = anchors["once_loc_219_20"], "relro_once_loc_219_20_unique"
            require(dst is not None and basis is not None, f"unresolved reloc at {hex(va)}+{at} k={k} sec={secname} sym={symname}")
            struct.pack_into("<i", placed, at, dst + add - (va + at))
            placed_fields.append(
                {"offset": at, "kind": k, "addend": add, "destination": dst, "basis": basis, "symbol": symname or secname}
            )

        placed_bytes = bytes(placed)
        cmp_after = compare(placed_bytes, tb, [])
        require(cmp_after["raw_equal"] and placed_bytes == tb, f"expected 100% raw-equal at {hex(va)}")

        # Negative controls: reversibility, +8 shift on every placed field, and 1-bit flip
        rev = bytearray(placed_bytes)
        for pf in placed_fields:
            rev[pf["offset"] : pf["offset"] + 4] = b"\x00\x00\x00\x00"
        require(bytes(rev) == raw, f"reversibility failed at {hex(va)}")
        for pf in placed_fields:
            mut = bytearray(placed_bytes)
            orig_d = struct.unpack_from("<i", mut, pf["offset"])[0]
            struct.pack_into("<i", mut, pf["offset"], orig_d + 8)
            require(bytes(mut) != tb, f"+8 shift passed at {hex(va)}+{pf['offset']}")
            shift_failed += 1
        mut_bf = bytearray(placed_bytes)
        mut_bf[0] ^= 1
        require(bytes(mut_bf) != tb, f"1-bit flip passed at {hex(va)}")
        bitflip_failed += 1

        off_blob = len(blob)
        blob.extend(placed_bytes)
        records.append(
            {
                "id": wid,
                "label": label,
                "component": "constants",
                "start": va,
                "end": end,
                "length": end - va,
                "symbol": sname,
                "source_offset": off_blob,
                "raw_compiled_sha256": digest(raw),
                "source_body_sha256": digest(placed_bytes),
                "target_body_sha256": digest(tb),
                "raw_equal_before": cmp_before["raw_equal_bytes"],
                "raw_equal_after": cmp_after["raw_equal_bytes"],
                "raw_equal": True,
                "placed_count": len(placed_fields),
                "placed_fields": placed_fields,
                "relocations": [],
            }
        )
        packet_rel = str(HERE.relative_to(ROOT))
        delta_windows.append(
            {
                "id": wid,
                "label": label,
                "component": "constants",
                "target": "node115",
                "start": va,
                "end": end,
                "target_body_sha256": digest(tb),
                "source": {
                    "path": f"{packet_rel}/linked-code.bin",
                    "encoding": "binary",
                    "offset": off_blob,
                    "length": end - va,
                    "body_sha256": digest(placed_bytes),
                },
                "source_kind": "first-party clean-room rebuild (all relocations placed)",
                "boundary_basis": (
                    "Exact node #115 .text FDE rebuilt with rustc 1.95.0 -C opt-level=3 -C overflow-checks=yes "
                    f"and {len(placed_fields)}/{len(placed_fields)} independently derived relocation placements (raw-equal)"
                ),
                "evidence": f"{packet_rel}/linked-comparison.json",
                "relocations": None,
            }
        )

    comparison = {
        "schema_version": 1,
        "work_item": HERE.name,
        "issue": 3909,
        "component": "constants",
        "target": TARGET_REL,
        "target_sha256": TARGET_SHA256,
        "target_size": TARGET_SIZE,
        "rustc_version": rustc_ver,
        "lib_rs_sha256": digest((HERE / "lib.rs").read_bytes()),
        "anchors": {k: hex(v) for k, v in anchors.items()},
        "summary": {
            "new_windows": len(records),
            "total_bytes": sum(r["length"] for r in records),
            "raw_equal_windows": len(records),
            "placed_relocations": sum(r["placed_count"] for r in records),
            "residual_relocations": 0,
            "negative_controls": {
                "reversibility_windows_verified": len(records),
                "plus8_shift_controls_failed": shift_failed,
                "one_bit_corruption_controls_failed": bitflip_failed,
            },
        },
        "records": records,
    }
    return comparison, bytes(blob), delta_windows


def check_committed(img: NodeImage) -> dict:
    comp = json.loads((HERE / "linked-comparison.json").read_text(encoding="utf-8"))
    blob = (HERE / "linked-code.bin").read_bytes()
    require(comp["target_sha256"] == TARGET_SHA256, "target sha256 mismatch")
    for rec in comp["records"]:
        va, end = rec["start"], rec["end"]
        tb = img.text_slice(va, end)
        code = blob[rec["source_offset"] : rec["source_offset"] + rec["length"]]
        require(code == tb and digest(code) == rec["source_body_sha256"] == rec["target_body_sha256"], f"mismatch at {hex(va)}")
        rev = bytearray(code)
        for pf in rec["placed_fields"]:
            rev[pf["offset"] : pf["offset"] + 4] = b"\x00\x00\x00\x00"
        require(digest(bytes(rev)) == rec["raw_compiled_sha256"], f"reversibility failed at {hex(va)}")
        for pf in rec["placed_fields"]:
            mut = bytearray(code)
            orig_d = struct.unpack_from("<i", mut, pf["offset"])[0]
            struct.pack_into("<i", mut, pf["offset"], orig_d + 8)
            require(bytes(mut) != tb, f"+8 shift passed at {hex(va)}")
        mut_bf = bytearray(code)
        mut_bf[0] ^= 1
        require(bytes(mut_bf) != tb, f"1-bit flip passed at {hex(va)}")
    return comp["summary"]


def main() -> None:
    ap = argparse.ArgumentParser(description="RE-015 STATIC_CONFIG.aws_name consumer FDEs (0x15474d0 + 0x1568d80)")
    ap.add_argument("--registry", type=Path, default=ROOT / "research/byte-windows.json")
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--delta-out", type=Path)
    ap.add_argument("--check", action="store_true")
    args = ap.parse_args()

    img = NodeImage()
    if args.check:
        print(json.dumps(check_committed(img), indent=2, sort_keys=True))
        return

    comparison, blob, delta_windows = build_and_verify(img, args.registry)
    comp_bytes = (json.dumps(comparison, indent=2, sort_keys=True) + "\n").encode("utf-8")
    if args.write:
        (HERE / "linked-code.bin").write_bytes(blob)
        (HERE / "linked-comparison.json").write_bytes(comp_bytes)
    else:
        require((HERE / "linked-code.bin").read_bytes() == blob, "linked-code.bin differs")
        require((HERE / "linked-comparison.json").read_bytes() == comp_bytes, "linked-comparison.json differs")

    if args.delta_out is not None:
        packet_rel = str(HERE.relative_to(ROOT))
        delta = {
            "schema_version": 1,
            "work_item": HERE.name,
            "issue": 3909,
            "operation": "insert",
            "evidence_sha256": {
                f"{packet_rel}/linked-code.bin": digest(blob),
                f"{packet_rel}/linked-comparison.json": digest(comp_bytes),
            },
            "windows": delta_windows,
        }
        args.delta_out.parent.mkdir(parents=True, exist_ok=True)
        args.delta_out.write_text(json.dumps(delta, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    print(json.dumps(comparison["summary"], indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
