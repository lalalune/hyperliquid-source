#!/usr/bin/env python3
"""Offline verifier and rebuilder for RE-009-i3910-storage-owned-dir-arc-drop.

Target: artifacts/node/115/hl-node (Linux x86-64 node #115),
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Window: 0x1696780..0x1696867 (231 B), drop_in_place<ArcInner<OwnedDbDir>>.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

WIN_START = 0x1696780
WIN_END = 0x1696867
WIN_SIZE = WIN_END - WIN_START  # 231
LSDA_VA = 0x18CFC4
STARTUP_CELL_VA = 0x64F01C0

# Registered windows used for strict zero-peeking placement (no .text peeking).
REG_TARGETS = {
    "_rjem_sdallocx": ("got", "node115-native-w3-tls-0320"),
    "singleton_drop": ("got", "node115-fp-foundation-registration-1570bf0"),
    "once_call": ("got", "node115-std-5c87d50"),
    "panic_in_cleanup": ("got", "node115-std-1680cab"),
    "lazylock_vtable": ("direct", "node115-storage-relro-63fe250"),
    "lazylock_loc": ("direct", "node115-storage-relro-63fe278"),
    "drop_singleton": ("direct", "node115-sysroot-storage-owner-1696730"),
    "unwind_resume": ("plt", "_Unwind_Resume"),
}


def _strict_object_pairs_223_0204(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def fail(msg: str) -> None:
    raise SystemExit(f"FAIL: {msg}")


def check(cond: bool, msg: str) -> None:
    if not cond:
        fail(msg)


# ---------------------------------------------------------------------------
# Minimal pure-stdlib ELF64 parser (ET_REL and ET_DYN/ET_EXEC)
# ---------------------------------------------------------------------------
class Elf64:
    def __init__(self, data: bytes) -> None:
        self.data = data
        check(data[:4] == b"\x7fELF" and data[4] == 2 and data[5] == 1, "not ELF64-LE")
        self.e_shoff = struct.unpack_from("<Q", data, 40)[0]
        self.e_shentsize = struct.unpack_from("<H", data, 58)[0]
        self.e_shnum = struct.unpack_from("<H", data, 60)[0]
        self.e_shstrndx = struct.unpack_from("<H", data, 62)[0]
        shs = []
        for i in range(self.e_shnum):
            o = self.e_shoff + i * self.e_shentsize
            shs.append(struct.unpack_from("<IIQQQQIIQQ", data, o))
        str_off = shs[self.e_shstrndx][4]
        self.sections: list[dict] = []
        self.by_name: dict[str, dict] = {}
        for idx, s in enumerate(shs):
            n_off = str_off + s[0]
            n_end = data.index(b"\x00", n_off)
            name = data[n_off:n_end].decode("utf-8", "replace")
            rec = {
                "index": idx,
                "name": name,
                "type": s[1],
                "flags": s[2],
                "addr": s[3],
                "offset": s[4],
                "size": s[5],
                "link": s[6],
                "info": s[7],
                "entsize": s[9],
            }
            self.sections.append(rec)
            if name and name not in self.by_name:
                self.by_name[name] = rec

    def sec_bytes(self, sec: dict) -> bytes:
        return self.data[sec["offset"] : sec["offset"] + sec["size"]]

    def read_va(self, va: int, size: int) -> bytes:
        for s in self.sections:
            if s["addr"] and s["addr"] <= va and va + size <= s["addr"] + s["size"]:
                off = s["offset"] + (va - s["addr"])
                return self.data[off : off + size]
        fail(f"VA {hex(va)}..{hex(va+size)} not mapped in ELF sections")
        return b""

    def symbols(self, sec_name: str = ".symtab") -> list[dict]:
        sym_sec = self.by_name.get(sec_name)
        if not sym_sec:
            return []
        str_sec = self.sections[sym_sec["link"]]
        str_data = self.sec_bytes(str_sec)
        raw = self.sec_bytes(sym_sec)
        out = []
        for i in range(0, len(raw), 24):
            st_name, st_info, st_other, st_shndx, st_val, st_size = struct.unpack_from("<IBBHQQ", raw, i)
            end = str_data.index(b"\x00", st_name)
            name = str_data[st_name:end].decode("utf-8", "replace")
            out.append({
                "index": i // 24,
                "name": name,
                "type": st_info & 0xF,
                "bind": st_info >> 4,
                "shndx": st_shndx,
                "value": st_val,
                "size": st_size,
            })
        return out

    def relas_for_section(self, target_shndx: int) -> list[dict]:
        syms = self.symbols(".symtab")
        out = []
        for s in self.sections:
            if s["type"] == 4 and s["info"] == target_shndx:  # SHT_RELA
                raw = self.sec_bytes(s)
                for i in range(0, len(raw), 24):
                    r_off, r_info, r_add = struct.unpack_from("<QQq", raw, i)
                    r_type = r_info & 0xFFFFFFFF
                    r_sym = r_info >> 32
                    sym = syms[r_sym]
                    sym_name = sym["name"]
                    if sym["type"] == 3 and sym["shndx"] < len(self.sections):  # STT_SECTION
                        sym_name = self.sections[sym["shndx"]]["name"]
                    out.append({
                        "offset": r_off,
                        "kind": r_type,
                        "addend": r_add,
                        "symbol": sym_name,
                    })
        return out


class PlacementTables:
    """Zero-peeking placement tables built purely from registry + ELF .rela.dyn/.plt."""

    def __init__(self, target_elf: Elf64, registry: dict) -> None:
        self.reg_starts = {**registry.get("_data_starts", {}), **{w["id"]: w["start"] for w in registry["windows"]}}
        got_sec = target_elf.by_name[".got"]
        got_lo, got_hi = got_sec["addr"], got_sec["addr"] + got_sec["size"]

        # Map target VA -> list of .got slot VAs from R_X86_64_RELATIVE (type 8)
        got_by_target: dict[int, list[int]] = {}
        rela_dyn = target_elf.by_name[".rela.dyn"]
        raw = target_elf.sec_bytes(rela_dyn)
        for i in range(0, len(raw), 24):
            r_off, r_info, r_add = struct.unpack_from("<QQq", raw, i)
            if (r_info & 0xFFFFFFFF) == 8 and got_lo <= r_off < got_hi:
                got_by_target.setdefault(r_add, []).append(r_off)
        self.unique_got = {t: slots[0] for t, slots in got_by_target.items() if len(slots) == 1}

        # Map dynamic symbol name -> .plt stub VA from .rela.plt + .plt
        self.plt_by_name: dict[str, int] = {}
        rela_plt = target_elf.by_name.get(".rela.plt")
        plt_sec = target_elf.by_name.get(".plt")
        dynsyms = target_elf.symbols(".dynsym")
        if rela_plt and plt_sec and dynsyms:
            rraw = target_elf.sec_bytes(rela_plt)
            for idx in range(len(rraw) // 24):
                _, r_info, _ = struct.unpack_from("<QQq", rraw, idx * 24)
                sym = dynsyms[r_info >> 32]["name"]
                # Standard x86-64 .plt: 16B header + 16B per entry
                self.plt_by_name[sym] = plt_sec["addr"] + 16 * (idx + 1)

    def resolve(self, role: str) -> tuple[int, str]:
        mode, key = REG_TARGETS[role]
        if mode == "direct":
            check(key in self.reg_starts, f"registry window {key} missing")
            return self.reg_starts[key], f"registered window {key}"
        if mode == "got":
            check(key in self.reg_starts, f"registry window {key} missing")
            tva = self.reg_starts[key]
            check(tva in self.unique_got, f"unique .got slot missing for {key} ({hex(tva)})")
            return self.unique_got[tva], f"unique .got slot -> {key} ({hex(tva)})"
        if mode == "plt":
            check(key in self.plt_by_name, f".plt stub missing for {key}")
            return self.plt_by_name[key], f".plt stub for {key}"
        fail(f"unknown placement mode {mode}")
        return 0, ""


def classify_reloc(rel: dict) -> str:
    sym = rel["symbol"]
    if "BUILD_MODE" in sym:
        return "build_mode_state" if rel["addend"] == 20 else "build_mode_cell"
    if sym == "_rjem_sdallocx":
        return "_rjem_sdallocx"
    if "9Singleton" in sym and "4Drop4drop" in sym:
        return "singleton_drop"
    if "4Once4call" in sym:
        return "once_call"
    if "16panic_in_cleanup" in sym:
        return "panic_in_cleanup"
    if sym == "_Unwind_Resume":
        return "unwind_resume"
    if "drop_in_place" in sym and "Singleton" in sym:
        return "drop_singleton"
    if sym.startswith("anon.") and (".0.llvm." in sym or sym.endswith(".0")):
        return "lazylock_vtable"
    if sym.startswith("anon.") and (".2.llvm." in sym or sym.endswith(".2")):
        return "lazylock_loc"
    fail(f"unclassified relocation symbol: {sym} (off={rel['offset']}, kind={rel['kind']})")
    return ""


def normalize_symbol(sym: str) -> str:
    return re.sub(r"Cs[0-9A-Za-z]+_", "Cs_", re.sub(r"\.llvm\.\d+$", "", sym))


def verify_fde_extent(target_elf: Elf64) -> dict:
    """Parse .eh_frame FDE for WIN_START and extract its exact extent and LSDA VA."""
    eh = target_elf.by_name[".eh_frame"]
    raw = target_elf.sec_bytes(eh)
    # Locate FDE via readelf or linear scan; linear scan over FDE headers is fast and exact.
    pos = 0
    end = len(raw)
    cie_lsda_enc: dict[int, int] = {}
    while pos + 4 <= end:
        length = struct.unpack_from("<I", raw, pos)[0]
        if length == 0:
            break
        rec_start = pos + 4
        rec_end = rec_start + length
        cie_id = struct.unpack_from("<I", raw, rec_start)[0]
        if cie_id == 0:
            # CIE: parse version + augmentation string
            p = rec_start + 4
            ver = raw[p]
            p += 1
            z_end = raw.index(b"\x00", p)
            aug = raw[p:z_end].decode("ascii", "replace")
            p = z_end + 1
            # skip code_align (uleb), data_align (sleb), ret_reg (byte or uleb)
            for _ in range(2):
                while raw[p] & 0x80:
                    p += 1
                p += 1
            if ver == 1:
                p += 1
            else:
                while raw[p] & 0x80:
                    p += 1
                p += 1
            lsda_enc = 0xFF
            if aug.startswith("z"):
                # skip aug_len (uleb)
                while raw[p] & 0x80:
                    p += 1
                p += 1
                for ch in aug[1:]:
                    if ch == "L":
                        lsda_enc = raw[p]
                        p += 1
                    elif ch == "P":
                        penc = raw[p]
                        p += 1
                        p += 4 if (penc & 0x0F) in (0x03, 0x0B) else 8
                    elif ch == "R":
                        p += 1
            cie_lsda_enc[pos] = lsda_enc
        else:
            # FDE: pc_begin is sdata4 pcrel (standard on x86-64 PIE/ELF)
            pc_rel = struct.unpack_from("<i", raw, rec_start + 4)[0]
            pc_va = eh["addr"] + rec_start + 4 + pc_rel
            if pc_va == WIN_START:
                pc_range = struct.unpack_from("<I", raw, rec_start + 8)[0]
                aug_len = raw[rec_start + 12]
                lsda_va = None
                if aug_len == 4:
                    lrel = struct.unpack_from("<i", raw, rec_start + 13)[0]
                    lsda_va = eh["addr"] + rec_start + 13 + lrel
                return {
                    "fde_offset": pos,
                    "start": pc_va,
                    "end": pc_va + pc_range,
                    "size": pc_range,
                    "lsda_va": lsda_va,
                }
        pos = rec_end
    fail(f"FDE for {hex(WIN_START)} not found in .eh_frame")
    return {}


def build_candidate(cfg: list[str] | None = None) -> tuple[str, bytes, list[dict], bytes]:
    """Compile harness in a fresh CARGO_TARGET_DIR and extract ArcInner<OwnedDbDir> drop glue + LSDA."""
    cfg = cfg or []
    flags = "-Csave-temps -Csymbol-mangling-version=v0 -Awarnings"
    for c in cfg:
        flags += f" --cfg {c}"
    with tempfile.TemporaryDirectory(prefix="arc_drop_") as td:
        env = dict(os.environ)
        env["CARGO_TARGET_DIR"] = td
        env["RUSTFLAGS"] = flags
        cmd = [
            "cargo", "+1.95.0", "build", "--offline", "--locked", "--release",
            "--manifest-path", str(HERE / "harness/Cargo.toml"), "-p", "app", "-q",
        ]
        res = subprocess.run(cmd, env=env, capture_output=True, text=True)
        check(res.returncode == 0, f"cargo build failed:\n{res.stderr[-1500:]}")
        deps = Path(td) / "release/deps"
        matches = []
        for o in sorted(deps.glob("app-*.rcgu.o")):
            elf = Elf64(o.read_bytes())
            for sym in elf.symbols(".symtab"):
                if sym["type"] == 2 and "ArcInner" in sym["name"] and "OwnedDbDir" in sym["name"]:
                    sec = elf.sections[sym["shndx"]]
                    body = elf.sec_bytes(sec)[sym["value"] : sym["value"] + sym["size"]]
                    rels = elf.relas_for_section(sym["shndx"])
                    lsda_sec = elf.by_name.get(f".gcc_except_table.{sym['name']}")
                    lsda = elf.sec_bytes(lsda_sec) if lsda_sec else b""
                    matches.append((sym["name"], body, rels, lsda))
        check(len(matches) == 1, f"expected 1 ArcInner<OwnedDbDir> drop glue, found {len(matches)}")
        return matches[0]


def compare_and_place(
    body: bytes,
    rels: list[dict],
    lsda: bytes,
    target_body: bytes,
    target_lsda: bytes,
    tables: PlacementTables,
) -> dict:
    check(len(body) == WIN_SIZE == len(target_body), f"extent mismatch: {len(body)} != {WIN_SIZE}")
    placed = bytearray(body)
    reloc_records = []
    masked_bytes: set[int] = set()
    placed_count = 0
    unplaced_count = 0

    for rel in sorted(rels, key=lambda r: r["offset"]):
        off = rel["offset"]
        check(0 <= off and off + 4 <= WIN_SIZE, f"reloc offset {off} out of range")
        for b_i in range(off, off + 4):
            masked_bytes.add(b_i)
        role = classify_reloc(rel)
        if role in ("build_mode_state", "build_mode_cell"):
            unplaced_count += 1
            # Record observed destination without modifying placed bytes (no registered window).
            obs_disp = struct.unpack_from("<i", target_body, off)[0]
            obs_va = WIN_START + off + 4 + obs_disp
            expected_va = STARTUP_CELL_VA + (0x18 if role == "build_mode_state" else 0)
            check(obs_va == expected_va, f"unexpected startup cell target {hex(obs_va)} != {hex(expected_va)}")
            reloc_records.append({
                "offset": off,
                "kind": rel["kind"],
                "width": 4,
                "addend": rel["addend"],
                "role": role,
                "symbol": normalize_symbol(rel["symbol"]),
                "placed": False,
                "observed_target": hex(obs_va),
                "resolution": "startup cell 0x64f01c0 (no registered window; left unplaced)",
            })
        else:
            dest_va, res_note = tables.resolve(role)
            disp = dest_va - (WIN_START + off) + rel["addend"]
            struct.pack_into("<i", placed, off, disp)
            check(
                placed[off : off + 4] == target_body[off : off + 4],
                f"zero-peeking placement mismatch at +{off} ({role}): placed {placed[off:off+4].hex()} != target {target_body[off:off+4].hex()}",
            )
            placed_count += 1
            reloc_records.append({
                "offset": off,
                "kind": rel["kind"],
                "width": 4,
                "addend": rel["addend"],
                "role": role,
                "symbol": normalize_symbol(rel["symbol"]),
                "placed": True,
                "placed_target": hex(dest_va),
                "resolution": res_note,
            })

    non_reloc_diffs = [
        i for i in range(WIN_SIZE) if i not in masked_bytes and body[i] != target_body[i]
    ]
    check(len(non_reloc_diffs) == 0, f"non-relocation diffs at {non_reloc_diffs[:10]}")

    placed_bytes = bytes(placed)
    placed_raw_eq = sum(placed_bytes[i] == target_body[i] for i in range(WIN_SIZE))
    unplaced_raw_eq = sum(body[i] == target_body[i] for i in range(WIN_SIZE))

    # Compare LSDA (.gcc_except_table) bytes identically!
    check(len(lsda) > 0, "rebuilt LSDA is empty")
    check(
        lsda == target_lsda[: len(lsda)],
        f"LSDA mismatch: rebuilt {lsda.hex()} != target {target_lsda[:len(lsda)].hex()}",
    )

    return {
        "placed_bytes": placed_bytes,
        "reloc_records": reloc_records,
        "placed_count": placed_count,
        "unplaced_count": unplaced_count,
        "non_reloc_diffs": len(non_reloc_diffs),
        "unplaced_raw_equal_bytes": unplaced_raw_eq,
        "placed_raw_equal_bytes": placed_raw_eq,
        "lsda_bytes": lsda,
    }


def run_negative_controls(
    body: bytes,
    rels: list[dict],
    lsda: bytes,
    target_body: bytes,
    target_lsda: bytes,
    tables: PlacementTables,
) -> dict[str, str]:
    results = {}
    masked = {i for r in rels for i in range(r["offset"], r["offset"] + 4)}
    # 1. Single-bit flips across 8 unmasked offsets
    sample_offs = [o for o in (0, 8, 22, 46, 79, 102, 160, 210) if o not in masked]
    for off in sample_offs:
        mut = bytearray(body)
        mut[off] ^= 0x01
        try:
            compare_and_place(bytes(mut), rels, lsda, target_body, target_lsda, tables)
        except SystemExit as exc:
            results[f"flip_byte_{off}"] = str(exc)
        else:
            fail(f"negative control flip_byte_{off} was accepted")

    # 2. Shifted relocation offset
    bad_rels = [dict(r) for r in rels]
    bad_rels[1]["offset"] += 1
    try:
        compare_and_place(body, bad_rels, lsda, target_body, target_lsda, tables)
    except SystemExit as exc:
        results["shifted_reloc"] = str(exc)
    else:
        fail("negative control shifted_reloc was accepted")

    # 3. Mutated LSDA byte
    mut_lsda = bytearray(lsda)
    mut_lsda[5] ^= 0x01
    try:
        compare_and_place(body, rels, bytes(mut_lsda), target_body, target_lsda, tables)
    except SystemExit as exc:
        results["mutated_lsda"] = str(exc)
    else:
        fail("negative control mutated_lsda was accepted")

    return results


def load_registry() -> dict:
    sys.path.insert(0, str(ROOT / "tools"))
    import byte_progress
    reg = byte_progress.load_registry(ROOT)
    # Also load data-windows registry for .data.rel.ro windows (vtable/Location).
    data_starts: dict[str, int] = {}
    dw_dir = ROOT / "research/data-windows"
    for jf in [ROOT / "research/data-windows.json", *sorted(dw_dir.glob("*.json"))]:
        if jf.is_file():
            d = json.loads(jf.read_text())
            for w in d.get("data_windows", []):
                addr = w.get("address", w.get("start"))
                if addr is not None:
                    data_starts[w["id"]] = addr
    reg["_data_starts"] = data_starts
    return reg


def check_no_registry_overlap(reg: dict) -> None:
    for w in reg["windows"]:
        s, e = w["start"], w["end"]
        if (s, e) == (WIN_START, WIN_END):
            continue  # Post-promotion safety: exact promoted window allowed
        if s < WIN_END and WIN_START < e:
            fail(f"registry overlap with {w['id']} ({hex(s)}..{hex(e)})")


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--generate", action="store_true", help="Rebuild and write bodies.bin, placed.bin, records.json")
    ap.add_argument("--rebuild", action="store_true", help="Run deterministic double-build + ctl_inline_once control")
    ap.add_argument("--self-test", action="store_true", help="Run mutation negative controls")
    args = ap.parse_args()

    target_path = ROOT / TARGET_REL
    check(target_path.is_file(), f"missing target binary {TARGET_REL}")
    target_data = target_path.read_bytes()
    check(sha256_bytes(target_data) == TARGET_SHA256, "target binary SHA-256 mismatch")

    target_elf = Elf64(target_data)
    fde = verify_fde_extent(target_elf)
    check(fde["start"] == WIN_START and fde["end"] == WIN_END and fde["size"] == WIN_SIZE, f"FDE extent mismatch: {fde}")
    check(fde["lsda_va"] == LSDA_VA, f"LSDA VA mismatch: {hex(fde['lsda_va'])} != {hex(LSDA_VA)}")

    target_body = target_elf.read_va(WIN_START, WIN_SIZE)
    target_lsda = target_elf.read_va(LSDA_VA, 64)

    reg = load_registry()
    check_no_registry_overlap(reg)
    tables = PlacementTables(target_elf, reg)

    if args.generate or args.rebuild:
        sym1, body1, rels1, lsda1 = build_candidate([])
        sym2, body2, rels2, lsda2 = build_candidate([])
        check(body1 == body2, "non-deterministic double-build body")
        check(lsda1 == lsda2, "non-deterministic double-build LSDA")
        res = compare_and_place(body1, rels1, lsda1, target_body, target_lsda, tables)

        # Source negative control: inline BUILD_MODE in db -> 219 B (loses tail call)
        _, ctl_body, _, _ = build_candidate(["ctl_inline_once"])
        check(len(ctl_body) == 219 and len(ctl_body) != WIN_SIZE, f"expected ctl_inline_once=219 B, got {len(ctl_body)} B")
        print(f"SOURCE_CONTROL ctl_inline_once rejected: {len(ctl_body)} B != {WIN_SIZE} B (tail call eliminated)")

        if args.generate:
            (HERE / "bodies.bin").write_bytes(body1)
            (HERE / "placed.bin").write_bytes(res["placed_bytes"])
            (HERE / "lsda.bin").write_bytes(lsda1)
            rec = {
                "schema_version": 1,
                "work_item": "RE-009-i3910-storage-owned-dir-arc-drop",
                "issue": "#3910",
                "component": "storage",
                "target": {"path": TARGET_REL, "sha256": TARGET_SHA256},
                "toolchain": {
                    "rustc": "1.95.0 (59807616e 2026-04-14)",
                    "edition": "2021",
                    "profile": "release (lto=thin, overflow-checks=true, symbol-mangling-version=v0)",
                    "allocator": "tikv-jemallocator =0.6.0",
                },
                "window": {
                    "id": "node115-fp-storage-owned-dir-arc-drop-1696780",
                    "start": WIN_START,
                    "end": WIN_END,
                    "size": WIN_SIZE,
                    "compiled_symbol": normalize_symbol(sym1),
                    "source_body_sha256": sha256_bytes(body1),
                    "placed_body_sha256": sha256_bytes(res["placed_bytes"]),
                    "target_body_sha256": sha256_bytes(target_body),
                    "unplaced_raw_equal_bytes": res["unplaced_raw_equal_bytes"],
                    "placed_raw_equal_bytes": res["placed_raw_equal_bytes"],
                    "non_reloc_diffs": res["non_reloc_diffs"],
                    "relocations_total": len(res["reloc_records"]),
                    "relocations_placed": res["placed_count"],
                    "relocations_unplaced": res["unplaced_count"],
                    "fde_offset": fde["fde_offset"],
                    "lsda_va": LSDA_VA,
                    "lsda_size": len(lsda1),
                    "lsda_sha256": sha256_bytes(lsda1),
                    "lsda_exact_match": True,
                    "relocations": res["reloc_records"],
                    "surviving_relocations": [r for r in res["reloc_records"] if not r["placed"]],
                },
                "source_negative_control": {
                    "cfg": "ctl_inline_once",
                    "compiled_size": len(ctl_body),
                    "target_size": WIN_SIZE,
                    "reason": "Direct LazyLock access in db crate introduces stack alloca before TailCallElim, turning trailing _rjem_sdallocx tail jmp into call+epilogue (219 B != 231 B).",
                },
            }
            (HERE / "records.json").write_text(json.dumps(rec, indent=2) + "\n")
            print("GENERATED bodies.bin, placed.bin, lsda.bin, records.json")
        body, rels, lsda = body1, rels1, lsda1
    else:
        rec = json.loads((HERE / "records.json").read_text(), object_pairs_hook=_strict_object_pairs_223_0204)
        w = rec["window"]
        body = (HERE / "bodies.bin").read_bytes()
        placed_stored = (HERE / "placed.bin").read_bytes()
        lsda = (HERE / "lsda.bin").read_bytes()
        check(sha256_bytes(body) == w["source_body_sha256"], "bodies.bin sha256 mismatch")
        check(sha256_bytes(placed_stored) == w["placed_body_sha256"], "placed.bin sha256 mismatch")
        check(sha256_bytes(lsda) == w["lsda_sha256"], "lsda.bin sha256 mismatch")
        rels = [
            {"offset": r["offset"], "kind": r["kind"], "addend": r["addend"], "symbol": r["symbol"]}
            for r in w["relocations"]
        ]
        # Re-run strict zero-peeking placement and check against stored placed.bin and target
        res = compare_and_place(body, rels, lsda, target_body, target_lsda, tables)
        check(res["placed_bytes"] == placed_stored, "recomputed placed.bin != stored placed.bin")
        # Validate byte_progress.compare compatibility for both placed.bin (surviving_relocations)
        # and bodies.bin (all relocations).
        import byte_progress
        cmp_placed = byte_progress.compare(placed_stored, target_body, w["surviving_relocations"])
        check(
            cmp_placed["relocation_qualified"] and cmp_placed["raw_equal_bytes"] == 219 and cmp_placed["relocation_bytes"] == 12,
            f"byte_progress.compare(placed.bin, surviving_relocations) failed: {cmp_placed}",
        )
        cmp_raw = byte_progress.compare(body, target_body, w["relocations"])
        check(
            cmp_raw["relocation_qualified"] and cmp_raw["raw_equal_bytes"] == 175 and cmp_raw["relocation_bytes"] == 56,
            f"byte_progress.compare(bodies.bin, relocations) failed: {cmp_raw}",
        )

    print(
        f"PASS 0x{WIN_START:x}..0x{WIN_END:x} ({WIN_SIZE} B): "
        f"non_reloc_diffs={res['non_reloc_diffs']}, "
        f"placed={res['placed_count']}/{res['placed_count']+res['unplaced_count']} "
        f"-> {res['placed_raw_equal_bytes']}/{WIN_SIZE} B raw-equal "
        f"({100.0*res['placed_raw_equal_bytes']/WIN_SIZE:.2f}%), "
        f"LSDA {len(lsda)}/{len(lsda)} B exact at 0x{LSDA_VA:x}"
    )

    if args.self_test:
        negs = run_negative_controls(body, rels, lsda, target_body, target_lsda, tables)
        print(f"NEGATIVE_CONTROLS {len(negs)}/{len(negs)} rejected")


if __name__ == "__main__":
    main()
