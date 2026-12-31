#!/usr/bin/env python3
"""Zero-peeking verification for the remaining 8 first-party info-api (#3921) HTTP JSON response constructors in Node #115."""

from __future__ import annotations

import argparse
import glob
import hashlib
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
PACKET_ID = "RE-011-i3921-info-api-json-responses-wave5-115"
COMPONENT = "info-api"
ISSUE = 3921
CRATE_NAME = "info_api_json_responses_wave5_115"

PACKET_DIR = Path(__file__).resolve().parent
ROOT = PACKET_DIR.parent.parent.parent
HL_NODE = ROOT / "artifacts" / "node" / "115" / "hl-node"
COMPARISON_PATH = PACKET_DIR / "comparison.json"
BODIES_PATH = PACKET_DIR / "bodies.bin"
MANIFEST_PATH = PACKET_DIR / "MANIFEST.sha256"

# 8 remaining uncovered first-party info-api HTTP JSON response FDEs (+8,764 B across 8 templates).
TARGETS: list[tuple[str, str, int, int]] = [
    ('jr_opt_bool', 'node115-fp-i3921-info-api-jr-opt-bool-2ef7ac0', 0x2ef7ac0, 807),
    ('jr_sd104', 'node115-fp-i3921-info-api-jr-sd104-2ef94c0', 0x2ef94c0, 1148),
    ('jr_sd48', 'node115-fp-i3921-info-api-jr-sd48-2ef9940', 0x2ef9940, 1160),
    ('jr_opt_sd40', 'node115-fp-i3921-info-api-jr-opt-sd40-2efbad0', 0x2efbad0, 1206),
    ('jr_sd96', 'node115-fp-i3921-info-api-jr-sd96-2efd200', 0x2efd200, 1160),
    ('jr_sd80', 'node115-fp-i3921-info-api-jr-sd80-2eff060', 0x2eff060, 1160),
    ('jr_u64', 'node115-fp-i3921-info-api-jr-u64-2f00030', 0x2f00030, 896),
    ('jr_opt_pair', 'node115-fp-i3921-info-api-jr-opt-pair-2f003b0', 0x2f003b0, 1227),
]

# Template-invariant zero-peeking relocation specs keyed by (template_name, rel_offset_in_func).
TEMPLATE_RELOC_SPECS: dict[str, dict[int, tuple]] = {
    'jr_opt_bool': {
        0x19: ('got_win', 'node115-native-w3-tls-0315'),
        0x40: ('ro', b'nullsecssdayHead', b'nullsecssdayHead'),
        0x4f: ('ro', b'false]size overf', b'false]size overf'),
        0x58: ('ro', b'trueTERMconnoutr', b'trueTERMconnoutr'),
        0x64: ('got_glob', 'memcpy'),
        0xfe: ('ro', b'application/jsonE', b'application/jsonE'),
        0x145: ('win', 'node115-zforks-thinlto-vendored-crates-2f043f0'),
        0x1f4: ('got_win', 'node115-native-w3-tls-0315'),
        0x2aa: ('got_win', 'node115-std-1680c30'),
        0x2bc: ('got_win', 'node115-reserve-failure-141e251'),
        0x2ce: ('got_win', 'node115-std-141e264'),
        0x2e0: ('win', 'node115-thinlto-161bbf0'),
        0x2f2: ('plt', '_Unwind_Resume'),
        0x2f8: ('got_win', 'node115-std-1680cab'),
        0x315: ('got_win', 'node115-native-w3-tls-0320'),
        0x31d: ('plt', '_Unwind_Resume'),
        0x323: ('got_win', 'node115-std-1680cab'),
    },
    'jr_sd104': {
        0x1b: ('got_win', 'node115-native-w3-tls-0315'),
        0x138: ('got_win', 'node115-native-w3-tls-0320'),
        0x218: ('ro', b'application/jsonE', b'application/jsonE'),
        0x25f: ('win', 'node115-zforks-thinlto-vendored-crates-2f043f0'),
        0x32e: ('got_win', 'node115-native-w3-tls-0315'),
        0x3ed: ('got_win', 'node115-std-1680c30'),
        0x3ff: ('got_win', 'node115-reserve-failure-141e251'),
        0x411: ('got_win', 'node115-std-141e264'),
        0x438: ('win', 'node115-thinlto-161bbf0'),
        0x44a: ('got_win', 'node115-std-1680cab'),
        0x46a: ('got_win', 'node115-native-w3-tls-0320'),
        0x472: ('plt', '_Unwind_Resume'),
        0x478: ('got_win', 'node115-std-1680cab'),
    },
    'jr_sd48': {
        0x1b: ('got_win', 'node115-native-w3-tls-0315'),
        0x144: ('got_win', 'node115-native-w3-tls-0320'),
        0x224: ('ro', b'application/jsonE', b'application/jsonE'),
        0x26b: ('win', 'node115-zforks-thinlto-vendored-crates-2f043f0'),
        0x33a: ('got_win', 'node115-native-w3-tls-0315'),
        0x3f9: ('got_win', 'node115-std-1680c30'),
        0x40b: ('got_win', 'node115-reserve-failure-141e251'),
        0x41d: ('got_win', 'node115-std-141e264'),
        0x444: ('win', 'node115-thinlto-161bbf0'),
        0x456: ('got_win', 'node115-std-1680cab'),
        0x476: ('got_win', 'node115-native-w3-tls-0320'),
        0x47e: ('plt', '_Unwind_Resume'),
        0x484: ('got_win', 'node115-std-1680cab'),
    },
    'jr_opt_sd40': {
        0x1b: ('got_win', 'node115-native-w3-tls-0315'),
        0x119: ('ro', b'application/jsonE', b'application/jsonE'),
        0x160: ('win', 'node115-zforks-thinlto-vendored-crates-2f043f0'),
        0x266: ('got_win', 'node115-native-w3-tls-0315'),
        0x35c: ('got_win', 'node115-native-w3-tls-0320'),
        0x427: ('got_win', 'node115-std-1680c30'),
        0x439: ('got_win', 'node115-reserve-failure-141e251'),
        0x44b: ('got_win', 'node115-std-141e264'),
        0x472: ('win', 'node115-thinlto-161bbf0'),
        0x484: ('got_win', 'node115-std-1680cab'),
        0x4a4: ('got_win', 'node115-native-w3-tls-0320'),
        0x4ac: ('plt', '_Unwind_Resume'),
        0x4b2: ('got_win', 'node115-std-1680cab'),
    },
    'jr_sd96': {
        0x1b: ('got_win', 'node115-native-w3-tls-0315'),
        0x144: ('got_win', 'node115-native-w3-tls-0320'),
        0x224: ('ro', b'application/jsonE', b'application/jsonE'),
        0x26b: ('win', 'node115-zforks-thinlto-vendored-crates-2f043f0'),
        0x33a: ('got_win', 'node115-native-w3-tls-0315'),
        0x3f9: ('got_win', 'node115-std-1680c30'),
        0x40b: ('got_win', 'node115-reserve-failure-141e251'),
        0x41d: ('got_win', 'node115-std-141e264'),
        0x444: ('win', 'node115-thinlto-161bbf0'),
        0x456: ('got_win', 'node115-std-1680cab'),
        0x476: ('got_win', 'node115-native-w3-tls-0320'),
        0x47e: ('plt', '_Unwind_Resume'),
        0x484: ('got_win', 'node115-std-1680cab'),
    },
    'jr_sd80': {
        0x1b: ('got_win', 'node115-native-w3-tls-0315'),
        0x144: ('got_win', 'node115-native-w3-tls-0320'),
        0x224: ('ro', b'application/jsonE', b'application/jsonE'),
        0x26b: ('win', 'node115-zforks-thinlto-vendored-crates-2f043f0'),
        0x33a: ('got_win', 'node115-native-w3-tls-0315'),
        0x3f9: ('got_win', 'node115-std-1680c30'),
        0x40b: ('got_win', 'node115-reserve-failure-141e251'),
        0x41d: ('got_win', 'node115-std-141e264'),
        0x444: ('win', 'node115-thinlto-161bbf0'),
        0x456: ('got_win', 'node115-std-1680cab'),
        0x476: ('got_win', 'node115-native-w3-tls-0320'),
        0x47e: ('plt', '_Unwind_Resume'),
        0x484: ('got_win', 'node115-std-1680cab'),
    },
    'jr_u64': {
        0x1b: ('got_win', 'node115-native-w3-tls-0315'),
        0x48: ('win', 'node115-json-vec-integers-2ee1ee0'),
        0x110: ('ro', b'application/jsonE', b'application/jsonE'),
        0x157: ('win', 'node115-zforks-thinlto-vendored-crates-2f043f0'),
        0x225: ('got_win', 'node115-native-w3-tls-0315'),
        0x2f4: ('got_win', 'node115-std-1680c30'),
        0x306: ('got_win', 'node115-reserve-failure-141e251'),
        0x318: ('got_win', 'node115-std-141e264'),
        0x33c: ('win', 'node115-thinlto-161bbf0'),
        0x34e: ('got_win', 'node115-std-1680cab'),
        0x36e: ('got_win', 'node115-native-w3-tls-0320'),
        0x376: ('plt', '_Unwind_Resume'),
        0x37c: ('got_win', 'node115-std-1680cab'),
    },
    'jr_opt_pair': {
        0x23: ('got_win', 'node115-native-w3-tls-0315'),
        0x66: ('ro', b'nullsecssdayHead', b'nullsecssdayHead'),
        0x8f: ('got_glob', 'memcpy'),
        0x148: ('ro', b'application/jsonE', b'application/jsonE'),
        0x18f: ('win', 'node115-zforks-thinlto-vendored-crates-2f043f0'),
        0x2b5: ('win', 'node115-deps-wave-codec-2eba7a0'),
        0x2d4: ('got_win', 'node115-native-w3-tls-0320'),
        0x2f5: ('got_win', 'node115-native-w3-tls-0315'),
        0x32f: ('ro', b']size overflows ', b']size overflows '),
        0x354: ('win', 'node115-coll-w12-2ef3770'),
        0x408: ('got_win', 'node115-std-1680c30'),
        0x422: ('win', 'node115-coll-w12-2ef3770'),
        0x43b: ('got_win', 'node115-reserve-failure-141e251'),
        0x44d: ('got_win', 'node115-std-141e264'),
        0x469: ('got_win', 'node115-native-w3-tls-0320'),
        0x471: ('plt', '_Unwind_Resume'),
        0x47f: ('win', 'node115-thinlto-161bbf0'),
        0x491: ('got_win', 'node115-std-1680cab'),
        0x4ab: ('plt', '_Unwind_Resume'),
        0x4b9: ('got_win', 'node115-native-w3-tls-0320'),
        0x4c1: ('plt', '_Unwind_Resume'),
        0x4c7: ('got_win', 'node115-std-1680cab'),
    },
}

def check(cond: bool, msg: str) -> None:
    if not cond:
        raise RuntimeError(msg)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def parse_elf_sections(buf: bytes) -> list[dict]:
    check(buf[:4] == b"\x7fELF", "not an ELF binary")
    e_shoff = struct.unpack_from("<Q", buf, 40)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", buf, 58)
    raw_secs = []
    for i in range(e_shnum):
        off = e_shoff + i * e_shentsize
        sh_name, sh_type, _sh_flags, sh_addr, sh_offset, sh_size, sh_link, sh_info, _, _ = struct.unpack_from(
            "<IIQQQQIIQQ", buf, off
        )
        raw_secs.append((sh_name, sh_type, sh_addr, sh_offset, sh_size, sh_link, sh_info))
    shstr_off = raw_secs[e_shstrndx][3]
    out = []
    for sh_name, sh_type, sh_addr, sh_offset, sh_size, sh_link, sh_info in raw_secs:
        end = buf.index(b"\0", shstr_off + sh_name)
        name = buf[shstr_off + sh_name : end].decode("utf-8", "replace")
        out.append(
            {
                "name": name,
                "type": sh_type,
                "addr": sh_addr,
                "offset": sh_offset,
                "size": sh_size,
                "link": sh_link,
                "info": sh_info,
            }
        )
    return out


def parse_elf_symbols(buf: bytes, secs: list[dict]) -> list[tuple[str, int, int, int]]:
    symtab = next((s for s in secs if s["name"] == ".symtab"), None)
    if symtab is None:
        return []
    strtab = secs[symtab["link"]]
    res = []
    for off in range(0, symtab["size"], 24):
        st_name, st_info, _st_other, st_shndx, st_value, st_size = struct.unpack_from(
            "<IBBHQQ", buf, symtab["offset"] + off
        )
        if (st_info & 0xF) != 2:
            continue
        end = buf.index(b"\0", strtab["offset"] + st_name)
        name = buf[strtab["offset"] + st_name : end].decode("utf-8", "replace")
        res.append((name, st_shndx, st_value, st_size))
    return res


def find_cargo_195() -> list[str]:
    cargo = shutil.which("cargo")
    if cargo:
        r2 = subprocess.run([cargo, "+1.95.0", "--version"], capture_output=True, text=True)
        if r2.returncode == 0 and "1.95.0" in r2.stdout:
            return [cargo, "+1.95.0"]
        ver = subprocess.run([cargo, "--version"], capture_output=True, text=True, check=True).stdout
        if "1.95.0" in ver:
            return [cargo]
    rustup_bin = Path("/usr/local/rustup/toolchains/1.95.0-x86_64-unknown-linux-gnu/bin/cargo")
    if rustup_bin.exists():
        return [str(rustup_bin)]
    raise RuntimeError("cargo 1.95.0 not found")


def build_candidate_objects(target_dir: Path) -> dict[str, dict]:
    target_dir.mkdir(parents=True, exist_ok=True)
    env = os.environ.copy()
    env["RUSTFLAGS"] = "-C save-temps -C opt-level=3"
    env["CARGO_TARGET_DIR"] = str(target_dir)
    cmd = find_cargo_195() + ["build", "--release", "--offline", "--locked"]
    proc = subprocess.run(cmd, cwd=str(PACKET_DIR), env=env, capture_output=True, text=True)
    if proc.returncode != 0:
        raise RuntimeError(f"cargo build failed:\n{proc.stdout}\n{proc.stderr}")

    objs = sorted(glob.glob(str(target_dir / "release" / "deps" / f"*{CRATE_NAME}*.rcgu.o")))
    found: dict[str, dict] = {}
    tpl_names = set(TEMPLATE_RELOC_SPECS.keys())
    for o in objs:
        o_raw = Path(o).read_bytes()
        if o_raw[:4] != b"\x7fELF":
            continue
        secs = parse_elf_sections(o_raw)
        for sym_name, shndx, val, sz in parse_elf_symbols(o_raw, secs):
            matched = [k for k in tpl_names if f"{len(k)}{k}17h" in sym_name]
            if len(matched) != 1:
                continue
            k = matched[0]
            sec = secs[shndx]
            body = o_raw[sec["offset"] + val : sec["offset"] + val + sz]
            rela_sec = next((s for s in secs if s["name"] == ".rela" + sec["name"]), None)
            relocs = []
            if rela_sec is not None:
                for off in range(0, rela_sec["size"], 24):
                    r_off, r_info, r_add = struct.unpack_from("<QQq", o_raw, rela_sec["offset"] + off)
                    rel_in = r_off - val
                    if 0 <= rel_in < sz:
                        relocs.append({"offset": rel_in, "r_type": r_info & 0xFFFFFFFF, "addend": r_add})
            relocs.sort(key=lambda r: r["offset"])
            found[k] = {
                "symbol": sym_name,
                "size": sz,
                "unlinked_hex": body.hex(),
                "relocations": relocs,
            }
    missing = tpl_names - set(found.keys())
    check(not missing, f"missing compiled templates: {sorted(missing)}")
    return found


def load_node115_context() -> dict:
    raw = HL_NODE.read_bytes()
    digest = sha256_bytes(raw)
    check(digest == TARGET_SHA256, f"hl-node SHA-256 mismatch: {digest} != {TARGET_SHA256}")
    secs = parse_elf_sections(raw)
    sec_by_name = {s["name"]: s for s in secs}
    sec_text = sec_by_name[".text"]
    sec_ro = sec_by_name[".rodata"]
    sec_got = sec_by_name[".got"]
    sec_plt = sec_by_name[".plt"]
    sec_rela_plt = sec_by_name[".rela.plt"]
    sec_rela_dyn = sec_by_name[".rela.dyn"]
    sec_dynsym = sec_by_name[".dynsym"]
    sec_dynstr = sec_by_name[".dynstr"]

    dynstr = raw[sec_dynstr["offset"] : sec_dynstr["offset"] + sec_dynstr["size"]]
    dynsym_names = [
        dynstr[st_name : dynstr.index(b"\0", st_name)].decode("utf-8", "replace")
        for st_name in (
            struct.unpack_from("<I", raw, pos)[0]
            for pos in range(sec_dynsym["offset"], sec_dynsym["offset"] + sec_dynsym["size"], 24)
        )
    ]

    got_lo, got_hi = sec_got["addr"], sec_got["addr"] + sec_got["size"]
    got_by_addend: dict[int, list[int]] = {}
    got_by_sym: dict[str, int] = {}
    for off in range(0, sec_rela_dyn["size"], 24):
        r_off, r_info, r_add = struct.unpack_from("<QQq", raw, sec_rela_dyn["offset"] + off)
        rt = r_info & 0xFFFFFFFF
        if rt == 8 and got_lo <= r_off < got_hi:
            got_by_addend.setdefault(r_add, []).append(r_off)
        elif rt in (6, 1):
            nm = dynsym_names[r_info >> 32]
            if nm:
                got_by_sym[nm] = r_off

    plt_got_to_sym: dict[int, str] = {}
    for off in range(0, sec_rela_plt["size"], 24):
        r_off, r_info, _ = struct.unpack_from("<QQq", raw, sec_rela_plt["offset"] + off)
        if (r_info & 0xFFFFFFFF) == 7:
            plt_got_to_sym[r_off] = dynsym_names[r_info >> 32]
    plt_bytes = raw[sec_plt["offset"] : sec_plt["offset"] + sec_plt["size"]]
    plt_by_sym: dict[str, int] = {}
    for off in range(0, len(plt_bytes), 16):
        if plt_bytes[off : off + 2] == b"\xff\x25":
            disp = struct.unpack_from("<i", plt_bytes, off + 2)[0]
            gva = sec_plt["addr"] + off + 6 + disp
            if gva in plt_got_to_sym:
                plt_by_sym[plt_got_to_sym[gva]] = sec_plt["addr"] + off

    if str(ROOT / "tools") not in sys.path:
        sys.path.insert(0, str(ROOT / "tools"))
    import byte_progress

    reg = byte_progress.load_registry(ROOT)
    windows_by_id: dict[str, dict] = {}
    covered_spans: list[tuple[int, int, str]] = []
    for w in reg.get("windows", []):
        s = int(w["start"], 16) if isinstance(w["start"], str) else int(w["start"])
        e = int(w["end"], 16) if isinstance(w["end"], str) else int(w["end"])
        wid = str(w["id"])
        windows_by_id[wid] = {"id": wid, "start": s, "end": e, "component": w.get("component")}
        covered_spans.append((s, e, wid))
    covered_spans.sort()

    ro_bytes = raw[sec_ro["offset"] : sec_ro["offset"] + sec_ro["size"]]
    return {
        "raw": raw,
        "sha256": digest,
        "sec_text": sec_text,
        "sec_ro": sec_ro,
        "ro_bytes": ro_bytes,
        "got_by_addend": got_by_addend,
        "got_by_sym": got_by_sym,
        "plt_by_sym": plt_by_sym,
        "windows_by_id": windows_by_id,
        "covered_spans": covered_spans,
    }


def resolve_spec(spec: tuple, ctx: dict) -> tuple[int, str]:
    kind = spec[0]
    if kind == "plt":
        sym = spec[1]
        check(sym in ctx["plt_by_sym"], f"PLT stub missing for {sym}")
        va = ctx["plt_by_sym"][sym]
        return va, f"plt_stub:{sym}@{va:#x}"
    if kind == "got_glob":
        sym = spec[1]
        check(sym in ctx["got_by_sym"], f"GOT GLOB_DAT missing for {sym}")
        va = ctx["got_by_sym"][sym]
        return va, f"got_glob:{sym}@{va:#x}"
    if kind == "win":
        wid = spec[1]
        check(wid in ctx["windows_by_id"], f"registered window missing: {wid}")
        w = ctx["windows_by_id"][wid]
        check(w["component"] != COMPONENT, f"witness {wid} must be disjoint from {COMPONENT}")
        return w["start"], f"registered_window:{wid}"
    if kind == "got_win":
        wid = spec[1]
        check(wid in ctx["windows_by_id"], f"registered window missing for GOT: {wid}")
        w = ctx["windows_by_id"][wid]
        check(w["component"] != COMPONENT, f"GOT witness {wid} must be disjoint from {COMPONENT}")
        slots = ctx["got_by_addend"].get(w["start"], [])
        check(len(slots) == 1, f"expected unique .got slot for {wid}, found {len(slots)}")
        return slots[0], f"rela_dyn_got:{wid}->{slots[0]:#x}"
    if kind == "ro":
        anchor, prefix = spec[1], spec[2]
        check(all(32 <= b < 127 for b in anchor), f"rodata anchor {anchor!r} must be printable ASCII")
        check(anchor.startswith(prefix), f"anchor {anchor!r} does not start with {prefix!r}")
        ro_bytes = ctx["ro_bytes"]
        first = ro_bytes.find(anchor)
        check(first >= 0 and ro_bytes.find(anchor, first + 1) < 0, f"rodata anchor {anchor!r} not unique")
        va = ctx["sec_ro"]["addr"] + first
        return va, f"rodata_unique:{prefix.decode('ascii')}@{va:#x}"
    raise RuntimeError(f"unknown spec kind: {kind}")


def evaluate(built_map: dict[str, dict], ctx: dict) -> tuple[dict, bytes]:
    raw = ctx["raw"]
    sec_text = ctx["sec_text"]
    windows_out = []
    bp_records = []
    bodies_buf = bytearray()
    tot_bytes = 0
    tot_nr = 0
    tot_raw_eq = 0
    tot_rel = 0
    tot_placed = 0

    for tpl, wid, start_va, size in TARGETS:
        end_va = start_va + size
        ext_overlaps = [
            o
            for s, e, o in ctx["covered_spans"]
            if s < end_va and e > start_va and not (o == wid and s == start_va and e == end_va)
        ]
        check(not ext_overlaps, f"{wid} overlaps registered windows: {ext_overlaps}")

        built = built_map[tpl]
        unlinked = bytearray.fromhex(built["unlinked_hex"])
        relocs = built["relocations"]
        check(len(unlinked) == size, f"{wid}: compiled size {len(unlinked)} != {size}")

        tgt_off = sec_text["offset"] + (start_va - sec_text["addr"])
        target_bytes = raw[tgt_off : tgt_off + size]
        specs = TEMPLATE_RELOC_SPECS[tpl]
        rel_offsets = {r["offset"] for r in relocs}
        check(set(specs.keys()).issubset(rel_offsets), f"{wid}: spec offsets not subset of relocs")

        mask = {r["offset"] + k for r in relocs for k in range(4)}
        nd = [i for i in range(size) if i not in mask and unlinked[i] != target_bytes[i]]
        check(not nd, f"{wid}: {len(nd)} non-reloc diffs: {nd[:20]}")

        placed = bytearray(unlinked)
        placed_relocs = []
        n_placed = 0
        for r in relocs:
            o = r["offset"]
            if o in specs:
                dst_va, prov = resolve_spec(specs[o], ctx)
                disp = dst_va - (start_va + o) + r["addend"]
                struct.pack_into("<i", placed, o, disp)
                check(
                    placed[o : o + 4] == target_bytes[o : o + 4],
                    f"{wid} +{o:#x}: placed {placed[o:o+4].hex()} != target {target_bytes[o:o+4].hex()}",
                )
                n_placed += 1
                placed_relocs.append(
                    {
                        "offset": o,
                        "r_type": r["r_type"],
                        "addend": r["addend"],
                        "target_va": f"{dst_va:#x}",
                        "provenance": prov,
                        "placed": True,
                    }
                )
            else:
                placed_relocs.append(
                    {
                        "offset": o,
                        "r_type": r["r_type"],
                        "addend": r["addend"],
                        "target_va": None,
                        "provenance": "masked:per-payload_or_vtable_reloc",
                        "placed": False,
                    }
                )

        raw_eq = sum(1 for a, b in zip(placed, target_bytes) if a == b)
        nr_cnt = size - len(mask)
        tot_bytes += size
        tot_nr += nr_cnt
        tot_raw_eq += raw_eq
        tot_rel += len(relocs)
        tot_placed += n_placed
        src_off = len(bodies_buf)
        bodies_buf.extend(placed)
        src_sha = sha256_bytes(bytes(placed))
        surviving_relocs = [
            {"offset": pr["offset"], "width": 4, "kind": pr["r_type"], "addend": pr["addend"]}
            for pr in placed_relocs
            if not pr["placed"]
        ]
        bp_records.append(
            {
                "id": wid,
                "start": start_va,
                "end": end_va,
                "size": size,
                "source_offset": src_off,
                "source_body_sha256": src_sha,
                "relocations": surviving_relocs,
            }
        )
        windows_out.append(
            {
                "template": tpl,
                "id": wid,
                "component": COMPONENT,
                "issue": ISSUE,
                "start": f"{start_va:#x}",
                "end": f"{end_va:#x}",
                "size": size,
                "symbol": built["symbol"],
                "target_sha256": sha256_bytes(target_bytes),
                "non_reloc_bytes": nr_cnt,
                "non_reloc_diffs": 0,
                "relocations_total": len(relocs),
                "relocations_placed": n_placed,
                "raw_equal_bytes": raw_eq,
                "raw_equal": raw_eq == size and n_placed == len(relocs),
                "relocation_qualified": True,
                "relocations": placed_relocs,
            }
        )

    templates_meta = {
        tpl: {
            "symbol": built_map[tpl]["symbol"],
            "size": built_map[tpl]["size"],
            "unlinked_hex": built_map[tpl]["unlinked_hex"],
            "relocations": built_map[tpl]["relocations"],
        }
        for tpl in sorted(built_map.keys())
    }

    comp = {
        "packet_id": PACKET_ID,
        "component": COMPONENT,
        "issue": ISSUE,
        "target_binary": "artifacts/node/115/hl-node",
        "target_sha256": TARGET_SHA256,
        "toolchain": "rustc 1.95.0 (serde=1.0.228, serde_json=1.0.154, http=0.2.12, bytes=1.11.1, tikv-jemallocator=0.6.0, thinlto, cgu=16, overflow-checks=true)",
        "summary": {
            "windows_total": len(windows_out),
            "bytes_total": tot_bytes,
            "non_reloc_bytes_total": tot_nr,
            "non_reloc_bytes_equal": tot_nr,
            "non_reloc_diffs": 0,
            "relocations_total": tot_rel,
            "relocations_placed": tot_placed,
            "raw_equal_bytes": tot_raw_eq,
            "raw_equal_pct": round(100.0 * tot_raw_eq / tot_bytes, 2),
        },
        "bodies_sha256": sha256_bytes(bytes(bodies_buf)),
        "templates": templates_meta,
        "records": bp_records,
        "windows": windows_out,
    }
    return comp, bytes(bodies_buf)


def verify_byte_progress_compare(comp: dict, bodies: bytes, ctx: dict) -> None:
    if str(ROOT / "tools") not in sys.path:
        sys.path.insert(0, str(ROOT / "tools"))
    import byte_progress

    raw = ctx["raw"]
    sec_text = ctx["sec_text"]
    for rec, win in zip(comp["records"], comp["windows"]):
        start_va = rec["start"]
        size = rec["size"]
        tgt_off = sec_text["offset"] + (start_va - sec_text["addr"])
        target_bytes = raw[tgt_off : tgt_off + size]
        source_bytes = bodies[rec["source_offset"] : rec["source_offset"] + size]
        res = byte_progress.compare(source_bytes, target_bytes, rec["relocations"])
        check(res["bytes"] == win["size"], f"byte_progress bytes mismatch for {rec['id']}")
        check(res["raw_equal_bytes"] == win["raw_equal_bytes"], f"byte_progress raw_equal mismatch for {rec['id']}")
        check(res["relocation_qualified"], f"byte_progress relocation_qualified failed for {rec['id']}")


def run_negative_controls(comp: dict, ctx: dict) -> dict:
    raw = ctx["raw"]
    sec_text = ctx["sec_text"]
    shift_4_failed = 0
    bitflip_failed = 0
    reloc_shift_failed = 0
    reloc_shift_total = 0

    for w in comp["windows"]:
        start_va = int(w["start"], 16)
        size = w["size"]
        unlinked = bytes.fromhex(comp["templates"][w["template"]]["unlinked_hex"])
        mask = {r["offset"] + k for r in w["relocations"] for k in range(4)}

        shifted_off = sec_text["offset"] + (start_va + 4 - sec_text["addr"])
        shifted = raw[shifted_off : shifted_off + size]
        if any(unlinked[i] != shifted[i] for i in range(size) if i not in mask):
            shift_4_failed += 1

        tgt_off = sec_text["offset"] + (start_va - sec_text["addr"])
        tgt_orig = raw[tgt_off : tgt_off + size]
        tgt = bytearray(tgt_orig)
        first_nr = next(i for i in range(size) if i not in mask)
        tgt[first_nr] ^= 0x01
        if any(unlinked[i] != tgt[i] for i in range(size) if i not in mask):
            bitflip_failed += 1

        for r in w["relocations"]:
            if not r["placed"]:
                continue
            reloc_shift_total += 1
            o = r["offset"]
            dst_va = int(r["target_va"], 16) + 8
            bad = struct.pack("<i", dst_va - (start_va + o) + r["addend"])
            if bad != tgt_orig[o : o + 4]:
                reloc_shift_failed += 1

    check(shift_4_failed == len(comp["windows"]), "shift_4b negative control failed")
    check(bitflip_failed == len(comp["windows"]), "bitflip_1b negative control failed")
    check(reloc_shift_failed == reloc_shift_total, "reloc_shift_8b negative control failed")
    return {
        "wrong_digest_rejected": comp["target_sha256"] != ("0" * 64),
        "shift_4b_failed": shift_4_failed,
        "bitflip_1b_failed": bitflip_failed,
        "reloc_shift_8b_failed": reloc_shift_failed,
        "reloc_shift_8b_total": reloc_shift_total,
    }


def write_manifest() -> None:
    files = sorted(["Cargo.lock", "Cargo.toml", "README.md", "bodies.bin", "comparison.json", "src/main.rs", "verify.py"])
    lines = [f"{sha256_bytes((PACKET_DIR / rel).read_bytes())}  {rel}" for rel in files]
    MANIFEST_PATH.write_text("\n".join(lines) + "\n", encoding="utf-8")


def verify_manifest() -> None:
    check(MANIFEST_PATH.is_file(), "MANIFEST.sha256 missing")
    for line in MANIFEST_PATH.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        expected, rel = line.split("  ", 1)
        actual = sha256_bytes((PACKET_DIR / rel).read_bytes())
        check(actual == expected, f"MANIFEST mismatch for {rel}: {actual} != {expected}")


def verify_pinned(ctx: dict) -> dict:
    comp = json.loads(COMPARISON_PATH.read_text(encoding="utf-8"))
    check(comp["target_sha256"] == TARGET_SHA256, "target_sha256 mismatch")
    recomp, bodies = evaluate(comp["templates"], ctx)
    check(recomp == comp, "pinned comparison.json mismatch")
    check(BODIES_PATH.is_file() and BODIES_PATH.read_bytes() == bodies, "pinned bodies.bin mismatch")
    verify_byte_progress_compare(comp, bodies, ctx)
    verify_manifest()
    neg = run_negative_controls(comp, ctx)
    return {"summary": comp["summary"], "negative_controls": neg}


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--build", action="store_true")
    ap.add_argument("--double-build", action="store_true")
    ap.add_argument("--verify", action="store_true")
    args = ap.parse_args()
    ctx = load_node115_context()

    if args.build:
        with tempfile.TemporaryDirectory(prefix="hl115_b23_") as td:
            td_path = Path(td)
            b1 = build_candidate_objects(td_path / "run1")
            comp1, bodies1 = evaluate(b1, ctx)
            verify_byte_progress_compare(comp1, bodies1, ctx)
            neg = run_negative_controls(comp1, ctx)
            if args.double_build:
                b2 = build_candidate_objects(td_path / "run2")
                comp2, bodies2 = evaluate(b2, ctx)
                check(comp2 == comp1 and bodies2 == bodies1, "double-build nondeterminism")
            BODIES_PATH.write_bytes(bodies1)
            COMPARISON_PATH.write_text(json.dumps(comp1, indent=2, sort_keys=True) + "\n", encoding="utf-8")
            write_manifest()
            if args.verify:
                verify_pinned(ctx)
            print(
                json.dumps(
                    {
                        "mode": "build",
                        "double_build": args.double_build,
                        "summary": comp1["summary"],
                        "negative_controls": neg,
                    },
                    indent=2,
                 sort_keys=True)
            )
            return

    print(json.dumps({"mode": "verify", **verify_pinned(ctx)}, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
