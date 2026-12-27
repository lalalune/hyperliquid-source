#!/usr/bin/env python3
"""RE-001: node #115 FDE 0x564bc00..0x564bdbe (446 B)
static binary witness and clean-room rustc 1.95.0 reconstruction of
`rayon::iter::collect::collect_with_consumer` specialized for
`sl.par_iter().zip_eq(items.into_par_iter()).enumerate().map(...).collect::<Vec<Row90>>()`.

Static ELF analysis only: the captured node #115 binary is never executed.
Compiled bytes are stored as plain UTF-8 hex (`body.hex`) so patches remain
100% text-only. Comparison result: exact 446/446 B extent, 382/382 non-relocation
bytes equal (100.00%, `relocation_qualified = True`, `non_relocation_difference_offsets = []`),
16/16 relocation operands resolved against node #115, 47/47 B `.rodata`
`"assertion failed: vec.capacity() - start >= len"` equal, 36/36 B `.rodata`
`expected {len} total writes, but got {actual_writes}` format template equal,
and 44/44 B active (48/48 B aligned) `.gcc_except_table` LSDA byte-identical.
Does not edit research/byte-windows.json or any pinned repository file.
"""
import argparse
import glob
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


def find_repo_root(start: Path) -> Path:
    override = os.environ.get("HL_REPO_ROOT")
    if override and (Path(override) / "tools/byte_progress.py").is_file():
        return Path(override)
    for p in (start, *start.parents):
        if (p / "tools/byte_progress.py").is_file() and (p / "tools/elf_index.py").is_file():
            return p
    raise SystemExit("Could not locate repository root")


ROOT = find_repo_root(HERE)
WORK_ITEM = "RE-001-node115-rayon-collect-with-consumer-564bc00"
BIN_NAME = "rayon_collect_with_consumer_564bc00"
FUNC_NEEDLE = "3ext21collect_with_consumer"
TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TARGET_VA = 0x564bc00
TARGET_END = 0x564bdbe
TARGET_SIZE = TARGET_END - TARGET_VA  # 446 B
TARGET_FILE_OFFSET = 0x564ac00
TARGET_FDE_IDX = 108205
TARGET_FDE_VA = 0x136754c
TARGET_CIE_VA = 0x103d604
TARGET_LSDA_VA = 0x3bac94
TARGET_LSDA_ACTIVE_HEX = "ff9b29012200f5010000f501198603009e0228a50300eb0219930300890327b80301b0030e00007f00000000"
TARGET_LSDA_PADDED_HEX = TARGET_LSDA_ACTIVE_HEX + "00000000"
TARGET_BODY_SHA256 = "d06af8eb05ecf3f437c9213c996c1de29d91855890286da39755642bfe376716"
COMPILED_BODY_SHA256 = "3528e09958ec15220ac19d0ffa1c4e490c378ea581c8fe03c02f688f478a05a3"
TARGET_RODATA_CAP_VA = 0x93ED0F
TARGET_RODATA_CAP_HEX = b"assertion failed: vec.capacity() - start >= len".hex()
TARGET_RODATA_FMT_VA = 0x44E728
TARGET_RODATA_FMT_HEX = b"\texpected \xc0\x17 total writes, but got \xc0".hex()
WITH_PRODUCER_VA = 0x5b5c380
WITH_PRODUCER_END = 0x5b5c42b
WITH_PRODUCER_FDE_IDX = 119730
CALLER_VA_START = 0x5618890
CALLER_VA_END = 0x5618986
CALLER_FDE_IDX = 107534
TOOLCHAIN = "rustc 1.95.0 (59807616e 2026-04-14)"

EXPECTED_DIRECT_CALL_SITES = [90278164]

# Expected relocation specs: (offset, elf_type, width, addend, role, target_slot_or_va, resolved_target)
RELOC_SPECS = [
    (201, 4, 4, -4, "vec_into_iter_with_producer", 0x5b5c380, 0x5b5c380),
    (266, 4, 4, -4, "raw_vec_reserve", 0x5963A10, 0x5963A10),
    (289, 2, 4, -4, "loc_sub_overflow", 0x64BCB18, 0x430879),
    (295, 9, 4, -4, "got_panic_const_sub_overflow", 0x64DF848, 0x1681E40),
    (304, 2, 4, -4, "rodata_str_capacity_assert", 0x93ED0F, 0x93ED0F),
    (311, 2, 4, -4, "loc_capacity_assert", 0x64BCB30, 0x430879),
    (322, 9, 4, -4, "got_panic", 0x64DF730, 0x1680E60),
    (339, 9, 4, -4, "got_usize_display_fmt", 0x64DF6C8, 0x1689420),
    (366, 2, 4, -4, "rodata_fmt_expected_writes", 0x44E728, 0x44E728),
    (373, 2, 4, -4, "loc_expected_writes", 0x64AB210, 0x44DA63),
    (384, 9, 4, -4, "got_panic_fmt", 0x64DF6B8, 0x1680E80),
    (397, 4, 4, -4, "drop_in_place_closure_1", 0x563AB60, 0x563AB60),
    (415, 4, 4, -4, "drop_in_place_collect_result", 0x5B6D0B0, 0x5B6D0B0),
    (428, 4, 4, -4, "drop_in_place_closure_2", 0x563AB60, 0x563AB60),
    (436, 4, 4, -4, "unwind_resume_plt", 0x63F0A50, 0x63F0A50),
    (442, 9, 4, -4, "got_panic_in_cleanup", 0x64DF4C0, 0x1680CAB),
]

sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare  # noqa: E402
from elf_index import sections  # noqa: E402
from fde_extents import fde_extents  # noqa: E402


def sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def format_hex(b: bytes) -> str:
    h = b.hex()
    return "\n".join(h[i:i + 32] for i in range(0, len(h), 32)) + "\n"


def read_body_hex(path: Path) -> bytes:
    return bytes.fromhex(path.read_text(encoding="utf-8"))


def portable_symbol(sym: str) -> str:
    sym = re.sub(r"\.llvm\.\d+", "", sym)
    sym = re.sub(r"Cs[0-9A-Za-z]+_", "CsHASH_", sym)
    sym = re.sub(r"\.Lanon\.[0-9a-f]+\.", ".Lanon.HASH.", sym)
    return sym


def resolve_target_binary():
    default = ROOT / TARGET_REL
    if default.is_file() and default.stat().st_size > 1024:
        return default
    override = os.environ.get("HL_NODE_115_BIN")
    if override and Path(override).is_file() and Path(override).stat().st_size > 1024:
        return Path(override)
    return None


def sections_by_name(data: bytes) -> dict:
    raw = sections(data)
    if isinstance(raw, dict):
        return raw
    return {s["name"]: s for s in raw}


def find_rela_dyn_map(data: bytes, secs: dict) -> dict:
    rela = secs[".rela.dyn"]
    rel_map = {}
    for o in range(rela["offset"], rela["offset"] + rela["size"], 24):
        r_offset, r_info, r_addend = struct.unpack_from("<QQq", data, o)
        if (r_info & 0xFFFFFFFF) == 8:
            rel_map[r_offset] = r_addend
    return rel_map


def find_direct_call_sites(data: bytes, secs: dict, target_va: int) -> list:
    text = secs[".text"]
    tva = text["address"]
    tbytes = data[text["offset"]:text["offset"] + text["size"]]
    sites = []
    pos = 0
    end = len(tbytes) - 5
    while True:
        idx = tbytes.find(b"\xe8", pos)
        if idx < 0 or idx > end:
            break
        disp = struct.unpack_from("<i", tbytes, idx + 1)[0]
        if tva + idx + 5 + disp == target_va:
            sites.append(tva + idx)
        pos = idx + 1
    return sites


def parse_obj(obj_path: Path, needle: str):
    buf = obj_path.read_bytes()
    if buf[:4] != b"\x7fELF" or buf[4] != 2 or buf[5] != 1:
        return None
    e_shoff = struct.unpack_from("<Q", buf, 40)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", buf, 58)
    shdrs = []
    for i in range(e_shnum):
        o = e_shoff + i * e_shentsize
        sh = struct.unpack_from("<IIQQQQIIQQ", buf, o)
        shdrs.append({
            "idx": i, "name_off": sh[0], "type": sh[1], "flags": sh[2],
            "addr": sh[3], "offset": sh[4], "size": sh[5],
            "link": sh[6], "info": sh[7], "entsize": sh[9],
        })
    shstr = buf[shdrs[e_shstrndx]["offset"]:shdrs[e_shstrndx]["offset"] + shdrs[e_shstrndx]["size"]]
    for sh in shdrs:
        end = shstr.index(b"\x00", sh["name_off"])
        sh["name"] = shstr[sh["name_off"]:end].decode("utf-8", "replace")

    symtab = next((s for s in shdrs if s["type"] == 2), None)
    if symtab is None:
        return None
    strtab = shdrs[symtab["link"]]
    strbytes = buf[strtab["offset"]:strtab["offset"] + strtab["size"]]

    syms = []
    nsyms = symtab["size"] // symtab["entsize"]
    for idx in range(nsyms):
        so = symtab["offset"] + idx * symtab["entsize"]
        st_name, st_info, _other, st_shndx, st_value, st_size = struct.unpack_from("<IBBHQQ", buf, so)
        end = strbytes.index(b"\x00", st_name)
        name = strbytes[st_name:end].decode("utf-8", "replace")
        syms.append((name, st_info & 0xF, st_shndx, st_value, st_size))

    for sh in shdrs:
        if sh["name"].startswith(".text.") and needle in sh["name"] and sh["size"] > 100:
            body = buf[sh["offset"]:sh["offset"] + sh["size"]]
            sym_name = sh["name"][len(".text."):]
            rela_sh = next((s for s in shdrs if s["type"] == 4 and s["info"] == sh["idx"]), None)
            rels = []
            rodata_cap_hex = None
            rodata_fmt_hex = None
            if rela_sh is not None:
                nrel = rela_sh["size"] // rela_sh["entsize"]
                for k in range(nrel):
                    ro, rinfo, radd = struct.unpack_from("<QQq", buf, rela_sh["offset"] + k * 24)
                    rtype = rinfo & 0xFFFFFFFF
                    rsym_idx = rinfo >> 32
                    rsym_name, _st, rshndx, rval, _rsz = syms[rsym_idx]
                    rels.append({
                        "offset": ro,
                        "kind": rtype,
                        "width": 4,
                        "addend": radd,
                        "symbol": portable_symbol(rsym_name),
                    })
                    if rtype == 2 and rshndx < len(shdrs):
                        rsec = shdrs[rshndx]
                        if ro == 304:
                            rodata_cap_hex = buf[rsec["offset"] + rval:rsec["offset"] + rval + 47].hex()
                        elif ro == 366:
                            rodata_fmt_hex = buf[rsec["offset"] + rval:rsec["offset"] + rval + 36].hex()
            lsda_sh = next((s for s in shdrs if s["name"] == ".gcc_except_table." + sym_name), None)
            lsda_hex = buf[lsda_sh["offset"]:lsda_sh["offset"] + lsda_sh["size"]].hex() if lsda_sh else None
            return {
                "symbol": portable_symbol(sym_name),
                "body": body,
                "relocations": rels,
                "rodata_cap_hex": rodata_cap_hex,
                "rodata_fmt_hex": rodata_fmt_hex,
                "lsda_hex": lsda_hex,
            }
    return None


def shutil_which(name: str):
    for d in os.environ.get("PATH", "").split(os.pathsep):
        cand = Path(d) / name
        if cand.is_file() and os.access(cand, os.X_OK):
            return str(cand)
    return None


def rebuild_harness() -> dict:
    harness = HERE / "harness"
    with tempfile.TemporaryDirectory(prefix="re001_rayon_") as td:
        env = dict(os.environ)
        env["CARGO_TARGET_DIR"] = td
        env["CARGO_BUILD_JOBS"] = env.get("CARGO_BUILD_JOBS", "1")
        env["RUSTFLAGS"] = "-Csymbol-mangling-version=v0 -Csave-temps -Clinker=true"
        cmd = [
            "cargo", "+1.95.0", "build", "--release", "--offline", "--locked",
            "--manifest-path", str(harness / "Cargo.toml"),
            "--bin", BIN_NAME,
        ]
        if shutil_which("cargo") is None:
            raise ValueError("cargo not found in PATH")
        p = subprocess.run(cmd, env=env, capture_output=True, text=True)
        if p.returncode != 0 and "+1.95.0" in p.stderr:
            cmd = [c for c in cmd if c != "+1.95.0"]
            p = subprocess.run(cmd, env=env, capture_output=True, text=True)
        if p.returncode != 0:
            raise ValueError(f"Harness build failed:\n{p.stdout}\n{p.stderr}")

        found = []
        for obj in sorted(glob.glob(str(Path(td) / "release/deps" / f"{BIN_NAME}-*.rcgu.o"))):
            if obj.endswith(".rcgu.o.rcgu.o"):
                continue
            hit = parse_obj(Path(obj), FUNC_NEEDLE)
            if hit is not None:
                found.append(hit)
        if len(found) != 1:
            raise ValueError(f"Expected 1 compiled match for {FUNC_NEEDLE}, found {len(found)}")
        return found[0]


def verify_reloc_operands(tb: bytes, secs: dict, data: bytes, rela_map: dict, relocs: list) -> None:
    if len(relocs) != len(RELOC_SPECS):
        raise ValueError(f"Relocation count mismatch: {len(relocs)} != {len(RELOC_SPECS)}")
    rodata = secs[".rodata"]
    for rel, spec in zip(relocs, RELOC_SPECS):
        exp_off, exp_kind, exp_w, exp_add, role, exp_slot, exp_dst = spec
        if (rel["offset"], rel["kind"], rel["width"], rel["addend"]) != (exp_off, exp_kind, exp_w, exp_add):
            raise ValueError(f"Reloc field mismatch at {role}: got {rel}, want {spec[:4]}")
        disp = struct.unpack_from("<i", tb, exp_off)[0]
        target_va = TARGET_VA + exp_off + 4 + disp
        if target_va != exp_slot:
            raise ValueError(f"Operand VA mismatch for {role}: got {hex(target_va)}, want {hex(exp_slot)}")
        if exp_kind == 9 or role.startswith("loc_"):
            resolved = rela_map.get(target_va)
            if resolved != exp_dst:
                raise ValueError(f"RELA slot {hex(target_va)} resolved to {resolved}, want {hex(exp_dst)}")
        elif role == "rodata_str_capacity_assert":
            off = rodata["offset"] + (target_va - rodata["address"])
            raw = data[off:off + 47].hex()
            if raw != TARGET_RODATA_CAP_HEX:
                raise ValueError(f".rodata capacity assert mismatch at {hex(target_va)}: got {raw}")
        elif role == "rodata_fmt_expected_writes":
            off = rodata["offset"] + (target_va - rodata["address"])
            raw = data[off:off + 36].hex()
            if raw != TARGET_RODATA_FMT_HEX:
                raise ValueError(f".rodata fmt template mismatch at {hex(target_va)}: got {raw}")


def verify_core(tb: bytes, src: bytes, relocs: list, lsda_hex: str, rodata_cap_hex: str, rodata_fmt_hex: str,
                secs: dict, data: bytes, rela_map: dict) -> dict:
    if len(tb) != TARGET_SIZE or len(src) != TARGET_SIZE:
        raise ValueError(f"Length mismatch: target={len(tb)} src={len(src)} want={TARGET_SIZE}")
    if sha(tb) != TARGET_BODY_SHA256:
        raise ValueError(f"Target body sha256 mismatch: {sha(tb)}")
    res = compare(src, tb, relocs)
    if not res["relocation_qualified"]:
        raise ValueError(f"Not relocation-qualified: diffs={res['non_relocation_difference_offsets']}")
    if res["non_relocation_bytes"] != 382 or res["equal_non_relocation_bytes"] != 382:
        raise ValueError(f"Unexpected non-relocation equality: {res}")
    if res["non_relocation_difference_offsets"] != []:
        raise ValueError(f"Non-relocation diffs present: {res['non_relocation_difference_offsets']}")
    verify_reloc_operands(tb, secs, data, rela_map, relocs)
    if lsda_hex != TARGET_LSDA_PADDED_HEX:
        raise ValueError(f"LSDA mismatch: got {lsda_hex}, want {TARGET_LSDA_PADDED_HEX}")
    if rodata_cap_hex != TARGET_RODATA_CAP_HEX:
        raise ValueError(f"RODATA capacity assert mismatch: got {rodata_cap_hex}")
    if rodata_fmt_hex != TARGET_RODATA_FMT_HEX:
        raise ValueError(f"RODATA fmt template mismatch: got {rodata_fmt_hex}")
    return res


def run_controls(tb: bytes, src: bytes, relocs: list, lsda_hex: str, rodata_cap_hex: str, rodata_fmt_hex: str,
                 secs: dict, data: bytes, rela_map: dict) -> int:
    rejected = 0

    def must_fail(label: str, fn):
        nonlocal rejected
        try:
            fn()
        except ValueError:
            rejected += 1
            return
        raise AssertionError(f"Negative control unexpectedly passed: {label}")

    bad_tb = bytearray(tb)
    bad_tb[0] ^= 1
    must_fail("corrupted_target_byte", lambda: verify_core(bytes(bad_tb), src, relocs, lsda_hex, rodata_cap_hex, rodata_fmt_hex, secs, data, rela_map))

    bad_src = bytearray(src)
    bad_src[0x40] ^= 1
    must_fail("corrupted_non_reloc_body_byte", lambda: verify_core(tb, bytes(bad_src), relocs, lsda_hex, rodata_cap_hex, rodata_fmt_hex, secs, data, rela_map))

    must_fail("truncated_body", lambda: verify_core(tb, src[:-1], relocs, lsda_hex, rodata_cap_hex, rodata_fmt_hex, secs, data, rela_map))

    must_fail("missing_relocation_entry", lambda: verify_core(tb, src, list(relocs[:-1]), lsda_hex, rodata_cap_hex, rodata_fmt_hex, secs, data, rela_map))

    bad_rel = [dict(r) for r in relocs]
    bad_rel[0]["offset"] += 1
    must_fail("shifted_relocation_offset", lambda: verify_core(tb, src, bad_rel, lsda_hex, rodata_cap_hex, rodata_fmt_hex, secs, data, rela_map))

    bad_rela_map = dict(rela_map)
    bad_rela_map[0x64DF848] = 0x1234
    must_fail("corrupted_got_slot_target", lambda: verify_core(tb, src, relocs, lsda_hex, rodata_cap_hex, rodata_fmt_hex, secs, data, bad_rela_map))

    must_fail("corrupted_lsda", lambda: verify_core(tb, src, relocs, "00" * 48, rodata_cap_hex, rodata_fmt_hex, secs, data, rela_map))

    must_fail("corrupted_rodata_cap", lambda: verify_core(tb, src, relocs, lsda_hex, "00" * 47, rodata_fmt_hex, secs, data, rela_map))

    must_fail("corrupted_rodata_fmt", lambda: verify_core(tb, src, relocs, lsda_hex, rodata_cap_hex, "00" * 36, secs, data, rela_map))

    return rejected


def verify_reloc_shape(relocs: list) -> None:
    if len(relocs) != len(RELOC_SPECS):
        raise ValueError(f"Relocation count mismatch: {len(relocs)} != {len(RELOC_SPECS)}")
    for rel, spec in zip(relocs, RELOC_SPECS):
        exp_off, exp_kind, exp_w, exp_add, role, _slot, _dst = spec
        if set(rel) != {"offset", "kind", "width", "addend", "symbol"} or not isinstance(rel["symbol"], str):
            raise ValueError(f"Reloc keys mismatch at {role}: got {sorted(rel)}")
        if (rel["offset"], rel["kind"], rel["width"], rel["addend"]) != (exp_off, exp_kind, exp_w, exp_add):
            raise ValueError(f"Reloc field mismatch at {role}: got {rel}, want {spec[:4]}")


def verify_offline_core(src: bytes, relocs: list, lsda_hex: str, rodata_cap_hex: str, rodata_fmt_hex: str, cmp_res: dict) -> dict:
    if len(src) != TARGET_SIZE:
        raise ValueError(f"Length mismatch: src={len(src)} want={TARGET_SIZE}")
    if sha(src) != COMPILED_BODY_SHA256:
        raise ValueError(f"Compiled body sha256 mismatch: {sha(src)}")
    verify_reloc_shape(relocs)
    if lsda_hex != TARGET_LSDA_PADDED_HEX:
        raise ValueError(f"LSDA mismatch: got {lsda_hex}, want {TARGET_LSDA_PADDED_HEX}")
    if rodata_cap_hex != TARGET_RODATA_CAP_HEX:
        raise ValueError(f"RODATA capacity assert mismatch: got {rodata_cap_hex}")
    if rodata_fmt_hex != TARGET_RODATA_FMT_HEX:
        raise ValueError(f"RODATA fmt template mismatch: got {rodata_fmt_hex}")
    ranges = {o for off, _k, w, *_ in RELOC_SPECS for o in range(off, off + w)}
    offsets = cmp_res.get("raw_difference_offsets")
    if (set(cmp_res) != {"bytes", "raw_equal_bytes", "relocation_bytes", "non_relocation_bytes",
                         "equal_non_relocation_bytes", "raw_equal", "relocation_qualified",
                         "raw_difference_offsets", "non_relocation_difference_offsets"}
            or (cmp_res.get("bytes"), cmp_res.get("raw_equal_bytes"), cmp_res.get("relocation_bytes"),
                cmp_res.get("non_relocation_bytes"), cmp_res.get("equal_non_relocation_bytes"),
                cmp_res.get("raw_equal"), cmp_res.get("relocation_qualified")) !=
               (TARGET_SIZE, 394, 64, 382, 382, False, True)
            or not isinstance(offsets, list) or len(offsets) != 52
            or offsets != sorted(set(offsets)) or not set(offsets) <= ranges
            or cmp_res.get("non_relocation_difference_offsets") != []):
        raise ValueError(f"Offline comparison witness mismatch: {cmp_res}")
    return cmp_res


def run_offline_controls(src: bytes, relocs: list, lsda_hex: str, rodata_cap_hex: str, rodata_fmt_hex: str, cmp_res: dict) -> int:
    rejected = 0

    def must_fail(label: str, fn):
        nonlocal rejected
        try:
            fn()
        except ValueError:
            rejected += 1
            return
        raise AssertionError(f"Offline negative control unexpectedly passed: {label}")

    bad_src = bytearray(src)
    bad_src[0] ^= 1
    must_fail("corrupted_src_byte", lambda: verify_offline_core(bytes(bad_src), relocs, lsda_hex, rodata_cap_hex, rodata_fmt_hex, cmp_res))
    must_fail("truncated_src", lambda: verify_offline_core(src[:-1], relocs, lsda_hex, rodata_cap_hex, rodata_fmt_hex, cmp_res))
    must_fail("missing_relocation_entry", lambda: verify_offline_core(src, list(relocs[:-1]), lsda_hex, rodata_cap_hex, rodata_fmt_hex, cmp_res))
    bad_rel = [dict(r) for r in relocs]
    bad_rel[0]["offset"] += 1
    must_fail("shifted_relocation_offset", lambda: verify_offline_core(src, bad_rel, lsda_hex, rodata_cap_hex, rodata_fmt_hex, cmp_res))
    must_fail("corrupted_lsda", lambda: verify_offline_core(src, relocs, "00" * 48, rodata_cap_hex, rodata_fmt_hex, cmp_res))
    must_fail("corrupted_rodata_cap", lambda: verify_offline_core(src, relocs, lsda_hex, "00" * 47, rodata_fmt_hex, cmp_res))
    must_fail("corrupted_rodata_fmt", lambda: verify_offline_core(src, relocs, lsda_hex, rodata_cap_hex, "00" * 36, cmp_res))
    bad_cmp = dict(cmp_res)
    bad_cmp["relocation_qualified"] = False
    must_fail("corrupted_cmp_flag", lambda: verify_offline_core(src, relocs, lsda_hex, rodata_cap_hex, rodata_fmt_hex, bad_cmp))
    bad_cmp2 = dict(cmp_res)
    bad_cmp2["non_relocation_difference_offsets"] = [16]
    must_fail("corrupted_cmp_diffs", lambda: verify_offline_core(src, relocs, lsda_hex, rodata_cap_hex, rodata_fmt_hex, bad_cmp2))
    return rejected


def verify(rebuild: bool = False, controls: bool = False, write: bool = False, quiet: bool = False):
    node_path = resolve_target_binary()
    if node_path is None:
        if write:
            raise ValueError("Cannot --write without live node #115 binary (set HL_NODE_115_BIN)")
        doc = json.loads((HERE / "evidence.json").read_text(encoding="utf-8"))
        if rebuild:
            rebuilt = rebuild_harness()
            src = rebuilt["body"]
            relocs = rebuilt["relocations"]
            lsda_hex = rebuilt["lsda_hex"]
            rodata_cap_hex = rebuilt["rodata_cap_hex"]
            rodata_fmt_hex = rebuilt["rodata_fmt_hex"]
            if read_body_hex(HERE / "body.hex") != src:
                raise ValueError("Rebuilt body bytes differ from stored body.hex")
        else:
            src = read_body_hex(HERE / "body.hex")
            relocs = doc["compiled"]["relocations"]
            lsda_hex = doc["compiled"]["lsda_hex"]
            rodata_cap_hex = doc["compiled"]["rodata_cap_hex"]
            rodata_fmt_hex = doc["compiled"]["rodata_fmt_hex"]
        call_sites = doc["target"]["direct_call_sites"]
        if call_sites != [hex(x) for x in EXPECTED_DIRECT_CALL_SITES]:
            raise ValueError(f"Offline call sites mismatch: {call_sites}")
        res = verify_offline_core(src, relocs, lsda_hex, rodata_cap_hex, rodata_fmt_hex, doc["comparison"])
        rejected = run_offline_controls(src, relocs, lsda_hex, rodata_cap_hex, rodata_fmt_hex, res) if controls else 0
        if not quiet:
            print(
                f"VERIFIED [offline-witness] {WORK_ITEM}: {hex(TARGET_VA)}..{hex(TARGET_END)} ({TARGET_SIZE} B), "
                f"non_reloc={res['equal_non_relocation_bytes']}/{res['non_relocation_bytes']} (100.00%), "
                f"raw_equal={res['raw_equal_bytes']}/{res['bytes']}, relocs={len(relocs)}/16, "
                f"lsda=44/44 (48/48 aligned), rodata_cap=47/47, rodata_fmt=36/36, callers={len(call_sites)}, controls_rejected={rejected}"
            )
        return res, len(call_sites), rejected

    data = node_path.read_bytes()
    if sha(data) != TARGET_SHA256:
        raise ValueError(f"Target binary sha256 mismatch: {sha(data)}")
    secs = sections_by_name(data)
    text = secs[".text"]
    file_off = text["offset"] + (TARGET_VA - text["address"])
    if file_off != TARGET_FILE_OFFSET:
        raise ValueError(f"File offset mismatch: {hex(file_off)} != {hex(TARGET_FILE_OFFSET)}")
    tb = data[file_off:file_off + TARGET_SIZE]
    _summary, fdes, *_rest = fde_extents(data)
    fde = fdes[TARGET_FDE_IDX]
    if (fde["start"], fde["end"], fde["fde"], fde["cie"], fde["lsda"]) != (
        TARGET_VA, TARGET_END, TARGET_FDE_VA, TARGET_CIE_VA, TARGET_LSDA_VA
    ):
        raise ValueError(f"FDE metadata mismatch: {fde}")
    ge = secs[".gcc_except_table"]
    lsda_off = ge["offset"] + (TARGET_LSDA_VA - ge["address"])
    target_lsda = data[lsda_off:lsda_off + 48].hex()
    if target_lsda != TARGET_LSDA_PADDED_HEX:
        raise ValueError(f"Target LSDA mismatch: {target_lsda}")
    rela_map = find_rela_dyn_map(data, secs)
    call_sites = find_direct_call_sites(data, secs, TARGET_VA)
    if call_sites != EXPECTED_DIRECT_CALL_SITES:
        raise ValueError(f"Direct call sites mismatch: {[hex(x) for x in call_sites]}")

    if rebuild or write:
        rebuilt = rebuild_harness()
        src = rebuilt["body"]
        relocs = rebuilt["relocations"]
        lsda_hex = rebuilt["lsda_hex"]
        rodata_cap_hex = rebuilt["rodata_cap_hex"]
        rodata_fmt_hex = rebuilt["rodata_fmt_hex"]
        symbol = rebuilt["symbol"]
        if write:
            (HERE / "body.hex").write_text(format_hex(src), encoding="utf-8")
        else:
            stored = read_body_hex(HERE / "body.hex")
            if stored != src:
                raise ValueError("Rebuilt body bytes differ from stored body.hex")
    else:
        doc = json.loads((HERE / "evidence.json").read_text(encoding="utf-8"))
        src = read_body_hex(HERE / "body.hex")
        relocs = doc["compiled"]["relocations"]
        lsda_hex = doc["compiled"]["lsda_hex"]
        rodata_cap_hex = doc["compiled"]["rodata_cap_hex"]
        rodata_fmt_hex = doc["compiled"]["rodata_fmt_hex"]
        symbol = doc["compiled"]["symbol"]

    res = verify_core(tb, src, relocs, lsda_hex, rodata_cap_hex, rodata_fmt_hex, secs, data, rela_map)

    if write:
        doc = {
            "work_item": WORK_ITEM,
            "component": "node",
            "target": {
                "path": TARGET_REL,
                "sha256": TARGET_SHA256,
                "va_start": hex(TARGET_VA),
                "va_end": hex(TARGET_END),
                "file_offset": hex(TARGET_FILE_OFFSET),
                "bytes": TARGET_SIZE,
                "body_sha256": TARGET_BODY_SHA256,
                "fde_index": TARGET_FDE_IDX,
                "fde_va": hex(TARGET_FDE_VA),
                "cie_va": hex(TARGET_CIE_VA),
                "lsda": hex(TARGET_LSDA_VA),
                "lsda_active_bytes": 44,
                "lsda_aligned_bytes": 48,
                "lsda_active_hex": TARGET_LSDA_ACTIVE_HEX,
                "lsda_hex": TARGET_LSDA_PADDED_HEX,
                "direct_call_sites": [hex(x) for x in call_sites],
                "caller": {
                    "va_start": hex(CALLER_VA_START),
                    "va_end": hex(CALLER_VA_END),
                    "fde_index": CALLER_FDE_IDX,
                },
                "with_producer_callee": {
                    "va_start": hex(WITH_PRODUCER_VA),
                    "va_end": hex(WITH_PRODUCER_END),
                    "fde_index": WITH_PRODUCER_FDE_IDX,
                },
                "twin_va": "0x564b740",
                "rodata_cap_va": hex(TARGET_RODATA_CAP_VA),
                "rodata_cap_hex": TARGET_RODATA_CAP_HEX,
                "rodata_fmt_va": hex(TARGET_RODATA_FMT_VA),
                "rodata_fmt_hex": TARGET_RODATA_FMT_HEX,
            },
            "compiled": {
                "toolchain": TOOLCHAIN,
                "profile": {
                    "opt_level": 3,
                    "overflow_checks": True,
                    "lto": "thin",
                    "codegen_units": 16,
                },
                "forbid_unsafe_code_app_and_ext": True,
                "external_crates": 0,
                "symbol": symbol,
                "body_path": "body.hex",
                "body_encoding": "hex",
                "bytes": len(src),
                "body_sha256": sha(src),
                "has_lsda": True,
                "lsda_active_hex": lsda_hex[:88],
                "lsda_hex": lsda_hex,
                "lsda_equal": lsda_hex == TARGET_LSDA_PADDED_HEX,
                "rodata_cap_hex": rodata_cap_hex,
                "rodata_cap_equal": rodata_cap_hex == TARGET_RODATA_CAP_HEX,
                "rodata_fmt_hex": rodata_fmt_hex,
                "rodata_fmt_equal": rodata_fmt_hex == TARGET_RODATA_FMT_HEX,
                "relocations": relocs,
            },
            "operands": [
                {
                    "offset": s[0],
                    "kind": s[1],
                    "role": s[4],
                    "slot_or_va": hex(s[5]),
                    "resolved_target": hex(s[6]),
                }
                for s in RELOC_SPECS
            ],
            "comparison": res,
            "relocation_qualified": True,
            "lsda_equal": True,
            "rodata_cap_equal": True,
            "rodata_fmt_equal": True,
            "registered_in_byte_windows": False,
        }
        (HERE / "evidence.json").write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")

    rejected = run_controls(tb, src, relocs, lsda_hex, rodata_cap_hex, rodata_fmt_hex, secs, data, rela_map) if controls else 0

    if not quiet:
        print(
            f"VERIFIED {WORK_ITEM}: {hex(TARGET_VA)}..{hex(TARGET_END)} ({TARGET_SIZE} B), "
            f"non_reloc={res['equal_non_relocation_bytes']}/{res['non_relocation_bytes']} (100.00%), "
            f"raw_equal={res['raw_equal_bytes']}/{res['bytes']}, relocs={len(relocs)}/16, "
            f"lsda=44/44 (48/48 aligned), rodata_cap=47/47, rodata_fmt=36/36, callers={len(call_sites)}, controls_rejected={rejected}"
        )
    return res, len(call_sites), rejected


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--controls", action="store_true")
    ap.add_argument("--rebuild", action="store_true")
    ap.add_argument("--write", action="store_true")
    args = ap.parse_args()
    verify(rebuild=args.rebuild, controls=args.controls, write=args.write, quiet=False)


if __name__ == "__main__":
    main()
