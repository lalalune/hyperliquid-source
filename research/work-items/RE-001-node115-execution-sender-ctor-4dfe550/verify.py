#!/usr/bin/env python3
"""RE-001: node #115 FDE 0x4dfe550..0x4dfe6c6 (374 B)
static binary witness and clean-room rustc 1.95.0 reconstruction of the 0x2e0-byte
execution_sender constructor (`"execution_sender"`, `0.01`, `30.0`).

Static ELF analysis only: the captured node #115 binary is never executed.
Compiled bytes are stored as plain UTF-8 hex (`body.hex`) so patches remain
100% text-only. Comparison result: exact 374/374 B extent, 334/334 non-relocation
bytes equal (100.00%, `relocation_qualified = True`, `non_relocation_difference_offsets = []`),
334/374 raw-equal bytes, 10/10 relocation operands resolved against node #115,
16/16 B `.rodata` `"execution_sender"` equal, 8/8 B `.rodata.cst8` `0.01_f64` equal,
and 32/32 B `.gcc_except_table` LSDA byte-identical. Does not edit
research/byte-windows.json or any pinned repository file.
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
WORK_ITEM = "RE-001-node115-execution-sender-ctor-4dfe550"
BIN_NAME = "execution_sender_ctor_4dfe550"
FUNC_NEEDLE = "new_execution_sender"
TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TARGET_VA = 0x4DFE550
TARGET_END = 0x4DFE6C6
TARGET_SIZE = TARGET_END - TARGET_VA  # 374 B
TARGET_FILE_OFFSET = 0x4DFD550
TARGET_FDE_IDX = 95088
TARGET_FDE_VA = 0x13006D8
TARGET_CIE_VA = 0x103D604
TARGET_LSDA_VA = 0x37BAC0
TARGET_LSDA_HEX = "ff9b190115412193020062be010000a00248f00201e8020e00007f0000000000"
TARGET_BODY_SHA256 = "140e56f4f76d49026202d50ddc0e62eaf603aea59d87d187f294b8aca3621e85"
COMPILED_BODY_SHA256 = "b94e047aa78ebb6d06adcb0b5b22280a8c7e966ac346ff6e3af4899d0a896be7"
TARGET_GOT_SLOT = 0x64E7478
TARGET_RODATA_STR_VA = 0x455EE0
TARGET_RODATA_STR_HEX = b"execution_sender".hex()
TARGET_RODATA_F64_VA = 0x458E48
TARGET_RODATA_F64_HEX = "7b14ae47e17a843f"  # 0.01_f64
DROP_CALLEE_VA = 0x4DE6F50
DROP_CALLEE_END = 0x4DE703E
DROP_CALLEE_FDE_IDX = 94694
HELPER_CALLEE_VA = 0x1548BB0
HELPER_CALLEE_END = 0x1548F3D
HELPER_CALLEE_FDE_IDX = 2534
TOOLCHAIN = "rustc 1.95.0 (59807616e 2026-04-14)"

EXPECTED_GOT_CALL_SITES = [
    0x2AF118B,
    0x2CBC860,
]

# Expected relocation specs: (offset, elf_type, width, addend, role, target_slot_or_va, resolved_target)
RELOC_SPECS = [
    (68, 2, 4, -4, "rodata_str_execution_sender", 0x455EE0, 0x455EE0),
    (81, 2, 4, -4, "rodata_f64_0_01", 0x458E48, 0x458E48),
    (94, 9, 4, -4, "got_make_rolling", 0x64E1020, 0x1548BB0),
    (161, 9, 4, -4, "got_memcpy", 0x64DF508, None),
    (298, 9, 4, -4, "got_arc_drop_slow_c", 0x64E72B8, 0x5A8DA20),
    (326, 9, 4, -4, "got_arc_drop_slow_b", 0x64E6F20, 0x5A8CA60),
    (348, 9, 4, -4, "got_arc_drop_slow_a", 0x64E7240, 0x5A8B840),
    (356, 4, 4, -4, "drop_in_place_arg1", 0x4DE6F50, 0x4DE6F50),
    (364, 4, 4, -4, "unwind_resume_plt", 0x63F0A50, 0x63F0A50),
    (370, 9, 4, -4, "got_panic_in_cleanup", 0x64DF4C0, 0x1680CAB),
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


def resolve_target_binary() -> Path | None:
    default = ROOT / TARGET_REL
    if default.is_file() and default.stat().st_size > 1024:
        return default
    override = os.environ.get("HL_NODE_115_BIN")
    if override and Path(override).is_file() and Path(override).stat().st_size > 1024:
        return Path(override)
    return None


def find_rela_dyn_map(data: bytes, secs: dict) -> tuple[dict, set]:
    rela = secs[".rela.dyn"]
    rel_map = {}
    glob_dat = set()
    for o in range(rela["offset"], rela["offset"] + rela["size"], 24):
        r_offset, r_info, r_addend = struct.unpack_from("<QQq", data, o)
        rtype = r_info & 0xFFFFFFFF
        if rtype == 8:
            rel_map[r_offset] = r_addend
        elif rtype == 6:
            glob_dat.add(r_offset)
    return rel_map, glob_dat


def find_got_call_sites(data: bytes, secs: dict, slot_va: int) -> list:
    text = secs[".text"]
    tva = text["address"]
    tbytes = data[text["offset"]:text["offset"] + text["size"]]
    sites = []
    pos = 0
    end = len(tbytes) - 6
    while True:
        idx = tbytes.find(b"\xff\x15", pos)
        if idx < 0 or idx > end:
            break
        disp = struct.unpack_from("<i", tbytes, idx + 2)[0]
        if tva + idx + 6 + disp == slot_va:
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
        if sh["name"].startswith(".text.") and needle in sh["name"]:
            body = buf[sh["offset"]:sh["offset"] + sh["size"]]
            sym_name = sh["name"][len(".text."):]
            rela_sh = next((s for s in shdrs if s["type"] == 4 and s["info"] == sh["idx"]), None)
            rels = []
            rodata_str_hex = None
            rodata_f64_hex = None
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
                        if rsec["name"].startswith(".rodata.cst8"):
                            rodata_f64_hex = buf[rsec["offset"] + rval:rsec["offset"] + rval + 8].hex()
                        elif rsec["name"].startswith(".rodata"):
                            rodata_str_hex = buf[rsec["offset"] + rval:rsec["offset"] + rval + 16].hex()
            lsda_sh = next((s for s in shdrs if s["name"] == ".gcc_except_table." + sym_name), None)
            lsda_hex = buf[lsda_sh["offset"]:lsda_sh["offset"] + lsda_sh["size"]].hex() if lsda_sh else None
            return {
                "symbol": portable_symbol(sym_name),
                "body": body,
                "relocations": rels,
                "rodata_str_hex": rodata_str_hex,
                "rodata_f64_hex": rodata_f64_hex,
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
    with tempfile.TemporaryDirectory(prefix="re001_4dfe550_") as td:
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


def verify_reloc_operands(tb: bytes, secs: dict, data: bytes, rela_map: dict, glob_dat: set, relocs: list) -> None:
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
        if exp_kind == 9:
            if exp_dst is None:
                if target_va not in glob_dat:
                    raise ValueError(f"Expected GLOB_DAT slot at {hex(target_va)} for {role}")
            else:
                resolved = rela_map.get(target_va)
                if resolved != exp_dst:
                    raise ValueError(f"GOT slot {hex(target_va)} resolved to {resolved}, want {hex(exp_dst)}")
        elif role == "rodata_str_execution_sender":
            off = rodata["offset"] + (target_va - rodata["address"])
            raw = data[off:off + 16].hex()
            if raw != TARGET_RODATA_STR_HEX:
                raise ValueError(f".rodata string mismatch at {hex(target_va)}: got {raw}")
        elif role == "rodata_f64_0_01":
            off = rodata["offset"] + (target_va - rodata["address"])
            raw = data[off:off + 8].hex()
            if raw != TARGET_RODATA_F64_HEX:
                raise ValueError(f".rodata f64 mismatch at {hex(target_va)}: got {raw}")


def verify_core(tb: bytes, src: bytes, relocs: list, lsda_hex: str, rodata_str_hex: str, rodata_f64_hex: str,
                secs: dict, data: bytes, rela_map: dict, glob_dat: set) -> dict:
    if len(tb) != TARGET_SIZE or len(src) != TARGET_SIZE:
        raise ValueError(f"Length mismatch: target={len(tb)} src={len(src)} want={TARGET_SIZE}")
    if sha(tb) != TARGET_BODY_SHA256:
        raise ValueError(f"Target body sha256 mismatch: {sha(tb)}")
    res = compare(src, tb, relocs)
    if not res["relocation_qualified"]:
        raise ValueError(f"Not relocation-qualified: diffs={res['non_relocation_difference_offsets']}")
    if res["non_relocation_bytes"] != 334 or res["equal_non_relocation_bytes"] != 334:
        raise ValueError(f"Unexpected non-relocation equality: {res}")
    if res["non_relocation_difference_offsets"] != []:
        raise ValueError(f"Non-relocation diffs present: {res['non_relocation_difference_offsets']}")
    verify_reloc_operands(tb, secs, data, rela_map, glob_dat, relocs)
    if lsda_hex != TARGET_LSDA_HEX:
        raise ValueError(f"LSDA mismatch: got {lsda_hex}, want {TARGET_LSDA_HEX}")
    if rodata_str_hex != TARGET_RODATA_STR_HEX:
        raise ValueError(f"RODATA str mismatch: got {rodata_str_hex}, want {TARGET_RODATA_STR_HEX}")
    if rodata_f64_hex != TARGET_RODATA_F64_HEX:
        raise ValueError(f"RODATA f64 mismatch: got {rodata_f64_hex}, want {TARGET_RODATA_F64_HEX}")
    return res


def run_controls(tb: bytes, src: bytes, relocs: list, lsda_hex: str, rodata_str_hex: str, rodata_f64_hex: str,
                 secs: dict, data: bytes, rela_map: dict, glob_dat: set) -> int:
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
    must_fail("corrupted_target_byte", lambda: verify_core(bytes(bad_tb), src, relocs, lsda_hex, rodata_str_hex, rodata_f64_hex, secs, data, rela_map, glob_dat))

    bad_src = bytearray(src)
    bad_src[0x35] ^= 1
    must_fail("corrupted_non_reloc_body_byte", lambda: verify_core(tb, bytes(bad_src), relocs, lsda_hex, rodata_str_hex, rodata_f64_hex, secs, data, rela_map, glob_dat))

    bad_relocs = list(relocs[:-1])
    must_fail("missing_relocation_entry", lambda: verify_core(tb, src, bad_relocs, lsda_hex, rodata_str_hex, rodata_f64_hex, secs, data, rela_map, glob_dat))

    bad_rela_map = dict(rela_map)
    bad_rela_map[0x64E1020] = 0x1234
    must_fail("corrupted_got_slot_target", lambda: verify_core(tb, src, relocs, lsda_hex, rodata_str_hex, rodata_f64_hex, secs, data, bad_rela_map, glob_dat))

    must_fail("corrupted_lsda", lambda: verify_core(tb, src, relocs, "00" * 32, rodata_str_hex, rodata_f64_hex, secs, data, rela_map, glob_dat))

    must_fail("corrupted_rodata_str", lambda: verify_core(tb, src, relocs, lsda_hex, "00" * 16, rodata_f64_hex, secs, data, rela_map, glob_dat))

    must_fail("corrupted_rodata_f64", lambda: verify_core(tb, src, relocs, lsda_hex, rodata_str_hex, "00" * 8, secs, data, rela_map, glob_dat))

    return rejected


def verify_reloc_shape(relocs: list) -> None:
    if len(relocs) != len(RELOC_SPECS):
        raise ValueError(f"Relocation count mismatch: {len(relocs)} != {len(RELOC_SPECS)}")
    for rel, spec in zip(relocs, RELOC_SPECS):
        exp_off, exp_kind, exp_w, exp_add, role, _slot, _dst = spec
        if (rel["offset"], rel["kind"], rel["width"], rel["addend"]) != (exp_off, exp_kind, exp_w, exp_add):
            raise ValueError(f"Reloc field mismatch at {role}: got {rel}, want {spec[:4]}")


def verify_offline_core(src: bytes, relocs: list, lsda_hex: str, rodata_str_hex: str, rodata_f64_hex: str, cmp_res: dict) -> dict:
    if len(src) != TARGET_SIZE:
        raise ValueError(f"Length mismatch: src={len(src)} want={TARGET_SIZE}")
    if sha(src) != COMPILED_BODY_SHA256:
        raise ValueError(f"Compiled body sha256 mismatch: {sha(src)}")
    verify_reloc_shape(relocs)
    if lsda_hex != TARGET_LSDA_HEX:
        raise ValueError(f"LSDA mismatch: got {lsda_hex}, want {TARGET_LSDA_HEX}")
    if rodata_str_hex != TARGET_RODATA_STR_HEX:
        raise ValueError(f"RODATA str mismatch: got {rodata_str_hex}, want {TARGET_RODATA_STR_HEX}")
    if rodata_f64_hex != TARGET_RODATA_F64_HEX:
        raise ValueError(f"RODATA f64 mismatch: got {rodata_f64_hex}, want {TARGET_RODATA_F64_HEX}")
    if not cmp_res.get("relocation_qualified") or cmp_res.get("non_relocation_bytes") != 334 or cmp_res.get("equal_non_relocation_bytes") != 334 or cmp_res.get("non_relocation_difference_offsets") != []:
        raise ValueError(f"Offline comparison witness mismatch: {cmp_res}")
    return cmp_res


def run_offline_controls(src: bytes, relocs: list, lsda_hex: str, rodata_str_hex: str, rodata_f64_hex: str, cmp_res: dict) -> int:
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
    must_fail("corrupted_src_byte", lambda: verify_offline_core(bytes(bad_src), relocs, lsda_hex, rodata_str_hex, rodata_f64_hex, cmp_res))
    must_fail("truncated_src", lambda: verify_offline_core(src[:-1], relocs, lsda_hex, rodata_str_hex, rodata_f64_hex, cmp_res))
    must_fail("missing_relocation_entry", lambda: verify_offline_core(src, list(relocs[:-1]), lsda_hex, rodata_str_hex, rodata_f64_hex, cmp_res))
    bad_rel = [dict(r) for r in relocs]
    bad_rel[0]["offset"] += 1
    must_fail("shifted_relocation_offset", lambda: verify_offline_core(src, bad_rel, lsda_hex, rodata_str_hex, rodata_f64_hex, cmp_res))
    must_fail("corrupted_lsda", lambda: verify_offline_core(src, relocs, "00" * 32, rodata_str_hex, rodata_f64_hex, cmp_res))
    must_fail("corrupted_rodata_str", lambda: verify_offline_core(src, relocs, lsda_hex, "00" * 16, rodata_f64_hex, cmp_res))
    must_fail("corrupted_rodata_f64", lambda: verify_offline_core(src, relocs, lsda_hex, rodata_str_hex, "00" * 8, cmp_res))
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
            rodata_str_hex = rebuilt["rodata_str_hex"]
            rodata_f64_hex = rebuilt["rodata_f64_hex"]
            if read_body_hex(HERE / "body.hex") != src:
                raise ValueError("Rebuilt body bytes differ from stored body.hex")
        else:
            src = read_body_hex(HERE / "body.hex")
            relocs = doc["compiled"]["relocations"]
            lsda_hex = doc["compiled"]["lsda_hex"]
            rodata_str_hex = doc["compiled"]["rodata_str_hex"]
            rodata_f64_hex = doc["compiled"]["rodata_f64_hex"]
        got_sites = doc["target"]["got_call_sites"]
        if got_sites != [hex(x) for x in EXPECTED_GOT_CALL_SITES]:
            raise ValueError(f"Offline GOT call sites mismatch: {got_sites}")
        res = verify_offline_core(src, relocs, lsda_hex, rodata_str_hex, rodata_f64_hex, doc["comparison"])
        rejected = run_offline_controls(src, relocs, lsda_hex, rodata_str_hex, rodata_f64_hex, res) if controls else 0
        if not quiet:
            print(
                f"VERIFIED [offline-witness] {WORK_ITEM}: {hex(TARGET_VA)}..{hex(TARGET_END)} ({TARGET_SIZE} B), "
                f"non_reloc={res['equal_non_relocation_bytes']}/{res['non_relocation_bytes']} (100.00%), "
                f"raw_equal={res['raw_equal_bytes']}/{res['bytes']}, relocs={len(relocs)}/10, "
                f"lsda=32/32, rodata_str=16/16, rodata_f64=8/8, got_callers={len(got_sites)}, controls_rejected={rejected}"
            )
        return res, len(got_sites), rejected

    data = node_path.read_bytes()
    if sha(data) != TARGET_SHA256:
        raise ValueError(f"Node #115 SHA-256 mismatch: {sha(data)}")

    secs = {s["name"]: s for s in sections(data)}
    text = secs[".text"]
    file_off = text["offset"] + (TARGET_VA - text["address"])
    if file_off != TARGET_FILE_OFFSET:
        raise ValueError(f"File offset mismatch: {hex(file_off)} != {hex(TARGET_FILE_OFFSET)}")
    tb = data[file_off:file_off + TARGET_SIZE]

    _, fdes, _ = fde_extents(data)
    fde_hits = [(i, f) for i, f in enumerate(fdes) if f["start"] == TARGET_VA]
    if (
        len(fde_hits) != 1
        or fde_hits[0][0] != TARGET_FDE_IDX
        or fde_hits[0][1]["end"] != TARGET_END
    ):
        raise ValueError(f"FDE mismatch for {hex(TARGET_VA)}: {fde_hits}")

    lsda_sec = secs[".gcc_except_table"]
    lsda_off = lsda_sec["offset"] + (TARGET_LSDA_VA - lsda_sec["address"])
    target_lsda = data[lsda_off:lsda_off + 32].hex()
    if target_lsda != TARGET_LSDA_HEX:
        raise ValueError(f"Target LSDA bytes mismatch: {target_lsda}")

    rela_map, glob_dat = find_rela_dyn_map(data, secs)
    if rela_map.get(TARGET_GOT_SLOT) != TARGET_VA:
        raise ValueError(f"GOT slot {hex(TARGET_GOT_SLOT)} does not point to {hex(TARGET_VA)}")
    got_sites = find_got_call_sites(data, secs, TARGET_GOT_SLOT)
    if got_sites != EXPECTED_GOT_CALL_SITES:
        raise ValueError(f"GOT call site mismatch: {[hex(x) for x in got_sites]}")

    if rebuild or write:
        rebuilt = rebuild_harness()
        src = rebuilt["body"]
        relocs = rebuilt["relocations"]
        lsda_hex = rebuilt["lsda_hex"]
        rodata_str_hex = rebuilt["rodata_str_hex"]
        rodata_f64_hex = rebuilt["rodata_f64_hex"]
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
        rodata_str_hex = doc["compiled"]["rodata_str_hex"]
        rodata_f64_hex = doc["compiled"]["rodata_f64_hex"]
        symbol = doc["compiled"]["symbol"]

    res = verify_core(tb, src, relocs, lsda_hex, rodata_str_hex, rodata_f64_hex, secs, data, rela_map, glob_dat)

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
                "lsda_hex": TARGET_LSDA_HEX,
                "got_slot": hex(TARGET_GOT_SLOT),
                "got_call_sites": [hex(x) for x in got_sites],
                "rodata_str_va": hex(TARGET_RODATA_STR_VA),
                "rodata_str_hex": TARGET_RODATA_STR_HEX,
                "rodata_f64_va": hex(TARGET_RODATA_F64_VA),
                "rodata_f64_hex": TARGET_RODATA_F64_HEX,
                "drop_callee": {
                    "va_start": hex(DROP_CALLEE_VA),
                    "va_end": hex(DROP_CALLEE_END),
                    "fde_index": DROP_CALLEE_FDE_IDX,
                },
                "helper_callee": {
                    "va_start": hex(HELPER_CALLEE_VA),
                    "va_end": hex(HELPER_CALLEE_END),
                    "fde_index": HELPER_CALLEE_FDE_IDX,
                },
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
                "lsda_hex": lsda_hex,
                "lsda_equal": lsda_hex == TARGET_LSDA_HEX,
                "rodata_str_hex": rodata_str_hex,
                "rodata_str_equal": rodata_str_hex == TARGET_RODATA_STR_HEX,
                "rodata_f64_hex": rodata_f64_hex,
                "rodata_f64_equal": rodata_f64_hex == TARGET_RODATA_F64_HEX,
                "relocations": relocs,
            },
            "operands": [
                {
                    "offset": s[0],
                    "kind": s[1],
                    "role": s[4],
                    "slot_or_va": hex(s[5]),
                    "resolved_target": hex(s[6]) if s[6] is not None else "GLOB_DAT:memcpy",
                }
                for s in RELOC_SPECS
            ],
            "comparison": res,
            "relocation_qualified": True,
            "lsda_equal": True,
            "rodata_str_equal": True,
            "rodata_f64_equal": True,
            "registered_in_byte_windows": False,
        }
        (HERE / "evidence.json").write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")

    rejected = run_controls(tb, src, relocs, lsda_hex, rodata_str_hex, rodata_f64_hex, secs, data, rela_map, glob_dat) if controls else 0

    if not quiet:
        print(
            f"VERIFIED {WORK_ITEM}: {hex(TARGET_VA)}..{hex(TARGET_END)} ({TARGET_SIZE} B), "
            f"non_reloc={res['equal_non_relocation_bytes']}/{res['non_relocation_bytes']} (100.00%), "
            f"raw_equal={res['raw_equal_bytes']}/{res['bytes']}, relocs={len(relocs)}/10, "
            f"lsda=32/32, rodata_str=16/16, rodata_f64=8/8, got_callers={len(got_sites)}, controls_rejected={rejected}"
        )
    return res, len(got_sites), rejected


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
