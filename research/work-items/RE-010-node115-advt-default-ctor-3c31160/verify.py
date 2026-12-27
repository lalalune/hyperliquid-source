#!/usr/bin/env python3
"""RE-010: node #115 FDE 0x3c31160..0x3c3122c (204 B)
static binary witness and clean-room rustc 1.95.0 reconstruction of the 0xb8-byte
Exchange digest signature tracker serde default constructor (`"at"`, `0.5`, `0.99`).

Static ELF analysis only: the captured node #115 binary is never executed.
Compiled bytes are stored as plain UTF-8 hex (`body.hex`) so patches remain
100% text-only. Comparison result: exact 204/204 B extent, 180/180 non-relocation
bytes equal (100.00%, `relocation_qualified = True`, `non_relocation_difference_offsets = []`),
181/204 raw-equal bytes, 6/6 relocation operands resolved against node #115,
16/16 B `.rodata.cst16` `(0.5, 0.99)` equal, and 28/28 B `.gcc_except_table` LSDA
byte-identical. Does not edit research/byte-windows.json or any pinned repository file.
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
WORK_ITEM = "RE-010-node115-advt-default-ctor-3c31160"
BIN_NAME = "advt_default_ctor_3c31160"
FUNC_NEEDLE = "default_digest_signature_tracker"
TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TARGET_VA = 0x3C31160
TARGET_END = 0x3C3122C
TARGET_SIZE = TARGET_END - TARGET_VA  # 204 B
TARGET_FILE_OFFSET = 0x3C30160
TARGET_FDE_IDX = 66774
TARGET_FDE_VA = 0x1243E78
TARGET_CIE_VA = 0x103D604
TARGET_LSDA_VA = 0x2F81AC
TARGET_LSDA_HEX = "ff9b150111a10110b30100b60108c60101be010e00007f0000000000"
TARGET_BODY_SHA256 = "5d7dc166ed60f6505bc4082c980ee1818f6271084fcb33afd333e6ecec0e61ef"
TARGET_GOT_SLOT = 0x64E27C8
TARGET_RODATA_VA = 0x4513B0
TARGET_RODATA_HEX = "000000000000e03fae47e17a14aeef3f"  # (0.5_f64, 0.99_f64)
DROP_CALLEE_VA = 0x36D9560
DROP_CALLEE_END = 0x36D964C
DROP_CALLEE_FDE_IDX = 53521
TOOLCHAIN = "rustc 1.95.0 (59807616e 2026-04-14)"

EXPECTED_GOT_CALL_SITES = [
    0x185D28A,
    0x18623D2,
    0x19A1C60,
    0x1D9012D,
    0x1F2E539,
    0x2FE434D,
    0x2FE9752,
    0x32CFD70,
    0x3F0BC84,
    0x409311E,
    0x4834AFA,
    0x49DF220,
]

# Expected relocation specs: (offset, elf_type, width, addend, role, target_slot_or_va, resolved_target)
RELOC_SPECS = [
    (40, 9, 4, -4, "got_malloc", 0x64DF480, 0x6355830),
    (76, 2, 4, -4, "rodata_f64_pair", 0x4513B0, 0x4513B0),
    (173, 9, 4, -4, "got_handle_error", 0x64DF498, 0x141E264),
    (186, 4, 4, -4, "drop_in_place_hybrid_map", 0x36D9560, 0x36D9560),
    (194, 4, 4, -4, "unwind_resume_plt", 0x63F0A50, 0x63F0A50),
    (200, 9, 4, -4, "got_panic_in_cleanup", 0x64DF4C0, 0x1680CAB),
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
    return sym


def resolve_target_binary() -> Path:
    default = ROOT / TARGET_REL
    if default.is_file() and default.stat().st_size > 1024:
        return default
    override = os.environ.get("HL_NODE_115_BIN")
    if override and Path(override).is_file() and Path(override).stat().st_size > 1024:
        return Path(override)
    raise ValueError(
        f"Target binary {default} is missing or an unpulled LFS pointer; "
        "pull Git LFS or set HL_NODE_115_BIN"
    )


def find_rela_dyn_map(data: bytes, secs: dict) -> dict:
    rela = secs[".rela.dyn"]
    if rela["size"] % 24 or not (0 <= rela["offset"] and 0 <= rela["size"] and rela["offset"] + rela["size"] <= len(data)):
        raise ValueError(".rela.dyn is not a whole number of entries inside the binary")
    out = {}
    for o in range(rela["offset"], rela["offset"] + rela["size"], 24):
        r_offset, r_info, r_addend = struct.unpack_from("<QQq", data, o)
        if (r_info & 0xFFFFFFFF) == 8:
            if r_offset in out:
                raise ValueError(f"duplicate .rela.dyn entry for 0x{r_offset:x}")
            out[r_offset] = r_addend
    return out


def find_got_call_sites(data: bytes, secs: dict, slot_va: int) -> list:
    text = secs[".text"]
    if not (0 <= text["offset"] and 0 <= text["size"] and text["offset"] + text["size"] <= len(data)):
        raise ValueError(".text section outside the binary")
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
            rodata_hex = None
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
                    if rtype == 2 and rshndx < len(shdrs) and shdrs[rshndx]["name"].startswith(".rodata"):
                        rsec = shdrs[rshndx]
                        rodata_hex = buf[rsec["offset"] + rval:rsec["offset"] + rval + 16].hex()
            lsda_sh = next((s for s in shdrs if s["name"] == ".gcc_except_table." + sym_name), None)
            lsda_hex = buf[lsda_sh["offset"]:lsda_sh["offset"] + lsda_sh["size"]].hex() if lsda_sh else None
            return {
                "symbol": portable_symbol(sym_name),
                "body": body,
                "relocations": rels,
                "rodata_hex": rodata_hex,
                "lsda_hex": lsda_hex,
            }
    return None


def rebuild_harness() -> dict:
    harness = HERE / "harness"
    with tempfile.TemporaryDirectory(prefix="re010_3c31160_") as td:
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
        # Support either rustup (+1.95.0) or direct 1.95.0 cargo on PATH
        p = subprocess.run(cmd, env=env, capture_output=True, text=True)
        if p.returncode != 0 and "+1.95.0" in p.stderr:
            cmd = [c for c in cmd if c != "+1.95.0"]
            p = subprocess.run(cmd, env=env, capture_output=True, text=True)
        if p.returncode != 0:
            raise ValueError(f"Harness build failed:\n{p.stdout}\n{p.stderr}")

        found = []
        for obj in sorted(glob.glob(str(Path(td) / "release/deps" / f"{BIN_NAME}-*.rcgu.o"))):
            hit = parse_obj(Path(obj), FUNC_NEEDLE)
            if hit is not None:
                found.append(hit)
        if len(found) != 1:
            raise ValueError(f"Expected 1 compiled match for {FUNC_NEEDLE}, found {len(found)}")
        return found[0]


def shutil_which(name: str):
    for d in os.environ.get("PATH", "").split(os.pathsep):
        cand = Path(d) / name
        if cand.is_file() and os.access(cand, os.X_OK):
            return str(cand)
    return None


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
        if exp_kind == 9:
            resolved = rela_map.get(target_va)
            if resolved != exp_dst:
                raise ValueError(f"GOT slot {hex(target_va)} resolved to {resolved}, want {hex(exp_dst)}")
        elif role == "rodata_f64_pair":
            off = rodata["offset"] + (target_va - rodata["address"])
            raw = data[off:off + 16].hex()
            if raw != TARGET_RODATA_HEX:
                raise ValueError(f".rodata constant mismatch at {hex(target_va)}: got {raw}")


def verify_core(tb: bytes, src: bytes, relocs: list, lsda_hex: str, rodata_hex: str,
                secs: dict, data: bytes, rela_map: dict) -> dict:
    if len(tb) != TARGET_SIZE or len(src) != TARGET_SIZE:
        raise ValueError(f"Length mismatch: target={len(tb)} src={len(src)} want={TARGET_SIZE}")
    if sha(tb) != TARGET_BODY_SHA256:
        raise ValueError(f"Target body sha256 mismatch: {sha(tb)}")
    res = compare(src, tb, relocs)
    if not res["relocation_qualified"]:
        raise ValueError(f"Not relocation-qualified: diffs={res['non_relocation_difference_offsets']}")
    if res["non_relocation_bytes"] != 180 or res["equal_non_relocation_bytes"] != 180:
        raise ValueError(f"Unexpected non-relocation equality: {res}")
    if res["non_relocation_difference_offsets"] != []:
        raise ValueError(f"Non-relocation diffs present: {res['non_relocation_difference_offsets']}")
    verify_reloc_operands(tb, secs, data, rela_map, relocs)
    if lsda_hex != TARGET_LSDA_HEX:
        raise ValueError(f"LSDA mismatch: got {lsda_hex}, want {TARGET_LSDA_HEX}")
    if rodata_hex != TARGET_RODATA_HEX:
        raise ValueError(f"RODATA mismatch: got {rodata_hex}, want {TARGET_RODATA_HEX}")
    return res


def run_controls(tb: bytes, src: bytes, relocs: list, lsda_hex: str, rodata_hex: str,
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
    must_fail("corrupted_target_byte", lambda: verify_core(bytes(bad_tb), src, relocs, lsda_hex, rodata_hex, secs, data, rela_map))

    bad_src = bytearray(src)
    bad_src[0x35] ^= 1
    must_fail("corrupted_non_reloc_body_byte", lambda: verify_core(tb, bytes(bad_src), relocs, lsda_hex, rodata_hex, secs, data, rela_map))

    bad_relocs = list(relocs[:-1])
    must_fail("missing_relocation_entry", lambda: verify_core(tb, src, bad_relocs, lsda_hex, rodata_hex, secs, data, rela_map))

    bad_rela_map = dict(rela_map)
    bad_rela_map[0x64DF480] = 0x1234
    must_fail("corrupted_got_slot_target", lambda: verify_core(tb, src, relocs, lsda_hex, rodata_hex, secs, data, bad_rela_map))

    must_fail("corrupted_lsda", lambda: verify_core(tb, src, relocs, "00" * 28, rodata_hex, secs, data, rela_map))

    must_fail("corrupted_rodata_pair", lambda: verify_core(tb, src, relocs, lsda_hex, "00" * 16, secs, data, rela_map))

    return rejected


def verify(rebuild: bool = False, controls: bool = False, write: bool = False, quiet: bool = False):
    node_path = resolve_target_binary()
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
        or fde_hits[0][1]["fde"] != TARGET_FDE_VA
        or fde_hits[0][1]["cie"] != TARGET_CIE_VA
        or fde_hits[0][1]["lsda"] != TARGET_LSDA_VA
    ):
        raise ValueError(f"Target FDE mismatch: {fde_hits}")

    drop_hits = [(i, f) for i, f in enumerate(fdes) if f["start"] == DROP_CALLEE_VA]
    if len(drop_hits) != 1 or drop_hits[0][0] != DROP_CALLEE_FDE_IDX or drop_hits[0][1]["end"] != DROP_CALLEE_END:
        raise ValueError(f"Drop callee FDE mismatch: {drop_hits}")

    exc = secs[".gcc_except_table"]
    exc_off = exc["offset"] + (TARGET_LSDA_VA - exc["address"])
    hl_lsda_hex = data[exc_off:exc_off + 28].hex()
    if hl_lsda_hex != TARGET_LSDA_HEX:
        raise ValueError(f"Target LSDA mismatch: {hl_lsda_hex}")

    rela_map = find_rela_dyn_map(data, secs)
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
        rodata_hex = rebuilt["rodata_hex"]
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
        rodata_hex = doc["compiled"]["rodata_cst16_hex"]
        symbol = doc["compiled"]["symbol"]

    res = verify_core(tb, src, relocs, lsda_hex, rodata_hex, secs, data, rela_map)

    if write:
        doc = {
            "work_item": WORK_ITEM,
            "issue": "#3923",
            "related_issues": ["#3908"],
            "component": "exchange",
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
                "rodata_cst16_va": hex(TARGET_RODATA_VA),
                "rodata_cst16_hex": TARGET_RODATA_HEX,
                "drop_callee": {
                    "va_start": hex(DROP_CALLEE_VA),
                    "va_end": hex(DROP_CALLEE_END),
                    "fde_index": DROP_CALLEE_FDE_IDX,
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
                "forbid_unsafe_code_app_and_vt": True,
                "external_crates": 0,
                "symbol": symbol,
                "body_path": "body.hex",
                "body_encoding": "hex",
                "bytes": len(src),
                "body_sha256": sha(src),
                "has_lsda": True,
                "lsda_hex": lsda_hex,
                "lsda_equal": lsda_hex == TARGET_LSDA_HEX,
                "rodata_cst16_hex": rodata_hex,
                "rodata_cst16_equal": rodata_hex == TARGET_RODATA_HEX,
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
            "rodata_cst16_equal": True,
            "registered_in_byte_windows": True,
        }
        (HERE / "evidence.json").write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")

    rejected = run_controls(tb, src, relocs, lsda_hex, rodata_hex, secs, data, rela_map) if controls else 0

    if not quiet:
        print(
            f"VERIFIED {WORK_ITEM}: {hex(TARGET_VA)}..{hex(TARGET_END)} ({TARGET_SIZE} B), "
            f"non_reloc={res['equal_non_relocation_bytes']}/{res['non_relocation_bytes']} (100.00%), "
            f"raw_equal={res['raw_equal_bytes']}/{res['bytes']}, relocs={len(relocs)}/6, "
            f"lsda=28/28, rodata_cst16=16/16, got_callers={len(got_sites)}, controls_rejected={rejected}"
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
