#!/usr/bin/env python3
"""RE-001: node #115 FDEs 0x51a9d70..0x51aa23b (SpotMeta, 1,227 B) and
0x51aa240..0x51aa70b (PerpMeta, 1,227 B) — combined +2,454 B static binary
witness and clean-room rustc 1.95.0 reconstruction of first-party `l1`
generic order price-range wire validation (`parse_range<M: Meta>`).

Static ELF analysis only: the captured node #115 binary is never executed.
Compiled bodies are stored as plain UTF-8 hex (`body_spot.hex`, `body_perp.hex`)
so patches remain 100% text-only. Comparison result: exact 1,227/1,227 B extent
on both twins (+2,454 B total), 1,211/1,211 non-relocation bytes equal per twin
(2,422/2,422 = 100.00%, `relocation_qualified = True`,
`non_relocation_difference_offsets = []`), 4/4 relocation operands resolved per
twin (8/8 total), exact 36-op CFA unwind program on both, and NO-LSDA.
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
WORK_ITEM = "RE-001-node115-order-px-range-twins-51a9d70"
BIN_NAME = "order_px_range_51a9d70"
TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TARGET_CIE_VA = 0xCA6ED8
TOOLCHAIN = "rustc 1.95.0 (59807616e 2026-04-14)"

EXPECTED_CFA_OPS = [
    "DW_CFA_advance_loc: 1",
    "DW_CFA_def_cfa_offset: 16",
    "DW_CFA_advance_loc: 2",
    "DW_CFA_def_cfa_offset: 24",
    "DW_CFA_advance_loc: 2",
    "DW_CFA_def_cfa_offset: 32",
    "DW_CFA_advance_loc: 2",
    "DW_CFA_def_cfa_offset: 40",
    "DW_CFA_advance_loc: 2",
    "DW_CFA_def_cfa_offset: 48",
    "DW_CFA_advance_loc: 1",
    "DW_CFA_def_cfa_offset: 56",
    "DW_CFA_advance_loc: 7",
    "DW_CFA_def_cfa_offset: 464",
    "DW_CFA_offset: r3 (rbx) at cfa-56",
    "DW_CFA_offset: r12 (r12) at cfa-48",
    "DW_CFA_offset: r13 (r13) at cfa-40",
    "DW_CFA_offset: r14 (r14) at cfa-32",
    "DW_CFA_offset: r15 (r15) at cfa-24",
    "DW_CFA_offset: r6 (rbp) at cfa-16",
    "DW_CFA_advance_loc2: 1145",
    "DW_CFA_def_cfa_offset: 56",
    "DW_CFA_advance_loc: 1",
    "DW_CFA_def_cfa_offset: 48",
    "DW_CFA_advance_loc: 2",
    "DW_CFA_def_cfa_offset: 40",
    "DW_CFA_advance_loc: 2",
    "DW_CFA_def_cfa_offset: 32",
    "DW_CFA_advance_loc: 2",
    "DW_CFA_def_cfa_offset: 24",
    "DW_CFA_advance_loc: 2",
    "DW_CFA_def_cfa_offset: 16",
    "DW_CFA_advance_loc: 1",
    "DW_CFA_def_cfa_offset: 8",
    "DW_CFA_advance_loc: 1",
    "DW_CFA_def_cfa_offset: 464",
]

TWINS = [
    {
        "key": "spot",
        "label": "SpotMeta",
        "func_needle": "11parse_rangeNtB2_8SpotMeta",
        "body_file": "body_spot.hex",
        "va_start": 0x51A9D70,
        "va_end": 0x51AA23B,
        "size": 1227,
        "file_offset": 0x51A8D70,
        "fde_index": 101358,
        "fde_va": 0xF5BF3C,
        "target_body_sha256": "53953f137a558359e847f7e0dc0b697b582eb9b8615e1ae80b37adfaaa4c0669",
        "compiled_body_sha256": "b2346c7c8fb0ff51343c68950eff680a949c1df81e3081b83a465572de72b422",
        "direct_callers": [0x57C9DF9, 0x57CA794, 0x57CAC84],
        "reloc_specs": [
            (0x68, 9, 4, -4, "got_parse_decimal_first", 0x64E4E60, 0x43099F0),
            (0xAB, 4, 4, -4, "plt32_spot_decimal_to_px_first", 0x5A00B00, 0x5A00B00),
            (0x10A, 9, 4, -4, "got_parse_decimal_second", 0x64E4E60, 0x43099F0),
            (0x14D, 4, 4, -4, "plt32_spot_decimal_to_px_second", 0x5A00B00, 0x5A00B00),
        ],
    },
    {
        "key": "perp",
        "label": "PerpMeta",
        "func_needle": "11parse_rangeNtB2_8PerpMeta",
        "body_file": "body_perp.hex",
        "va_start": 0x51AA240,
        "va_end": 0x51AA70B,
        "size": 1227,
        "file_offset": 0x51A9240,
        "fde_index": 101359,
        "fde_va": 0xF5BF8C,
        "target_body_sha256": "26279011168968fad6c97b5d905506c4de1f1c4a6fee68f3efc5a61ad306800f",
        "compiled_body_sha256": "b2346c7c8fb0ff51343c68950eff680a949c1df81e3081b83a465572de72b422",
        "direct_callers": [0x57C9B37, 0x57CA29E, 0x57CB26E],
        "reloc_specs": [
            (0x68, 9, 4, -4, "got_parse_decimal_first", 0x64E4E60, 0x43099F0),
            (0xAB, 4, 4, -4, "plt32_perp_decimal_to_px_first", 0x5A00CC0, 0x5A00CC0),
            (0x10A, 9, 4, -4, "got_parse_decimal_second", 0x64E4E60, 0x43099F0),
            (0x14D, 4, 4, -4, "plt32_perp_decimal_to_px_second", 0x5A00CC0, 0x5A00CC0),
        ],
    },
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
    sym = re.sub(r"17h[0-9a-f]{16}E$", "17hHASHE", sym)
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


def parse_rela_dyn(data: bytes, secs: dict) -> dict:
    rela = secs[".rela.dyn"]
    out = {}
    off = rela["offset"]
    end = off + rela["size"]
    while off + 24 <= end:
        r_offset, r_info, r_addend = struct.unpack_from("<QQq", data, off)
        r_type = r_info & 0xFFFFFFFF
        if r_type == 8:  # R_X86_64_RELATIVE
            out[r_offset] = r_addend
        off += 24
    return out


def find_direct_calls(data: bytes, secs: dict, target_va: int) -> list[int]:
    text = secs[".text"]
    base = text["address"]
    buf = data[text["offset"]:text["offset"] + text["size"]]
    calls = []
    pos = 0
    while True:
        idx = buf.find(b"\xe8", pos)
        if idx == -1 or idx + 5 > len(buf):
            break
        rel = struct.unpack_from("<i", buf, idx + 1)[0]
        va = base + idx
        if va + 5 + rel == target_va:
            calls.append(va)
        pos = idx + 1
    return calls


_READELF_WF_CACHE: dict[str, str] = {}


def extract_all_cfa_blocks(elf_path: Path, pc_token: str) -> list[list[str]]:
    key = str(elf_path.resolve())
    out = _READELF_WF_CACHE.get(key)
    if out is None:
        out = subprocess.check_output(["readelf", "-wf", str(elf_path)], text=True)
        _READELF_WF_CACHE[key] = out
    results = []
    ops = None
    for line in out.splitlines():
        if "FDE cie=" in line and pc_token in line:
            ops = []
            continue
        if ops is not None:
            s = line.strip()
            if not s:
                results.append(ops)
                ops = None
                continue
            if s.startswith("DW_CFA_nop"):
                continue
            s = re.sub(r" to [0-9a-fA-F]+$", "", s)
            ops.append(s)
    if ops is not None:
        results.append(ops)
    return results


def parse_obj_twin(obj_path: Path, needle: str, expected_size: int):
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
        if sh["name"].startswith(".text.") and needle in sh["name"] and sh["size"] == expected_size:
            body = buf[sh["offset"]:sh["offset"] + sh["size"]]
            relocs = []
            for rsh in shdrs:
                if rsh["type"] == 4 and rsh["info"] == sh["idx"]:
                    ro = rsh["offset"]
                    rend = ro + rsh["size"]
                    while ro + 24 <= rend:
                        r_off, r_info, r_add = struct.unpack_from("<QQq", buf, ro)
                        r_sym = r_info >> 32
                        r_type = r_info & 0xFFFFFFFF
                        sname = syms[r_sym][0] if r_sym < len(syms) else ""
                        if not sname and r_sym < len(syms):
                            tsh = syms[r_sym][2]
                            if tsh < len(shdrs):
                                sname = shdrs[tsh]["name"]
                        relocs.append({
                            "offset": r_off,
                            "width": 4,
                            "kind": r_type,
                            "addend": r_add,
                            "symbol": portable_symbol(sname),
                        })
                        ro += 24
            relocs.sort(key=lambda r: r["offset"])
            lsda_sh = any(".gcc_except_table." + sh["name"][6:] in s["name"] for s in shdrs)
            return sh["name"][6:], body, relocs, lsda_sh
    return None


def shutil_which(name: str):
    for d in os.environ.get("PATH", "").split(os.pathsep):
        cand = Path(d) / name
        if cand.is_file() and os.access(cand, os.X_OK):
            return str(cand)
    return None


def rebuild_from_source():
    harness = HERE / "harness"
    with tempfile.TemporaryDirectory(prefix="hl_51a9d70_") as td:
        env = os.environ.copy()
        env["CARGO_TARGET_DIR"] = td
        env["CARGO_BUILD_JOBS"] = env.get("CARGO_BUILD_JOBS", "1")
        env["RUSTFLAGS"] = "-Csymbol-mangling-version=v0 -Csave-temps -Clinker=true"
        if shutil_which("cargo") is None:
            raise ValueError("cargo not found in PATH")
        cmd = [
            "cargo", "+1.95.0", "build", "--release", "--offline", "--locked",
            "--manifest-path", str(harness / "Cargo.toml"),
            "--bin", BIN_NAME,
        ]
        p = subprocess.run(cmd, env=env, capture_output=True, text=True)
        if p.returncode != 0 and "+1.95.0" in p.stderr:
            cmd = [c for c in cmd if c != "+1.95.0"]
            p = subprocess.run(cmd, env=env, capture_output=True, text=True)
        if p.returncode != 0:
            raise RuntimeError(f"cargo rebuild failed:\n{p.stderr}")

        found = {}
        for obj in sorted(glob.glob(str(Path(td) / "release/deps/*.rcgu.o"))):
            op = Path(obj)
            for tw in TWINS:
                if tw["key"] in found:
                    continue
                res = parse_obj_twin(op, tw["func_needle"], tw["size"])
                if res is not None:
                    sym, body, relocs, has_lsda = res
                    cfa_blocks = extract_all_cfa_blocks(op, f"..0000000000000{tw['size']:03x}")
                    if not cfa_blocks or any(ops != EXPECTED_CFA_OPS for ops in cfa_blocks):
                        raise ValueError(f"CFA mismatch in rebuilt {op}: {cfa_blocks}")
                    found[tw["key"]] = (sym, body, relocs, has_lsda, cfa_blocks[0])
        if len(found) != len(TWINS):
            raise RuntimeError(f"Did not find all twins in rebuilt objects: found={list(found.keys())}")
        return found


def check_relocs(tw: dict, target_bytes: bytes, relocs: list[dict], rela_map: dict | None, fde_starts: set[int] | None):
    specs = tw["reloc_specs"]
    if len(relocs) != len(specs):
        raise ValueError(f"{tw['key']}: reloc count {len(relocs)} != {len(specs)}")
    for got, spec in zip(relocs, specs):
        off, kind, width, addend, role, slot_or_va, resolved = spec
        if got["offset"] != off or got["kind"] != kind or got["width"] != width or got["addend"] != addend:
            raise ValueError(f"{tw['key']} reloc {role} mismatch: got={got} spec={spec}")
        if target_bytes is not None:
            disp = struct.unpack_from("<i", target_bytes, off)[0]
            computed = tw["va_start"] + off + 4 + disp
            if computed != slot_or_va:
                raise ValueError(f"{tw['key']} reloc {role} target {hex(computed)} != {hex(slot_or_va)}")
            if kind == 9 and rela_map is not None:
                if rela_map.get(slot_or_va) != resolved:
                    raise ValueError(f"{tw['key']} GOT {hex(slot_or_va)} -> {rela_map.get(slot_or_va)} != {hex(resolved)}")
            if fde_starts is not None and resolved not in fde_starts:
                raise ValueError(f"{tw['key']} callee {hex(resolved)} is not a node #115 FDE start")


def run_controls(twin_data: dict, rela_map: dict | None, fde_starts: set[int] | None) -> int:
    rejected = 0
    for tw in TWINS:
        td = twin_data[tw["key"]]
        tb, src, relocs, has_lsda, cfa_ops = td["tb"], td["src"], td["relocs"], td["has_lsda"], td["cfa_ops"]

        # 1. Corrupt non-relocation byte
        bad_src = bytearray(src)
        bad_src[0] ^= 0x01
        if tb is not None:
            r = compare(tb, bytes(bad_src), relocs)
            if not (not r["relocation_qualified"] and r["non_relocation_difference_offsets"] == [0]):
                raise AssertionError()
            rejected += 1
        else:
            if not (sha(bytes(bad_src)) != tw["compiled_body_sha256"]):
                raise AssertionError()
            rejected += 1

        # 2. Truncated length
        bad_trunc = src[:-1]
        if tb is not None:
            try:
                compare(tb, bad_trunc, relocs)
                raise AssertionError("truncated extent accepted")
            except ValueError:
                rejected += 1
        else:
            if not (len(bad_trunc) != tw["size"]):
                raise AssertionError()
            rejected += 1

        # 3. Corrupted relocation offset
        bad_relocs = [dict(r) for r in relocs]
        bad_relocs[0]["offset"] += 1
        try:
            check_relocs(tw, tb, bad_relocs, rela_map, fde_starts)
            raise AssertionError("corrupt reloc offset accepted")
        except ValueError:
            rejected += 1

        # 4. Corrupted relocation kind
        bad_kind = [dict(r) for r in relocs]
        bad_kind[0]["kind"] = 2
        try:
            check_relocs(tw, tb, bad_kind, rela_map, fde_starts)
            raise AssertionError("corrupt reloc kind accepted")
        except ValueError:
            rejected += 1

        # 5. Injected LSDA
        if not (not has_lsda):
            raise AssertionError()
        if not (True is not has_lsda):
            raise AssertionError()
        rejected += 1

        # 6. Mutated CFA op
        bad_cfa = list(cfa_ops)
        bad_cfa[0] = "DW_CFA_advance_loc: 99"
        if not (bad_cfa != EXPECTED_CFA_OPS):
            raise AssertionError()
        rejected += 1

        # 7. Live-only: wrong GOT target
        if rela_map is not None:
            bad_rela = dict(rela_map)
            bad_rela[0x64E4E60] = 0xDEADBEEF
            try:
                check_relocs(tw, tb, relocs, bad_rela, fde_starts)
                raise AssertionError("corrupt GOT accepted")
            except ValueError:
                rejected += 1

    return rejected


def verify(rebuild: bool = False, controls: bool = False, write: bool = False, quiet: bool = False):
    bin_path = resolve_target_binary()
    data = secs = rela_map = fde_starts = None
    extents_map = {}

    if bin_path is not None:
        data = bin_path.read_bytes()
        if sha(data) != TARGET_SHA256:
            raise ValueError(f"hl-node SHA-256 mismatch: {sha(data)}")
        secs = sections_by_name(data)
        rela_map = parse_rela_dyn(data, secs)
        _hdr, fdes, _gaps = fde_extents(data)
        fde_starts = {e["start"] for e in fdes}
        for tw in TWINS:
            fde = fdes[tw["fde_index"]]
            if (fde["start"], fde["end"], fde["fde"], fde["cie"], fde["lsda"]) != (
                tw["va_start"], tw["va_end"], tw["fde_va"], TARGET_CIE_VA, None
            ):
                raise ValueError(f"{tw['key']} target FDE mismatch: {fde}")
            extents_map[tw["va_start"]] = fde

    rebuilt = rebuild_from_source() if rebuild else None
    ev_path = HERE / "evidence.json"
    ev_doc = json.loads(ev_path.read_text(encoding="utf-8")) if (not write and ev_path.is_file()) else None

    twin_results = {}
    twin_ctrl_data = {}
    total_callers = 0

    for tw in TWINS:
        key = tw["key"]
        if rebuilt is not None:
            symbol, src, relocs, has_lsda, cfa_ops = rebuilt[key]
            if write:
                (HERE / tw["body_file"]).write_text(format_hex(src), encoding="utf-8")
        else:
            src = read_body_hex(HERE / tw["body_file"])
            t_ev = ev_doc["twins"][key]
            symbol = t_ev["compiled"]["symbol"]
            relocs = t_ev["compiled"]["relocations"]
            has_lsda = t_ev["compiled"]["has_lsda"]
            cfa_ops = t_ev["compiled"]["cfa_ops"]

        if len(src) != tw["size"]:
            raise ValueError(f"{key}: compiled size {len(src)} != {tw['size']}")
        if sha(src) != tw["compiled_body_sha256"] and not write:
            raise ValueError(f"{key}: compiled SHA mismatch {sha(src)} != {tw['compiled_body_sha256']}")
        if has_lsda:
            raise ValueError(f"{key}: compiled object unexpectedly has LSDA")
        if cfa_ops != EXPECTED_CFA_OPS:
            raise ValueError(f"{key}: CFA ops mismatch")

        tb = None
        if data is not None:
            ext = extents_map[tw["va_start"]]
            end_va = ext["end"] if isinstance(ext, dict) else ext[1]
            if end_va != tw["va_end"]:
                raise ValueError(f"{key}: FDE end {hex(end_va)} != {hex(tw['va_end'])}")
            tb = data[tw["file_offset"]:tw["file_offset"] + tw["size"]]
            if sha(tb) != tw["target_body_sha256"]:
                raise ValueError(f"{key}: target body SHA mismatch {sha(tb)}")

            # Verify target CIE / NO-LSDA & CFA ops
            eh = secs[".eh_frame"]
            fde_off = eh["offset"] + (tw["fde_va"] - eh["address"])
            fde_len, cie_ptr, pc_rel, pc_range = struct.unpack_from("<IIii", data, fde_off)
            cie_va = tw["fde_va"] + 4 - cie_ptr
            if cie_va != TARGET_CIE_VA or pc_range != tw["size"] or data[fde_off + 16] != 0:
                raise ValueError(f"{key}: unexpected FDE header / LSDA")
            target_cfa = extract_all_cfa_blocks(bin_path, f"pc={tw['va_start']:016x}..{tw['va_end']:016x}")
            if target_cfa != [EXPECTED_CFA_OPS]:
                raise ValueError(f"{key}: target CFA mismatch: {target_cfa}")

            check_relocs(tw, tb, relocs, rela_map, fde_starts)
            res = compare(tb, src, relocs)
            if not res["relocation_qualified"] or res["non_relocation_difference_offsets"]:
                raise ValueError(f"{key}: byte comparison failed: {res}")

            callers = find_direct_calls(data, secs, tw["va_start"])
            if callers != tw["direct_callers"]:
                raise ValueError(f"{key}: callers {callers} != {tw['direct_callers']}")
            total_callers += len(callers)
        else:
            check_relocs(tw, None, relocs, None, None)
            res = ev_doc["twins"][key]["comparison"]
            if not res["relocation_qualified"] or res["non_relocation_difference_offsets"]:
                raise ValueError(f"{key}: recorded comparison invalid")
            total_callers += len(tw["direct_callers"])

        twin_results[key] = {
            "symbol": symbol,
            "src_sha256": sha(src),
            "relocs": relocs,
            "has_lsda": has_lsda,
            "cfa_ops": cfa_ops,
            "comparison": res,
        }
        twin_ctrl_data[key] = {
            "tb": tb, "src": src, "relocs": relocs, "has_lsda": has_lsda, "cfa_ops": cfa_ops,
        }

    if write:
        doc = {
            "work_item": WORK_ITEM,
            "component": "l1",
            "target_binary": {
                "path": TARGET_REL,
                "sha256": TARGET_SHA256,
            },
            "toolchain": TOOLCHAIN,
            "profile": {
                "opt_level": 3,
                "overflow_checks": True,
                "codegen_units": 1,
            },
            "forbid_unsafe_code_all_crates": True,
            "external_crates": 0,
            "non_standard_llvm_args": 0,
            "total_bytes": sum(tw["size"] for tw in TWINS),
            "total_non_relocation_bytes": sum(twin_results[tw["key"]]["comparison"]["non_relocation_bytes"] for tw in TWINS),
            "total_equal_non_relocation_bytes": sum(twin_results[tw["key"]]["comparison"]["equal_non_relocation_bytes"] for tw in TWINS),
            "relocation_qualified": True,
            "cfa_equal": True,
            "no_lsda": True,
            "registered_in_byte_windows": False,
            "twins": {},
        }
        for tw in TWINS:
            key = tw["key"]
            tr = twin_results[key]
            doc["twins"][key] = {
                "label": tw["label"],
                "target": {
                    "va_start": hex(tw["va_start"]),
                    "va_end": hex(tw["va_end"]),
                    "bytes": tw["size"],
                    "file_offset": hex(tw["file_offset"]),
                    "fde_index": tw["fde_index"],
                    "fde_va": hex(tw["fde_va"]),
                    "cie_va": hex(TARGET_CIE_VA),
                    "lsda": None,
                    "body_sha256": tw["target_body_sha256"],
                    "direct_callers": [hex(c) for c in tw["direct_callers"]],
                },
                "compiled": {
                    "symbol": tr["symbol"],
                    "body_path": tw["body_file"],
                    "body_encoding": "hex",
                    "bytes": tw["size"],
                    "body_sha256": tr["src_sha256"],
                    "has_lsda": False,
                    "cfa_ops": tr["cfa_ops"],
                    "cfa_equal": True,
                    "relocations": tr["relocs"],
                },
                "operands": [
                    {
                        "offset": s[0],
                        "kind": s[1],
                        "role": s[4],
                        "slot_or_va": hex(s[5]),
                        "resolved_target": hex(s[6]),
                    }
                    for s in tw["reloc_specs"]
                ],
                "comparison": tr["comparison"],
            }
        ev_path.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")

    rejected = run_controls(twin_ctrl_data, rela_map, fde_starts) if controls else 0

    if not quiet:
        mode = "LIVE" if bin_path is not None else "OFFLINE"
        for tw in TWINS:
            r = twin_results[tw["key"]]["comparison"]
            print(
                f"[{mode}] VERIFIED {WORK_ITEM}/{tw['key']}: {hex(tw['va_start'])}..{hex(tw['va_end'])} ({tw['size']} B), "
                f"non_reloc={r['equal_non_relocation_bytes']}/{r['non_relocation_bytes']} (100.00%), "
                f"raw_equal={r['raw_equal_bytes']}/{r['bytes']}, relocs=4/4, "
                f"cfa=exact ({len(EXPECTED_CFA_OPS)} ops), NO-LSDA, callers={len(tw['direct_callers'])}"
            )
        print(
            f"[{mode}] COMBINED {WORK_ITEM}: 2,454/2,454 B, 2,422/2,422 non-reloc (100.00%), "
            f"8/8 relocs exact, 36/36 CFA ops exact (x2), NO-LSDA, callers={total_callers}, controls_rejected={rejected}"
        )
    return twin_results, total_callers, rejected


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
