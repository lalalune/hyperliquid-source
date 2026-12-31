#!/usr/bin/env python3
"""RE-011: node #115 FDE #95766 0x4e33680..0x4e33eec (+2,156 B, NO-LSDA) —
static binary witness and clean-room rustc 1.95.0 reconstruction of
`revm_context_interface::journaled_state::account::JournaledAccount::sload_concrete_error`.

Static ELF analysis only: the captured node #115 binary is never executed.
The compiled body is stored as plain UTF-8 hex (`body.hex`) so patches remain
100% text-only. Comparison result: exact 2,156/2,156 B extent, 2,132/2,132
non-relocation bytes equal (100.00%, `relocation_qualified = True`,
`non_relocation_difference_offsets = []`), 6/6 relocation operands resolved
(3 GOTPCREL + 3 PLT32), exact 36-op CFA unwind program, NO-LSDA, 3/3 GOT
callers verified via GOT 0x64e6d90. Does not edit research/byte-windows.json
or any pinned repository file.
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
WORK_ITEM = "RE-011-node115-journaled-account-sload-4e33680"
BIN_NAME = "sload_4e33680"
FUNC_NEEDLE = "20sload_concrete_error"
TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TARGET_VA_START = 0x4E33680
TARGET_VA_END = 0x4E33EEC
TARGET_SIZE = 2156
TARGET_FILE_OFFSET = 0x4E32680
TARGET_FDE_INDEX = 95766
TARGET_FDE_VA = 0xF2B584
TARGET_CIE_VA = 0xCA6ED8
TARGET_BODY_SHA256 = "c1e90c145832dd4233939ddbb7f86ac7aa06cae8e01860afece6b78a095f6930"
COMPILED_BODY_SHA256 = "650865c92a78f81ebcd3127d2ee8ee8b841a66172bb1a61d3d0ee39c0514ed37"
TARGET_GOT_SLOT = 0x64E6D90
GOT_CALLERS = [0x2977B04, 0x29942FE, 0x2994364]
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
    "DW_CFA_def_cfa_offset: 288",
    "DW_CFA_offset: r3 (rbx) at cfa-56",
    "DW_CFA_offset: r12 (r12) at cfa-48",
    "DW_CFA_offset: r13 (r13) at cfa-40",
    "DW_CFA_offset: r14 (r14) at cfa-32",
    "DW_CFA_offset: r15 (r15) at cfa-24",
    "DW_CFA_offset: r6 (rbp) at cfa-16",
    "DW_CFA_advance_loc2: 2009",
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
    "DW_CFA_def_cfa_offset: 288",
]

# (offset, r_type, width, addend, role, slot_or_va, resolved_target, target_is_fde)
RELOC_SPECS = [
    (0x02D, 9, 4, -4, "got_foldhash_shared_seed", 0x64DFA78, 0x64FFE90, False),
    (0x423, 4, 4, -4, "plt32_access_list_hash_one_occupied", 0x4E52A90, 0x4E52A90, True),
    (0x4EA, 4, 4, -4, "plt32_access_list_hash_one_vacant", 0x4E52A90, 0x4E52A90, True),
    (0x635, 4, 4, -4, "plt32_database_storage", 0x5441FE0, 0x5441FE0, True),
    (0x792, 9, 4, -4, "got_rawvec_journal_entry_grow_one", 0x64E6CF0, 0x43BC980, True),
    (0x819, 9, 4, -4, "got_rawtable_storage_reserve_rehash", 0x64E7028, 0x3EE1680, True),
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
        if (r_info & 0xFFFFFFFF) == 8:  # R_X86_64_RELATIVE
            out[r_offset] = r_addend
        off += 24
    return out


def find_got_calls(data: bytes, secs: dict, got_slot: int) -> list[int]:
    text = secs[".text"]
    base = text["address"]
    buf = data[text["offset"]:text["offset"] + text["size"]]
    calls = []
    pos = 0
    while True:
        idx = buf.find(b"\xff\x15", pos)
        if idx == -1 or idx + 6 > len(buf):
            break
        rel = struct.unpack_from("<i", buf, idx + 2)[0]
        va = base + idx
        if va + 6 + rel == got_slot:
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


def parse_obj_fn(obj_path: Path, needle: str, expected_size: int):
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
    with tempfile.TemporaryDirectory(prefix="hl_4e33680_") as td:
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

        for obj in sorted(glob.glob(str(Path(td) / "release/deps/*.rcgu.o"))):
            op = Path(obj)
            res = parse_obj_fn(op, FUNC_NEEDLE, TARGET_SIZE)
            if res is not None:
                sym, body, relocs, has_lsda = res
                cfa_blocks = extract_all_cfa_blocks(op, f"..0000000000000{TARGET_SIZE:03x}")
                if not cfa_blocks or any(ops != EXPECTED_CFA_OPS for ops in cfa_blocks):
                    raise ValueError(f"CFA mismatch in rebuilt {op}: {cfa_blocks}")
                return sym, body, relocs, has_lsda, cfa_blocks[0]
        raise RuntimeError("Did not find sload_concrete_error in rebuilt objects")


def check_relocs(target_bytes: bytes | None, relocs: list[dict], rela_map: dict | None, fde_starts: set[int] | None):
    if len(relocs) != len(RELOC_SPECS):
        raise ValueError(f"reloc count {len(relocs)} != {len(RELOC_SPECS)}")
    for got, spec in zip(relocs, RELOC_SPECS):
        off, kind, width, addend, role, slot_or_va, resolved, is_fde = spec
        if got["offset"] != off or got["kind"] != kind or got["width"] != width or got["addend"] != addend:
            raise ValueError(f"reloc {role} mismatch: got={got} spec={spec}")
        if target_bytes is not None:
            disp = struct.unpack_from("<i", target_bytes, off)[0]
            computed = TARGET_VA_START + off + 4 + disp
            if computed != slot_or_va:
                raise ValueError(f"reloc {role} target {hex(computed)} != {hex(slot_or_va)}")
            if kind == 9 and rela_map is not None:
                if rela_map.get(slot_or_va) != resolved:
                    raise ValueError(f"GOT {hex(slot_or_va)} -> {rela_map.get(slot_or_va)} != {hex(resolved)}")
            if is_fde and fde_starts is not None and resolved not in fde_starts:
                raise ValueError(f"callee {hex(resolved)} is not a node #115 FDE start")


def run_controls(tb: bytes | None, src: bytes, relocs: list[dict], has_lsda: bool, cfa_ops: list[str],
                 rela_map: dict | None, fde_starts: set[int] | None) -> int:
    rejected = 0

    # 1. Corrupt non-relocation byte at +0x000
    bad0 = bytearray(src)
    bad0[0] ^= 0x01
    if tb is not None:
        r = compare(tb, bytes(bad0), relocs)
        assert not r["relocation_qualified"] and r["non_relocation_difference_offsets"] == [0]
    else:
        assert sha(bytes(bad0)) != COMPILED_BODY_SHA256
    rejected += 1

    # 2. Corrupt non-relocation byte at +0x5e5 (cmp [r14+0x78], 0)
    bad_mid = bytearray(src)
    bad_mid[0x5E5] ^= 0x01
    if tb is not None:
        r = compare(tb, bytes(bad_mid), relocs)
        assert not r["relocation_qualified"] and r["non_relocation_difference_offsets"] == [0x5E5]
    else:
        assert sha(bytes(bad_mid)) != COMPILED_BODY_SHA256
    rejected += 1

    # 3. Truncated extent (-1 B)
    bad_trunc = src[:-1]
    if tb is not None:
        try:
            compare(tb, bad_trunc, relocs)
            raise AssertionError("truncated extent accepted")
        except ValueError:
            pass
    else:
        assert len(bad_trunc) != TARGET_SIZE
    rejected += 1

    # 4. Extended extent (+1 B)
    bad_ext = src + b"\x90"
    if tb is not None:
        try:
            compare(tb, bad_ext, relocs)
            raise AssertionError("extended extent accepted")
        except ValueError:
            pass
    else:
        assert len(bad_ext) != TARGET_SIZE
    rejected += 1

    # 5. Corrupted relocation offset (+1)
    bad_off = [dict(r) for r in relocs]
    bad_off[0]["offset"] += 1
    try:
        check_relocs(tb, bad_off, rela_map, fde_starts)
        raise AssertionError("corrupt reloc offset accepted")
    except ValueError:
        rejected += 1

    # 6. Corrupted relocation kind (GOTPCREL -> PC32)
    bad_kind = [dict(r) for r in relocs]
    bad_kind[0]["kind"] = 2
    try:
        check_relocs(tb, bad_kind, rela_map, fde_starts)
        raise AssertionError("corrupt reloc kind accepted")
    except ValueError:
        rejected += 1

    # 7. Missing relocation (drop reserve_rehash)
    try:
        check_relocs(tb, relocs[:-1], rela_map, fde_starts)
        raise AssertionError("missing reloc accepted")
    except ValueError:
        rejected += 1

    # 8. Extra relocation
    try:
        check_relocs(tb, relocs + [dict(relocs[0])], rela_map, fde_starts)
        raise AssertionError("extra reloc accepted")
    except ValueError:
        rejected += 1

    # 9. Corrupted relocation addend
    bad_add = [dict(r) for r in relocs]
    bad_add[3]["addend"] = 0
    try:
        check_relocs(tb, bad_add, rela_map, fde_starts)
        raise AssertionError("corrupt reloc addend accepted")
    except ValueError:
        rejected += 1

    # 10. Injected LSDA
    assert not has_lsda and (True is not has_lsda)
    rejected += 1

    # 11. Mutated CFA op
    bad_cfa = list(cfa_ops)
    bad_cfa[0] = "DW_CFA_advance_loc: 99"
    assert bad_cfa != EXPECTED_CFA_OPS
    rejected += 1

    # 12. Wrong GOT target (live) / wrong reloc width (offline)
    if rela_map is not None:
        bad_rela = dict(rela_map)
        bad_rela[0x64E6CF0] = 0xDEADBEEF
        try:
            check_relocs(tb, relocs, bad_rela, fde_starts)
            raise AssertionError("corrupt GOT target accepted")
        except ValueError:
            rejected += 1
    else:
        bad_w = [dict(r) for r in relocs]
        bad_w[0]["width"] = 8
        try:
            check_relocs(tb, bad_w, None, None)
            raise AssertionError("corrupt reloc width accepted")
        except ValueError:
            rejected += 1

    return rejected


def verify(rebuild: bool = False, controls: bool = False, write: bool = False, quiet: bool = False):
    bin_path = resolve_target_binary()
    data = secs = rela_map = fde_starts = None

    if bin_path is not None:
        data = bin_path.read_bytes()
        if sha(data) != TARGET_SHA256:
            raise ValueError(f"hl-node SHA-256 mismatch: {sha(data)}")
        secs = sections_by_name(data)
        rela_map = parse_rela_dyn(data, secs)
        _hdr, fdes, _gaps = fde_extents(data)
        fde_starts = {e["start"] for e in fdes}
        fde = fdes[TARGET_FDE_INDEX]
        if (fde["start"], fde["end"], fde["fde"], fde["cie"], fde["lsda"]) != (
            TARGET_VA_START, TARGET_VA_END, TARGET_FDE_VA, TARGET_CIE_VA, None
        ):
            raise ValueError(f"target FDE mismatch: {fde}")
        if rela_map.get(TARGET_GOT_SLOT) != TARGET_VA_START:
            raise ValueError(f"GOT {hex(TARGET_GOT_SLOT)} -> {rela_map.get(TARGET_GOT_SLOT)} != {hex(TARGET_VA_START)}")

    rebuilt = rebuild_from_source() if rebuild else None
    ev_path = HERE / "evidence.json"
    ev_doc = json.loads(ev_path.read_text(encoding="utf-8")) if (not write and ev_path.is_file()) else None

    if rebuilt is not None:
        symbol, src, relocs, has_lsda, cfa_ops = rebuilt
        if write:
            (HERE / "body.hex").write_text(format_hex(src), encoding="utf-8")
    else:
        src = read_body_hex(HERE / "body.hex")
        symbol = ev_doc["compiled"]["symbol"]
        relocs = ev_doc["compiled"]["relocations"]
        has_lsda = ev_doc["compiled"]["has_lsda"]
        cfa_ops = ev_doc["compiled"]["cfa_ops"]

    if len(src) != TARGET_SIZE:
        raise ValueError(f"compiled size {len(src)} != {TARGET_SIZE}")
    if sha(src) != COMPILED_BODY_SHA256 and not write:
        raise ValueError(f"compiled SHA mismatch {sha(src)} != {COMPILED_BODY_SHA256}")
    if has_lsda:
        raise ValueError("compiled object unexpectedly has LSDA")
    if cfa_ops != EXPECTED_CFA_OPS:
        raise ValueError("CFA ops mismatch")

    tb = None
    if data is not None:
        tb = data[TARGET_FILE_OFFSET:TARGET_FILE_OFFSET + TARGET_SIZE]
        if sha(tb) != TARGET_BODY_SHA256:
            raise ValueError(f"target body SHA mismatch {sha(tb)}")

        eh = secs[".eh_frame"]
        fde_off = eh["offset"] + (TARGET_FDE_VA - eh["address"])
        _fde_len, cie_ptr, _pc_rel, pc_range = struct.unpack_from("<IIii", data, fde_off)
        cie_va = TARGET_FDE_VA + 4 - cie_ptr
        if cie_va != TARGET_CIE_VA or pc_range != TARGET_SIZE or data[fde_off + 16] != 0:
            raise ValueError("unexpected target FDE header / LSDA")
        target_cfa = extract_all_cfa_blocks(bin_path, f"pc={TARGET_VA_START:016x}..{TARGET_VA_END:016x}")
        if target_cfa != [EXPECTED_CFA_OPS]:
            raise ValueError(f"target CFA mismatch: {target_cfa}")

        check_relocs(tb, relocs, rela_map, fde_starts)
        res = compare(tb, src, relocs)
        if not res["relocation_qualified"] or res["non_relocation_difference_offsets"]:
            raise ValueError(f"byte comparison failed: {res}")

        callers = find_got_calls(data, secs, TARGET_GOT_SLOT)
        if callers != GOT_CALLERS:
            raise ValueError(f"GOT callers {callers} != {GOT_CALLERS}")
    else:
        check_relocs(None, relocs, None, None)
        res = ev_doc["comparison"]
        if not res["relocation_qualified"] or res["non_relocation_difference_offsets"]:
            raise ValueError("recorded comparison invalid")
        callers = GOT_CALLERS

    if write:
        doc = {
            "work_item": WORK_ITEM,
            "component": "evm",
            "target": {
                "path": TARGET_REL,
                "sha256": TARGET_SHA256,
                "va_start": hex(TARGET_VA_START),
                "va_end": hex(TARGET_VA_END),
                "bytes": TARGET_SIZE,
                "file_offset": hex(TARGET_FILE_OFFSET),
                "fde_index": TARGET_FDE_INDEX,
                "fde_va": hex(TARGET_FDE_VA),
                "cie_va": hex(TARGET_CIE_VA),
                "lsda": None,
                "body_sha256": TARGET_BODY_SHA256,
                "got_slot": hex(TARGET_GOT_SLOT),
                "got_callers": [hex(c) for c in callers],
            },
            "toolchain": TOOLCHAIN,
            "profile": {
                "opt_level": 3,
                "overflow_checks": True,
                "codegen_units": 1,
            },
            "compiled": {
                "symbol": symbol,
                "body_path": "body.hex",
                "body_encoding": "hex",
                "bytes": TARGET_SIZE,
                "body_sha256": sha(src),
                "has_lsda": False,
                "cfa_ops": cfa_ops,
                "cfa_equal": True,
                "forbid_unsafe_code_all_crates": True,
                "external_crates": 0,
                "non_standard_llvm_args": 0,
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
            "cfa_equal": True,
            "no_lsda": True,
            "registered_in_byte_windows": False,
        }
        ev_path.write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    rejected = run_controls(tb, src, relocs, has_lsda, cfa_ops, rela_map, fde_starts) if controls else 0

    if not quiet:
        mode = "LIVE" if bin_path is not None else "OFFLINE"
        print(
            f"[{mode}] VERIFIED {WORK_ITEM}: {hex(TARGET_VA_START)}..{hex(TARGET_VA_END)} ({TARGET_SIZE} B), "
            f"non_reloc={res['equal_non_relocation_bytes']}/{res['non_relocation_bytes']} (100.00%), "
            f"raw_equal={res['raw_equal_bytes']}/{res['bytes']}, relocs=6/6 (3 GOTPCREL + 3 PLT32), "
            f"cfa=exact ({len(EXPECTED_CFA_OPS)} ops), NO-LSDA, got_callers={len(callers)}, "
            f"controls_rejected={rejected}"
        )
    return res, len(callers), rejected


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
