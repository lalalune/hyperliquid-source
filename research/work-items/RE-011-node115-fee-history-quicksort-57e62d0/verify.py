#!/usr/bin/env python3
"""RE-011: node #115 FDE 0x57e62d0..0x57e6749 (1,145 B)
static binary witness and clean-room rustc 1.95.0 reconstruction of
`core::slice::sort::unstable::quicksort::quicksort` instantiated by `evm_rpc`
fee-history reward sorting (`TxGasAndReward { gas_used: u64, reward: u128 }`
sorted ascending by `reward: u128`).

Resolves the open compiler-visibility limitation documented in
`RE-011-node115-part-evm-rpc-03-proof`: colocating `unstable::heapsort` in the
same CGU as `unstable::quicksort` while keeping `shared::smallsort` and
`shared::pivot` in a distinct CGU (`codegen-units = 2` with a companion stable
`u64` sort) eliminates the trailing 5-byte `mov rdx, [rsp+0x28]` reload before
the `heapsort` GOT tail-jump (`0x57e6743`) while preserving the `rdx`/`r8`
reloads for `small_sort_general` (`0x53e4790`) and `median3_rec` (`0x4e64640`).

Static ELF analysis only: the captured node #115 binary is never executed.
Compiled bytes are stored as plain UTF-8 hex (`body.hex`) so patches remain
100% text-only. Comparison result: exact 1,145/1,145 B extent, 1,133/1,133
non-relocation bytes equal (100.00%, `relocation_qualified = True`,
`non_relocation_difference_offsets = []`), 3/3 relocation operands resolved
against node #115, exact 47-op CFA unwind program, and NO-LSDA.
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
WORK_ITEM = "RE-011-node115-fee-history-quicksort-57e62d0"
FUNC_NEEDLE = "8unstable9quicksort9quicksort"
TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TARGET_VA = 0x57E62D0
TARGET_END = 0x57E6749
TARGET_SIZE = TARGET_END - TARGET_VA  # 1,145 B
TARGET_FILE_OFFSET = 0x57E52D0
TARGET_FDE_IDX = 110115
TARGET_FDE_VA = 0xF958E0
TARGET_CIE_VA = 0xCA6ED8
TARGET_BODY_SHA256 = "45a7939fff246d8b662390b4dbb0d0933c2ef90c2e8fba13b76ab56dafc700b3"
COMPILED_BODY_SHA256 = "f5155e92433b8ebdf8fc3ab21971c85778f4e8f518f8d33801b50e45352b235d"
CALLER_TAIL_JUMP_VA = 0x57E6087
SELF_RECURSIVE_CALL_VA = 0x57E65D2
CALLER_VA_START = 0x57E6000
CALLER_VA_END = 0x57E619B
CALLER_FDE_IDX = 110113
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
    "DW_CFA_advance_loc: 4",
    "DW_CFA_def_cfa_offset: 112",
    "DW_CFA_offset: r3 (rbx) at cfa-56",
    "DW_CFA_offset: r12 (r12) at cfa-48",
    "DW_CFA_offset: r13 (r13) at cfa-40",
    "DW_CFA_offset: r14 (r14) at cfa-32",
    "DW_CFA_offset: r15 (r15) at cfa-24",
    "DW_CFA_offset: r6 (rbp) at cfa-16",
    "DW_CFA_advance_loc: 32",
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
    "DW_CFA_advance_loc: 5",
    "DW_CFA_def_cfa_offset: 112",
    "DW_CFA_advance_loc2: 1068",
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
]

# (offset, elf_type, width, addend, role, target_slot_or_va, resolved_target)
RELOC_SPECS = [
    (0x39, 4, 4, -4, "plt32_small_sort_general", 0x53E4790, 0x53E4790),
    (0x13C, 4, 4, -4, "plt32_median3_rec", 0x4E64640, 0x4E64640),
    (0x475, 9, 4, -4, "got_heapsort", 0x64EBCD8, 0x57E61A0),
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


def find_direct_transfers(data: bytes, secs: dict, target_va: int) -> tuple[list[int], list[int]]:
    text = secs[".text"]
    base = text["address"]
    buf = data[text["offset"]:text["offset"] + text["size"]]
    calls = []
    jmps = []
    for opcode, bucket in ((b"\xe8", calls), (b"\xe9", jmps)):
        pos = 0
        while True:
            idx = buf.find(opcode, pos)
            if idx == -1 or idx + 5 > len(buf):
                break
            rel = struct.unpack_from("<i", buf, idx + 1)[0]
            va = base + idx
            if va + 5 + rel == target_va:
                bucket.append(va)
            pos = idx + 1
    return calls, jmps


def extract_cfa_ops(elf_path: Path, pc_token: str) -> list[str]:
    out = subprocess.check_output(["readelf", "-wf", str(elf_path)], text=True)
    ops = []
    capturing = False
    for line in out.splitlines():
        if "FDE cie=" in line and pc_token in line:
            capturing = True
            continue
        if capturing:
            s = line.strip()
            if not s:
                break
            if s.startswith("DW_CFA_nop"):
                continue
            s = re.sub(r" to [0-9a-fA-F]+$", "", s)
            ops.append(s)
    return ops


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
        if sh["name"].startswith(".text.") and needle in sh["name"] and sh["size"] == TARGET_SIZE:
            body = buf[sh["offset"]:sh["offset"] + sh["size"]]
            sym_name = sh["name"][len(".text."):]
            rela_sh = next((s for s in shdrs if s["type"] == 4 and s["info"] == sh["idx"]), None)
            rels = []
            if rela_sh is not None:
                nrel = rela_sh["size"] // rela_sh["entsize"]
                for k in range(nrel):
                    ro, rinfo, radd = struct.unpack_from("<QQq", buf, rela_sh["offset"] + k * 24)
                    rtype = rinfo & 0xFFFFFFFF
                    rsym_idx = rinfo >> 32
                    rsym_name, _st, _rshndx, _rval, _rsz = syms[rsym_idx]
                    rels.append({
                        "offset": ro,
                        "kind": rtype,
                        "width": 4,
                        "addend": radd,
                        "symbol": portable_symbol(rsym_name),
                    })
            lsda_sh = next((s for s in shdrs if s["name"] == ".gcc_except_table." + sym_name), None)
            cfa_ops = extract_cfa_ops(obj_path, f"..{len(body):016x}")
            return {
                "symbol": portable_symbol(sym_name),
                "body": body,
                "relocations": rels,
                "has_lsda": lsda_sh is not None,
                "cfa_ops": cfa_ops,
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
    with tempfile.TemporaryDirectory(prefix="re011_quicksort_57e62d0_") as td:
        env = dict(os.environ)
        env["CARGO_TARGET_DIR"] = td
        env["CARGO_BUILD_JOBS"] = env.get("CARGO_BUILD_JOBS", "1")
        env["RUSTFLAGS"] = "-Csave-temps -Crelocation-model=pic"
        cmd = [
            "cargo", "+1.95.0", "build", "--release", "--offline", "--locked",
            "--manifest-path", str(harness / "Cargo.toml"),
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
        for obj in sorted(glob.glob(str(Path(td) / "release/deps" / "*.rcgu.o"))):
            hit = parse_obj(Path(obj), FUNC_NEEDLE)
            if hit is not None:
                found.append(hit)
        if len(found) != 1:
            raise ValueError(f"Expected 1 compiled match for {FUNC_NEEDLE}, found {len(found)}")
        return found[0]


def verify_reloc_operands(tb: bytes, rela_map: dict, relocs: list) -> None:
    if len(relocs) != len(RELOC_SPECS):
        raise ValueError(f"Relocation count mismatch: {len(relocs)} != {len(RELOC_SPECS)}")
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
                raise ValueError(f"GOT RELA slot {hex(target_va)} resolved to {resolved}, want {hex(exp_dst)}")


def verify_core(tb: bytes, src: bytes, relocs: list, has_lsda: bool, cfa_ops: list,
                rela_map: dict) -> dict:
    if len(tb) != TARGET_SIZE or len(src) != TARGET_SIZE:
        raise ValueError(f"Length mismatch: target={len(tb)} src={len(src)} want={TARGET_SIZE}")
    if sha(tb) != TARGET_BODY_SHA256:
        raise ValueError(f"Target body sha256 mismatch: {sha(tb)}")
    if has_lsda:
        raise ValueError("Expected NO-LSDA on compiled object")
    if cfa_ops != EXPECTED_CFA_OPS:
        raise ValueError(f"CFA ops mismatch: got {len(cfa_ops)} ops, want {len(EXPECTED_CFA_OPS)}")
    res = compare(src, tb, relocs)
    if not res["relocation_qualified"]:
        raise ValueError(f"Not relocation-qualified: diffs={res['non_relocation_difference_offsets']}")
    if res["non_relocation_bytes"] != 1133 or res["equal_non_relocation_bytes"] != 1133:
        raise ValueError(f"Unexpected non-relocation equality: {res}")
    if res["non_relocation_difference_offsets"] != []:
        raise ValueError(f"Non-relocation diffs present: {res['non_relocation_difference_offsets']}")
    verify_reloc_operands(tb, rela_map, relocs)
    return res


def run_controls(tb: bytes, src: bytes, relocs: list, has_lsda: bool, cfa_ops: list,
                 rela_map: dict) -> int:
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
    must_fail("corrupted_target_byte", lambda: verify_core(bytes(bad_tb), src, relocs, has_lsda, cfa_ops, rela_map))

    bad_src = bytearray(src)
    bad_src[0x40] ^= 1
    must_fail("corrupted_non_reloc_body_byte", lambda: verify_core(tb, bytes(bad_src), relocs, has_lsda, cfa_ops, rela_map))

    must_fail("truncated_body", lambda: verify_core(tb, src[:-1], relocs, has_lsda, cfa_ops, rela_map))

    must_fail("missing_relocation_entry", lambda: verify_core(tb, src, list(relocs[:-1]), has_lsda, cfa_ops, rela_map))

    bad_rel = [dict(r) for r in relocs]
    bad_rel[0]["offset"] += 1
    must_fail("shifted_relocation_offset", lambda: verify_core(tb, src, bad_rel, has_lsda, cfa_ops, rela_map))

    bad_rela_map = dict(rela_map)
    bad_rela_map[0x64EBCD8] = 0x1234
    must_fail("corrupted_got_slot_target", lambda: verify_core(tb, src, relocs, has_lsda, cfa_ops, bad_rela_map))

    must_fail("unexpected_lsda_flag", lambda: verify_core(tb, src, relocs, True, cfa_ops, rela_map))

    must_fail("corrupted_cfa_ops", lambda: verify_core(tb, src, relocs, has_lsda, cfa_ops[:-1], rela_map))

    return rejected


def verify_reloc_shape(relocs: list) -> None:
    if len(relocs) != len(RELOC_SPECS):
        raise ValueError(f"Relocation count mismatch: {len(relocs)} != {len(RELOC_SPECS)}")
    for rel, spec in zip(relocs, RELOC_SPECS):
        exp_off, exp_kind, exp_w, exp_add, role, _slot, _dst = spec
        if (rel["offset"], rel["kind"], rel["width"], rel["addend"]) != (exp_off, exp_kind, exp_w, exp_add):
            raise ValueError(f"Reloc field mismatch at {role}: got {rel}, want {spec[:4]}")


def verify_offline(doc: dict, src: bytes, relocs: list, has_lsda: bool, cfa_ops: list) -> dict:
    if len(src) != TARGET_SIZE:
        raise ValueError(f"Compiled body length mismatch: {len(src)} != {TARGET_SIZE}")
    if sha(src) != COMPILED_BODY_SHA256:
        raise ValueError(f"Compiled body sha256 mismatch: {sha(src)}")
    if has_lsda:
        raise ValueError("Expected NO-LSDA on compiled object")
    if cfa_ops != EXPECTED_CFA_OPS:
        raise ValueError(f"CFA ops mismatch: {len(cfa_ops)} != {len(EXPECTED_CFA_OPS)}")
    verify_reloc_shape(relocs)
    res = doc["comparison"]
    if res["bytes"] != TARGET_SIZE or res["non_relocation_bytes"] != 1133 or res["equal_non_relocation_bytes"] != 1133:
        raise ValueError(f"Unexpected offline comparison metrics: {res}")
    if not res["relocation_qualified"] or res["non_relocation_difference_offsets"] != []:
        raise ValueError(f"Offline comparison not relocation-qualified: {res}")
    return res


def run_offline_controls(doc: dict, src: bytes, relocs: list, has_lsda: bool, cfa_ops: list) -> int:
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
    bad_src[0x40] ^= 1
    must_fail("corrupted_body_byte", lambda: verify_offline(doc, bytes(bad_src), relocs, has_lsda, cfa_ops))
    must_fail("truncated_body", lambda: verify_offline(doc, src[:-1], relocs, has_lsda, cfa_ops))
    must_fail("missing_reloc", lambda: verify_offline(doc, src, list(relocs[:-1]), has_lsda, cfa_ops))

    bad_rel = [dict(r) for r in relocs]
    bad_rel[0]["offset"] += 1
    must_fail("shifted_reloc", lambda: verify_offline(doc, src, bad_rel, has_lsda, cfa_ops))

    must_fail("unexpected_lsda", lambda: verify_offline(doc, src, relocs, True, cfa_ops))
    must_fail("corrupted_cfa", lambda: verify_offline(doc, src, relocs, has_lsda, cfa_ops[:-1]))

    bad_doc = json.loads(json.dumps(doc, sort_keys=True))
    bad_doc["comparison"]["equal_non_relocation_bytes"] -= 1
    must_fail("tampered_equal_count", lambda: verify_offline(bad_doc, src, relocs, has_lsda, cfa_ops))

    bad_doc2 = json.loads(json.dumps(doc, sort_keys=True))
    bad_doc2["comparison"]["non_relocation_difference_offsets"] = [16]
    must_fail("tampered_diff_offsets", lambda: verify_offline(bad_doc2, src, relocs, has_lsda, cfa_ops))

    return rejected


def verify(rebuild: bool = False, controls: bool = False, write: bool = False, quiet: bool = False):
    bin_path = resolve_target_binary()
    if bin_path is None:
        if write:
            raise ValueError("--write requires live node #115 binary")
        doc = json.loads((HERE / "evidence.json").read_text(encoding="utf-8"))
        if rebuild:
            rebuilt = rebuild_harness()
            src = rebuilt["body"]
            relocs = rebuilt["relocations"]
            has_lsda = rebuilt["has_lsda"]
            cfa_ops = rebuilt["cfa_ops"]
            stored = read_body_hex(HERE / "body.hex")
            if stored != src:
                raise ValueError("Rebuilt body bytes differ from stored body.hex")
        else:
            src = read_body_hex(HERE / "body.hex")
            relocs = doc["compiled"]["relocations"]
            has_lsda = doc["compiled"]["has_lsda"]
            cfa_ops = doc["compiled"]["cfa_ops"]
        res = verify_offline(doc, src, relocs, has_lsda, cfa_ops)
        rejected = run_offline_controls(doc, src, relocs, has_lsda, cfa_ops) if controls else 0
        callers = len(doc["target"]["direct_call_sites"]) + len(doc["target"]["tail_jump_sites"])
        if not quiet:
            print(
                f"VERIFIED-OFFLINE {WORK_ITEM}: {hex(TARGET_VA)}..{hex(TARGET_END)} ({TARGET_SIZE} B), "
                f"non_reloc={res['equal_non_relocation_bytes']}/{res['non_relocation_bytes']} (100.00%), "
                f"relocs={len(relocs)}/3, cfa=exact ({len(cfa_ops)} ops), NO-LSDA, controls_rejected={rejected}"
            )
        return res, callers, rejected

    data = bin_path.read_bytes()
    if sha(data) != TARGET_SHA256:
        raise ValueError(f"Target ELF sha256 mismatch: {sha(data)}")

    secs = sections_by_name(data)
    text = secs[".text"]
    file_off = text["offset"] + (TARGET_VA - text["address"])
    if file_off != TARGET_FILE_OFFSET:
        raise ValueError(f"File offset mismatch: {hex(file_off)} != {hex(TARGET_FILE_OFFSET)}")
    tb = data[file_off:file_off + TARGET_SIZE]

    _hdr, fdes, _gaps = fde_extents(data)
    fde = fdes[TARGET_FDE_IDX]
    if (fde["start"], fde["end"], fde["fde"], fde["cie"], fde["lsda"]) != (
        TARGET_VA, TARGET_END, TARGET_FDE_VA, TARGET_CIE_VA, None
    ):
        raise ValueError(f"Target FDE mismatch: {fde}")
    caller_fde = fdes[CALLER_FDE_IDX]
    if (caller_fde["start"], caller_fde["end"]) != (CALLER_VA_START, CALLER_VA_END):
        raise ValueError(f"Caller FDE mismatch: {caller_fde}")

    target_cfa_ops = extract_cfa_ops(bin_path, f"pc={TARGET_VA:016x}")
    if target_cfa_ops != EXPECTED_CFA_OPS:
        raise ValueError(f"Target CFA ops mismatch: got {len(target_cfa_ops)} ops")

    rela_map = parse_rela_dyn(data, secs)
    direct_calls, tail_jmps = find_direct_transfers(data, secs, TARGET_VA)
    if direct_calls != [SELF_RECURSIVE_CALL_VA] or tail_jmps != [CALLER_TAIL_JUMP_VA]:
        raise ValueError(f"Transfer sites mismatch: calls={[hex(x) for x in direct_calls]} jmps={[hex(x) for x in tail_jmps]}")

    if rebuild or write:
        rebuilt = rebuild_harness()
        src = rebuilt["body"]
        relocs = rebuilt["relocations"]
        has_lsda = rebuilt["has_lsda"]
        cfa_ops = rebuilt["cfa_ops"]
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
        has_lsda = doc["compiled"]["has_lsda"]
        cfa_ops = doc["compiled"]["cfa_ops"]
        symbol = doc["compiled"]["symbol"]

    res = verify_core(tb, src, relocs, has_lsda, cfa_ops, rela_map)

    if write:
        doc = {
            "work_item": WORK_ITEM,
            "component": "evm-rpc",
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
                "lsda": None,
                "cfa_ops": target_cfa_ops,
                "direct_call_sites": [hex(x) for x in direct_calls],
                "tail_jump_sites": [hex(x) for x in tail_jmps],
                "caller": {
                    "va_start": hex(CALLER_VA_START),
                    "va_end": hex(CALLER_VA_END),
                    "fde_index": CALLER_FDE_IDX,
                },
            },
            "compiled": {
                "toolchain": TOOLCHAIN,
                "profile": {
                    "opt_level": 3,
                    "overflow_checks": True,
                    "codegen_units": 2,
                },
                "forbid_unsafe_code_all_crates": True,
                "external_crates": 0,
                "non_standard_llvm_args": 0,
                "symbol": symbol,
                "body_path": "body.hex",
                "body_encoding": "hex",
                "bytes": len(src),
                "body_sha256": sha(src),
                "has_lsda": has_lsda,
                "cfa_ops": cfa_ops,
                "cfa_equal": cfa_ops == target_cfa_ops,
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
        (HERE / "evidence.json").write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    rejected = run_controls(tb, src, relocs, has_lsda, cfa_ops, rela_map) if controls else 0
    total_callers = len(direct_calls) + len(tail_jmps)

    if not quiet:
        print(
            f"VERIFIED {WORK_ITEM}: {hex(TARGET_VA)}..{hex(TARGET_END)} ({TARGET_SIZE} B), "
            f"non_reloc={res['equal_non_relocation_bytes']}/{res['non_relocation_bytes']} (100.00%), "
            f"raw_equal={res['raw_equal_bytes']}/{res['bytes']}, relocs={len(relocs)}/3, "
            f"cfa=exact ({len(cfa_ops)} ops), NO-LSDA, transfers={total_callers}, controls_rejected={rejected}"
        )
    return res, total_callers, rejected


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
