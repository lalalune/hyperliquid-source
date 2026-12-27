#!/usr/bin/env python3
"""Static node #115 L1 collateral move verification. Never execute the node."""
import argparse
import hashlib
import json
import os
import re
import struct
import subprocess
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = next((d for d in HERE.parents if (d / "tools/byte_progress.py").is_file()), HERE)
WORK_ITEM = "RE-011-node115-collateral-move-55817e0"
BIN_NAME = "move_55817e0"
FUNC_NEEDLE = "15move_collateral"
LOCAL_PREFIX = "_RNvCs9Iy105g0FJA_12move_55817e0"
DEP_PREFIX = "_RNvCs1EYAiAcwX4k_3dep"
TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TARGET_VA_START = 0x55817E0
TARGET_VA_END = 0x5581CAA
TARGET_SIZE = 1226
TARGET_FILE_OFFSET = 0x55807E0
TARGET_FDE_INDEX = 107112
TARGET_FDE_VA = 0xF85AFC
TARGET_CIE_VA = 0xCA6ED8
TARGET_BODY_SHA256 = "30719705ca79c9df833ed285d0bcf80f7ba0ec00945fb8fe19bb88ae9bdce553"
COMPILED_BODY_SHA256 = "119f56892ff4e24d9935039ca9f572e9bc360f6577cd37a7e9aa977ff7dee805"
CALLERS = [0x5583117, 0x55845DA, 0x5588E6F, 0x558942A]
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
    "DW_CFA_def_cfa_offset: 368",
    "DW_CFA_offset: r3 (rbx) at cfa-56",
    "DW_CFA_offset: r12 (r12) at cfa-48",
    "DW_CFA_offset: r13 (r13) at cfa-40",
    "DW_CFA_offset: r14 (r14) at cfa-32",
    "DW_CFA_offset: r15 (r15) at cfa-24",
    "DW_CFA_offset: r6 (rbp) at cfa-16",
    "DW_CFA_advance_loc2: 1198",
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

# Operand offset, helper name, destination or GOT slot, linked callee.
SITES = [
    (0x0A0, "tree", 0x35BF460, 0x35BF460),
    (0x0EA, "tree", 0x35BF460, 0x35BF460),
    (0x10A, "ring", 0x4556410, 0x4556410),
    (0x167, "dispatch", 0x5609FB0, 0x5609FB0),
    (0x1DE, "release", 0x5630000, 0x5630000),
    (0x20F, "eligible", 0x64E7180, 0x369B360),
    (0x258, "dispatch", 0x5609FB0, 0x5609FB0),
    (0x27B, "ring", 0x4556410, 0x4556410),
    (0x2E1, "dispatch", 0x5609FB0, 0x5609FB0),
    (0x325, "tree", 0x35BF460, 0x35BF460),
    (0x345, "ring", 0x4556410, 0x4556410),
    (0x39E, "dispatch", 0x5609FB0, 0x5609FB0),
    (0x415, "release", 0x5630000, 0x5630000),
    (0x43D, "transfer", 0x5580D10, 0x5580D10),
    (0x4B4, "release", 0x5630000, 0x5630000),
]

# Shared CIE with zR augmentation, PC-relative sdata4, no LSDA field.
CIE = bytes.fromhex("14000000 00000000 017a5200 01781001 1b0c0708 90010000")
CFA_SHA256 = "e4b62b92b42192315027d303080387c3b5336a7a7d113f352dc2fdbfc553d3c7"


def compare(src, body, rows):
    fields = {i for r in rows for i in range(r["offset"], r["offset"] + r["width"])}
    require(len(fields) == 60 and max(fields) < len(body), "operand coverage")
    raw = {i for i, (a, b) in enumerate(zip(src, body)) if a != b}
    diffs = sorted(raw - fields)
    return {
        "bytes": len(body), "raw_equal_bytes": len(body) - len(raw),
        "relocation_bytes": len(fields), "non_relocation_bytes": len(body) - len(fields),
        "equal_non_relocation_bytes": len(body) - len(fields) - len(diffs),
        "raw_equal": not raw, "relocation_qualified": not diffs,
        "raw_difference_offsets": sorted(raw), "non_relocation_difference_offsets": diffs,
    }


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


def check_frame(data, frame, offset, expected_pc):
    """Check the complete CIE and the encoded CFA program including padding."""
    base = frame["offset"]
    require(data[base:base + len(CIE)] == CIE, "CIE encoding")
    pos = base + offset
    size, back, rel, extent, augmentation = struct.unpack_from("<IIiIB", data, pos)
    require((size, back, extent, augmentation) == (72, offset + 4, TARGET_SIZE, 0),
            "FDE extent, CIE or LSDA")
    require(rel == expected_pc, "FDE PC")
    require(sha(data[pos + 17:pos + 4 + size]) == CFA_SHA256, "encoded CFA")


def node_starts(data, secs):
    hdr, frame = secs[".eh_frame_hdr"], secs[".eh_frame"]
    base = hdr["address"]
    enc, ptr, count = struct.unpack_from("<4siI", data, hdr["offset"])
    require(enc == bytes.fromhex("011b033b") and hdr["size"] == 12 + 8 * count, "unwind header")
    require(base + 4 + ptr == frame["address"] == TARGET_CIE_VA, "unwind section")
    table = memoryview(data)[hdr["offset"] + 12:hdr["offset"] + hdr["size"]]
    entries = [(base + pc, base + fde) for pc, fde in struct.iter_unpack("<ii", table)]
    require(entries[TARGET_FDE_INDEX] == (TARGET_VA_START, TARGET_FDE_VA), "FDE index")
    require(TARGET_VA_START + TARGET_SIZE == TARGET_VA_END, "target extent")
    check_frame(data, frame, TARGET_FDE_VA - TARGET_CIE_VA, TARGET_VA_START - (TARGET_FDE_VA + 8))
    return {pc for pc, _ in entries}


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


def direct_callers(data: bytes, secs: dict) -> list[int]:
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
        if va + 5 + rel == TARGET_VA_START:
            calls.append(va)
        pos = idx + 1
    return calls


def extract_all_cfa_blocks(elf_path: Path, pc_token: str) -> list[list[str]]:
    out = subprocess.check_output(["readelf", "-wf", str(elf_path)], text=True)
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


def section_headers(buf):
    require(buf[:6] == b"\x7fELF\x02\x01" and struct.unpack_from("<H", buf, 18)[0] == 62,
            "expected x86-64 ELF")
    e_shoff = struct.unpack_from("<Q", buf, 40)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", buf, 58)
    shdrs = []
    for i in range(e_shnum):
        o = e_shoff + i * e_shentsize
        sh = struct.unpack_from("<IIQQQQIIQQ", buf, o)
        shdrs.append({
            "idx": i, "name_off": sh[0], "type": sh[1], "flags": sh[2],
            "address": sh[3], "offset": sh[4], "size": sh[5],
            "link": sh[6], "info": sh[7], "entsize": sh[9],
        })
    shstr = buf[shdrs[e_shstrndx]["offset"]:shdrs[e_shstrndx]["offset"] + shdrs[e_shstrndx]["size"]]
    for sh in shdrs:
        end = shstr.index(b"\x00", sh["name_off"])
        sh["name"] = shstr[sh["name_off"]:end].decode("utf-8", "replace")

    return shdrs


def check_object_frame(buf, shdrs, syms, func):
    frame = next(s for s in shdrs if s["name"] == ".eh_frame")
    positions = []
    for section in shdrs:
        if section["type"] == 4 and section["info"] == frame["idx"]:
            for pos in range(section["offset"], section["offset"] + section["size"], 24):
                off, info, addend = struct.unpack_from("<QQq", buf, pos)
                if syms[info >> 32][2] == func["idx"]:
                    require(info & 0xFFFFFFFF == 2 and addend == 0, "FDE relocation")
                    positions.append(off - 8)
    require(len(positions) == 1, "expected one FDE for the function section")
    check_frame(buf, frame, positions[0], 0)


def parse_obj_fn(obj_path: Path, needle: str, expected_size: int):
    buf = obj_path.read_bytes()
    shdrs = section_headers(buf)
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
            matches = [sym for sym in syms if sym[1] == 2 and sym[2] == sh["idx"]]
            if len(matches) != 1 or matches[0][3:] != (0, expected_size) or needle not in matches[0][0]:
                raise ValueError("expected one complete STT_FUNC")
            check_object_frame(buf, shdrs, syms, sh)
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


def rebuild_from_source():
    env = os.environ.copy()
    env.pop("CARGO_ENCODED_RUSTFLAGS", None)
    env["CARGO_BUILD_JOBS"] = "1"
    env["RUSTFLAGS"] = "-Csymbol-mangling-version=v0 -Csave-temps -Clinker=true"
    if subprocess.check_output(["rustc", "-V"], text=True).strip() != TOOLCHAIN:
        raise ValueError("require " + TOOLCHAIN)
    root = Path(env.get("CARGO_TARGET_DIR", tempfile.gettempdir())).resolve()
    root.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=root) as td:
        env["CARGO_TARGET_DIR"] = td
        subprocess.run(["nice", "-n", "10", "cargo", "build", "-j", "1", "--release", "--offline", "--locked",
                        "--manifest-path", str(HERE / "harness/Cargo.toml"), "--bin", BIN_NAME],
                       env=env, check=True, capture_output=True)
        found = []
        for obj in Path(td).glob("release/deps/move_*.rcgu.o"):
            fn = parse_obj_fn(obj, FUNC_NEEDLE, TARGET_SIZE)
            if fn:
                blocks = extract_all_cfa_blocks(obj, f"pc={0:016x}..{TARGET_SIZE:016x}")
                if blocks != [EXPECTED_CFA_OPS]:
                    raise ValueError(f"rebuilt unwind mismatch {blocks}")
                found.append((*fn, blocks[0]))
        if len(found) != 1:
            raise ValueError("expected one complete function")
        return found[0]


def require(ok, message):
    if not ok:
        raise ValueError(message)


def operands(body, relocs, slots, starts):
    require(len(relocs) == len(SITES), "relocation count")
    for row, (off, role, address, callee) in zip(relocs, SITES):
        got = address != callee
        kind = 9 if got else 4
        op = b"\xff\x15" if got else b"\xe8"
        require(body[off-len(op):off] == op, "call opcode")
        require((row["offset"], row["kind"], row["width"], row["addend"]) ==
                (off, kind, 4, -4), "relocation layout")
        prefix = DEP_PREFIX if got else ".text." + LOCAL_PREFIX
        require(row["symbol"] == prefix + str(len(role)) + role, "helper symbol")
        disp = struct.unpack_from("<i", body, off)[0]
        require(TARGET_VA_START + off + 4 + disp == address, "call displacement")
        if got:
            require(slots.get(address) == callee, "GOT target")
        require(callee in starts, "not an FDE start")


def audit(body, src, relocs, slots, starts, cfa, lsda):
    require(len(src) == len(body) == TARGET_SIZE, "extent")
    require(cfa == EXPECTED_CFA_OPS and lsda is False, "unwind")
    operands(body, relocs, slots, starts)
    result = compare(src, body, relocs)
    require(result["relocation_qualified"] and not result["non_relocation_difference_offsets"],
            "non-relocation mismatch")
    linked = bytearray(src)
    for row, (off, _, address, _) in zip(relocs, SITES):
        require(src[off:off+4] == bytes(4), "RELA placeholder")
        struct.pack_into("<i", linked, off, address + row["addend"] - (TARGET_VA_START + off))
    require(linked == body, "fully relocated body")
    require(sha(src) == COMPILED_BODY_SHA256 and sha(body) == TARGET_BODY_SHA256, "body digest")
    return result


def negatives(body, src, rows, slots, starts, ops, lsda):
    args = [body, src, rows, slots, starts, ops, lsda]
    count = 0

    def reject(index, value):
        nonlocal count
        trial = args.copy()
        trial[index] = value
        try:
            audit(*trial)
        except ValueError:
            count += 1
            return
        raise AssertionError(f"accepted change to argument {index}")

    for index, original in enumerate((body, src)):
        for i in range(TARGET_SIZE):
            changed = bytearray(original)
            changed[i] ^= 1
            reject(index, bytes(changed))
        reject(index, original[:-1])
    reject(2, rows[1:])
    for i, row in enumerate(rows):
        for field in ("offset", "kind", "width", "addend", "symbol"):
            bad = dict(row)
            bad[field] = "unexpected" if field == "symbol" else bad[field] + 1
            reject(2, [*rows[:i], bad, *rows[i+1:]])
    reject(3, {})
    for target in sorted({site[3] for site in SITES}):
        reject(4, starts - {target})
    for i in range(len(ops)):
        reject(5, ops[:i] + ops[i+1:])
    reject(6, True)
    # Adjacent sibling uses different dispatch and transfer destinations.
    for offset, role, _, _ in SITES:
        if role in ("dispatch", "transfer"):
            alternate = 0x5609DF0 if role == "dispatch" else 0x55806E0
            changed = bytearray(body)
            struct.pack_into("<i", changed, offset, alternate - (TARGET_VA_START + offset + 4))
            reject(0, bytes(changed))
    require(count == 2577, "control inventory")
    return count


def verify(mode=None, rebuild=False, controls=False, write=False, quiet=False):
    if mode is None:
        mode = "offline" if os.environ.get("HL_MOVE_OFFLINE") == "1" or not resolve_target_binary() else "live"
    require(mode in ("live", "offline"), "mode")
    require(not write or (mode == "live" and rebuild), "write needs live rebuild")
    ev = HERE / "evidence.json"
    saved = None if write else json.loads(ev.read_text())
    if rebuild:
        sym, src, rows, lsda, ops = rebuild_from_source()
    else:
        c = saved["compiled"]
        sym, src = c["symbol"], read_body_hex(HERE / "body.hex")
        rows, lsda, ops = c["relocations"], c["has_lsda"], c["cfa_ops"]
    require(sym == LOCAL_PREFIX + FUNC_NEEDLE, "object symbol")
    if mode == "live":
        path = resolve_target_binary()
        require(path is not None, "missing node #115 ELF")
        data = path.read_bytes()
        require(sha(data) == TARGET_SHA256, "ELF digest")
        secs = {s["name"]: s for s in section_headers(data)}
        text = secs[".text"]
        require(text["offset"] + TARGET_VA_START - text["address"] == TARGET_FILE_OFFSET, "mapping")
        body = data[TARGET_FILE_OFFSET:TARGET_FILE_OFFSET + TARGET_SIZE]
        starts = node_starts(data, secs)
        slots = parse_rela_dyn(data, secs)
        require(direct_callers(data, secs) == CALLERS, "direct caller census")
    else:
        starts = {site[3] for site in SITES}
        slots = {a: b for _, _, a, b in SITES if a != b}
        buf = bytearray(src)
        for site in saved["operands"]:
            struct.pack_into("<i", buf, site["offset"], site["displacement"])
        body = bytes(buf)
    args = (body, src, rows, slots, starts, ops, lsda)
    result = audit(*args)
    record = {
        "work_item": WORK_ITEM, "component": "exchange",
        "target": {"path": TARGET_REL, "sha256": TARGET_SHA256, "va_start": hex(TARGET_VA_START),
                   "va_end": hex(TARGET_VA_END), "bytes": TARGET_SIZE, "file_offset": hex(TARGET_FILE_OFFSET),
                   "fde_index": TARGET_FDE_INDEX, "fde_va": hex(TARGET_FDE_VA), "cie_va": hex(TARGET_CIE_VA),
                   "lsda": None, "body_sha256": sha(body), "direct_callers": list(map(hex, CALLERS))},
        "toolchain": TOOLCHAIN,
        "compiled": {"symbol": sym, "body_path": "body.hex", "body_encoding": "hex",
                     "bytes": len(src), "body_sha256": sha(src), "has_lsda": lsda,
                     "cfa_ops": ops, "cfa_equal": True, "forbid_unsafe_code_all_crates": True,
                     "external_crates": 0, "non_standard_llvm_args": 0, "relocations": rows},
        "operands": [{"offset": o, "role": role, "slot_or_va": hex(a), "resolved_target": hex(b),
                      "displacement": struct.unpack_from("<i", body, o)[0]} for o, role, a, b in SITES],
        "encoded_cfa_sha256": CFA_SHA256,
        "relocated_body_sha256": sha(body), "relocated_equal_bytes": len(body),
        "comparison": result, "registered_in_byte_windows": False,
        "relocation_qualified": True, "cfa_equal": True, "no_lsda": True,
    }
    rejected = negatives(*args) if controls else 0
    if write:
        ev.write_text(json.dumps(record, indent=2) + "\n")
        (HERE / "body.hex").write_text(format_hex(src))
    else:
        require(saved == record and read_body_hex(HERE / "body.hex") == src, "evidence mismatch")
    if not quiet:
        print(f"[{mode.upper()}] {WORK_ITEM} relocated=1226/1226 B, raw={result['raw_equal_bytes']}/1226, "
              f"non_reloc={result['equal_non_relocation_bytes']}/1166 (100.00%), diffs=[], "
              f"14 PLT32 + 1 GOTPCREL, {len(ops)} CFA ops, NO-LSDA, 4 callers, "
              f"rebuild={rebuild}, controls_rejected={rejected}")
    return result, len(CALLERS), rejected


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    group = ap.add_mutually_exclusive_group()
    for flag in ("live", "offline"):
        group.add_argument("--" + flag, dest="mode", action="store_const", const=flag)
    for flag in ("controls", "rebuild", "write", "check"):
        ap.add_argument("--" + flag, action="store_true")
    opts = ap.parse_args()
    if opts.write and opts.check:
        ap.error("--write and --check are mutually exclusive")
    verify(opts.mode, opts.rebuild, opts.controls, opts.write)
