#!/usr/bin/env python3
"""Static #115 JournalInner::tstore comparison. Neither executable is run."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = Path(os.environ.get("HL_REPO_ROOT", HERE.parents[2]))
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare
from elf_index import sections

WORK_ITEM = "RE-011-node115-journal-inner-tstore-5464420"
BIN_NAME = "tstore_5464420"
TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TARGET_BODY_SHA256 = "5a67db516d3e0d566551d6c733f0f937b3a588f91d4af9ef402e715bde78f785"
COMPILED_BODY_SHA256 = "f97def2479a5022c927c12970534f009cdadfbc190c41954599b0dbc64ab17c6"
START, END, SIZE = 0x5464420, 0x54647B7, 919
FILE_OFFSET = 0x5463420
FDE_INDEX, FDE, CIE = 106458, 0xF820B0, 0xCA6ED8
CALLERS = [0x4F04E4C]
TOOLCHAIN = "rustc 1.95.0 (59807616e 2026-04-14)"
CIE_BYTES = bytes.fromhex("1400000000000000017a5200017810011b0c070890010000")
# Includes augmentation length zero and both trailing DW_CFA_nop bytes.
FDE_TAIL = bytes.fromhex(
    "00410e10420e18420e20420e28420e30"
    "410e38470ef00183078c068d058e048f"
    "0386020310030e38410e30420e28420e"
    "20420e18420e10410e08410ef0010000"
)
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
    "DW_CFA_def_cfa_offset: 240",
    "DW_CFA_offset: r3 (rbx) at cfa-56",
    "DW_CFA_offset: r12 (r12) at cfa-48",
    "DW_CFA_offset: r13 (r13) at cfa-40",
    "DW_CFA_offset: r14 (r14) at cfa-32",
    "DW_CFA_offset: r15 (r15) at cfa-24",
    "DW_CFA_offset: r6 (rbp) at cfa-16",
    "DW_CFA_advance_loc2: 784",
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
    "DW_CFA_def_cfa_offset: 240",
]

# Offset, ELF type, RELA addend, symbol fragment, effective operand, resolved VA.
# Type 23 uses a signed thread-pointer displacement. PC32 at +0xf3 includes +16.
SPECS = [
    (0x06C, 4, -4, "5entry", 0x4EF7B80, 0x4EF7B80),
    (0x0BC, 23, 0, "PER_HASHER_NONDETERMINISM", -0x578, -0x578),
    (0x0CB, 23, 0, "PER_HASHER_NONDETERMINISM", -0x578, -0x578),
    (0x0DF, 9, -4, "GLOBAL_SEED_STORAGE", 0x64DFA78, 0x64FFE90),
    (0x0F3, 2, 12, ".data.rel.ro..Lanon.", 0x64A9958, 0x64A9958),
    (0x0FF, 2, -4, ".data.rel.ro..Lanon.", 0x64A9948, 0x64A9948),
    (0x1DD, 4, -4, "7get_mut", 0x4EF9140, 0x4EF9140),
    (0x1F8, 4, -4, "6remove", 0x4EF8FC0, 0x4EF8FC0),
    (0x223, 4, -4, "6insert", 0x4EF8600, 0x4EF8600),
    (0x2C0, 9, -4, "8grow_one", 0x64E6CF0, 0x43BC980),
    (0x366, 9, -4, "9init_slow", 0x64E22E8, 0x1770B40),
]


def require(ok, message):
    if not ok:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def resolve_target_binary():
    if os.environ.get("HL_TSTORE_OFFLINE") == "1":
        return None
    path = Path(os.environ.get("HL_NODE_115_BIN", ROOT / TARGET_REL))
    if path.is_file() and path.stat().st_size > 1024:
        return path
    return None


def part(data, section):
    return data[section["offset"]:section["offset"] + section["size"]]


def check_frame(frame, offset, cie, pc_delta):
    require(frame[cie:cie + 24] == CIE_BYTES, "unexpected CIE or LSDA encoding")
    header = struct.unpack_from("<IIiI", frame, offset)
    require(header == (76, offset + 4 - cie, pc_delta, SIZE), "FDE header/extent")
    require(frame[offset + 16:offset + 80] == FDE_TAIL, "CFA program or LSDA mismatch")


def read_object(path):
    data = path.read_bytes()
    require(struct.unpack_from("<HH", data, 16) == (1, 62), "expected x86-64 ET_REL")
    table = sections(data)
    names = {s["name"]: s for s in table}
    strings = part(data, names[".strtab"])
    symbols = []
    for n, info, _, idx, value, size in struct.iter_unpack("<IBBHQQ", part(data, names[".symtab"])):
        name = strings[n:strings.index(b"\0", n)].decode()
        symbols.append((name or table[idx]["name"], info & 15, idx, value, size))

    def relas(section):
        raw = part(data, names[".rela" + section])
        for off, info, addend in struct.iter_unpack("<QQq", raw):
            yield off, info & 0xFFFFFFFF, addend, symbols[info >> 32][0]

    (symbol, _, idx, value, size), = [s for s in symbols if s[1] == 2 and "12JournalInner6tstore" in s[0]]
    section = table[idx]["name"]
    body = part(data, table[idx])
    require(section == ".text." + symbol and value == 0 and size == len(body) == SIZE, "STT_FUNC extent")
    require(".gcc_except_table." + symbol not in names, "unexpected LSDA")
    relocs = [dict(offset=o, width=4, kind=k, addend=a, symbol=re.sub(r"\.llvm\.\d+$", "", s))
              for o, k, a, s in relas(section)]
    # The two PC32 loads address a 32-byte empty RawTable with one control pointer.
    const = relocs[4]["symbol"]
    require(part(data, names[const]) == bytes(32), "empty table image")
    (off, kind, addend, ctrl), = relas(const)
    require((off, kind) == (0, 1) and part(data, names[ctrl])[addend:addend + 16] == b"\xff" * 16,
            "empty table control group")
    # Bind the frame by its relocation to this section, not just by length.
    (pc, k, a, _), = [r for r in relas(".eh_frame") if r[3] == section]
    require((k, a) == (2, 0), "FDE PC32")
    frame = part(data, names[".eh_frame"])
    cie = pc - 4 - struct.unpack_from("<I", frame, pc - 4)[0]
    check_frame(frame, pc - 8, cie, 0)
    dump = subprocess.check_output(["readelf", "-wf", str(path)], text=True, env=dict(os.environ, LC_ALL="C"))
    block, = [b for b in dump.split("\n\n") if b.startswith(f"{pc - 8:08x} ") and " FDE " in b]
    ops = [re.sub(r" to [0-9a-f]+$", "", line.strip()) for line in block.splitlines()[1:]
           if "DW_CFA_nop" not in line]
    return symbol, body, relocs, ops


def rebuild_from_source():
    require(subprocess.check_output(["rustc", "-V"], text=True).strip() == TOOLCHAIN, "rustc version")
    with tempfile.TemporaryDirectory(prefix="tstore-") as tmp:
        target = Path(os.environ.get("CARGO_TARGET_DIR", tmp)).resolve()
        env = dict(os.environ, CARGO_TARGET_DIR=str(target), CARGO_BUILD_JOBS="1",
                   RUSTFLAGS="-Csymbol-mangling-version=v0 -Csave-temps")
        env.pop("CARGO_ENCODED_RUSTFLAGS", None)
        subprocess.run(["cargo", "build", "-j", "1", "--release", "--offline", "--locked",
                        "--bin", BIN_NAME], cwd=HERE / "harness", env=env, check=True)
        deps = target / "release/deps"
        exe = target / "release" / BIN_NAME
        active, = [p for p in deps.glob(BIN_NAME + "-" + "?" * 16) if p.samefile(exe)]
        obj, = deps.glob(f"{active.name}.{BIN_NAME}.*-cgu.0.rcgu.o")
        return read_object(obj)


def live_target(path):
    data = path.read_bytes()
    require(sha(data) == TARGET_SHA256, "node #115 SHA-256")
    secs = {s["name"]: s for s in sections(data)}
    text = secs[".text"]
    require(text["offset"] + START - text["address"] == FILE_OFFSET, "file offset")
    header = secs[".eh_frame_hdr"]
    raw = part(data, header)
    require(raw[:4] == bytes.fromhex("011b033b"), "unwind index encoding")
    base = header["address"]
    rows = list(struct.iter_unpack("<ii", raw[12:12 + 8 * struct.unpack_from("<I", raw, 8)[0]]))
    require(rows[FDE_INDEX] == (START - base, FDE - base), "unwind index")
    frame = secs[".eh_frame"]
    check_frame(part(data, frame), FDE - frame["address"], CIE - frame["address"], START - FDE - 8)
    starts = {base + start for start, _ in rows}
    dynamic = {addr: addend for addr, info, addend in struct.iter_unpack("<QQq", part(data, secs[".rela.dyn"]))
               if info == 8}
    for _, kind, _, role, addr, resolved in SPECS:
        if kind == 9:
            require(dynamic.get(addr) == resolved, f"GOT resolution for {role}")
        if kind == 4 or (kind == 9 and role != "GLOBAL_SEED_STORAGE"):
            require(resolved in starts, f"callee FDE for {role}")
    require(dynamic.get(0x64A9948) == 0x450150, "empty control pointer")
    for name, va, expected in [(".data.rel.ro", 0x64A9948, bytes(32)), (".rodata", 0x450150, b"\xff" * 16)]:
        sec = secs[name]
        pos = va - sec["address"]
        require(0 <= pos <= sec["size"] - len(expected), "constant bounds")
        require(data[sec["offset"] + pos:sec["offset"] + pos + len(expected)] == expected, "constant")
    callers = []
    code = part(data, text)
    pos = code.find(b"\xe8")
    while pos != -1 and pos + 5 <= len(code):
        va = text["address"] + pos
        if va + 5 + struct.unpack_from("<i", code, pos + 1)[0] == START:
            callers.append(va)
        pos = code.find(b"\xe8", pos + 1)
    require(callers == CALLERS, "direct call sites")
    return data[FILE_OFFSET:FILE_OFFSET + SIZE]


def check_relocs(relocs):
    require(len(relocs) == len(SPECS), "relocation count")
    for row, (off, kind, addend, role, _, _) in zip(relocs, SPECS):
        require((row["offset"], row["width"], row["kind"], row["addend"]) == (off, 4, kind, addend),
                f"wrong relocation at {off:#x}")
        require(role in row["symbol"], f"wrong symbol for {role}")
    for a, b in [(1, 2), (4, 5)]:
        require(relocs[a]["symbol"] == relocs[b]["symbol"], "split TLS or constant symbol")


def linked_fields(src):
    # Recover the linked comparison image offline using the recorded operands.
    result = bytearray(src)
    for off, kind, _, _, effective, _ in SPECS:
        value = effective if kind == 23 else effective - (START + off + 4)
        struct.pack_into("<i", result, off, value)
    return bytes(result)


def check_bytes(src, target, relocs):
    result = compare(src, target, relocs)
    require(result["relocation_qualified"], f"fixed differences {result['non_relocation_difference_offsets']}")
    for off, kind, _, role, effective, _ in SPECS:
        require(src[off:off + 4] == bytes(4), "unexpected RELA placeholder")
        value = struct.unpack_from("<i", target, off)[0]
        if kind != 23:
            value += START + off + 4
        require(value == effective, f"operand for {role} at {off:#x}")
    return result


def check_unwind(ops, has_lsda):
    require(has_lsda is False, "compiled LSDA")
    require(ops == EXPECTED_CFA_OPS, "compiled CFA ops")


def run_controls(src, target, relocs, ops):
    def reject(fn, *args):
        try:
            fn(*args)
        except ValueError:
            return 1
        raise ValueError(f"negative control accepted by {fn.__name__}")

    rejected = 0
    # Every single-byte mutation, including all four bytes of each resolved field.
    for i in range(SIZE):
        changed = bytearray(target)
        changed[i] ^= 1
        rejected += reject(check_bytes, src, bytes(changed), relocs)
    for field, value in [("kind", 2), ("offset", 109), ("width", 8), ("addend", 0), ("symbol", "wrong")]:
        rejected += reject(check_relocs, [dict(relocs[0], **{field: value}), *relocs[1:]])
    rejected += reject(check_relocs, relocs[:-1])
    rejected += reject(check_relocs, [relocs[0], dict(relocs[1], symbol=relocs[1]["symbol"] + "x"), *relocs[2:]])
    rejected += reject(check_unwind, ops[:-1], False)
    rejected += reject(check_unwind, ops, True)
    rejected += reject(check_bytes, src[1:], target, relocs)
    return rejected


def verify(rebuild=False, controls=False, write=False, quiet=False):
    path = resolve_target_binary()
    require(not write or (rebuild and path is not None), "--write requires --rebuild and #115")
    evidence = HERE / "evidence.json"
    body = HERE / "body.hex"
    prior = None if write else json.loads(evidence.read_text(encoding="utf-8"))
    if rebuild:
        symbol, src, relocs, ops = rebuild_from_source()
        has_lsda = False  # read_object requires a zR CIE and zero augmentation.
    else:
        comp = prior["compiled"]
        symbol, relocs, ops, has_lsda = comp["symbol"], comp["relocations"], comp["cfa_ops"], comp["has_lsda"]
        src = bytes.fromhex(body.read_text(encoding="utf-8"))
    require("12JournalInner6tstore" in symbol, "compiled symbol")
    require(len(src) == SIZE and sha(src) == COMPILED_BODY_SHA256, "object digest")
    check_relocs(relocs)
    check_unwind(ops, has_lsda)
    target = live_target(path) if path else linked_fields(src)
    require(sha(target) == TARGET_BODY_SHA256, "target body digest")
    result = check_bytes(src, target, relocs)
    doc = {
        "work_item": WORK_ITEM, "component": "evm",
        "target": {
            "path": TARGET_REL, "sha256": TARGET_SHA256,
            "va_start": hex(START), "va_end": hex(END), "bytes": SIZE, "file_offset": hex(FILE_OFFSET),
            "fde_index": FDE_INDEX, "fde_va": hex(FDE), "cie_va": hex(CIE), "lsda": None,
            "body_sha256": TARGET_BODY_SHA256, "direct_callers": [hex(c) for c in CALLERS],
        },
        "toolchain": TOOLCHAIN,
        "profile": {"opt_level": 3, "overflow_checks": True, "codegen_units": 1, "lto": "thin"},
        "compiled": {
            "symbol": symbol, "body_path": body.name, "body_encoding": "hex", "bytes": len(src),
            "body_sha256": sha(src), "has_lsda": has_lsda, "cfa_ops": ops, "cfa_equal": True,
            "forbid_unsafe_code_all_crates": True, "external_crates": 0, "non_standard_llvm_args": 0,
            "relocations": relocs,
        },
        "operands": [dict(offset=o, kind=k, role=r, effective=hex(e), resolved_target=hex(v))
                     for o, k, _, r, e, v in SPECS],
        "comparison": result, "relocation_qualified": result["relocation_qualified"],
        "cfa_equal": True, "no_lsda": True, "registered_in_byte_windows": False,
    }
    rejected = run_controls(src, target, relocs, ops) if controls else 0
    if write:
        body.write_text("".join(src[i:i + 16].hex() + "\n" for i in range(0, len(src), 16)), encoding="utf-8")
        evidence.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
    else:
        require(src == bytes.fromhex(body.read_text(encoding="utf-8")), "saved body differs from rebuild")
        require(doc == prior, "evidence differs from verification")
    if not quiet:
        mode = "LIVE" if path else "OFFLINE"
        print(f"[{mode}] VERIFIED {WORK_ITEM} {START:#x}..{END:#x} ({SIZE} B) "
              f"non_reloc={result['equal_non_relocation_bytes']}/{result['non_relocation_bytes']} (100.00%) "
              f"diffs={result['non_relocation_difference_offsets']} raw_equal={result['raw_equal_bytes']}/{SIZE} "
              f"relocs={len(relocs)}/11 CFA={len(ops)} exact NO-LSDA direct_callers={len(CALLERS)} "
              f"controls_rejected={rejected}")
    return result, len(CALLERS), rejected


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for option in ("check", "rebuild", "controls", "write", "offline", "live"):
        parser.add_argument("--" + option, action="store_true")
    args = parser.parse_args()
    if args.offline:
        os.environ["HL_TSTORE_OFFLINE"] = "1"
    if args.live and not resolve_target_binary():
        parser.error("--live requires the captured node #115")
    verify(rebuild=args.rebuild, controls=args.controls, write=args.write)
