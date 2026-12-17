"""RE-010 #3924. Rebuild and place the block-end caller at 0x2c71250."""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import struct
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location(
    "stream_caller", HERE.parent / "RE-010-node115-stream-action-caller/verify.py")
stream = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(stream)
evm, d = stream.evm, stream.d
require = d.require
START, END = 0x2c71250, 0x2c71ea5
SYMBOL = "_ZN5probe8Exchange9end_block17h"
HARNESS = HERE / "harness"
SOURCES = ["main.rs", "types.rs"]
MANIFESTS = ["Cargo.toml", "Cargo.lock", "probe/Cargo.toml", "probe/src/lib.rs"]
TYPES = ["--crate-type", "rlib", "--crate-name", "types", "--edition", "2021", "-Copt-level=3",
         "-Coverflow-checks=yes", "-Ccodegen-units=16"]
FLAGS = [*evm.FLAGS, "--crate-name", "probe"]
# GOT slot, then the function its RELATIVE relocation binds.
REPORT, SUCCESS = (0x64e4ea8, 0x4524e40), (0x64e6420, 0x36aec00)
FREE, ALLOC = (0x64df4a0, 0x635de30), (0x64df480, 0x6355830)
RAW_ERROR, GROW = (0x64df498, 0x141e264), (0x64e7eb8, 0x5962e70)
ONCE, CLEANUP = (0x64df9f0, 0x5c87d50), (0x64df4c0, 0x1680cab)
SLOTS = dict([REPORT, SUCCESS, FREE, ALLOC, RAW_ERROR, GROW, ONCE, CLEANUP])
MEMCPY = 0x64df508
SUM_AT, LATCH_AT, ONCE_AT, VTABLE, SWITCH = 0x644d648, 0x644d9a8, 0x63fe278, 0x63fe250, 0x64f01c0
STATE = 0x18
NEXT, WRAPPED, ERROR_DROP, ROWS_DROP = 0x2445350, 0x2c70fe0, 0x2df6730, 0x2825090
ACTION_DROP, HANDLED_DROP = 0x2c97a00, 0x2c9b570
DROP = "drop_in_place$LT$"
INTO_ITER = "IntoIter$LT$T$C$A$GT$$u20$as$u20$core..ops..drop..Drop"


def call(name, dest):
    return name, 4, dest, 0


def slot(name, binding):
    return name, 9, binding[0], 0


def data(name, dest, extra=0):
    return name, 2, dest, extra


# Symbol fragment, relocation kind, linked symbol address, offset within it.
FIELDS = [
    call("5probe7collect17h", 0x29a6b90),
    data(".data.rel.ro..Lanon.", SUM_AT), slot("report", REPORT),
    data(".data.rel.ro..Lanon.", SUM_AT), slot("report", REPORT),
    call("5probe6settle17h", 0x2c70160), data("5probe6SWITCH17h", SWITCH, STATE),
    data(".data.rel.ro..Lanon.", LATCH_AT), slot("report", REPORT),
    call("5probe5drain17h", 0x2317810), call("10dying_next17h", NEXT),
    call("5probe5tally5entry17h", 0x2db5da0), call("10or_default17h", 0x2424400),
    slot("_rjem_sdallocx", FREE), call("10dying_next17h", NEXT),
    slot("7raw_vec12handle_error", RAW_ERROR), slot("_rjem_malloc", ALLOC), slot("memcpy", (MEMCPY,)),
    call("5probe7wrapped17h", WRAPPED), call("5probe6router17h", 0x2bda7c0),
    call("5probe8describe17h", 0x25f77a0), call(DROP + "types..ActionError$GT$", ERROR_DROP),
    slot("success_reply", SUCCESS), slot("8grow_one17h", GROW), slot("_rjem_sdallocx", FREE),
    slot("memcpy", (MEMCPY,)), slot("memcpy", (MEMCPY,)), call("5probe7wrapped17h", WRAPPED),
    slot("8grow_one17h", GROW), call(INTO_ITER, ROWS_DROP),
    data("5probe6SWITCH17h", SWITCH), data("5probe6SWITCH17h", SWITCH, STATE),
    data(".data.rel.ro..Lanon.", VTABLE), data(".data.rel.ro..Lanon.", ONCE_AT),
    slot("once5futexNtB5_4Once4call", ONCE), call(DROP + "types..Handled$GT$17h", HANDLED_DROP),
    slot("16panic_in_cleanup", CLEANUP), call(DROP + "types..ActionError$GT$", ERROR_DROP),
    slot("16panic_in_cleanup", CLEANUP), call(INTO_ITER, ROWS_DROP),
    call(DROP + "types..Action$GT$17h", ACTION_DROP), call(DROP + "types..Action$GT$17h", ACTION_DROP),
    call(DROP + "types..Handled$GT$17h", HANDLED_DROP), slot("_rjem_sdallocx", FREE),
    call(DROP + "alloc..vec..Vec$LT$types..Handled$GT$$GT$", 0x2ca2a40), slot("16panic_in_cleanup", CLEANUP),
    call(DROP + "types..MapIter$LT$types..User$C$u64$GT$$GT$", 0x2ca46a0),
    call(DROP + "alloc..vec..Vec$LT$types..Queued$GT$$GT$", 0x2c87a20), slot("_rjem_sdallocx", FREE),
    call(DROP + "types..Table$LT$types..User$C$u64$GT$$GT$", 0x2ca2b20),
    call("_Unwind_Resume", 0x63f0a50), slot("16panic_in_cleanup", CLEANUP),
]
PLAIN = {"memcpy", "report", "success_reply", "_rjem_sdallocx", "_rjem_malloc", "_Unwind_Resume"}


def operands(code):
    """Every direct call and RIP-relative operand. All end their instruction."""
    fields = {}
    for ins in d.decode(code, 0).values():
        if ins.bytes[0] == 0xe8:
            kind = 4
        elif "rip" in ins.op_str:
            # GOT operands are indirect calls and slot loads into a 64-bit register.
            got = ins.mnemonic == "call" or (ins.mnemonic == "mov" and "qword ptr [rip" in ins.op_str)
            kind = 9 if got else 2
        else:
            continue
        fields[ins.address + ins.size - 4] = kind
    return fields


def build():
    work = d.ROOT / "work"
    target = work / HERE.name / "target"
    subprocess.run(["cargo", "+1.95.0", "build", "--locked", "--release", "--offline", "-p", "probe"],
                   cwd=HARNESS, check=True,
                   env=dict(os.environ, CARGO_TARGET_DIR=str(target), CARGO_BUILD_JOBS="2"))
    deps = target / "release/deps"
    lib, = deps.glob("libtikv_jemallocator-*.rlib")
    with tempfile.TemporaryDirectory(dir=work) as tmp:
        for name in SOURCES:
            (Path(tmp) / name).write_bytes((HERE / name).read_bytes())
        subprocess.run(["rustc", "+1.95.0", *TYPES, "types.rs"], cwd=tmp, check=True)
        subprocess.run(["rustc", "+1.95.0", *FLAGS, "-L", f"dependency={deps}", "--extern",
                        f"tikv_jemallocator={lib}", "--extern", "types=libtypes.rlib", "main.rs"],
                       cwd=tmp, check=True)
        objects = [d.Object(p.read_bytes()) for p in Path(tmp).glob("probe.probe.*.rcgu.o")]
        (obj, func), = [(obj, f) for obj in objects for f in obj.functions if f[0].startswith(SYMBOL)]
        symbol, idx, offset, size = func
        text, lsda = ".text." + symbol, ".gcc_except_table." + symbol
        body = obj.data[text]
        require(offset == 0 and size == len(body) and obj.sections[idx]["name"] == text, "FUNC")
        refs = [dict(offset=p, width=4, kind=k, addend=a, symbol=s)
                for p, k, s, a in obj.relocations(text)]
        frames = list(obj.relocations(".eh_frame"))
        pc, = [p for p, k, s, a in frames if (k, s, a) == (2, text, 0)]
        require((pc + 9, 2, lsda, 0) in frames and ".rela" + lsda not in obj.data, "LSDA binding")
        pos = pc - 8
        length, = struct.unpack_from("<I", obj.data[".eh_frame"], pos)
        frame = obj.data[".eh_frame"][pos:pos+length+4]
        tables = {s: obj.data[s].hex() for s in sorted({r["symbol"] for r in refs if r["kind"] == 2})}
        return body, dict(symbol=symbol, relocations=refs, object_fde=frame.hex(),
                          lsda=obj.data[lsda].hex(), data=tables)


def compare(body, meta, target):
    require(len(body) == len(target) == END - START, "extent")
    ops = operands(body)
    refs = meta["relocations"]
    require(len(ops) == len(refs) == len(FIELDS), "field count")
    placed = bytearray(body)
    for (pos, kind), ref, (label, expected, dest, extra) in zip(ops.items(), refs, FIELDS, strict=True):
        require(kind == expected == ref["kind"] and ref["offset"] == pos and ref["addend"] == extra - 4
                and ref["width"] == 4 and body[pos:pos+4] == bytes(4), "field")
        require(ref["symbol"] == label if label in PLAIN else label in ref["symbol"], "operand symbol")
        struct.pack_into("<i", placed, pos, dest + extra - START - pos - 4)
    require(placed == target, "placed text")
    # Operands with one destination must also name one symbol, and conversely.
    names = [r["symbol"] for r in refs]
    require(len(set(names)) == len(set(zip(names, (f[2] for f in FIELDS)))) == len({f[2] for f in FIELDS}),
            "repeated operands")
    result = d.compare(body, target, refs)
    require(result["relocation_qualified"], "comparison")
    return result


def native_data(node, meta):
    """Check the static data that the address operands name."""
    def read(address, size):
        pos = node.offset(address)
        return node.blob[pos:pos+size]

    relative = node.relative()
    symbols = {dest: ref["symbol"] for ref, (_, kind, dest, _) in zip(meta["relocations"], FIELDS) if kind == 2}
    rows = {dest: bytes.fromhex(meta["data"][name]) for dest, name in symbols.items()}
    places = {}
    for address in (SUM_AT, LATCH_AT, ONCE_AT):
        size, line, column = struct.unpack("<QII", read(address + 8, 16))
        places[hex(address)] = [read(relative[address], size).decode(), line, column]
        require(len(rows[address]) == 24, "location size")
    # The std location is the same source position. The two local ones are ours.
    require(rows[ONCE_AT][16:] == read(ONCE_AT + 16, 8), "once location")
    # No drop, size 8, align 8, then two relocated methods.
    require(rows[VTABLE] == bytes(8) + struct.pack("<QQ", 8, 8) + bytes(16) == read(VTABLE, 40)
            and VTABLE not in relative and {VTABLE + 24, VTABLE + 32} <= relative.keys(), "once closure vtable")
    # A 24-byte cell that starts as the initializer pointer, then the futex state.
    cell = read(SWITCH, 32)
    require(len(rows[SWITCH]) == 32 and rows[SWITCH][STATE:] == cell[STATE:]
            and cell[:STATE] == bytes(STATE) and SWITCH in relative, "lazy cell")
    return dict(locations=places, lazy_initializer=hex(relative[SWITCH]),
                once_methods=[hex(relative[VTABLE + n]) for n in (24, 32)])


def metadata(node, meta):
    def read(address, size):
        pos = node.offset(address)
        return node.blob[pos:pos+size]

    relative = node.relative()
    for address, binding in SLOTS.items():
        require(relative[address] == binding, "dynamic slot")
    require(stream.imported(node, MEMCPY) == b"memcpy", "import slot")
    hdr = node.named[".eh_frame_hdr"]
    base, pos = hdr["address"], hdr["offset"]
    require(node.blob[pos:pos+4] == bytes([1, 0x1b, 3, 0x3b]), "eh_frame_hdr encoding")
    count, = struct.unpack_from("<I", node.blob, pos + 8)
    address, = [base + fde for start, fde in struct.iter_unpack("<ii", node.blob[pos+12:pos+12+8*count])
                if base + start == START]
    size, = struct.unpack("<I", read(address, 4))
    frame = read(address, size + 4)
    obj = bytes.fromhex(meta["object_fde"])
    back, pc, span, aug, lsda = struct.unpack_from("<IiIBi", frame, 4)
    require((pc, span, aug) == (START - address - 8, END - START, 4), "native frame")
    require(struct.unpack_from("<iIBi", obj, 8) == (0, END - START, 4, 0)
            and obj[21:].rstrip(b"\0") == frame[21:].rstrip(b"\0"), "object frame")
    table = bytes.fromhex(meta["lsda"])
    require(table == read(address + 17 + lsda, len(table)), "exception table")
    return dict(frame_address=hex(address), frame=frame.hex(), lsda_address=hex(address + 17 + lsda),
                import_slot={hex(MEMCPY): "memcpy"},
                slots={hex(k): hex(v) for k, v in SLOTS.items()}, **native_data(node, meta))


def sources():
    files = SOURCES + [f"harness/{n}" for n in MANIFESTS]
    return {f: d.digest((HERE / f).read_bytes()) for f in files}


def verify(rebuild=False, write=False):
    node = d.read_target(d.NODE.read_bytes())
    require(node.exact_fde(START) == (START, END), "FDE")
    path, code = HERE / "records.json", HERE / "rebuilt.hex"
    if rebuild or write:
        compiler = subprocess.check_output(["rustc", "+1.95.0", "-vV"], text=True)
        require(compiler.startswith("rustc 1.95.0 ") and "LLVM version: 22.1.2" in compiler, "compiler")
        body, meta = build()
        require((body, meta) == build(), "repeat build")
        print(compiler.strip())
        print("rustc +1.95.0", *TYPES, "types.rs")
        print("rustc +1.95.0", *FLAGS, "main.rs")
        print("Two independent rustc builds agree")
    else:
        body = bytes.fromhex(code.read_text())
        meta = json.loads(path.read_text())["object"]
    offset = node.offset(START)
    target = node.blob[offset:offset+END-START]
    metrics = compare(body, meta, target)
    packet = dict(target_sha256=d.SHA, start=START, end=END, file_offset=offset,
                  target_body_sha256=d.digest(target), source_body_sha256=d.digest(body),
                  types_flags=TYPES, flags=FLAGS, compiler="rustc 1.95.0 LLVM 22.1.2",
                  capstone=d.capstone.__version__, object=meta, comparison=metrics,
                  destinations=[dest + extra for _, _, dest, extra in FIELDS],
                  native=metadata(node, meta), source_sha256=sources())
    for dest, text in ((path, json.dumps(packet, indent=2) + "\n"),
                       (code, "\n".join(body[i:i+64].hex() for i in range(0, len(body), 64)) + "\n")):
        if write:
            dest.write_text(text)
        require(dest.read_text() == text, dest.name)
    print("node115", d.SHA)
    print(f"{START:#x}..{END:#x} {metrics['raw_equal_bytes']}/{len(body)} raw, "
          f"{metrics['equal_non_relocation_bytes']} equal outside {len(FIELDS)} relocations")
    print(f"All placed text, {len(SLOTS) + 1} GOT slots, five data addresses, CFI and "
          f"{len(meta['lsda']) // 2} LSDA bytes checked")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--rebuild", action="store_true")
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    verify(args.rebuild, args.write)
