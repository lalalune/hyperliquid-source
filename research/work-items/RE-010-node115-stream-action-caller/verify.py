"""RE-010 #3924. Rebuild and place the stream action caller at 0x27048a0."""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location(
    "freeze", HERE.parent / "RE-010-node115-admission-freeze/verify.py")
freeze = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(freeze)
evm, d = freeze.shared.evm, freeze.d
require = d.require
START, END = 0x27048a0, 0x2704e4f
SYMBOL = re.compile(r"_ZN103_\$LT\$alloc\.\.vec\.\.into_iter\.\.IntoIter.*\$GT\$4fold17h[0-9a-f]{16}E")
HARNESS = HERE / "harness"
SOURCES = ["main.rs", "types.rs"]
MANIFESTS = ["Cargo.toml", "Cargo.lock", "probe/Cargo.toml", "probe/src/lib.rs"]
CRATES = ("indexmap", "tikv_jemallocator")
FLAGS = [*evm.FLAGS, "--crate-name", "probe"]
# GOT slot, then the function its RELATIVE relocation binds.
WEIGHT, SUCCESS = (0x64e4f20, 0x36c5a80), (0x64e6420, 0x36aec00)
CLEANUP = (0x64df4c0, 0x1680cab)
SLOTS = dict([WEIGHT, SUCCESS, CLEANUP])
MEMCPY = 0x64df508
ROUTER, ERROR_DROP, ROWS_DROP = 0x2bda7c0, 0x2df6730, 0x28291e0
# Expected symbol fragment, relocation kind, linked destination.
FIELDS = [
    ("memcpy", 9, MEMCPY), ("memcpy", 9, MEMCPY), ("weight", 9, WEIGHT[0]),
    ("IndexMap$LT$K$C$V$C$S$GT$4hash17h", 4, 0x2b6e540), ("RawTable$LT$T$C$A$GT$4find17h", 4, 0x26fe6d0),
    ("5probe6router17h", 4, ROUTER), ("5probe6router17h", 4, ROUTER),
    ("success_reply", 9, SUCCESS[0]), ("10or_default17h", 4, 0x26f6bd0),
    ("5probe8describe17h", 4, 0x25f77a0), ("drop_in_place$LT$probe..ActionError$GT$", 4, ERROR_DROP),
    ("IntoIter$LT$T$C$A$GT$$u20$as$u20$core..ops..drop..Drop", 4, ROWS_DROP),
    ("drop_in_place$LT$probe..ActionError$GT$", 4, ERROR_DROP), ("16panic_in_cleanup", 9, CLEANUP[0]),
    ("drop_in_place$LT$probe..Action$GT$", 4, 0x277eab0),
    ("IntoIter$LT$T$C$A$GT$$u20$as$u20$core..ops..drop..Drop", 4, ROWS_DROP),
    ("_Unwind_Resume", 4, 0x63f0a50), ("16panic_in_cleanup", 9, CLEANUP[0]), ("16panic_in_cleanup", 9, CLEANUP[0]),
]


def fragment(label, name):
    """Compare one operand label with a compiler symbol."""
    if label in ("memcpy", "weight", "success_reply", "_Unwind_Resume"):
        return name == label
    return label in name


def operands(code):
    """Every direct call and RIP-relative operand. All end their instruction."""
    fields = {}
    for ins in d.decode(code, 0).values():
        if ins.bytes[0] == 0xe8 or "rip" in ins.op_str:
            fields[ins.address + ins.size - 4] = 4 if ins.bytes[0] == 0xe8 else 9
    return fields


def build():
    work = d.ROOT / "work"
    target = work / HERE.name / "target"
    subprocess.run(["cargo", "+1.95.0", "build", "--locked", "--release", "--offline", "-p", "probe"],
                   cwd=HARNESS, check=True,
                   env=dict(os.environ, CARGO_TARGET_DIR=str(target), CARGO_BUILD_JOBS="2"))
    deps = target / "release/deps"
    args = ["rustc", "+1.95.0", *FLAGS, "-L", f"dependency={deps}"]
    for name in CRATES:
        lib, = deps.glob(f"lib{name}-*.rlib")
        args += ["--extern", f"{name}={lib}"]
    with tempfile.TemporaryDirectory(dir=work) as tmp:
        for name in SOURCES:
            (Path(tmp) / name).write_bytes((HERE / name).read_bytes())
        subprocess.run([*args, "main.rs"], cwd=tmp, check=True)
        objects = [d.Object(p.read_bytes()) for p in Path(tmp).glob("probe.probe.*.rcgu.o")]
        (obj, func), = [(obj, f) for obj in objects for f in obj.functions if SYMBOL.match(f[0])]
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
        return body, dict(symbol=symbol, relocations=refs,
                          object_fde=frame.hex(), lsda=obj.data[lsda].hex())


def compare(body, meta, target):
    require(len(body) == len(target) == END - START, "extent")
    ops = operands(body)
    refs = meta["relocations"]
    require(len(ops) == len(refs) == len(FIELDS), "field count")
    placed = bytearray(body)
    for (pos, kind), ref, (label, expected, dest) in zip(ops.items(), refs, FIELDS, strict=True):
        require(kind == expected == ref["kind"] and ref["offset"] == pos and ref["addend"] == -4
                and ref["width"] == 4 and body[pos:pos+4] == bytes(4), "field")
        require(fragment(label, ref["symbol"]), "operand symbol")
        struct.pack_into("<i", placed, pos, dest - START - pos - 4)
    require(placed == target, "placed text")
    # Operands with one destination must also name one symbol, and conversely.
    names = [r["symbol"] for r in refs]
    require(len(set(names)) == len(set(zip(names, (f[2] for f in FIELDS)))) == len({f[2] for f in FIELDS}),
            "repeated operands")
    result = d.compare(body, target, refs)
    require(result["relocation_qualified"], "comparison")
    return result


def native_frame(node):
    """Find the FDE through the sorted .eh_frame_hdr table."""
    hdr = node.named[".eh_frame_hdr"]
    base, pos = hdr["address"], hdr["offset"]
    require(node.blob[pos:pos+4] == bytes([1, 0x1b, 3, 0x3b]), "eh_frame_hdr encoding")
    count, = struct.unpack_from("<I", node.blob, pos + 8)
    frame, = [base + fde for start, fde in struct.iter_unpack("<ii", node.blob[pos+12:pos+12+8*count])
              if base + start == START]
    return frame


def imported(node, slot):
    """Name the dynamic symbol that one GLOB_DAT relocation binds."""
    rela = node.named[".rela.dyn"]
    info, = [i for address, i, addend in struct.iter_unpack(
        "<QQq", node.blob[rela["offset"]:rela["offset"] + rela["size"]]) if address == slot and addend == 0]
    require(info & 0xffffffff == 6, "GLOB_DAT")
    pos = node.named[".dynsym"]["offset"] + 24 * (info >> 32)
    start = node.named[".dynstr"]["offset"] + struct.unpack_from("<I", node.blob, pos)[0]
    return node.blob[start:node.blob.index(b"\0", start)]


def metadata(node, meta):
    def read(address, size):
        pos = node.offset(address)
        return node.blob[pos:pos+size]

    relative = node.relative()
    for slot, binding in SLOTS.items():
        require(relative[slot] == binding, "dynamic slot")
    require(imported(node, MEMCPY) == b"memcpy", "import slot")
    address = native_frame(node)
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
                slots={hex(k): hex(v) for k, v in SLOTS.items()})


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
        print("rustc +1.95.0", *FLAGS, "main.rs")
        print("Two independent rustc builds agree")
    else:
        body = bytes.fromhex(code.read_text(encoding="utf-8"))
        meta = json.loads(path.read_text(encoding="utf-8"))["object"]
    offset = node.offset(START)
    target = node.blob[offset:offset+END-START]
    metrics = compare(body, meta, target)
    packet = dict(target_sha256=d.SHA, start=START, end=END, file_offset=offset,
                  target_body_sha256=d.digest(target), source_body_sha256=d.digest(body),
                  flags=FLAGS, compiler="rustc 1.95.0 LLVM 22.1.2", capstone=d.capstone.__version__,
                  object=meta, comparison=metrics, destinations=[dest for _, _, dest in FIELDS],
                  native=metadata(node, meta), source_sha256=sources())
    for dest, data in ((path, json.dumps(packet, indent=2) + "\n"),
                       (code, "\n".join(body[i:i+64].hex() for i in range(0, len(body), 64)) + "\n")):
        if write:
            dest.write_text(data, encoding="utf-8")
        require(dest.read_text(encoding="utf-8") == data, dest.name)
    print("node115", d.SHA)
    print(f"{START:#x}..{END:#x} {metrics['raw_equal_bytes']}/{len(body)} raw, "
          f"{metrics['equal_non_relocation_bytes']} equal outside {len(FIELDS)} relocations")
    print(f"All placed text, {len(SLOTS) + 1} GOT slots, CFI and "
          f"{len(meta['lsda']) // 2} LSDA bytes checked")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--rebuild", action="store_true")
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    verify(args.rebuild, args.write)
