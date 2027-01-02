"""RE-010 #3924. Check the entire second admission FDE on Linux x86-64 #115."""
import argparse
import csv
import importlib.util
import json
import os
from pathlib import Path
import struct
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
BASE = HERE.parent / "RE-010-node115-evm-handlers"
SPEC = importlib.util.spec_from_file_location("admission_abi", BASE / "verify.py")
evm = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(evm)
d = evm.d
require = d.require

START, END, TABLE = 0x2c206b0, 0x2c20a84, 0x60a744
ARMS = [0x2c2082b, 0x2c20806, 0x2c207a0, 0x2c208b3, 0x2c2081e]
SLOTS = {0x64e4ec8: 0x3c07600, 0x64e7a08: 0x3c49e70, 0x64e7a90: 0x4527670,
         0x64e7a98: 0x4200710, 0x64df4c0: 0x1680cab}
NEXT = ("10dying_next17h", 4, 0x2443a40)
DEX = ("dex", 9, 0x64e7a90)
FIELDS = [
    (".rodata.", 2, TABLE), ("token", 9, 0x64e4ec8), NEXT, ("pair", 9, 0x64e7a08),
    DEX, DEX, NEXT, ("special", 9, 0x64e7a98), ("7wallets3get17h", 4, 0x2b6e750),
    ("4drop17h", 4, 0x2c94f00), NEXT, NEXT, ("_Unwind_Resume", 4, 0x63f0a50),
    ("16panic_in_cleanup", 9, 0x64df4c0),
]


def inputs():
    checks = (evm.ROOT / "src/action-dispatch/src/checks.rs").read_text()
    keys = checks[checks.index("/// The inner discriminants"):checks.index("pub type Selection")]
    return {"main.rs": (HERE / "main.rs").read_bytes(), "keys.rs": keys.encode()}


def extract(obj, func):
    symbol, idx, value, size = func
    text, table = ".text." + symbol, ".rodata." + symbol
    body = obj.data[text]
    require(value == 0 and size == len(body) and obj.sections[idx]["name"] == text, "FUNC")
    require(obj.data[table] == bytes(20), "object table")
    refs = [dict(offset=p, width=4, kind=k, addend=a, symbol=s)
            for p, k, s, a in obj.relocations(text)]
    lsda = ".gcc_except_table." + symbol
    frames = list(obj.relocations(".eh_frame"))
    pc, = [p for p, k, s, a in frames if (k, s, a) == (2, text, 0)]
    require((pc + 9, 2, lsda, 0) in frames and ".rela" + lsda not in obj.data, "LSDA binding")
    pos = pc - 8
    length, = struct.unpack_from("<I", obj.data[".eh_frame"], pos)
    frame = obj.data[".eh_frame"][pos:pos+length+4]
    return body, dict(symbol=symbol, relocations=refs, table_relocations=list(obj.relocations(table)),
                      object_fde=frame.hex(), lsda=obj.data[lsda].hex())


def build():
    work = evm.ROOT / "work"
    target = work / evm.HERE.name / "target"
    subprocess.run(evm.CARGO, cwd=evm.BASE, check=True,
                   env=dict(os.environ, CARGO_TARGET_DIR=str(target), CARGO_BUILD_JOBS="2"))
    deps = target / "release/deps"
    args = ["rustc", "+1.95.0", *evm.FLAGS, "-L", f"dependency={deps}"]
    for name in ("eq_lib", "indexmap"):
        lib, = sorted(deps.glob(f"lib{name}-*.rlib"))
        args += ["--extern", f"{name}={lib}"]
    with tempfile.TemporaryDirectory(dir=work) as tmp:
        for name, data in inputs().items():
            (Path(tmp) / name).write_bytes(data)
        subprocess.run([*args, "main.rs"], cwd=tmp, check=True)
        found = []
        for path in sorted(Path(tmp).glob("main.main.*.rcgu.o")):
            obj = d.Object(path.read_bytes())
            for func in obj.functions:
                if func[0].startswith("_ZN4main9admission11check_class17h"):
                    found.append(extract(obj, func))
        result, = found
        return result


def compare(body, meta, target, table):
    require(len(body) == len(target) == END - START, "extent")
    ops = evm.operands(body, 0)
    refs = meta["relocations"]
    require(len(ops) == len(refs) == len(FIELDS), "field count")
    placed = bytearray(body)
    for (pos, (kind, _)), ref, (label, expected, dest) in zip(ops.items(), refs, FIELDS, strict=True):
        name = ref["symbol"]
        require(kind == expected == ref["kind"] and ref["offset"] == pos and ref["addend"] == -4
                and ref["width"] == 4 and body[pos:pos+4] == bytes(4), "field")
        if kind == 2:
            require(name == label + meta["symbol"], "table symbol")
        elif dest in SLOTS and dest != 0x64df4c0:
            require(name == label, "slot symbol")
        else:
            require(label in name, "call symbol")
        struct.pack_into("<i", placed, pos, dest - START - pos - 4)
    require(placed == target, "placed text")
    branches = bytearray(20)
    boundaries = d.decode(target, START)
    for i, (entry, arm) in enumerate(zip(meta["table_relocations"], ARMS, strict=True)):
        off, kind, symbol, addend = entry
        require((off, kind, symbol) == (4*i, 2, ".text." + meta["symbol"])
                and START + addend - off == arm and arm in boundaries, "table entry")
        struct.pack_into("<i", branches, off, START + addend - TABLE - off)
    require(branches == table, "placed table")
    result = d.compare(body, target, refs)
    require(result["relocation_qualified"], "comparison")
    return result


def callers(node):
    path = HERE.parent / "RE-010-node115-dispatch-admission/calls.tsv"
    calls = {}
    with path.open() as stream:
        for row in csv.DictReader(stream, delimiter="\t"):
            start, end = node.exact_fde(int(row["start"], 0))
            pos = node.offset(start)
            body = node.blob[pos:pos+end-start]
            require(d.digest(body) == row["sha256"], "caller body")
            site, = [op.address for op in d.decode(body, start).values()
                     if op.mnemonic == "call" and op.bytes[0] == 0xe8 and d.dest(op) == START]
            require(f"{site:#x}>{START:#x}" in row["calls_va_to_target"].split(), "call edge")
            calls[row["arm"]] = hex(site)
    require(len(set(calls.values())) == 92, "caller count")
    return calls


def metadata(node, meta):
    def read(address, size):
        pos = node.offset(address)
        return node.blob[pos:pos+size]

    for slot, binding in SLOTS.items():
        require(node.relative()[slot] == binding, "dynamic slot")
        node.exact_fde(binding)
    for address in (0x2443a40, 0x2b6e750, 0x2c94f00):
        node.exact_fde(address)
    plt = read(0x63f0a50, 6)
    require(plt[:2] == b"\xff\x25" and 0x63f0a56 + struct.unpack_from("<i", plt, 2)[0] == 0x64ee178,
            "resume PLT")
    sec = node.named[".rela.plt"]
    sym, = [info >> 32 for slot, info, _ in struct.iter_unpack("<QQq", read(sec["address"], sec["size"]))
            if slot == 0x64ee178 and info & 0xffffffff == 7]
    name, = struct.unpack("<I", read(node.named[".dynsym"]["address"] + 24*sym, 4))
    require(read(node.named[".dynstr"]["address"] + name, 15) == b"_Unwind_Resume\0", "resume name")
    frame = read(0x118b024, 84)
    obj = bytes.fromhex(meta["object_fde"])
    require(struct.unpack_from("<IIiIBi", frame) == (
        80, 0x118b028 - 0x103d604, START - 0x118b02c, END - START, 4, 0x26d898 - 0x118b035),
        "native frame")
    require(len(obj) == 88 and struct.unpack_from("<iIBi", obj, 8) == (0, END - START, 4, 0)
            and obj[21:] == frame[21:] + bytes(4), "object frame")
    require(bytes.fromhex(meta["lsda"]) == read(0x26d898, 40), "exception table")
    return frame.hex()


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
        print("Two independent rustc builds agree")
    else:
        body = bytes.fromhex(code.read_text())
        meta = json.loads(path.read_text())["object"]
    offset = node.offset(START)
    target = node.blob[offset:offset+END-START]
    t = node.offset(TABLE)
    table = node.blob[t:t+20]
    metrics = compare(body, meta, target, table)
    frame = metadata(node, meta)
    sites = callers(node)
    packet = dict(target_sha256=d.SHA, start=START, end=END, file_offset=offset,
                  target_body_sha256=d.digest(target), source_body_sha256=d.digest(body),
                  flags=evm.FLAGS, compiler="rustc 1.95.0 LLVM 22.1.2", cargo=evm.CARGO,
                  capstone=d.capstone.__version__, object=meta, comparison=metrics,
                  destinations=[dst for _, _, dst in FIELDS], arms=ARMS, table=table.hex(),
                  dynamic={hex(k): hex(v) for k, v in SLOTS.items()}, target_fde=frame,
                  callers=sites, source_sha256={k: d.digest(v) for k, v in inputs().items()},
                  harness_sha256={n: d.digest((evm.BASE/n).read_bytes()) for n in evm.INPUTS})
    for dest, data in ((path, json.dumps(packet, indent=2) + "\n"),
                       (code, "\n".join(body[i:i+64].hex() for i in range(0, len(body), 64)) + "\n")):
        if write:
            dest.write_text(data)
        require(dest.read_text() == data, dest.name)
    print("node115", d.SHA)
    print(f"{START:#x}..{END:#x} {metrics['raw_equal_bytes']}/{len(body)} raw, "
          f"{metrics['equal_non_relocation_bytes']} equal outside {len(FIELDS)} relocations")
    print("92 callers, five table entries, five GOT slots, resume PLT and 40 LSDA bytes checked")
    print("FDE records differ in length (object 88, native 84), four extra trailing zeros")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--rebuild", action="store_true")
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    verify(args.rebuild, args.write)
