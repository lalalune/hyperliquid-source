"""RE-010 #3924. Rebuild and place both dispatches in the first shared admission FDE."""
import argparse
import csv
import importlib.util
import json
from pathlib import Path
import struct
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location(
    "class_proof", HERE.parent / "RE-010-node115-admission-user-class/verify.py")
shared = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(shared)
d = shared.d
require = d.require
START, END, TABLE = 0x2c202b0, 0x2c206ab, 0x60a730
ARMS = [0x70, 0x268, 0x2c2, 0x70, 0x70]
FLAGS = [*shared.evm.FLAGS, "-Cllvm-args=-phi-node-folding-threshold=0"]
PAIR, MEMCMP, UNWRAP = 0x64e7a88, 0x64dfb50, 0x64df830
LOCATIONS = (0x64768d8, 0x642fbc0)
DESTS = [TABLE, TABLE, PAIR, MEMCMP, LOCATIONS[0], UNWRAP, LOCATIONS[1], UNWRAP]


def inputs():
    return {"main.rs": (HERE / "main.rs").read_bytes(),
            "keys.rs": shared.inputs()["keys.rs"],
            "freeze.rs": (d.ROOT / "src/action-dispatch/src/checks/freeze.rs").read_bytes()}


def location(objects, symbol):
    def lookup(name):
        (obj, sec, size), = [(obj, obj.sections[idx]["name"], size)
                            for obj in objects for sym, idx, offset, size in obj.symbols
                            if sym == name and idx and offset == 0]
        require(size == len(obj.data[sec]), "object data extent")
        return obj, sec

    obj, sec = lookup(symbol)
    (offset, kind, path, addend), = obj.relocations(sec)
    require((offset, kind, addend) == (0, 1, 0), "Location relocation")
    zero, length, line, col = struct.unpack("<QQII", obj.data[sec])
    pool, section = lookup(path)
    name = pool.data[section]
    require(zero == 0 and length + 1 == len(name) and name.endswith(b"\0"), "Location string")
    return [name[:length].decode(), line, col]


def build(flags):
    work = d.ROOT / "work"
    work.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=work) as tmp:
        for name, blob in inputs().items():
            (Path(tmp) / name).write_bytes(blob)
        subprocess.run(["rustc", "+1.95.0", *flags, "main.rs"], cwd=tmp, check=True)
        objects = [d.Object(p.read_bytes()) for p in Path(tmp).glob("main.main.*.rcgu.o")]
        (obj, func), = [(obj, f) for obj in objects for f in obj.functions
                       if f[0].startswith("_ZN4main9admission12check_frozen17h")]
        body, meta = shared.extract(obj, func)
        meta["locations"] = {r["symbol"]: location(objects, r["symbol"])
                             for r in meta["relocations"] if r["symbol"].startswith("anon.")}
        return body, meta


def compare(body, meta, target, table):
    require(len(body) == len(target) == END - START, "extent")
    ops = shared.evm.operands(body, 0)
    refs = meta["relocations"]
    require(len(ops) == len(refs) == len(DESTS), "field count")
    placed = bytearray(body)
    for (pos, (kind, _)), ref, dest in zip(ops.items(), refs, DESTS, strict=True):
        expected = 9 if dest in (PAIR, MEMCMP, UNWRAP) else 2
        require(kind == expected == ref["kind"] and ref["offset"] == pos and ref["addend"] == -4
                and ref["width"] == 4 and body[pos:pos+4] == bytes(4), "field")
        name = ref["symbol"]
        if dest in LOCATIONS:
            require(name in meta["locations"], "location symbol")
            source = meta["locations"][name][0]
            require(source == "main.rs" if dest == LOCATIONS[0] else
                    source.endswith("/btree/navigate.rs"), "location path")
        elif dest == UNWRAP:
            require(name.endswith("4core6option13unwrap_failed"), "unwrap symbol")
        else:
            require(name == {TABLE: ".rodata." + meta["symbol"], PAIR: "pair",
                             MEMCMP: "memcmp"}[dest], "operand symbol")
        struct.pack_into("<i", placed, pos, dest - START - pos - 4)
    require(placed == target, "placed text")
    branches = bytearray(20)
    boundaries = d.decode(target, START)
    for i, (entry, arm) in enumerate(zip(meta["table_relocations"], ARMS, strict=True)):
        off, kind, symbol, addend = entry
        require((off, kind, symbol) == (4*i, 2, ".text." + meta["symbol"])
                and addend - off == arm and START + arm in boundaries, "table entry")
        struct.pack_into("<i", branches, off, START + arm - TABLE)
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

    slots = {PAIR: 0x3c48920, UNWRAP: 0x1680c10}
    for slot, binding in slots.items():
        require(node.relative()[slot] == binding, "dynamic slot")
        node.exact_fde(binding)
    (kind, addend, sym), = [(k, a, s) for p, k, a, s in node.relocations() if p == MEMCMP]
    name, = struct.unpack("<I", read(node.named[".dynsym"]["address"] + 24*sym, 4))
    require((kind, addend) == (6, 0) and
            read(node.named[".dynstr"]["address"] + name, 7) == b"memcmp\0", "memcmp")
    native = []
    for va in LOCATIONS:
        zero, length, line, col = struct.unpack("<QQII", read(va, 24))
        require(zero == 0, "location pointer")
        native.append([read(node.relative()[va], length).decode(), line, col])
    require(native[0] == ["l1/src/spot_meta.rs", 119, 33] and
            native[1] == meta["locations"][meta["relocations"][6]["symbol"]], "panic sites")
    frame = read(0x118afd0, 84)
    obj = bytes.fromhex(meta["object_fde"])
    require(struct.unpack_from("<IIiIBi", frame) == (
        80, 0x118afd4 - 0x103d604, START - 0x118afd8, END - START, 4, 0x26d888 - 0x118afe1),
        "native frame")
    require(len(obj) == 88 and struct.unpack_from("<iIBi", obj, 8) == (0, END - START, 4, 0)
            and obj[21:] == frame[21:] + bytes(4), "object frame")
    require(bytes.fromhex(meta["lsda"]) == read(0x26d888, 16), "exception table")
    return dict(frame=frame.hex(), locations=native, pair=slots[PAIR], unwrap=slots[UNWRAP],
                memcmp_dynsym=sym)


def verify(rebuild=False, write=False):
    node = d.read_target(d.NODE.read_bytes())
    require(node.exact_fde(START) == (START, END), "FDE")
    path, code = HERE / "records.json", HERE / "rebuilt.hex"
    if rebuild or write:
        compiler = subprocess.check_output(["rustc", "+1.95.0", "-vV"], text=True)
        require(compiler.startswith("rustc 1.95.0 ") and "LLVM version: 22.1.2" in compiler, "compiler")
        control, _ = build(FLAGS[:-1])
        require(len(control) == 1017, "default folding control")
        body, meta = build(FLAGS)
        require((body, meta) == build(FLAGS), "repeat build")
        print(compiler.strip())
        print("rustc +1.95.0", *FLAGS, "main.rs")
        print("Default folding", len(control), d.digest(control))
        print("Two independent rustc builds agree")
    else:
        body = bytes.fromhex(code.read_text())
        meta = json.loads(path.read_text())["object"]
    offset = node.offset(START)
    target = node.blob[offset:offset+END-START]
    t = node.offset(TABLE)
    table = node.blob[t:t+20]
    metrics = compare(body, meta, target, table)
    packet = dict(target_sha256=d.SHA, start=START, end=END, file_offset=offset,
                  target_body_sha256=d.digest(target), source_body_sha256=d.digest(body),
                  flags=FLAGS, compiler="rustc 1.95.0 LLVM 22.1.2", capstone=d.capstone.__version__,
                  object=meta, comparison=metrics, destinations=DESTS, arm_offsets=ARMS,
                  table=table.hex(), native=metadata(node, meta), callers=callers(node),
                  source_sha256={k: d.digest(v) for k, v in inputs().items()})
    for dest, data in ((path, json.dumps(packet, indent=2) + "\n"),
                       (code, "\n".join(body[i:i+64].hex() for i in range(0, len(body), 64)) + "\n")):
        if write:
            dest.write_text(data)
        require(dest.read_text() == data, dest.name)
    print("node115", d.SHA)
    print(f"{START:#x}..{END:#x} {metrics['raw_equal_bytes']}/{len(body)} raw, "
          f"{metrics['equal_non_relocation_bytes']} equal outside {len(DESTS)} relocations")
    print("92 callers, five table entries, three GOT slots, two locations and 16 LSDA bytes checked")
    print("Token panic location differs. Object FDE has four extra trailing zeros.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--rebuild", action="store_true")
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    verify(args.rebuild, args.write)
