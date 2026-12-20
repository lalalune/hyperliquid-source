"""Collect compiler sections for the serialization diagnostics of Linux node #115."""
import json
from pathlib import Path
import runpy
import shutil
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ITEMS, ROOT = HERE.parent, HERE.parents[2]
SER = "RE-005-node115-serialization-"
PRIOR = ITEMS / "RE-005-i3907-serialization-dispatch-tables"
sys.path.insert(0, str(ROOT / "tools"))
import unwind_compare_115 as elf  # noqa: E402
from byte_progress import digest, require  # noqa: E402

builders = runpy.run_path(str(PRIOR / "objects.py"))
load, keep = builders["load"], builders["keep"]
VENDOR = ITEMS / (SER + "upstream-seq-varint") / "harness/vendor"
ADAPTER = 0x64078F8
TREE = 0x64A3718
EVM = 0x5821940
METHODS = {24: ("9write_str", 0x1686BD0), 32: ("10write_char", 0x1686B70), 40: ("9write_fmt", 0x168AA10)}
# Select functions by their compiler identity and section length. Offsets are
# the PC32 fields of the references under test, not file offsets or target data.
RECIPES = {
    "fork-cgu": {
        0x16087A0: ("core..fmt..Debug$GT$3fmt", 2381,
                    [173, 259, 485, 594, 847, 981, 1114, 1367, 1414, 1524, 1545, 1625, 1728, 1772,
                     1842, 1888, 1958, 1998, 2068, 2114, 2184, 2217, 2283, 2328, 2372]),
        0x1609100: ("core..fmt..Debug$GT$3fmt", 513, [84, 314, 328, 394, 436, 463, 484]),
        0x1609A70: ("DecodeError$u20$as$u20$core..fmt..Display", 58, [38]),
    },
    "peer-chain/lower": {0x26E5710: ("6NodeIp", 456, [52, 64])},
    "peer-chain/upper": {0x5AAA460: ("6NodeIp", 456, [52, 64])},
    "clock/lower": {0x26E2C30: ("8DateTime", 579, [504]), 0x2CDC130: ("11BlockHeader", 1697, [647])},
    "clock/upper": {0x4ECE880: ("8DateTime", 579, [504]), 0x59D5EA0: ("11BlockHeader", 1654, [650])},
    "proof-block": {0x282DAA0: ("9BlockWire", 1000, [690])},
    "codec-wave5": {0x2CE1730: ("12GossipStatus", 602, [505]), 0x5AABD20: ("12GossipStatus", 602, [505])},
    "greeting-hash/lower": {0x2CE1DC0: ("12GreetingHash", 3186, [510])},
    "greeting-hash/upper": {0x582B520: ("12GreetingHash", 1992, [334])},
    "heartbeat-bindings": {0x2CF04A0: ("6Prefix", 741, [473, 606])},
    "rpc-response": {0x2E466B0: ("17GossipRpcResponse", 761, [461, 639, 708])},
    "tree": {0x5200490: ("vec_map", 886, [872])},
    "codec-wave6": {0x4FB7760: ("9BlockWire", 1014, [884])},
    "evmkvs-decode-from-slice": {EVM: ("9EvmKvsMsg", 342, [227, 240, 309])},
}


def build(job, out):
    name, _, side = job.partition("/")
    if name in ("fork-cgu", "peer-chain"):
        builders["compile_owner"](job, out, ROOT / "work/i3907-dispatch-tables")
    elif name == "clock":
        m = load(ITEMS / (SER + "header-clock") / "headers.py")
        upper = side == "upper"
        reader = m.placement(upper)
        m.build(out / "target", reader.chrono(out), reader, upper)
        return out / "target"
    elif name == "heartbeat-bindings":
        load(ITEMS / (SER + name) / "join.py").build(out, 5)
    elif name == "tree":
        m = load(ITEMS / (SER + "three-codecs") / "rebuild.py")
        m.build(m.MAP, ITEMS / ("RE-005-" + m.PACKETS[m.MAP][0]), out)
    else:
        m = load(ITEMS / (SER + name) / "rebuild.py")
        keep(m, out)
        if name == "greeting-hash":
            m.compile_one(next(iter(RECIPES[job])))
        elif name == "codec-wave5":
            m.build("gossip_status", 1, 16, False)
        elif name == "codec-wave6":
            m.build("commit_block_wire", 16)
        else:
            m.build()
    return out


def read_objects(folder, job):
    pattern = {"fork-cgu": "target/release/deps/app-*.o",
               "evmkvs-decode-from-slice": "t/release/deps/app-*.o"}.get(job, "**/*.o")
    for path in sorted(folder.glob(pattern)):
        data = path.read_bytes()
        if data[:4] == b"\x7fELF":
            yield elf.Object(data)


def resolve(objects, obj, ref):
    _, typ, sec, val, size = obj.syms[ref]
    if sec:
        return obj, typ, sec, val, size
    name = obj.symbol(ref)
    result, = [(o, k, i, pos, n) for o in objects for text, k, i, pos, n in o.syms
               if k in (1, 2) and i and o.text(text) == name]
    return result


def section(objects, obj, ref):
    o, kind, i, offset, size = resolve(objects, obj, ref)
    name = o.section_name(i)
    require(name.startswith((".rodata", ".data.rel.ro")), "literal section")
    content = o.section(i)
    if not size:
        entry = o.sh[i][9]
        if entry:
            require(o.sh[i][2] & 16 and offset % entry == 0, "constant pool")
            size = entry
        else:
            require(kind == 3 and offset == 0, "whole section")
            size = len(content)
    require(0 < size <= len(content) - offset, "section extent")
    rels = {p-offset: r for p, r in o.relocations(i).items() if offset <= p < offset+size}
    return o, content[offset:offset+size], rels


def location(objects, obj, ref):
    o, data, rels = section(objects, obj, ref)
    pointer, length, line, column = struct.unpack("<QQII", data)
    (at, (kind, symbol, add)), = rels.items()
    require((at, kind, pointer) == (0, 1, 0), "Location relocation")
    path_owner, _, sec, start, _ = resolve(objects, o, symbol)
    file = path_owner.section(sec)[start+add:][:length]
    require(len(file) == length and line and column, "Location coordinates")
    return dict(raw=data.hex(), path=file.decode(), line=line, column=column)


def text(obj, sec):
    raw = obj.section(sec)
    rels = [[off, k, add] for off, (k, _, add) in sorted(obj.relocations(sec).items())]
    return dict(size=len(raw), sha256=digest(raw), fields=rels), raw


def pad_adapter(objects, obj, ref):
    o, data, rels = section(objects, obj, ref)
    require(data == struct.pack("<6Q", 0, 24, 8, 0, 0, 0) and rels.keys() == METHODS.keys(), "vtable")
    methods = {}
    for pos, (name, va) in METHODS.items():
        kind, sym, add = rels[pos]
        require((kind, add) == (1, 0) and "10PadAdapter" in o.symbol(sym) and name in o.symbol(sym),
                "formatter method")
        unit, typ, sec, start, n = resolve(objects, o, sym)
        require((typ, start, n) == (2, 0, len(unit.section(sec))), "method extent")
        row, code = text(unit, sec)
        frame = unit.frame(sec, 0)
        unwind = {k: v.hex() if isinstance(v, bytes) else v for k, v in frame.items() if k in elf.FIELDS}
        methods[va] = (dict(row, method=name, slot=pos, unwind=unwind), code)
    return data, methods


def collect_job(job, folder):
    objects = list(read_objects(folder, job))
    rows, adapter = {}, None
    for va, (token, size, positions) in RECIPES[job].items():
        (o, sec), = [(o, i) for o in objects for names, i, start, n in o.functions()
                     if start == 0 and n == size == len(o.section(i)) and any(token in s for s in names)]
        row, code = text(o, sec)
        row.update(recipe=job, bindings={})
        for pos in positions:
            kind, ref, add = o.relocations(sec)[pos]
            require(kind == 2 and add in (-4, -5), "PC32 reference")
            if va == 0x5200490 or (va == EVM and pos == 309):
                item = location(objects, o, ref)
            else:
                src, data, rels = section(objects, o, ref)
                if rels:
                    current = pad_adapter(objects, o, ref)
                    require(job == "fork-cgu" and adapter in (None, current), "different vtables")
                    adapter = current
                item = dict(raw=data.hex(), external=src is not o)
            row["bindings"][str(pos)] = item
        rows[va] = (row, code)
    if job == "fork-cgu":
        require(adapter is not None, "no formatter vtable")
        rows.update(adapter[1])
    return rows


def archived_client():
    folder = ITEMS / (SER + "three-codecs")
    doc, blob = (folder / "records.json").read_bytes(), (folder / "bodies.bin").read_bytes()
    require(digest(doc) == "8ed3c6a3df276a25337a34726d21419d1b45e99e113f834b677d8e3d09069158" and
            digest(blob) == "00fd0284eb1dbbb29165b976630ccf28746780930056bf104115203537ee1edd", "client inputs")
    r, = [r for r in json.loads(doc)["rows"] if r["start"] == "0x4eff5f0"]
    code = blob[r["offset"]:][:r["size"]]
    require(digest(code) == r["source_sha256"], "client body")
    fields = [[f["offset"], f["type"], f["addend"]] for f in r["relocations"]]
    string, = [x["data"]["bytes"] for x in r["relocations"] if x["offset"] == 353]
    return dict(recipe="three-codecs", size=len(code), sha256=digest(code), fields=fields,
                bindings={"353": dict(raw=string)}), code


RUST = ["rustc", "+1.95.0", "--edition=2021", "-Copt-level=3", "-Coverflow-checks=yes",
        "-Csymbol-mangling-version=v0", "-Ccodegen-units=1", "--error-format=short"]


def operations(out, split, tests=False):
    """Keep the four upstream operations intact. Only the import spelling varies."""
    folder = out / "z_forks/bincode-fork"
    shutil.copytree(VENDOR / "bincode-2.0.1", folder)
    root = folder / "src/lib.rs"
    original = root.read_text()
    require(original.count("use de::{read::Reader, Decoder};") == 1, "import anchor")
    if split:
        root.write_text(original.replace("use de::{read::Reader, Decoder};", "use de::read::Reader;\nuse de::Decoder;"))
    lib = RUST + ["--crate-type=rlib"]
    subprocess.run(lib + ["--crate-name=unty", VENDOR / "unty-0.0.4/src/lib.rs"], cwd=out, check=True)
    subprocess.run(lib + ["z_forks/bincode-fork/src/lib.rs", "--extern", "unty=libunty.rlib"],
                   cwd=out, check=True)
    deps = [HERE / "operations.rs", "--extern", "bincode=libbincode.rlib", "-Ldependency=."]
    subprocess.run(lib + deps + ["--emit=obj"], cwd=out, check=True)
    if tests:
        subprocess.run(RUST + deps + ["--test", "-o", "local-tests"], cwd=out, check=True)
        subprocess.run([out / "local-tests", "--test-threads=1"], cwd=out, check=True)

    obj = elf.Object((out / "operations.o").read_bytes())
    results = {}
    for name in ("count", "refund", "words", "consumed"):
        i, = [i for names, i, pos, _ in obj.functions() if name in names and pos == 0]
        fields = obj.relocations(i)
        data = []
        for pos, (kind, ref, add) in sorted(fields.items()):
            if kind != 2:
                continue
            require(add == -4, "Location text addend")
            entry = location([obj], obj, ref)
            at, = [x for x in fields if x > pos and x < pos+12]
            typ, helper, delta = fields[at]
            require((typ, delta) == (9, -4), "panic call")
            symbol = obj.symbol(helper)
            role, = [s for s in ("panic_const_add_overflow", "panic_const_sub_overflow", "unwrap_failed")
                     if s in symbol]
            data.append(dict(entry, position=pos, panic=role))
        results[name] = dict(body=obj.section(i).hex(), records=data)
    return results


def get_operations(tests=False):
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        return operations(Path(tmp), True, tests)


def collect():
    rows = {0x4EFF5F0: archived_client()}
    (ROOT / "work").mkdir(exist_ok=True)
    for job in RECIPES:
        with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
            folder = build(job, Path(tmp))
            rows.update(collect_job(job, folder))
    return rows, get_operations(tests=True)


def pack(rows, operations):
    code, functions = bytearray(), []
    for va, (row, unplaced) in sorted(rows.items()):
        functions.append(dict(row, start=hex(va), offset=len(code)))
        code.extend(unplaced)
    return bytes(code), dict(functions=functions, operations=operations)
