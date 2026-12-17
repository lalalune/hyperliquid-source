"""Offline #115 disableDex, its halted-key search and the subsequent stake count."""
import argparse
from collections import Counter
import importlib.util
import json
from pathlib import Path
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
WORK = ROOT / "work/exchange115"
OUTDIR = WORK/"disable"
sys.path[:0] = [str(ROOT / "tools"), str(HERE.parent / "RE-002-node115-std-census"),
                str(HERE.parent / "RE-001-node115-foundation-utc-time")]
import x86_115 as x
from byte_progress import compare, digest, require
from census import object_functions
from compare import object_operands

source = HERE.parent / "RE-010-node115-exchange-halt/verify.py"
spec = importlib.util.spec_from_file_location("halt", source)
h = importlib.util.module_from_spec(spec)
spec.loader.exec_module(h)
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
require(TARGET == h.TARGET, "dispatcher digest")
OWN, OUT, ACTION, ROWS, USER = h.OWN, h.OUT, h.ACTION, h.ROWS, h.gate.USER
ROW, SCHEMA, TREE = ROWS+0x510, h.gate.SCHEMAS+0x100, OWN+0x21000
GET, MUT, SELECT, WRITER = 0x243ca40, 0x446b070, 0x2c58c70, 0x28c25c0
REAL = h.REAL | {GET, MUT}
END_DAY = h.gate.spot.date_from_day(h.gate.spot.year_start(2024)+183)
MAX = (1 << 64)-1


def build():
    lib = WORK/"build/release"
    subprocess.run(["cargo", "+1.95.0", "build", "--locked", "--offline", "--release", "-j3",
                    "--manifest-path", "src/exchange/Cargo.toml", "--target-dir", lib.parent],
                   cwd=ROOT, check=True)
    base = ["rustc", "+1.95.0", "--edition=2021", "-Copt-level=3", "-Coverflow-checks=yes",
            "--extern", f"exchange={lib}/libexchange.rlib", "-L", f"dependency={lib}/deps"]
    bodies = []
    for variant in ("first", "second"):
        folder = OUTDIR/variant
        folder.mkdir(parents=True, exist_ok=True)
        subprocess.run([*base, "--emit=obj,link", "--crate-type=rlib", "--out-dir", folder,
                        HERE/"lookup.rs"], check=True)
        obj = (folder/"lookup.o").read_bytes()
        (code, ops), = [(body, object_operands(obj, sym))
                        for names, body, _ in object_functions(obj)
                        for sym in names if "btree3map" in sym and "3get17h" in sym]
        require(not ops, "unexpected operand")
        bodies.append(code)
    require(bodies[0] == bodies[1], "rebuild drift")
    binary = OUTDIR/"compare"
    subprocess.run([*base, "--extern", f"lookup={folder}/liblookup.rlib",
                    HERE/"compare.rs", "-o", binary], check=True)
    return binary, bodies[0]


def bind(image, code):
    def jump(table, index):
        return table+struct.unpack("<i", h.blob(image, table+index*4, 4))[0]
    for table, dest in [(0x5fbdf4, 0x28c281b), (0x60a7a8, 0x2c47994),
                        (0x60a800, 0x2c4830d), (0x60a848, 0x2c489a8)]:
        require(jump(table, 14) == dest, "raw 14")
    require(h.blob(image, 0x28c282a, 7).hex() == "4c8d05fcc6d3fd" and
            h.blob(image, 0x5fef2d, 10) == b"disableDex", "action name")
    require(h.blob(image, 0x60e2d0, 46) == b"all assets must be halted before disabling dex", "message")
    require([jump(0x60a968, i) for i in range(4)] ==
            [0x2c4b080, 0x2c4b087, 0x2c4b830, 0x2c4b877], "late states")
    call = h.blob(image, 0x2c49c8d, 5)
    require(call[0] == 0xe8 and 0x2c49c92+struct.unpack("<i", call[1:])[0] == GET, "tree call")
    _, end = image.exact_fde(GET)
    target = h.blob(image, GET, end-GET)
    require(len(code) == 123 and code == target, "full tree lookup")
    result = compare(code, target, [])
    for i in range(len(code)):
        changed = bytearray(target)
        changed[i] ^= 1
        require(not compare(code, changed, [])["relocation_qualified"], f"mutation {i}")
    print(result, len(code), "byte controls detected", flush=True)
    return dict(start=GET, end=end, source_offset=0, source_body_sha256=digest(code),
                target_body_sha256=digest(target), target_hex=target.hex(), relocations=[],
                comparison=result, call=call.hex(), byte_controls=len(code))


def configure(image, patches=None):
    m = h.configure(image, patches)
    m.real = REAL
    require(image.relative()[0x64e6c18] == MUT, "second registry lookup")
    m.memory.statics[0x64e6c18] = MUT

    def overflow(cpu):
        require(cpu.regs[x.RDI] == 0x644d990 and 0x2c4c701 in cpu.trace, "PDI overflow site")
        raise x.Panicked()

    m.memory.statics[0x64df870] = x.MARK_BASE+32
    m.slots[x.MARK_BASE+32] = overflow
    return m


def put_tree(mem, keys, layout):
    # Full size-11 boundary has a leaf and a split 5/1/5 shape. Also
    # exercise the opposite end of the root with 5..11 keys per child.
    require(keys == sorted(set(keys)), "sorted keys")
    nodes = []

    def node(entries, children=()):
        p = TREE+len(nodes)*256
        nodes.append(p)
        require(len(entries) <= 11 and (not children or len(children) == len(entries)+1), "node")
        mem.write(p, 8, 0)
        mem.write(p+0x62, 2, len(entries))
        for i, key in enumerate(entries):
            mem.write(p+8*i+8, 8, key)
        for i, child in enumerate(children):
            mem.write(p+0x68+8*i, 8, child)
            mem.write(child, 8, p)
            mem.write(child+0x60, 2, i)
        return p

    if not keys:
        root, height = (node([]) if layout else 0), 0
    elif len(keys) < 11 or len(keys) == 11 and not layout:
        root, height = node(keys), 0
    else:
        n = len(keys)
        if n <= 23:
            left = min(11, n-6) if layout else max(5, n-12)
            parts = [left, n-left-1]
        else:
            require(n == 35, "three-way tree")
            parts = [11]*3 if layout else [8, 8, 8, 8]
        children, separators, start = [], [], 0
        for width in parts:
            children.append(node(keys[start:start+width]))
            start += width
            if start < n:
                separators.append(keys[start])
                start += 1
        root, height = node(separators, children), 1
    mem.put_bytes(ROW+0x4c8, struct.pack("<QQQ", root, height, len(keys)))


def evaluate(m, case, layout):
    name, mode, disabled, n, keys, pdi = case
    mem = m.memory
    mem.reset(0x84000)

    def words(at, *values):
        mem.put_bytes(at, struct.pack(f"<{len(values)}Q", *values))

    addr = h.gate.key(1)
    words(OWN+0x7c8, ROWS, 2)
    words(ROWS+0x378, 1 << 63)
    words(ROW+0x378, 0)
    words(ROW+0x4a0, SCHEMA)
    mem.put_bytes(ROW+0x450, struct.pack("<6I2B", END_DAY, 60, 500, h.DATE, 60, 500, disabled, 1))
    words(ROW, n, OWN+0x30000, n)
    words(ROW+0x50, pdi)
    words(SCHEMA, 3, h.COIN+0x200, 3)
    mem.put_bytes(h.COIN+0x200, b"abc")
    mem.put_bytes(SCHEMA+0x70, addr)
    mem.put_bytes(USER, addr if not mode else h.gate.key(2))
    table, leaf = OWN+0x25000, OWN+0x25100
    words(SCHEMA+0x50, 1, table, 0, 1)
    words(table, 12 if mode == 2 else 19, leaf, 0, 1)
    words(leaf, 0)
    mem.put_bytes(leaf+8, h.gate.key(3 if mode == 3 else 2))
    mem.write(leaf+0xe6, 2, 1)
    put_tree(mem, keys, layout)
    before, nodes = mem.bytes_at(ROWS, 0xa20), mem.bytes_at(TREE, 0x600)
    m.trace = set()

    def disable():
        words(ACTION, 14, len(name), h.COIN, len(name))
        mem.put_bytes(h.COIN, name)
        mem.put_bytes(OUT, bytes([0xa5])*128)
        m.dropped, m.inserted, m.stages = False, None, []
        m.allocations, m.freed, m.regs = {}, set(), [x.POISON]*16
        stop = h.fragment(m, True)
        if stop is None:
            require(0x2c4c701 in m.trace, "unexpected panic")
            return "panic -"
        require(m.dropped == bool(name), "action drop")
        held = set()
        if stop == h.SUCCESS:
            result = "418 -"
        else:
            require(mem.read(OUT, 1) == 15, "outer result")
            tag = mem.read(OUT+16, 2)
            msg = "-"
            if 0x2c49c9a in m.trace:
                size, ptr, length = struct.unpack("<3Q", mem.bytes_at(OUT+24, 24))
                require(size == length == 46, "message length")
                msg = mem.bytes_at(ptr, size).hex()
                held.add(ptr)
            result = f"{tag} {msg}"
        require(set(m.allocations)-m.freed == held, "allocation balance")
        return result

    first = disable()
    second = disable() if first == "418 -" else "- -"
    state = mem.read(ROW+0x468, 1)
    after = bytearray(mem.bytes_at(ROWS, 0xa20))
    after[0x510+0x468] = disabled
    require(after == before and mem.bytes_at(TREE, 0x600) == nodes, "unrelated write")
    counts = []
    if first != "panic -":
        for ns in (499, 500, 501):
            mem.put_bytes(OWN+0x60, struct.pack("<3I", END_DAY, 60, ns))
            for flag in (0, 1):
                counts.append(m.run(SELECT, {x.RDI: 0, x.RSI: OWN, x.RDX: SCHEMA+0x70, x.RCX: flag}))
    return " ".join(map(str, [first, second, state, *counts]))


def cases():
    for name in [b"abc", b"ABC", b"", b"abc:A", b"x"*100, b"x"*101, "金".encode()*34]:
        for mode in range(4):
            for disabled in range(4):
                for n in (0, 2):
                    yield name, mode, disabled, n, [10000], 1
    for n in [0, 1, 2, 3, 5, 6, 10, 11, 12, 16, 22, 23, 35]:
        for mode in (0, 1):
            for missing in range(-1, n):
                keys = list(range(10000, 10000+n))
                if missing >= 0:
                    keys[missing] = 10999
                    keys.sort()
                yield b"abc", mode, 0, n, keys, 1
    for pdi in [0, 2, MAX//10000, MAX//10000+1, MAX]:
        for n in [0, 1, 6]:
            keys = [10000*pdi+i for i in range(n)] if pdi <= MAX//10000 else []
            yield b"abc", 0, 0, n, keys, pdi


def encode(row):
    name, mode, disabled, n, keys, pdi = row
    return " ".join(map(str, [mode, disabled, n, name.hex() or "_", pdi, *keys]))


def controls(image, rows, outputs):
    changes = {}
    for at, old, new in [(0x2c479a0, 100, 99), (0x2c4830e, 19, 12), (0x2c48366, 0x74, 0x75),
                         (0x2c49c68, 0x10, 0x11), (0x2c49c6f, 0x50, 8), (0x2c49c98, 0x75, 0x74),
                         (0x2c49cda, 0xf0, 0xf1), (0x2c4b086, 1, 2), (0x243ca96, 0x74, 0x75),
                         (0x292df87, 3, 2), (0x292df8c, 1, 2), (0x292df92, 0x75, 0x74),
                         (0x292df98, 0x64, 0x60)]:
        require(h.blob(image, at, 1)[0] == old, f"mutation source {at:#x}")
        m = configure(image, {at: new})
        for i, case in enumerate(rows):
            value = evaluate(m, case, 1)
            if value != outputs[i]:
                changes[hex(at)] = dict(case=i, old=old, new=new, original=outputs[i], changed=value)
                break
        else:
            raise ValueError(f"missed {at:#x}")
    return changes


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--save", action="store_true")
    args = parser.parse_args()
    image = x.load_image(expected=TARGET)
    binary, code = build()
    record = bind(image, code)
    rows = list(cases())
    inputs = "".join(encode(case)+"\n" for case in rows)
    rust = subprocess.check_output([binary], input=inputs, text=True).splitlines()
    require(len(rust) == len(rows), "Rust rows")
    m = configure(image)
    target, counts, visits = [], Counter(), Counter()
    for i, row in enumerate(rows):
        for layout in (0, 1):
            observed = evaluate(m, row, layout)
            require(observed == rust[i], f"case {i}, layout {layout}, {row}, got {observed}, Rust {rust[i]}")
            target.append(observed)
            counts[observed.split()[0]] += 1
            for at in (h.CALLER, 0x446af70, 0x469e170, MUT, GET, 0x243caa9, 0x2c4b080,
                       0x2c4c701, 0x2c49c9a):
                visits[hex(at)] += at in m.trace
    print("node #115", TARGET, flush=True)
    print(len(rows), "cases", len(target), "comparisons", dict(counts), "zero mismatches", flush=True)
    print("comparisons reaching each PC", dict(visits), flush=True)
    streams = {}
    for name, text in [("inputs", inputs), ("rust", "\n".join(rust)), ("target", "\n".join(target))]:
        (OUTDIR/(name+".txt")).write_text(text)
        streams[name] = digest(text.encode())
    fdes = {}
    for start in sorted(REAL | {h.CALLER, WRITER}):
        _, end = image.exact_fde(start)
        seen = sum(start <= pc < end for pc in m.seen)
        if seen or start == WRITER:
            fdes[hex(start)] = dict(end=hex(end), visited=seen, sha256=digest(h.blob(image, start, end-start)))
    result = dict(node115_sha256=TARGET, fdes=fdes, streams=streams, counts=dict(counts),
                  reached=dict(visits), cases=len(rows), comparisons=len(target), mismatches=0,
                  mutations=controls(image, rows, rust))
    for name, body in [("records.json", result),
                       ("bindings.json", dict(node115_sha256=TARGET, records=[record])),
                       ("rebuilt.hex", code.hex())]:
        text = (body if isinstance(body, str) else json.dumps(body, sort_keys=True, indent=2))+"\n"
        path = HERE/name
        if args.save:
            path.write_text(text)
        require(path.read_text() == text, f"drift in {name}")
    print(len(fdes), "bound FDEs including writer,", len(result["mutations"]), "behavioral controls")


if __name__ == "__main__":
    main()
