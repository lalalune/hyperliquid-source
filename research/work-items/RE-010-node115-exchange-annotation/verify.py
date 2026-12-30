"""Node #115 setPerpAnnotation. Offline comparison of dispatcher arm 15 and Rust."""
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
OUTDIR = WORK/"annotation"
sys.path.insert(0, str(ROOT / "tools"))
import x86_115 as x
from byte_progress import digest, require

source = HERE.parent / "RE-010-node115-exchange-halt/verify.py"
spec = importlib.util.spec_from_file_location("halt", source)
h = importlib.util.module_from_spec(spec)
spec.loader.exec_module(h)
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
require(TARGET == h.TARGET, "dispatcher digest")
OWN, OUT, ACTION, ROWS = h.OWN, h.OUT, h.ACTION, h.ROWS
DEX, DATA, NAMES, KEYS = OWN+0x20000, OWN+0x21000, OWN+0x22000, OWN+0x23000
TABLE = DEX+0x200+0x1e0
VALIDATE, DEADLINE, ENTRY, INSTALL = 0x3be2390, 0x3be11d0, 0x2db8650, 0x2421010
REAL = h.REAL | {0x446aef0, 0x42017d0, VALIDATE, DEADLINE, ENTRY, INSTALL, 0x2425280,
                 0x3d5c180, 0x3d5ccf0, 0x3d3ae00, 0x2c98a60, 0x2c9cf60,
                 0x24ca3d0, 0x24bd3b0, 0x2437680, 0x24e4a70}
DATE = h.DATE
DAY2 = h.gate.spot.date_from_day(h.gate.spot.year_start(2024)+1)
NOW, BEFORE = (DAY2, 60, 500), (DATE, 60, 500)
OLD = (b"old", b"first", b"name", [b"k"])
NEW = (b"new", b"desc", b"display", [b"k1", b"k2"])
NIL = 1 << 63


def configure(image, patches=None):
    m = h.configure(image, patches)
    m.real = REAL
    mem = m.memory
    for slot, dest in [(0x64e7c60, 0x446aef0), (0x64e7c70, VALIDATE),
                       (0x64e7c78, DEADLINE), (0x64e6b10, 0x42017d0)]:
        require(image.relative()[slot] == dest, "dispatcher slot")
        mem.statics[slot] = dest

    def alloc(cpu):
        size = cpu.regs[x.RDI]
        require(0 < size < 0x400, f"allocation {size}")
        cpu.regs[x.RAX] = reserve(cpu, size)

    def release(cpu):
        ptr, size = cpu.regs[x.RDI], cpu.regs[x.RSI]
        require(ptr in cpu.allocations and cpu.allocations[ptr] == size and ptr not in cpu.freed,
                f"release {ptr:#x} {size}")
        cpu.freed.add(ptr)

    m.slots[mem.statics[0x64df480]] = alloc
    m.slots[mem.statics[0x64df4a0]] = release
    return m


def reserve(m, size):
    p = OWN+0x30000+len(m.allocations)*0x400
    m.allocations[p] = size
    return p


def evaluate(m, case, head):
    coin, fields, previous, now, mode, state = case
    mem = m.memory
    m.allocations, m.freed = {}, set()
    m.trace, m.stages, m.inserted = set(), [], None
    mem.reset(0x84000)

    def words(at, *args):
        mem.put_bytes(at, struct.pack(f"<{len(args)}Q", *args))

    def string(at, data):
        if data is None:
            words(at, NIL, 1, 0)
            return
        ptr = reserve(m, len(data)) if data else 1
        if data:
            mem.put_bytes(ptr, data)
        words(at, len(data), ptr, len(data))

    def pack(at, values):
        category, description, name, keywords = values
        string(at, category)
        string(at+24, description)
        string(at+72, name)
        n = len(keywords)
        base = reserve(m, n*24) if n else 8
        words(at+48, n, base, n)
        for i, word in enumerate(keywords):
            string(base+24*i, word)

    def stamp(at, value):
        mem.put_bytes(at, struct.pack("<III", *value))

    stamp(OWN+0x60, now)
    words(OWN+0x7c8, ROWS, 2)
    words(OWN+0x3ac8, DEX, 2)
    words(DEX+0x1e0, 0, 8, 0, 0)
    words(TABLE, 5, DATA, head, 2+int(previous is not None))
    for j, key in enumerate([10000, 10001, 10002] if previous else [10000, 10002]):
        at = DATA+0x78*((head+j) % 5)
        words(at, key)
        pack(at+8, OLD)
        stamp(at+8+0x60, previous if key == 10001 else BEFORE)
    schema = h.gate.SCHEMAS+0x100
    words(ROWS+0x378, NIL)
    words(ROWS+0x510+0x378, 0)
    words(ROWS+0x510+0x4a0, schema)
    mem.write(ROWS+0x510+0x468, 1, state)
    words(schema, 3, NAMES, 3)
    mem.put_bytes(NAMES, b"abc")
    mem.put_bytes(schema+0x70, h.gate.key(1))
    words(schema+0x50, 1, KEYS, 0, 1)
    words(KEYS, 12 if mode == 2 else 20, KEYS+0x100, 0, 1)
    mem.put_bytes(KEYS+0x108, h.gate.key(3 if mode == 3 else 2))
    mem.write(KEYS+0x1e6, 2, 1)
    mem.put_bytes(h.gate.USER, h.gate.key(1 if mode == 0 else 2))
    for i, names in enumerate([(b"BTC",), (b"abc:B", b"abc:A", b"abc:C")]):
        base = NAMES+0x100+0x200*i
        words(ROWS+0x510*i, len(names), base, len(names))
        words(ROWS+0x510*i+0x50, i)
        for j, name in enumerate(names):
            ptr = base+0x100+32*j
            words(base+32*j, len(name), ptr, len(name))
            mem.put_bytes(ptr, name)
    words(ACTION, 15)
    string(ACTION+32, coin)
    category, description, name, keywords = fields
    string(ACTION+8, name)
    string(ACTION+56, category)
    string(ACTION+80, description)
    base = reserve(m, len(keywords)*24) if keywords else 8
    words(ACTION+104, len(keywords), base, len(keywords))
    for i, word in enumerate(keywords):
        string(base+i*24, word)
    m.regs = [x.POISON]*16
    stop = h.fragment(m, True)
    require(stop in (h.SUCCESS, h.ERROR), "unexpected panic")

    held = set()

    def read_string(at):
        size, ptr, n = struct.unpack("<3Q", mem.bytes_at(at, 24))
        if size == NIL:
            return "-"
        require(size == n, "string length")
        if n:
            held.add(ptr)
            return mem.bytes_at(ptr, n).hex()
        return "_"

    status, message = "418", "-"
    if stop == h.ERROR:
        require(mem.read(OUT, 1) == 15, "error wrapper")
        status = str(mem.read(OUT+16, 2))
        if status == "104" or 0x2c4b774 in m.trace:
            message = read_string(OUT+24)
    result = [status, message]
    cap, ptr, start, n = struct.unpack("<4Q", mem.bytes_at(TABLE, 32))
    require(ptr == DATA and cap == 5 and n in (2, 3), "annotation descriptor")
    require(mem.read(DEX+0x1f8, 8) == 0, "main DEX changed")
    for j in range(n):
        row = ptr+0x78*((start+j) % cap)
        at = row+8
        values = [read_string(at+off) for off in (0, 24, 72)]
        size, vec, count = struct.unpack("<3Q", mem.bytes_at(at+48, 24))
        require(size == count and count <= 2, "keywords")
        if count:
            held.add(vec)
        values.extend(read_string(vec+24*i) for i in range(count))
        result += [str(mem.read(row, 8)), *values, *map(str, struct.unpack("<III", mem.bytes_at(at+96, 12)))]
    live = set(m.allocations)-m.freed
    if m.patches == {0x3be23e6: 15} and live != held:
        # The second category-length test at 0x3be24d9 still uses 16.
        description_ptr = mem.read(ACTION+88, 8)
        require(live-held == {description_ptr} and held <= live, "category mutation leak")
        result.append(f"unreleased-description-{m.allocations[description_ptr]}")
    else:
        require(live == held, "live allocation mismatch")
    return " ".join(result)


def build():
    lib = WORK / "build/release"
    cmd = ["cargo", "+1.95.0", "build", "--locked", "--offline", "--release", "-j3",
           "--message-format=json", "--manifest-path", "src/exchange/Cargo.toml",
           "--target-dir", lib.parent]
    result = subprocess.check_output(cmd, cwd=ROOT, text=True)
    staking, = [f for r in map(json.loads, result.splitlines())
                if r["reason"] == "compiler-artifact" and r["target"]["name"] == "node115_staking"
                for f in r["filenames"] if f.endswith(".rlib")]
    binary = WORK / "annotation-compare"
    subprocess.run(["rustc", "+1.95.0", "--edition=2021", "-O", HERE / "compare.rs",
                    "--extern", f"exchange={lib}/libexchange.rlib", "--extern", f"node115_staking={staking}",
                    "-L", f"dependency={lib}/deps", "-o", binary], check=True, cwd=ROOT)
    return binary


def cases():
    fields = [NEW, (b"", b"", None, []), (b"", b"", b"", [b"", b""]), OLD,
              ("金".encode()*5, "é".encode()*200, "金".encode()*3, ["é".encode()*5]*2)]
    for n in (14, 15, 16):
        fields.append((b"c"*n, *NEW[1:]))
    for n in (399, 400, 401):
        fields.append((NEW[0], b"d"*n, *NEW[2:]))
    for n in (8, 9, 10):
        fields.append((*NEW[:2], b"n"*n, NEW[3]))
    for n in (0, 1, 2, 3):
        fields.append((*NEW[:3], [b"keyword"]*n))
    for n in (9, 10, 11):
        fields.append((*NEW[:3], [b"x"*n, b"b"]))
        fields.append((*NEW[:3], [b"a", b"x"*n]))
    for text, desc, name, keywords in fields:
        for old in (None, BEFORE, NOW):
            for mode in (0, 1):
                yield b"abc:A", (text, desc, name, keywords), old, NOW, mode, 0
    for mode in range(4):
        for state in range(4):
            for coin in [b"BTC", b"abc:A", b"abc:a", b"missing:A", b"x"*101, b"abc:C", b"abc:B"]:
                for fields in [NEW, (b"c"*16, *NEW[1:])]:
                    yield coin, fields, BEFORE, NOW, mode, state
    day, year = h.gate.spot.date_from_day, h.gate.spot.year_start
    for base in (year(-400)+58, year(-1)+364, year(2000)+59, year(2025)-1, year(262143)-1):
        for ns in (500, 1_000_000_500):
            old = day(base), 86399, ns
            for delta in (-1, 0, 1):
                when = ((day(base+1), 86399, 500+delta) if base+1 < year(262143)
                        else (0x7fffd6de, 86399, 999_999_999+delta))
                yield b"abc:A", NEW, old, when, 0, 0
    for when in [(DATE, 61, 500), (DAY2, 59, 500), (DAY2, 60, 499), NOW,
                 (DAY2, 60, 501), (DAY2, 61, 0), (day(year(2024)+2), 0, 0)]:
        yield b"abc:A", NEW, BEFORE, when, 1, 0


def encode(case):
    coin, (category, description, name, keys), prev, now, mode, state = case
    data = [mode, state, *(prev or (0, 0, 0)), *now]
    for field in (coin, category, description, name, *keys):
        data.append("-" if field is None else field.hex() or "_")
    return " ".join(map(str, data))


def binding(image):
    code = lambda at, n: h.blob(image, at, n)
    for table, va in [(0x5fbecc, 0x28c575a), (0x60a7a8, 0x2c478be),
                      (0x60a800, 0x2c4831d), (0x60a848, 0x2c48e18)]:
        require(table+struct.unpack("<i", code(table+15*4, 4))[0] == va, "arm 15")
    for pc, name in [(0x28c576b, b"setPerpAnnotation"), (0x28c57f7, b"coin"),
                     (0x28c581e, b"category"), (0x28c5845, b"description"),
                     (0x28c586c, b"displayName"), (0x28c5893, b"keywords")]:
        target = pc+7+struct.unpack("<i", code(pc+3, 4))[0]
        require(code(target, len(name)) == name, "wire key")
    for at, raw in [(0x28c57a1, "4d8d4620"), (0x28c581a, "4d8d4638"), (0x28c5841, "4d8d4650"),
                    (0x28c5868, "4d8d4608"), (0x28c588f, "4983c668")]:
        require(code(at, 4).hex() == raw, "writer input")
    require(code(0x459ac0, 8) == struct.pack("<d", 86400.0), "delay")
    require(code(0x60e3aa, 44) == b"can only change perp annotation once per day", "reason")


def controls(image, rows, rust):
    changes = {}
    for addr, old, new in [(0x3be23e6, 16, 15), (0x3be23fa, 0x91, 0x90),
                           (0x3be2527, 10, 9), (0x3be25d3, 3, 2), (0x3d3ae3a, 10, 9),
                           (0x3d3aed2, 11, 10), (0x3be131d, 0x92, 0x96), (0x3be12e0, 0x9c, 0x9f),
                           (0x3be1313, 0x92, 0x97), (0x2c4b72f, 0x74, 0x75),
                           (0x2c4b776, 0xf0, 0xf1), (0x2c4831e, 20, 12), (0x3be2684, 0x68, 0x70)]:
        require(h.blob(image, addr, 1)[0] == old, f"byte {addr:#x}")
        m = configure(image, {addr: new})
        for i, case in enumerate(rows):
            observed = evaluate(m, case, 4)
            if observed != rust[i]:
                changes[hex(addr)] = dict(case=i, old=old, new=new, original=rust[i], changed=observed)
                break
        else:
            raise ValueError(f"mutation missed {addr:#x}")
    return changes


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--save", action="store_true")
    args = parser.parse_args()
    image = x.load_image(expected=TARGET)
    binding(image)
    rows = list(cases())
    inputs = "".join(encode(c)+"\n" for c in rows)
    rust = subprocess.check_output([build()], input=inputs, text=True).splitlines()
    require(len(rust) == len(rows), "Rust rows")
    m = configure(image)
    target, counts, edges = [], Counter(), Counter()
    for i, case in enumerate(rows):
        for head in (0, 3, 4):
            observed = evaluate(m, case, head)
            require(observed == rust[i], f"case {i} head {head} {case}, target {observed}, Rust {rust[i]}")
            target.append(observed)
            counts[observed.split()[0]] += 1
            for a in (h.CALLER, 0x469e170, VALIDATE, ENTRY, DEADLINE, INSTALL, 0x2421148, 0x24211b0):
                edges[hex(a)] += a in m.trace
    print("node #115", TARGET, flush=True)
    print(len(rows), "cases", len(target), "comparisons", dict(counts), "0 mismatches", flush=True)
    print("comparisons reaching each PC", dict(edges), flush=True)
    OUTDIR.mkdir(parents=True, exist_ok=True)
    streams = {}
    for name, text in [("inputs", inputs), ("rust", "\n".join(rust)), ("target", "\n".join(target))]:
        (OUTDIR/(name+".txt")).write_text(text, encoding="utf-8")
        streams[name] = digest(text.encode())
    fdes = {}
    for start in sorted(REAL | {h.CALLER, 0x28c5160}):
        _, end = image.exact_fde(start)
        seen = sum(start <= pc < end for pc in m.seen)
        if seen or start == 0x28c5160:
            fdes[hex(start)] = dict(end=hex(end), visited=seen, sha256=digest(h.blob(image, start, end-start)))
    result = dict(node115_sha256=TARGET, fdes=fdes, streams=streams, counts=dict(counts),
                  reached=dict(edges), cases=len(rows), comparisons=len(target), mismatches=0,
                  mutations=controls(image, rows, rust))
    data = json.dumps(result, sort_keys=True, indent=2)+"\n"
    path = HERE/"records.json"
    if args.save:
        path.write_text(data, encoding="utf-8")
    require(path.read_text(encoding="utf-8") == data, "replay record drift")
    print(len(fdes), "bound FDEs including the writer,", len(result["mutations"]), "mutations detected")


if __name__ == "__main__":
    main()
