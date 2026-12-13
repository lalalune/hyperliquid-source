"""Node #115 outcome exchange wrappers, record conversions and address lookup."""
from collections import Counter
import argparse
import importlib.util
import json
from pathlib import Path
import random
import struct
import subprocess

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
WORK = ROOT/"work/exchange115/outcome-layout"
PROBE = HERE.relative_to(ROOT)
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


def load(suffix):
    source = HERE.parent / ("RE-010-node115-exchange-"+suffix) / "verify.py"
    spec = importlib.util.spec_from_file_location(suffix, source)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


m, c = load("outcome-carriers"), load("cursor")
o, x, require, digest = m.o, m.x, m.check, m.digest
require(TARGET == c.TARGET == m.TARGET == o.TARGET, "packet targets")
from byte_progress import compare
FLAGS = ["--edition=2021", "--crate-type=rlib", "-Copt-level=3", "-Coverflow-checks=yes",
         "-Ccodegen-units=1", "-Crelocation-model=pie"]
INSERT, SPLIT, REPORT = 0x51d3200, 0x4c39500, 0x64e4ea8
# PC32 source location, GOTPCREL report, optional GOTPCREL memcmp and PLT32 insert.
OFFSETS = {m.OP: (47, 58, 195, 479), m.PREP: (45, 56, 193, 460), m.USER: (51, 62, 199, 416),
           0x555d0a0: (43, 54, None, 151), 0x555d150: (43, 54, None, 151)}


def build(name):
    directory = WORK/name
    directory.mkdir(parents=True, exist_ok=True)
    args = ["rustc", "+1.95.0", *FLAGS, "--out-dir", directory]
    subprocess.run([*args, PROBE/"diagnostic.rs"], cwd=ROOT, check=True)
    diag = f"diagnostic={directory}/libdiagnostic.rlib"
    subprocess.run([*args, "--emit=obj,link", "--extern", diag, PROBE/"conversion.rs"],
                   cwd=ROOT, check=True)
    data = (directory/"conversion.o").read_bytes()
    archive = directory/"libconversion.rlib"
    member, = [s for s in subprocess.check_output(["ar", "t", archive], text=True).splitlines()
               if s.endswith(".o")]
    require(subprocess.check_output(["ar", "p", archive, member]) == data, "rlib object")
    rows = {}
    for symbols, body, _ in c.object_functions(data):
        symbol = symbols[0]
        if "10conversion6record17h" in symbol:
            start, = [start for start, off, _ in o.ENTRIES if struct.pack("<I", off) in body]
        elif "10conversion4user17h" in symbol:
            start = m.USER
        elif "10conversion7operate17h" in symbol:
            start = m.OP
        elif "10conversion7prepare17h" in symbol:
            start = m.PREP
        else:
            continue
        require(start not in rows, "duplicate Rust symbol")
        rows[start] = (symbol, body)
    require(rows.keys() == OFFSETS.keys(), "function set")
    binary = directory/"compare"
    if name == "first":
        subprocess.run(["rustc", "+1.95.0", "--edition=2021", "-O", "--extern", f"conversion={archive}",
                        "--extern", diag, "-L", f"dependency={directory}", PROBE/"compare.rs", "-o", binary],
                       cwd=ROOT, check=True)
    return rows, c.Object(data), binary


def stream(binary, name, inputs, expected):
    lines = "".join(x+"\n" for x in inputs)
    actual = subprocess.check_output([binary], input=lines, text=True)
    want = "".join(x+"\n" for x in expected)
    paths = {}
    for suffix, text in [("input", lines), ("target", want), ("rust", actual)]:
        (WORK/f"{name}.{suffix}").write_text(text)
        paths[suffix] = digest(text.encode())
    for index, (left, right) in enumerate(zip(expected, actual.splitlines(), strict=True)):
        require(left == right, f"{name} row {index}: expected {left} observed {right}")
    return dict(rows=len(expected), streams=paths)


def conversions(image, binary):
    # Observe code and number of reports directly. The report's owner
    # snapshot is checked against the preceding state on the interpreter.
    rows = [(a, b) for a, b, _ in o.interpret(image)]
    for start in m.ENTRIES:
        rows.extend((a, b) for a, b, _, _ in m.interpret(image, start, m.cases(start)))
    require(len(rows) == 7637, "conversion inputs")
    outputs = []
    for fields, result in rows:
        entry, _, _, _, *before = fields.split()
        parts = result.split()
        start = int(entry, 16)
        payload = start == m.OP or start == m.PREP and parts[0] == str(0x1a2)
        count = 2+int(payload)
        if parts[count] == "1":
            require(parts[count+1:count+4] == ["4", "1", str(len(before))], "report order")
            del parts[count+2:count+4]
        outputs.append(" ".join(parts))
    return stream(binary, "conversions", [a for a, _ in rows], outputs)


class Tree:
    """Repeated insertions into one initially empty address tree."""
    def __init__(self, image, inline, patches=None):
        self.cpu = x.Machine(image, patches)
        self.cpu.real = {m.INSERT, m.SPLIT} if inline else {SPLIT}
        self.inline = inline
        mem = self.memory = self.cpu.memory
        self.alloc = {}
        self.reports = []
        mem.put_bytes(o.OWNER, bytes(0x2000))
        mem.write(o.ARG, 1, 1)
        mem.statics.update({s: image.relative()[s] for s in (0x64df480, REPORT)})
        mem.statics.update({s: s for s in (o.MEMCMP, o.MEMCPY, o.MEMMOVE)})

        def allocate(cpu):
            size = cpu.regs[x.RDI]
            require(size in (0xe8, 0x148), "node size")
            addr = o.LEAF+0x200*len(self.alloc)
            self.alloc[addr] = size
            cpu.regs[x.RAX] = addr

        def move(cpu):
            dst, src, n = (cpu.regs[r] for r in (x.RDI, x.RSI, x.RDX))
            require(n <= 0x148, "copy length")
            mem.copy(dst, src, n)
            cpu.regs[x.RAX] = dst

        def cmp(cpu):
            require(cpu.regs[x.RDX] == 20, "key width")
            a, b = (mem.bytes_at(cpu.regs[r], 20) for r in (x.RDI, x.RSI))
            cpu.regs[x.RAX] = ((a > b)-(a < b)) & x.MASK[8]

        def log(cpu):
            require((cpu.regs[x.RDI], cpu.regs[x.RSI]) == (4, m.LOG), "diagnostic")
            self.reports.append((mem.read(o.OWNER+0x2a8, 1), mem.read(m.TABLE+16, 8)))

        self.cpu.slots = {o.MEMCMP: cmp, o.MEMMOVE: move, o.MEMCPY: move, 0x6355830: allocate,
                          0x4524e40: log}

    def insert(self, key):
        mem = self.memory
        old = mem.read(m.TABLE+16, 8)
        mem.put_bytes(o.ARG+1, key)
        if self.inline:
            self.reports.clear()
            result = self.cpu.run(m.USER, {x.RDI: o.OUT, x.RSI: o.OWNER, x.RDX: o.ARG, x.RCX: 0})
            require(result == o.OUT and mem.read(o.OUT, 2) == 0x155, "rejection")
            require(self.reports == [(1, old)], "diagnostic before insertion")
            duplicate = int(mem.read(m.TABLE+16, 8) == old)
        else:
            # The helper accepts a standalone key with no preceding option tag.
            mem.put_bytes(o.ARG+0x40, key)
            duplicate = self.cpu.run(INSERT, {x.RDI: m.TABLE, x.RSI: o.ARG+0x40}) & 255
        return duplicate, mem.read(m.TABLE+16, 8), mem.read(m.TABLE+8, 8)

    def check_tree(self, expected):
        mem, seen = self.memory, set()
        root, height = mem.read(m.TABLE, 8), mem.read(m.TABLE+8, 8)

        def walk(addr, level, parent=0, edge=0):
            require(addr not in seen and self.alloc.get(addr) == (0x148 if level else 0xe8), "node")
            seen.add(addr)
            require(mem.read(addr, 8) == parent, "parent")
            if parent:
                require(mem.read(addr+0xe4, 2) == edge, "edge")
            count = mem.read(addr+0xe6, 2)
            require((5 if parent else 1) <= count <= 11, "occupancy")
            for index in range(count+1):
                if level:
                    child = mem.read(addr+0xe8+8*index, 8)
                    yield from walk(child, level-1, addr, index)
                if index < count:
                    yield mem.bytes_at(addr+8+20*index, 20)

        require(height <= 4 and list(walk(root, height)) == sorted(expected), "sorted keys")
        require(seen == self.alloc.keys(), "allocated nodes")


def tree_stream(image, binary):
    rng = random.Random(115555)
    keys = [i.to_bytes(20, "big") for i in range(1, 681)]
    keys += [rng.randbytes(20) for _ in range(640)]
    keys += list(reversed(keys[::4]))
    args, outputs = ["insert "+k.hex() for k in keys], []
    traces = []
    for inline in (False, True):
        tree, expected, changes = Tree(image, inline), set(), []
        levels, visits = [], Counter()
        for i, key in enumerate(keys):
            old = len(tree.alloc)
            duplicate, length, height = tree.insert(key)
            require(duplicate == (key in expected), "duplicate result")
            expected.add(key)
            require(length == len(expected), "key count")
            if height not in levels:
                levels.append(height)
                changes.append([i+1, height])
            if old != len(tree.alloc) or i % 64 == 0 or i+1 == len(keys):
                tree.check_tree(expected)
            visits[height] += 1
            if not inline:
                outputs.append(f"{duplicate} {length}")
        traces.append(dict(level_changes=changes, counts=dict(visits),
                           allocations=dict(Counter(tree.alloc.values()))))
    require(traces[0] == traces[1] and levels == [0, 1, 2, 3], "tree height history")
    corrupt = Tree(image, False, {INSERT+0xc5: 0})
    require(c.blob(image, INSERT+0xc5, 1) == b"\x01", "duplicate immediate")
    corrupt.insert(keys[0])
    require(corrupt.insert(keys[0])[:2] == (0, 1), "duplicate mutation")
    return dict(**stream(binary, "keys", args, outputs), traces=traces, distinct=len(expected),
                duplicate_control=dict(at=hex(INSERT+0xc5), original=1, changed=0, length=1))


def location(obj, section):
    n, line, col = struct.unpack_from("<QII", obj.parts[section], 8)
    (off, kind, add, _, data, val), = obj.refs(section)
    path = str(PROBE/"conversion.rs").encode()
    require((off, kind, n) == (0, 1, len(path)), "source location pointer")
    require(obj.parts[data][val+add:val+add+n] == path, "source location path")
    text = (HERE/"conversion.rs").read_text().splitlines()[line-1]
    require(text[col-1:].startswith("diagnostic::report(4)"), "source diagnostic")
    return [path.decode(), line, col]


def bind(image, start, target, obj, function):
    symbol, code = function
    _, end = image.exact_fde(start)
    require(len(code) == len(target) == end-start, "complete FDE")
    loc, report, cmp, insert = OFFSETS[start]
    if cmp:
        call = m.ENTRIES[start][1]
        slots = [(loc, 2, "location", m.LOG), (report, 9, "report", REPORT),
                 (cmp, 9, "memcmp", o.MEMCMP), (insert, 4, "insert_entry", m.INSERT)]
    else:
        call, = [site for at, _, site in o.ENTRIES if at == start]
        slots = [(loc, 2, "location", o.LOG), (report, 9, "report", REPORT),
                 (insert, 4, "insert", INSERT)]
    masks, bindings = [], []
    for ref, want in zip(obj.refs(".text."+symbol), slots, strict=True):
        off, kind, add, name, section, value = ref
        at, typ, role, va = want
        require((off, kind, add, value) == (at, typ, -4, 0), "object relocation")
        op = {"location": b"\x48\x8d\x35", "report": b"\xff\x15",
              "memcmp": b"\x4c\x8b\x25"}.get(role, b"\xe8")
        require(target[off-len(op):off] == op, "opcode")
        require(c.rel32(target, start, off) == va, "destination")
        row = dict(offset=off, role=role, destination=hex(va))
        if role == "location":
            row.update(source=location(obj, section), target=image.location(va, image.relative()))
        elif role == "report":
            require("10diagnostic6report17h" in name, "diagnostic function")
            row.update(callee=hex(image.relative()[va]), helper_identity=False)
        elif role == "memcmp":
            require(name == "memcmp", "comparison import")
        else:
            if role == "insert":
                require("10conversion6insert17h" in name, "local insertion")
            else:
                require("VacantEntry" in name and "12insert_entry17h" in name, "vacancy")
            helper = obj.parts[section]
            size = image.exact_fde(va)[1]-va
            require(len(helper) != size, "revisit helper")
            row.update(source_bytes=len(helper), target_bytes=size, helper_identity=False,
                       source_sha256=digest(helper), target_sha256=digest(c.blob(image, va, size)))
        masks.append(dict(offset=off, width=4, kind=kind, addend=-4))
        bindings.append(row)
    result = compare(code, target, masks)
    require(result["relocation_qualified"], "instruction")
    return dict(start=start, end=end, call=hex(call), source_body_sha256=digest(code),
                target_body_sha256=digest(target), target_hex=target.hex(),
                comparison=result, relocations=masks, bindings=bindings)


def controls(image, start, target, obj, function):
    checks = {}
    lea, report, cmp, insert = OFFSETS[start]
    fields = [off for off in OFFSETS[start] if off]
    ops = [lea-1, report-1, insert-1]
    if cmp:
        ops.append(cmp-1)
    # End of the flag store, report code, option test, zero mask and
    # owner displacement, plus input tests and the live return.
    mask, = [i+1 for i in range(len(target)) if target[i:i+5] == b"\x3d\xff\xff\x00\x00"]
    owner = 0x16e8 if start == 0x555d150 else 0xb78
    index = target.index(struct.pack("<I", owner))
    tag = target.index(b"\x55\x01", insert+4)
    condition = {m.PREP: 0x16, m.OP: 0x17, m.USER: 0x16}.get(start, 0x0e)
    extra = {m.PREP: [0x157, 0x184], m.OP: [0x157, 0x1f4], m.USER: [0x1c]}.get(start, [0x14])
    for off in [condition, lea-4, report-6, report+7, mask, index, tag, *extra, *ops, *fields]:
        changed = bytearray(target)
        changed[off] ^= 1
        try:
            bind(image, start, changed, obj, function)
        except ValueError as err:
            expected = "destination" if off in fields else "opcode" if off in ops else "instruction"
            require(str(err) == expected, f"mutation {off:#x} failed for {err}")
            checks[hex(off)] = expected
        else:
            raise ValueError(f"missed corruption {off:#x}")
    return checks


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--save", action="store_true")
    args = parser.parse_args()
    image = x.load_image(expected=TARGET)
    print("Linux node #115", digest(image.blob), flush=True)
    m.bindings(image)
    for entry in (m.LOG, o.LOG):
        require(image.location(entry, image.relative()) ==
                ("l1/src/exchange/impl_outcome.rs", 355, 50), "native diagnostic")
    rows, obj, binary = build("first")
    second, obj2, _ = build("second")
    source, records, controls_by_start = bytearray(), [], {}
    for start in OFFSETS:
        _, end = image.exact_fde(start)
        target = c.blob(image, start, end-start)
        record = bind(image, start, target, obj, rows[start])
        require(record == bind(image, start, target, obj2, second[start]), "object drift")
        record["instructions"] = len(x.decode_range(image, start, end))
        record["source_offset"] = len(source)
        source.extend(rows[start][1])
        records.append(record)
        checks = controls(image, start, target, obj, rows[start])
        controls_by_start[hex(start)] = checks
        result = record["comparison"]
        print(hex(start), "raw", result["raw_equal_bytes"], "/", end-start,
              "outside relocations", result["equal_non_relocation_bytes"], "/", result["non_relocation_bytes"],
              "corruptions", len(checks), flush=True)
    conversions_result = conversions(image, binary)
    print(conversions_result["rows"], "Rust and interpreter comparisons, zero differences", flush=True)
    trees = tree_stream(image, binary)
    print(trees["rows"], "insertions per path,", trees["distinct"], "distinct keys,",
          "height changes", trees["traces"][0]["level_changes"], "duplicate control detected", flush=True)
    outputs = {"rebuilt.hex": source.hex()+"\n"}
    for name, values in [
        ("bindings.json", dict(flags=[*FLAGS, "--emit=obj,link"], records=records,
                               source_hashes={p.name: digest(p.read_bytes()) for p in sorted(HERE.glob("*.rs"))},
                               mutations=controls_by_start)),
        ("replay.json", dict(conversions=conversions_result, trees=trees)),
    ]:
        outputs[name] = json.dumps(dict(node115_sha256=TARGET, **values), sort_keys=True, indent=2)+"\n"
    for name, value in outputs.items():
        if args.save:
            (HERE/name).write_text(value)
        require((HERE/name).read_text() == value, f"drift in {name}")


if __name__ == "__main__":
    main()
