"""Compare the #115 stake cursor FDEs, jump tables and returned items offline."""
from collections import Counter
from pathlib import Path
import argparse
import json
import random
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
WORK = ROOT / "work/exchange115"
sys.path[:0] = [str(ROOT / "tools"), str(HERE.parent / "RE-002-node115-std-census")]
import x86_115 as x
from elf_index import sections
from byte_progress import compare, digest, require
from census import object_functions

TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
# End, owner offset, collector, count, cleanup, multiplier table.
SINGLE = 0x294ceb0
ENTRIES = {
    SINGLE: (0x294cfbe, 0xb9a, 0x235a050, 0x2c58c70, 0x29ec3c0, 0x602d1c),
    0x543ef80: (0x543f08b, 0x170a, 0x5b9c890, 0x5b05740, 0x5630000, 0x64ab8b0),
    0x543ffc0: (0x54400cb, 0xb9a, 0x5b7a610, 0x5b05e00, 0x5630000, 0x64ab8b0),
}
ROWS = (0x457d00, 0x457b00, 0x457f00, 0x457d00)
PANIC, LOCATION, RESUME = 0x64df520, 0x64914f0, 0x63f0a50
MAX = 2**64-1
PROBE = (HERE / "cursor.rs").relative_to(ROOT)
RUSTC = ["rustc", "+1.95.0", "--edition=2021", "--crate-name=cursor", "--emit=obj,link",
         "-Crelocation-model=pie", "-Ccodegen-units=1", "-Copt-level=3", "-Coverflow-checks=yes"]


def blob(image, at, size):
    start = image.offset(at)
    return image.blob[start:start+size]


def payload(data, sec):
    return data[sec["offset"]:sec["offset"]+sec["size"]]


def rel32(data, at, offset):
    return at + offset + 4 + struct.unpack_from("<i", data, offset)[0]


def anchors(image):
    records = {}
    starts = set(ENTRIES)
    for start, (end, _, collector, count, cleanup, _) in ENTRIES.items():
        require(image.exact_fde(start) == (start, end), "cursor FDE")
        starts.update((collector, count, cleanup))
        for off in (0x20, 0x118):
            raw = blob(image, collector+off, 5)
            require(raw[0] == 0xe8 and rel32(raw, collector+off, 1) == start, "incoming call")
    for start in sorted(starts):
        _, end = image.exact_fde(start)
        code = x.decode_range(image, start, end)
        records[hex(start)] = dict(end=hex(end), instructions=len(code),
                                   sha256=digest(blob(image, start, end-start)))
    require(image.relative()[LOCATION] == 0x43f0ec, "source path")
    require(struct.unpack("<QII", blob(image, LOCATION+8, 16)) == (36, 5, 62), "line and column")
    require(blob(image, 0x43f0ec, 36) == b"l1/src/exchange/stake_requirement.rs", "location text")
    require(image.relative()[PANIC] == 0x1681da0, "panic address")
    message = blob(image, 0x1681da7, 7)
    require(message[:3] == b'\x48\x8d\x3d' and rel32(message, 0x1681da7, 3) == 0x46eadd,
            "panic message reference")
    require(blob(image, 0x46eadd, 28) == b"attempt to add with overflow", "panic type")
    plt = blob(image, RESUME, 6)
    require(plt[:2] == b'\xff\x25' and rel32(plt, RESUME, 2) == 0x64ee178, "resume PLT")
    rels = struct.iter_unpack("<QQq", payload(image.blob, image.named[".rela.plt"]))
    (info, addend), = [(info, addend) for at, info, addend in rels if at == 0x64ee178]
    require(info & 0xffffffff == 7 and addend == 0, "resume import")
    off = image.named[".dynsym"]["offset"] + 24*(info >> 32)
    name = struct.unpack_from("<I", image.blob, off)[0] + image.named[".dynstr"]["offset"]
    require(image.blob[name:name+15] == b"_Unwind_Resume\0", "import symbol")
    return records


def build(name, paired, tuned=True):
    lib = WORK / "build/release"
    out = WORK / ("cursor-"+name)
    out.mkdir(parents=True, exist_ok=True)
    cfg = ["--cfg", "paired"] if paired else []
    flags = ["-Cllvm-args=-tail-merge-threshold=2"] if tuned else []
    subprocess.run([*RUSTC, *flags, "--extern", f"exchange={lib}/libexchange.rlib",
                    "-L", f"dependency={lib}/deps", *cfg, PROBE, "--out-dir", out],
                   check=True, cwd=ROOT)
    obj = (out / "cursor.o").read_bytes()
    entries = {}
    for symbols, body, _ in object_functions(obj):
        if any("6cursor15Cursor$LT$_$GT$4step17h" in s for s in symbols):
            symbol, = symbols
            offset = struct.unpack_from("<I", body, 0x9f)[0]
            start, = [a for a, row in ENTRIES.items() if (a != SINGLE) == paired and row[1] == offset]
            require(start not in entries, "duplicate step")
            entries[start] = (body, obj, symbol, out / "cursor")
    require(len(entries) == 1+paired, "number of functions")
    return entries


class Object:
    """Follow section-symbol references from code through the local price table."""
    def __init__(self, data):
        self.secs = sections(data)
        self.parts = {s["name"]: payload(data, s) for s in self.secs}

    def refs(self, section):
        strings, symbols = self.parts[".strtab"], self.parts[".symtab"]
        for off, info, add in struct.iter_unpack("<QQq", self.parts[".rela"+section]):
            name, _, _, index, value, _ = struct.unpack_from("<IBBHQQ", symbols, 24*(info >> 32))
            sym = strings[name:strings.index(0, name)].decode()
            target = self.secs[index]["name"]
            yield off, info & 0xffffffff, add, sym or target, target, value

    def table(self, section, relative):
        rows = []
        width = 4 if relative else 8
        require(self.parts[section] == bytes(4*width), "table length")
        for i, (off, kind, add, _, target, value) in enumerate(self.refs(section)):
            require((off, kind) == (i*width, 2 if relative else 1), "price relocation")
            start = value+add-(off if relative else 0)
            require(start >= 0 and target.startswith(".rodata"), "price data section")
            rows.append(self.parts[target][start:start+32])
        require(len(rows) == 4, "price count")
        return rows

    def location(self, target):
        path = str(PROBE).encode()
        size, line, col = struct.unpack_from("<QII", self.parts[target], 8)
        (off, kind, add, _, sec, value), = self.refs(target)
        require((off, kind, size) == (0, 1, len(path)), "location relocation")
        require(self.parts[sec][value+add:value+add+size] == path, "probe path")
        text = (ROOT / PROBE).read_text().splitlines()[line-1]
        require(text[col-1:].startswith("next()"), "caller position")
        return [str(PROBE), line, col]


def table_data(image, address):
    if address == 0x602d1c:
        offsets = struct.unpack("<4i", blob(image, address, 16))
        ptrs = [address+d for d in offsets]
    else:
        ptrs = [image.relative()[address+8*i] for i in range(4)]
    require(tuple(ptrs) == ROWS, "table destinations")
    return [blob(image, at, 32) for at in ptrs]


def bind(image, start, code, obj, symbol, linked):
    end, column, collector, count, cleanup, table = ENTRIES[start]
    require(len(code) == len(linked) == end-start, "wrong extent")
    shift = 3 if start == SINGLE else 0
    expected = [(0x85, 4, count, "count"), (0xa6, 2, table, "table"),
                (0xc1+shift, 4, cleanup, "drop"), (0xe4+shift, 4, cleanup, "drop"),
                (0xf4+shift, 2, LOCATION, "location"), (0xfa+shift, 9, PANIC, "panic"),
                (0x107+shift, 4, RESUME, "resume")]
    masks, bindings = [], []
    cleanup_label = None
    for item, want in zip(obj.refs(".text."+symbol), expected, strict=True):
        off, kind, add, label, target, value = item
        offset, typ, dest, role = want
        require((off, kind, add, value) == (offset, typ, -4, 0), "source operand")
        require(rel32(linked, start, off) == dest, "destination")
        opcode = {2: b'\x48\x8d\x15' if role == "table" else b'\x48\x8d\x3d',
                  4: b'\xe8', 9: b'\xff\x15'}[kind]
        require(linked[off-len(opcode):off] == opcode, "opcode")
        item = dict(role=role, offset=off, target=hex(dest))
        if role == "table":
            rows = obj.table(target, start == SINGLE)
            require(rows == table_data(image, table), "price values")
            item.update(addresses=list(map(hex, ROWS)), values=[struct.unpack("<4Q", r) for r in rows])
        elif role == "location":
            item.update(probe=obj.location(target), native=["l1/src/exchange/stake_requirement.rs", 5, 62])
        elif role in ("drop", "count"):
            if role == "drop":
                require("cursor..Failure" in label and "4drop17h" in label, "drop helper")
                require(cleanup_label is None or label == cleanup_label, "shared helper")
                cleanup_label = label
            else:
                require("6cursor5count17h" in label, "unit helper")
            helper = obj.parts[target]
            target_size = image.exact_fde(dest)[1]-dest
            require(len(helper) != target_size, "revisit helper comparison")
            item.update(source_bytes=len(helper), source_sha256=digest(helper),
                        target_bytes=target_size, helper_identity=False)
        elif role == "panic":
            require(label.endswith("panic_const_add_overflow"), "overflow panic")
            item.update(callee=hex(image.relative()[PANIC]))
        else:
            require(label == "_Unwind_Resume", "resume name")
        bindings.append(item)
        masks.append(dict(offset=off, width=4, kind=kind, addend=-4))
    result = compare(code, linked, masks)
    require(result["relocation_qualified"], "instruction")
    return dict(start=start, end=end, source_body_sha256=digest(code),
                target_body_sha256=digest(linked), target_hex=linked.hex(),
                chain_byte=hex(column), calls=[hex(collector+i) for i in (0x20, 0x118)],
                relocations=masks, bindings=bindings, comparison=result)


def controls(image, start, code, obj, symbol, linked, record):
    checks = {}
    for off in [0x0c, 0x2b, 0x38, 0x55, 0x84, 0x94, 0x9f, 0xa4, 0xb1, 0xd2,
                *(r["offset"] for r in record["relocations"])]:
        changed = bytearray(linked)
        changed[off] ^= 1
        try:
            bind(image, start, code, obj, symbol, changed)
        except ValueError as e:
            expected = "opcode" if off in (0x84, 0xa4) else "destination" if off in [
                r["offset"] for r in record["relocations"]] else "instruction"
            require(str(e) == expected, f"mutation reason {e}")
            checks[hex(off)] = str(e)
        else:
            raise ValueError("missed mutation")

    table = list(obj.refs(".text."+symbol))[1][4]
    _, _, _, _, sec, value = next(obj.refs(table))
    original = obj.parts[sec]
    damaged = bytearray(original)
    damaged[value] ^= 1
    obj.parts[sec] = bytes(damaged)
    try:
        bind(image, start, code, obj, symbol, linked)
    except ValueError as e:
        require(str(e) == "price values", "table control")
        checks["source price"] = str(e)
    else:
        raise ValueError("missed price mutation")
    finally:
        obj.parts[sec] = original
    return checks


def identity(image):
    lib = WORK / "build"
    subprocess.run(["cargo", "+1.95.0", "build", "--offline", "--locked", "--release", "-j3",
                    "--manifest-path", "src/exchange/Cargo.toml", "--target-dir", lib], check=True, cwd=ROOT)
    entries = build("single", False) | build("paired", True)
    repeats = build("single2", False) | build("paired2", True)
    baseline = build("base-single", False, False) | build("base-paired", True, False)
    bodies, records, negatives, mutations = bytearray(), [], {}, {}
    for start in ENTRIES:
        code, obj, symbol, _ = entries[start]
        linked = blob(image, start, ENTRIES[start][0]-start)
        for index, (body, data, sym, _) in enumerate([entries[start], repeats[start]]):
            source = Object(data)
            result = bind(image, start, body, source, sym, linked)
            if index:
                require(result == first and body == code, "second object")
            else:
                first = result
        mutations[hex(start)] = controls(image, start, code, Object(obj), symbol, linked, first)
        first["source_offset"] = len(bodies)
        bodies.extend(code)
        records.append(first)
        other = baseline[start][0]
        require(len(other) != len(linked), "review default threshold")
        negatives[hex(start)] = dict(source_hex=other.hex(), source_bytes=len(other), target_bytes=len(linked),
                                     status="default tail merge threshold, extent mismatch", masks=[])
        print(hex(start), "raw", first["comparison"]["raw_equal_bytes"], "/", len(code),
              "outside relocations", first["comparison"]["equal_non_relocation_bytes"],
              "mutations", len(mutations[hex(start)]), "default size", len(other), flush=True)
    return entries, dict(target_sha256=TARGET, fdes=anchors(image), records=records,
                         mutations=mutations, negatives=negatives), bytes(bodies)


def cases(image):
    # Count is a controlled return at the actual out-of-line call.
    rng = random.Random(115294)
    for i, raw in enumerate(table_data(image, 0x602d1c)):
        for col, price in enumerate(struct.unpack("<4Q", raw)):
            edge = MAX//price
            for extra in range(5):
                for count in (0, 1, edge-2, edge-1, edge, edge+1, MAX-1, MAX):
                    for old in (0xc5, 0x1a2):
                        yield i, 0, extra, col, rng.randrange(256), rng.randrange(2), count, old
    for i in [0, 1, 2, 3, 4, 5, 6, MAX-1, MAX]:
        for back in [0, 1, 2, 3, 4, MAX-1, MAX]:
            yield i, back, 4, 2, 0, 0, 1, 0x1a2
    for _ in range(600):
        yield (rng.randrange(7), rng.randrange(5), rng.randrange(5), rng.randrange(4),
               rng.randrange(256), rng.randrange(2), rng.getrandbits(36), rng.choice([0xc5, 0x1a2]))


def evaluate(image, start, inputs):
    _, column, _, count, cleanup, table = ENTRIES[start]
    m = x.Machine(image)
    mem = m.memory
    owner = x.HEAP_BASE
    cur, out, who, bonus, flag = [owner+v for v in (0x2000, 0x2100, 0x2200, 0x2300, 0x2400)]
    mem.statics[PANIC] = image.relative()[PANIC]
    if table != 0x602d1c:
        for i in range(4):
            at = table+8*i
            mem.statics[at] = image.relative()[at]

    def provide(cpu):
        require(cpu.regs[x.RDI] == front and cpu.regs[x.RSI] == owner, "helper owner or kind")
        require(mem.bytes_at(cpu.regs[x.RDX], 20) == key and cpu.regs[x.RCX] == selector, "helper inputs")
        require(mem.read(cur+32, 8) == front+1, "cursor write order")
        queried.append(1)
        cpu.regs[x.RAX] = base

    def panic(cpu):
        require(cpu.regs[x.RDI] == LOCATION, "panic Location")
        raise x.Panicked()

    m.slots = {mem.statics[PANIC]: panic}
    m.calls = {count: provide}
    m.real = {cleanup}
    lines, counts = [], Counter()
    for front, back, extra, chain, seed, selector, base, old in inputs:
        mem.reset(0x2500)
        mem.write(owner+column, 1, chain)
        mem.write(bonus, 1, extra)
        mem.write(flag, 1, selector)
        key = bytes((seed+i) & 255 for i in range(20))
        mem.put_bytes(who, key)
        mem.put_bytes(cur, struct.pack("<6Q", bonus, owner, who, flag, front, back))
        mem.write(out, 2, old)
        queried = []
        try:
            tag = m.run(start, {x.RDI: cur, x.RSI: owner+0x1f00, x.RDX: out})
            require(tag in (0, 1, 2), "cursor result")
        except x.Panicked:
            tag = 3
        require(len(queried) == int(tag in (0, 1)), "query count")
        require(mem.read(cur+40, 8) == back, "back cursor preserved")
        payload = m.regs[x.RDX] if tag == 1 else "-"
        counts[tag] += 1
        lines.append(f"{mem.read(cur+32, 8)} {tag} {mem.read(out, 2)} {payload}")
    require(cleanup in m.seen and set(counts) == {0, 1, 2, 3}, "all exits and cleanup")
    return lines, counts


def differential(image, entries):
    stats = {}
    inputs = list(cases(image))
    for start in ENTRIES:
        column = ENTRIES[start][1]
        target, counts = evaluate(image, start, inputs)
        text = "".join(" ".join(map(str, [column, *row]))+"\n" for row in inputs)
        rust = subprocess.check_output([entries[start][-1]], input=text, text=True)
        paths = {}
        for key, data in [("input", text), ("target", "\n".join(target)+"\n"), ("rust", rust)]:
            (WORK / f"cursor-{start:x}.{key}").write_text(data)
            paths[key] = digest(data.encode())
        for i, (a, b) in enumerate(zip(target, rust.splitlines(), strict=True)):
            require(a == b, f"{start:x} input {inputs[i]} target {a} Rust {b}")
        require(paths["target"] == paths["rust"], "raw result streams")
        stats[hex(start)] = dict(cases=len(inputs), errors=counts[0], values=counts[1],
                                 terminal=counts[2], overflow_guard=counts[3], mismatches=0, sha256=paths)
        print(hex(start), len(inputs), "cases, zero mismatches", dict(counts), flush=True)
    return stats


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--save", action="store_true")
    args = parser.parse_args()
    image = x.load_image(expected=TARGET)
    entries, record, bodies = identity(image)
    record["differential"] = differential(image, entries)
    outputs = {"bindings.json": json.dumps(record, indent=2, sort_keys=True)+"\n",
               "rebuilt.hex": bodies.hex()+"\n"}
    for filename, data in outputs.items():
        if args.save:
            (HERE / filename).write_text(data)
        require((HERE / filename).read_text() == data, f"packet mismatch {filename}")
    print("Node #115", TARGET, "stake cursor verified")


if __name__ == "__main__":
    main()
