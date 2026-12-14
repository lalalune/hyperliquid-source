"""Linux #115 stake amount collection, overflow and the gate's sum."""
import argparse
from collections import Counter
import importlib.util
import json
from pathlib import Path
import random
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
WORK = ROOT / "work/exchange115"
OUTDIR = WORK/"collector"
sys.path[:0] = [str(ROOT/"tools"), str(HERE.parent/"RE-002-node115-std-census")]
from census import object_functions
from byte_progress import digest, require
import x86_115 as x


def load(suffix):
    path = HERE.parent / ("RE-010-node115-exchange-"+suffix) / "verify.py"
    spec = importlib.util.spec_from_file_location(suffix, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


c, v = load("cursor"), load("stake-inputs")
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
require(c.TARGET == v.TARGET == TARGET, "packet digest")
MAX, SELECT = 2**64-1, 0x2c58c70
REPORT, SITE = 0x64e4ea8, 0x643b3e0
ALLOC, FREE = 0x64df480, 0x64df4a0
SLOT, CUR, EXTRA, FLAG = [v.OWN+n for n in (0x14000, 0x14100, 0x14200, 0x14300)]


def build():
    lib = WORK/"build/release"
    subprocess.run(["cargo", "+1.95.0", "build", "--locked", "--offline", "--release", "-j3",
                    "--manifest-path", "src/exchange/Cargo.toml", "--target-dir", lib.parent],
                   cwd=ROOT, check=True)
    binary = OUTDIR/"compare"
    subprocess.run(["rustc", "+1.95.0", "--edition=2021", "-O",
                    "--extern", f"exchange={lib}/libexchange.rlib", "-L", f"dependency={lib}/deps",
                    HERE/"compare.rs", "-o", binary], check=True)
    return binary


def cases(image):
    table = [struct.unpack("<4Q", raw) for raw in c.table_data(image, 0x602d1c)]
    rng = random.Random(115235)
    for chain in range(4):
        prices = [row[chain] for row in table]
        for extra in range(5):
            limits = [MAX//p-int(i == extra) for i, p in enumerate(prices)]
            for counts in [[0]*4, [1]*4, limits, [limits[0], 2, 0, 1], [0, 0, 1, limits[3]]]:
                yield chain, extra, *counts
            for i in range(4):
                for n in [limits[i]-1, limits[i], limits[i]+1, MAX-1, MAX]:
                    row = limits.copy()
                    row[i] = n
                    yield chain, extra, *row
            for _ in range(30):
                yield chain, extra, *(rng.choice([0, 1, n, n+1, rng.randrange(n)]) for n in limits)


def anchors(image):
    c.anchors(image)
    for at, file, line, col in [(SITE, b"l1/src/qtys/mod.rs", 835, 1),
                                 (0x643a778, b"l1/src/exchange/stake_requirement.rs", 5, 62),
                                 (0x64a0de0, b"l1/src/exchange/stake_requirement.rs", 5, 62)]:
        require(c.blob(image, image.relative()[at], len(file)) == file and
                c.blob(image, at+8, 16) == struct.pack("<QII", len(file), line, col), "location")
    for slot, dest in [(REPORT, 0x4524e40), (ALLOC, 0x6355830), (FREE, 0x635de30)]:
        require(image.relative()[slot] == dest, "contract slot")
    require(c.blob(image, 0x2c596ff, 1) == b"\xe8" and
            c.rel32(c.blob(image, 0x2c596ff, 5), 0x2c596ff, 1) == 0x235a050, "gate call")


def configure(image, patches=None):
    m = v.configure(image, patches)
    m.real = (m.real - {SELECT}) | set(c.ENTRIES) | {r[4] for r in c.ENTRIES.values()}
    mem = m.memory
    for i in range(4):
        addr = 0x64ab8b0+8*i
        mem.statics[addr] = image.relative()[addr]

    def units(cpu):
        i = cpu.regs[x.RDI]
        require(i < 4 and cpu.regs[x.RSI] == v.OWN, "category and owner")
        require(mem.bytes_at(cpu.regs[x.RDX], 20) == v.key(1) and cpu.regs[x.RCX] == 0,
                "user and override")
        cpu.events.append(str(i))
        cpu.regs[x.RAX] = cpu.units[i]

    def allocate(cpu):
        require(cpu.regs[x.RDI] == 32 and not cpu.capacity, "amount array")
        cpu.events.append("a")
        cpu.capacity = 4
        cpu.regs[x.RAX] = v.VALUES

    def release(cpu):
        require(cpu.capacity == 4 and (cpu.regs[x.RDI], cpu.regs[x.RSI], cpu.regs[x.RDX]) ==
                (v.VALUES, 32, 0), "amount release")
        cpu.capacity = 0
        cpu.events.append("f")

    def report(cpu):
        cpu.reports.append((cpu.regs[x.RDI], cpu.regs[x.RSI]))
        cpu.events.append("r")

    m.calls = {r[3]: units for r in c.ENTRIES.values()}
    for slot, hook in [(ALLOC, allocate), (FREE, release), (REPORT, report)]:
        m.slots[mem.statics[slot]] = hook
    return m


def prepare(m, case):
    chain, extra, *m.units = case
    v.prepare(m.memory, (extra, chain, 0, 0, 0, [(0, 0, 0)]*2, 1, MAX, 0, []), 0)
    m.events, m.reports, m.capacity, m.required = [], [], 0, "-"


def gate(m, case):
    prepare(m, case)
    m.run(v.GATE, {x.RDI: v.OUT, x.RSI: v.OWN, x.RDX: v.USER, x.RCX: case[1]})
    require(not m.capacity, "unreleased array")
    status = m.memory.read(v.OUT, 2)
    queries = "".join(e for e in m.events if e.isdigit())
    answer = f"{status} {m.required} {queries} {len(m.reports)}"
    if any(row != (0, SITE) for row in m.reports):
        answer += f" unexpected {m.reports}"
    if not m.patches:
        sequence = "0" if len(queries) == 1 else "0a"+queries[1:]+"r"*len(m.reports)+"f"
        require("".join(m.events) == sequence, "gate sequence")
        require((m.required == "-") == (status == 0xc5), "error projection")
        if status != 0xc5:
            require(m.balance == MAX, "balance at comparison")
    return answer


def collector(m, case, entry):
    prepare(m, case)
    mem = m.memory
    _, column, start, _, _, _ = c.ENTRIES[entry]
    mem.write(v.OWN+column, 1, case[0])
    mem.write(SLOT, 2, 0x1a2)
    mem.write(EXTRA, 1, case[1])
    mem.write(FLAG, 1, 0)
    mem.put_bytes(CUR, struct.pack("<7Q", EXTRA, v.OWN, v.USER, FLAG, 0, 0, SLOT))
    require(m.run(start, {x.RDI: v.OUT, x.RSI: CUR}) == v.OUT, "vector return")
    cap, ptr, n = struct.unpack("<3Q", mem.bytes_at(v.OUT, 24))
    require(cap == m.capacity and n <= cap and (cap, ptr) == ((4, v.VALUES) if n else (0, 8)), "array layout")
    require(mem.read(CUR+32, 8) == 1 and mem.read(CUR+40, 8) == 0, "first step in place")
    status = mem.read(SLOT, 2)
    items = [mem.read(ptr+i*8, 8) for i in range(n)]
    queries = "".join(e for e in m.events if e.isdigit())
    if not m.patches:
        require(len(queries) == n+int(status != 0x1a2), "prefix length")
        require(not m.reports, "premature report")
    return status, queries, items


def amounts_line(values):
    status, calls, products = values
    return " ".join(map(str, [status, calls, *products]))


def controls(image, cases, gates, items):
    changes = {}
    for at, old, new in [(0x2c5976b, 0x72, 0x73), (0x2c59789, 255, 254),
                         (0x2c5978e, 0x42, 0x43), (0x2c597ab, 0x75, 0x74),
                         (0x2c5974a, 0x92, 0x9a), (0x2c59796, 0x46, 0x4e)]:
        require(c.blob(image, at, 1)[0] == old, f"gate source {at:#x}")
        m = configure(image, {at: new})
        for i, case in enumerate(cases):
            result = gate(m, case)
            if result != gates[i]:
                changes[hex(at)] = dict(case=i, old=old, new=new, original=gates[i], changed=result)
                break
        else:
            raise ValueError(f"missed {at:#x}")

    for entry, (_, _, start, _, _, _) in c.ENTRIES.items():
        for off, old, new in [(0x26, 1, 0), (0x11e, 1, 0)]:
            at = start+off
            require(c.blob(image, at, 1)[0] == old, f"collector source {at:#x}")
            m = configure(image, {at: new})
            result = amounts_line(collector(m, cases[0], entry))
            require(result != items[0], f"missed {at:#x}")
            changes[hex(at)] = dict(case=0, old=old, new=new, original=items[0], changed=result)
    return changes


def identity(image):
    # Retain both raw streams even when the section is the wrong length.
    flags = ["--edition=2021", "--crate-type=lib", "--emit=obj", "-Crelocation-model=pie",
             "-Ccodegen-units=1", "-Copt-level=3", "-Coverflow-checks=yes"]
    results = []
    for n in range(2):
        path = OUTDIR/f"layout-{n}.o"
        subprocess.run(["rustc", "+1.95.0", *flags, HERE/"layout.rs", "-o", path], check=True)
        (body, ops), = [(code, relocations) for names, code, relocations in object_functions(path.read_bytes())
                        if any("7collect17h" in name for name in names)]
        results.append((body, ops))
    require(results[0] == results[1], "repeat object")
    body, ops = results[0]
    rows = {}
    for _, _, start, _, _, _ in c.ENTRIES.values():
        _, end = image.exact_fde(start)
        target = c.blob(image, start, end-start)
        require(len(body) != len(target), "review new collector extent")
        rows[hex(start)] = dict(end=hex(end), target=target.hex(), target_sha256=digest(target),
                                target_bytes=len(target), status="extent mismatch")
    print("Unlinked ABI probe", len(body), "bytes, target", len(target), "no match")
    return dict(node115_sha256=TARGET, flags=flags, rebuilt=body.hex(), rebuilt_sha256=digest(body),
                source_bytes=len(body), operands=ops, masks=[], targets=rows)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--save", action="store_true")
    args = parser.parse_args()
    image = x.load_image(expected=TARGET)
    anchors(image)
    OUTDIR.mkdir(parents=True, exist_ok=True)
    rows = list(cases(image))
    inputs = "".join(" ".join(map(str, row))+"\n" for row in rows)
    rust = subprocess.check_output([build()], input=inputs, text=True).splitlines()
    require(len(rust) == len(rows), "Rust rows")
    m = configure(image)
    target, gates, products = [], [], []
    lengths, reports = Counter(), Counter()
    for i, case in enumerate(rows):
        status, total, calls, count, *values = rust[i].split()
        expected = " ".join([status, total, calls, count])
        actual = gate(m, case)
        require(actual == expected, f"gate {i} {case} target {actual} Rust {expected}")
        gates.append(actual)
        target.append(actual)
        product = " ".join([status, calls, *values])
        products.append(product)
        for entry in c.ENTRIES:
            result = amounts_line(collector(m, case, entry))
            require(result == product, f"array {entry:#x} {i} {case} target {result} Rust {product}")
            target.append(result)
        lengths[len(values)] += 1
        if status == "418":
            require(len(values) == 4, "successful count")
            reports[int(count)] += 1
        else:
            require(count == "0" and len(values) < 4, "error must skip sum")
    print("node #115", TARGET, flush=True)
    print(len(rows), "gate and", len(target)-len(rows), "collector comparisons, zero differences", flush=True)
    print("products", dict(lengths), "successful report counts", dict(reports), flush=True)
    fdes = {}
    for start in sorted(m.real | {v.GATE} | {row[2] for row in c.ENTRIES.values()}):
        _, end = image.exact_fde(start)
        seen = sum(start <= pc < end for pc in m.seen)
        if seen:
            fdes[hex(start)] = dict(end=hex(end), visited=seen, sha256=digest(c.blob(image, start, end-start)))
    streams = {}
    for name, text in [("inputs", inputs), ("rust", "\n".join(rust)), ("target", "\n".join(target))]:
        (OUTDIR/(name+".txt")).write_text(text)
        streams[name] = digest(text.encode())
    result = dict(node115_sha256=TARGET, fdes=fdes, streams=streams, product_lengths=dict(lengths),
                  report_counts=dict(reports), cases=len(rows), comparisons=len(target), mismatches=0,
                  mutations=controls(image, rows, gates, products))
    for name, obj in [("records.json", result), ("negative.json", identity(image))]:
        text = json.dumps(obj, sort_keys=True, indent=2)+"\n"
        path = HERE/name
        if args.save:
            path.write_text(text)
        require(path.read_text() == text, f"drift in {name}")
    print(len(fdes), "bound FDEs", len(result["mutations"]), "controls detected")


if __name__ == "__main__":
    main()
