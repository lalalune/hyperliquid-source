"""RE-010. Follow six outflow cap slices, including both layers of arithmetic calls."""
from collections import Counter
from pathlib import Path
import argparse
import itertools
import json
import random
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
WORK = ROOT / "work/exchange115"
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import digest, require
import bole_rate115 as cpu

TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
DELTA, DIV = 0x36a0fe0, 0x63efec0
SLOTS = {0x64e7848: DELTA, 0x64dfaf8: DIV}
S, MAX = 10**14, 2**64-1
CASH, SP = cpu.REC + 0x200, cpu.STACK_TOP - 0x1000
# First instruction, call, continuation, error edge, output slot and input layout.
SITES = (
    (0x2bb91bc, 0x2bb91e6, 0x2bb798c, 0x2bb7bcc, 0x140, "direct"),
    (0x2bba938, 0x2bba96e, 0x2bba35d, 0x2bba40c, 0x60, "inverted"),
    (0x548fc68, 0x548fc9e, 0x548f68d, 0x548f73c, 0x60, "inverted"),
    (0x2c6374d, 0x2c63781, 0x2c62dbb, 0x2c637a0, 0xa0, "side25"),
    (0x55e260d, 0x55e2641, 0x55e1c7b, 0x55e2660, 0xa0, "side1d"),
    (0x55e01a5, 0x55e01db, 0x55df634, 0x55e01f0, 0xa0, "spill"),
)
PICK = (0x2c6298e, 0x2c629b8)


def sample_rows():
    rng = random.Random(115)
    edges = [0, 1, 2, S-1, S, S+1, 3*S//2, 2**63, MAX]
    for a, ia, b, ib in [(10, S, 100, S), (1, S*3//2, 9, S*3//2), (0, S, MAX, S),
                         (0, 0, 0, 0), (MAX, MAX, MAX, MAX), (MAX, S, 0, 1),
                         (0, 1, MAX, S), (1, 1, 0, 0), (0, S, 1, 0)]:
        for borrow, enabled in itertools.product(range(2), repeat=2):
            for cash, n in [(0, 0), (88, 120), (MAX, 7), (1, MAX), (MAX, MAX)]:
                for t in (0, 1, 9*S//10, 95*S//100, S, MAX):
                    yield a, ia, b, ib, cash, n, borrow, enabled, t
    for _ in range(700):
        def draw():
            return rng.choice([*edges, rng.getrandbits(64), rng.randrange(10**9)])
        yield *(draw() for _ in range(6)), rng.randrange(2), rng.randrange(2), draw()


def prepare(image):
    machine = cpu.Machine(image)
    for slot, va in SLOTS.items():
        require(image.relative()[slot] == va, "slot")
        machine.memory.statics[slot] = va
    machine.real = frozenset(SLOTS.values())
    return machine


def step(m, pc):
    if pc not in m.cache:
        m.cache[pc] = cpu.decode(m.read_code, pc)
    m.seen.add(pc)
    m.steps += 1
    return m.step(m.cache[pc])


def run(m, site, row):
    start, call, success, error, out, kind = site
    a, ia, b, ib, cash, n, borrow, enabled, rate = row
    mem = m.memory
    mem.reset(cpu.USED)
    m.regs = [cpu.POISON] * 16
    regs = m.regs
    regs[cpu.RSP] = SP
    for offset, word in zip((0x40, 0x58, 0x60, 0x78), (a, ia, b, ib)):
        mem.write(cpu.REC + offset, 8, word)
    mem.write(CASH + 0x10, 8, 0)
    mem.write(CASH + 0x18, 8, cash)
    before = mem.bytes_at(cpu.REC, 0x300)
    def slot(off, word, width=8):
        mem.write(SP + off, width, word)
    if kind == "inverted":
        regs[cpu.RBP], regs[cpu.R13] = CASH, n
        slot(0x50, cpu.REC)
        slot(0x28, 1-borrow)
        slot(0x58, enabled)
        slot(0x98, rate)
    elif kind == "direct":
        regs[cpu.R12], regs[cpu.R13], regs[cpu.R14] = CASH, cpu.REC, n
        regs[cpu.RBP] = SP + out
        slot(0x26, borrow, 1)
        slot(0x48, enabled, 1)
        slot(0x40, rate)
    else:
        if kind == "spill":
            regs[cpu.R14], regs[cpu.R12] = CASH, cpu.REC
            slot(0x60, enabled, 1)
            slot(0x2d, borrow, 1)
        else:
            regs[cpu.RBP], regs[cpu.R14] = CASH, cpu.REC
            slot(0x38, enabled, 1)
            slot(0x25 if kind == "side25" else 0x1d, borrow, 1)
        slot(0x1a8, rate)
        regs[cpu.RAX] = n
    pc = start
    calls = []
    for _ in range(2000):
        if pc in (success, error):
            break
        if pc == DELTA:
            require(regs[cpu.RDI] == SP + out and regs[cpu.RSI] == cpu.REC
                    and regs[cpu.RDX] == borrow and regs[cpu.RCX] == rate, "arguments")
        if pc in (DELTA, DIV):
            calls.append(pc)
        pc = step(m, pc)
    else:
        raise ValueError("slice limit")
    require(calls.count(DELTA) == enabled and regs[cpu.RSP] == SP, "call path")
    require(before == mem.bytes_at(cpu.REC, 0x300), "input mutation")
    if pc == error:
        require(enabled and mem.read(SP + out, 1) == 1, "error tag")
        answer = "E%d" % mem.read(SP + out + 1, 1)
    else:
        require(not enabled or mem.read(SP + out, 1) == 0, "success tag")
        if kind == "inverted":
            result = mem.read(SP + 0x18, 8)
        elif kind == "spill":
            result = mem.read(SP + 0x20, 8)
        else:
            result = regs[cpu.R14 if kind == "direct" else cpu.RBX]
        answer = str(result)
    return answer, calls.count(DIV)


def pick(m):
    values = []
    for flag, side in itertools.product([0, 1, 2, 255], range(2)):
        m.regs[cpu.RSP], m.regs[cpu.RCX], m.regs[cpu.RDX] = SP, side, flag
        pc = PICK[0]
        while pc < PICK[1]:
            pc = step(m, pc)
        require(pc == PICK[1], "selector extent")
        target, borrow = m.memory.read(SP + 0x1a8, 8), m.memory.read(SP + 0x25, 1)
        require(target == (95*S//100 if flag else 9*S//10) and borrow == 1-side, "selector")
        values.append([flag, side, target, borrow])
    return values


def controls(image):
    # A different cash field changes the first min. Flipping a CMOVB
    # condition reverses the second min. Require an actual result difference.
    dividend = (10, S, 100, S, 88, 120, 1, 1, 9*S//10)
    out = {}
    for site, at in zip(SITES, [0x2bb9205, 0x2bba98f, 0x548fcbf, 0x2c63960, 0x55e2820, 0x55e03b3],
                        strict=True):
        address = site[0] + (4 if site[-1] == "direct" else 3)
        for where, old, new, expected in [(address, 0x18, 0x10, "0"), (at+2, 0x42, 0x43, "88")]:
            bad = prepare(image)
            require(bad.read_code(where, 1)[0] == old, "control byte")
            bad.patches[where] = new
            changed, _ = run(bad, site, dividend)
            actual, _ = run(prepare(image), site, dividend)
            require(actual == "80" and changed == expected, f"control at {where:x} got {actual} vs {changed} expected {expected}")
            out[hex(where)] = dict(before=old, after=new, original=actual, changed=changed)
    return out


def layout(lib, image):
    sys.path.insert(0, str(HERE.parent / "RE-002-node115-std-census"))
    from census import object_functions
    obj = WORK / "liquidity.o"
    subprocess.run(["rustc", "+1.95.0", "--edition=2021", "-O", "-Coverflow-checks=yes",
                    "--crate-type=lib", "--emit=obj", "-Ccodegen-units=1",
                    "--extern", f"exchange={lib}/libexchange.rlib", "-L", f"dependency={lib}/deps",
                    HERE / "layout.rs", "-o", obj], check=True, cwd=ROOT)
    (_, body, relocs), = [entry for entry in object_functions(obj.read_bytes())
                          if any("5delta17h" in x for x in entry[0])]
    offset = image.offset(DELTA)
    target = image.blob[offset:offset+839]
    require(len(body) != len(target), "revisit negative comparison")
    return dict(source_hex=body.hex(), source_sha256=digest(body), target_hex=target.hex(),
                source_size=len(body), target_size=len(target), masks=[], relocation_count=len(relocs),
                status="extent mismatch")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--save", action="store_true")
    args = parser.parse_args()
    image = cpu.load_image(expected=TARGET)
    require(image.exact_fde(DELTA) == (DELTA, 0x36a1327), "liquidity extent")
    require(image.exact_fde(DIV) == (DIV, DIV + 190), "division extent")
    m = prepare(image)
    report = dict(target=TARGET, selector=pick(m), sites=[], procedures={})
    for entry in [DELTA, DIV]:
        start, end = image.exact_fde(entry)
        off = image.offset(entry)
        report["procedures"][hex(entry)] = dict(end=hex(end), sha256=digest(image.blob[off:off+end-start]))
    rows = list(sample_rows())
    values = []
    for site in SITES:
        start, call, success, error, out, kind = site
        first, last = image.fde(call)
        require(all(image.fde(pc) == (first, last) for pc in [start, success, error]), "caller extent")
        op = m.read_code(call, 6)
        require(op[:2] == b'\xff\x15' and call+6+struct.unpack_from('<i', op, 2)[0] == 0x64e7848, "call")
        answers = []
        counts = Counter()
        for row in rows:
            answer, divisions = run(m, site, row)
            answers.append(answer)
            counts[answer if answer.startswith("E") else "positive" if int(answer) else "zero"] += 1
            counts["divisions "+str(divisions)] += 1
        require(all(counts[s] for s in ["E3", "E6", "positive", "zero", "divisions 0", "divisions 5"]), "cases")
        require(not values or answers == values, "caller differences")
        values = answers
        report["sites"].append(dict(caller=[hex(first), hex(last)], start=hex(start), call=hex(call),
                                    exits=[hex(success), hex(error)], layout=kind, counts=counts))
        print(hex(call), counts, flush=True)
    report["steps"] = m.steps
    report["slices"] = {hex(i): m.read_code(i, m.cache[i].next-i).hex() for i in sorted(m.seen)
                        if i < DELTA or i >= 0x36a1327 and not DIV <= i < DIV+190}
    raw = ("\n".join(" ".join(map(str, row)) for row in rows)+"\n").encode()
    expected = ("\n".join(values)+"\n").encode()
    lib = WORK / "build/release"
    subprocess.run(["cargo", "+1.95.0", "build", "--offline", "--locked", "--release", "-j3",
                    "--manifest-path", "src/exchange/Cargo.toml", "--target-dir", lib.parent], check=True, cwd=ROOT)
    subprocess.run(["rustc", "+1.95.0", "-O", "-Coverflow-checks=yes", "--edition=2021",
                    "--extern", f"exchange={lib}/libexchange.rlib", "-L", f"dependency={lib}/deps",
                    HERE / "compare.rs", "-o", WORK / "liquidity"], check=True, cwd=ROOT)
    actual = subprocess.check_output([WORK / "liquidity"], input=raw)
    for key, data in [("input", raw), ("rust", actual), ("native", expected)]:
        (WORK / ("liquidity-" + key)).write_bytes(data)
    require(actual == expected, "exchange results differ")
    report.update(inputs=len(rows), comparisons=len(rows)*len(SITES), input_sha256=digest(raw),
                  native_sha256=digest(expected), rust_sha256=digest(actual), mismatches=0)
    report["corruptions"] = controls(image)
    report["layout"] = layout(lib, image)
    print(len(report["corruptions"]), "changed results after corruption. Probe bytes",
          report["layout"]["source_size"], "target bytes", report["layout"]["target_size"])
    path = HERE / "records.json"
    archive = json.dumps(report, indent=2, sort_keys=True)+"\n"
    if args.save:
        path.write_text(archive)
    require(path.read_text() == archive, "replay")
    print(len(rows), "inputs", report["comparisons"], "comparisons, zero mismatches", m.steps, "instructions")


if __name__ == "__main__":
    main()
