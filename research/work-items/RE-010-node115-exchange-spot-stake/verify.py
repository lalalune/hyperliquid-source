"""Follow the node #115 spot quote stake selector from pair records to unit count."""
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
sys.path[:0] = [str(ROOT / "tools"), str(HERE.parent / "RE-010-node115-exchange-transitions")]
import x86_115 as x
from byte_progress import digest, require
from stake import date_from_day, year_start

TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
START = 0x2c58c70
OWNER = x.HEAP_BASE
USER, PAIRS, FLAGS, TIMES, EPOCHS, VALIDATORS = [OWNER+0x5000+0x200*i for i in (0, 1, 2, 3, 4, 6)]
TOKENS, STRINGS, ARENA = OWNER+0x6000, OWNER+0x82000, OWNER+0x83000
DAY = year_start(2024)
EPOCH = (1 << 33)+13
NAMES = (b"ABC", b"USDT0", b"USDT", b"USDT1", b"USDT00", b"usdt0", b"XSDT0")
REAL = {0x451eae0, 0x3dc5dd0, 0x37c18f0, 0x39003e0, 0x358e100, 0x2444c50,
        0x22c08f0, 0x243c6d0, 0x1d13340, 0x36c8430, 0x4551810, 0x36dae30,
        0x24c9340, 0x24c6380, 0x162a9a0, 0x16290d0}


def build():
    lib = WORK / "build/release"
    cmd = ["cargo", "+1.95.0", "build", "--locked", "--offline", "--release", "-j3",
           "--message-format=json", "--manifest-path", "src/exchange/Cargo.toml",
           "--target-dir", lib.parent]
    result = subprocess.check_output(cmd, cwd=ROOT, text=True)
    staking, = [f for r in map(json.loads, result.splitlines())
                if r["reason"] == "compiler-artifact" and r["target"]["name"] == "node115_staking"
                for f in r["filenames"] if f.endswith(".rlib")]
    binary = WORK / "spot-stake-compare"
    subprocess.run(["rustc", "+1.95.0", "--edition=2021", "-O", HERE / "compare.rs",
                    "--extern", f"exchange={lib}/libexchange.rlib", "--extern", f"node115_staking={staking}",
                    "-L", f"dependency={lib}/deps", "-o", binary], check=True, cwd=ROOT)
    return binary


def key(n):
    return bytes([1])*19+b"\x03" if n == 3 else bytes([n])*20


def time(day, ns):
    return struct.pack("<III", date_from_day(day), 60, ns)


class SpotMachine(x.Machine):
    def step(self, row):
        if row.va == 0x2c58f83:
            self.selected.append(self.regs[x.RBP])
        return super().step(row)


def configure(image, patches=None):
    m = SpotMachine(image, patches)
    m.real = REAL
    mem = m.memory
    for slot in [0x64df480, 0x64df4a0, 0x64df830, 0x64e4e38, 0x64e0aa0, 0x64e0f78]:
        mem.statics[slot] = image.relative()[slot]
    require(mem.statics[0x64e4e38] == 0x36c8430, "active epoch helper")
    require(mem.statics[0x64e0aa0] == 0x16290d0 and mem.statics[0x64e0f78] == 0x162a9a0, "calendar")
    require(mem.bytes_at(0x7bc384, 5) == NAMES[1], "name exclusion")

    def allocate(cpu):
        size = cpu.regs[x.RDI]
        require(size in (0x20, 0x68), f"allocation {size}")
        at = ARENA + 0x100*len(cpu.allocations)
        cpu.allocations[at] = size
        cpu.regs[x.RAX] = at

    def release(cpu):
        ptr, size = cpu.regs[x.RDI], cpu.regs[x.RSI]
        require(cpu.allocations[ptr] == size and ptr not in cpu.freed, "invalid free")
        cpu.freed.add(ptr)

    def missing(cpu):
        require(cpu.regs[x.RDI] == 0x64768d8, "wrong panic location")
        raise x.Panicked()

    m.slots = {mem.statics[0x64df480]: allocate, mem.statics[0x64df4a0]: release,
               mem.statics[0x64df830]: missing}
    return m


def prepare(m, case, tree):
    chain, user, validator, ns, size, pairs, rows = case
    mem = m.memory
    mem.reset(0x84000)
    mem.put_bytes(OWNER, bytes(0x5000))
    mem.put_bytes(USER, key(user))
    mem.put_bytes(OWNER+0x60, time(DAY+183, ns))
    mem.write(OWNER+0xb9a, 1, chain)

    def words(at, *values):
        mem.put_bytes(at, struct.pack(f"<{len(values)}Q", *values))

    words(OWNER+0x90, len(pairs), PAIRS, len(pairs), size, TOKENS, size)
    for i, quote in enumerate(pairs):
        words(PAIRS+0x20*i, 20+i, quote)
    flags, times = [], []
    for index, name, deployer, disabled, since in sorted(rows):
        row = TOKENS + 0x158*index
        at = STRINGS + name*0x20
        mem.put_bytes(at, NAMES[name])
        words(row+0x38, at, len(NAMES[name]))
        mem.write(row+0x142, 1, int(deployer != 0))
        mem.put_bytes(row+0x143, key(deployer))
        if disabled != 2:
            flags.append((index, bytes([disabled])))
        if since:
            times.append((index, time(DAY+since-2, 500)))

    tag = 1 << 63
    for head, base, entries, stride, count, values, width in [
            (OWNER+0x378, FLAGS, flags, 0x10, 0x62, 0x64, 1),
            (OWNER+0x358, TIMES, times, 0x18, 0xe6, 0x60, 12)]:
        n = len(entries)
        if tree:
            words(head, tag, base if n else 0, 0, n)
            mem.write(base+count, 2, n)
        else:
            words(head, n, base, 0, n)
        for i, (index, value) in enumerate(entries):
            words(base+(8+i*8 if tree else stride*i), index)
            mem.put_bytes(base+(values+i*width if tree else stride*i+8), value)
    store = OWNER+0x3f08
    words(store+0x58, EPOCH)
    epoch = EPOCH if validator != 3 else EPOCH & 0xffffffff
    if tree:
        words(store, tag, EPOCHS if validator else 0, 0, int(bool(validator)))
        mem.write(EPOCHS+0x272, 2, 1)
        words(EPOCHS+0x218, epoch)
        words(EPOCHS, 1, VALIDATORS, 0, 1)
    elif validator:
        words(store, 1, EPOCHS, 0, 1)
        words(EPOCHS, epoch, 1, VALIDATORS, 0, 1)
    if validator:
        mem.put_bytes(VALIDATORS+0x40, key(user if validator != 2 else 3))
    m.selected, m.allocations, m.freed = [], {}, set()


def evaluate(m, case, tree=False):
    prepare(m, case, tree)
    try:
        units = m.run(START, {x.RDI: 1, x.RSI: OWNER, x.RDX: USER, x.RCX: 0})
    except x.Panicked:
        return "missing"
    require(set(m.allocations) == m.freed, "live allocations")
    return " ".join(map(str, [units, *m.selected]))


def cases():
    # Pairs can share a quote. Only the quote ID indexes token records.
    yield 3, 1, 0, 500, 0, [], []
    for chain in range(4):
        for k in (0, 1, 1390, 1391, (1 << 64)-1):
            yield chain, 1, 0, 500, 0, [k], []
        for i in range(len(NAMES)):
            yield chain, 1, 0, 500, 1392, [1391, 0, 1390, 1391], [
                (0, 0, 1, 0, 0), (1391, i, 1, 1, 2), (1390, 0, 1, 2, 3)]
    for user in [1, 0]:
        for validator in range(4):
            for flag in range(3):
                for since in range(4):
                    for ns in (499, 500, 501):
                        yield 3, user, validator, ns, 5, [4, 2, 3, 1], [
                            (k, 0, owner, flag, since) for k, owner in enumerate([1, 0, 3, 1], 1)]
    rng = random.Random(115377)
    for i in range(768):
        size = 1395
        pairs = rng.choices([0, 1, 2, 3, 1389, 1390, 1391, 1392, 1393, 1394], k=rng.randrange(1, 5))
        rows = [(k, rng.randrange(len(NAMES)), rng.choice([0, 0, 1, 1, 1, 2, 3]),
                 rng.randrange(3), rng.randrange(4)) for k in sorted(set(pairs))]
        yield i % 4, rng.choice([0, 1, 1, 1]), i // 4 % 4, rng.choice([499, 500, 501]), size, pairs, rows


def encode(case):
    chain, user, validator, ns, size, pairs, rows = case
    data = [chain, user, validator, date_from_day(DAY+183), ns, size, len(pairs), *pairs, len(rows)]
    for index, name, deployer, disabled, since in rows:
        data.extend([index, name, deployer, disabled, date_from_day(DAY+since-2) if since else 0])
    return " ".join(map(str, data))


def compare(image):
    m = configure(image)
    inputs = list(cases())
    payload = "".join(encode(c)+"\n" for c in inputs)
    rust = subprocess.check_output([build()], text=True, input=payload).splitlines()
    require(len(rust) == len(inputs), "Rust count")
    all_rows, counts = [], Counter()
    for i, (case, result) in enumerate(zip(inputs, rust, strict=True)):
        for tree in (False, True):
            target = evaluate(m, case, tree)
            require(target == result, f"case {i} tree {tree} {case} node {target} Rust {result}")
            all_rows.append(target)
            counts[target.split()[0]] += 1
    entries = {}
    for a in sorted(REAL | {START}):
        _, end = image.exact_fde(a)
        code = x.decode_range(image, a, end)
        p = image.offset(a)
        visited = sum(r.va in m.seen for r in code)
        require(visited > 0, f"unreached {a:#x}")
        entries[hex(a)] = dict(end=hex(end), decoded=len(code), visited=visited,
                               sha256=digest(image.blob[p:p+end-a]))
    streams = {"inputs": payload, "target": "\n".join(all_rows), "rust": "\n".join(rust)}
    stats = dict(cases=len(inputs), comparisons=len(all_rows), counts=dict(counts), mismatches=0)
    for name, data in streams.items():
        (WORK / f"spot-stake-{name}.txt").write_text(data)
        stats[name+"_sha256"] = digest(data.encode())
    print(stats, flush=True)
    return dict(node115_sha256=TARGET, entries=entries, results=stats), inputs, rust


def controls(image, inputs, rust):
    changes = {}
    for at, before, after, tree in [
        (0x37c1953, 0x74, 0x75, False), (0x37c1958, 0x6e, 0x6d, True),
        (0x37c1961, 2, 3, False), (0x37c197f, 5, 6, True),
        (0x37c19a5, 0x74, 0x75, False), (0x22c09eb, 0x75, 0x74, True),
        (0x22c0bbe, 0x75, 0x74, False), (0x22c0a13, 0x84, 0x85, True),
        (0x22c0a70, 0x85, 0x84, False), (0x2c5907b, 0x84, 0x85, True),
        (0x2c591a7, 0x80, 0x81, False), (0x2c59284, 0x96, 0x92, True),
    ]:
        require(image.blob[image.offset(at)] == before, f"control byte {at:#x}")
        m = configure(image, {at: after})
        for i, case in enumerate(inputs[:337]):
            result = evaluate(m, case, tree)
            if result != rust[i]:
                changes[hex(at)] = dict(original=before, mutation=after, tree=tree, index=i,
                                        unmodified=rust[i], observed=result)
                break
        else:
            raise ValueError(f"unobserved mutation at {at:#x}")
    print(f"{len(changes)} mutations changed a compared result")
    return changes


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--save", action="store_true")
    args = parser.parse_args()
    image = x.load_image(expected=TARGET)
    record, inputs, rust = compare(image)
    record["controls"] = controls(image, inputs, rust)
    saved = HERE / "records.json"
    if args.save:
        saved.write_text(json.dumps(record, indent=2, sort_keys=True)+"\n")
    require(record == json.loads(saved.read_text()), "packet replay")
    print("node #115", TARGET, "spot quote selection verified")


if __name__ == "__main__":
    main()
