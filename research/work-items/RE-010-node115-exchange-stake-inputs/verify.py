"""Check the #115 account inputs and their use inside the stake gate offline."""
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
sys.path.insert(0, str(ROOT / "tools"))
import x86_115 as x
from byte_progress import digest, require

TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
GATE, VOLUME, ACTIVE = 0x2c59480, 0x2a8ae60, 0x3c3bf50
REAL = {VOLUME, ACTIVE, 0x4559130, 0x35bdc20, 0x4716880, 0x4716be0, 0x4716cc0,
        0x4556850, 0x4557ad0, 0x4221a90, 0x4551930, 0x434f410,
        0x235a050, 0x294ceb0, 0x2c58c70, 0x292deb0, 0x420e470, 0x4554ae0,
        0x42320d0, 0x3d08df0, 0x24c53b0}
OWN = x.HEAP_BASE
STAKE, USER, OUT, VALUES = OWN+0xd88, OWN+0x5000, OWN+0x5100, OWN+0x5200
MAX = (1 << 64)-1
CAP = 2_000_000_000


def build():
    lib = WORK / "build/release"
    cmd = ["cargo", "+1.95.0", "build", "--locked", "--offline", "--release", "-j3",
           "--message-format=json", "--manifest-path", "src/exchange/Cargo.toml",
           "--target-dir", lib.parent]
    result = subprocess.check_output(cmd, cwd=ROOT, text=True)
    staking, = [f for r in map(json.loads, result.splitlines())
                if r["reason"] == "compiler-artifact" and r["target"]["name"] == "node115_staking"
                for f in r["filenames"] if f.endswith(".rlib")]
    binary = WORK / "stake-input-compare"
    subprocess.run(["rustc", "+1.95.0", "--edition=2021", "-O", HERE / "compare.rs",
                    "--extern", f"exchange={lib}/libexchange.rlib", "--extern", f"node115_staking={staking}",
                    "-L", f"dependency={lib}/deps", "-o", binary], check=True, cwd=ROOT)
    return binary


def key(n):
    return b'\x07'*19 + bytes([n])


class GateMachine(x.Machine):
    def step(self, row):
        if row.va == 0x2c5965d:
            self.cap = self.regs[x.RAX]
        elif row.va == 0x2c598d0:
            require(self.regs[x.RDI] == STAKE and self.regs[x.RDX] == 0, "stake call")
            require(self.memory.bytes_at(self.regs[x.RSI], 20) == key(1), "stake key")
            self.required = self.regs[x.R12]
        elif row.va == 0x2c598d6:
            self.balance = self.amount()
        return super().step(row)

    def amount(self):
        require(self.regs[x.RAX] in (0, 1), "stake option")
        return self.regs[x.RDX] if self.regs[x.RAX] else "-"


def configure(image, patches=None):
    m = GateMachine(image, patches)
    m.real = REAL
    mem = m.memory
    for slot, dest in [(0x64e7b50, ACTIVE), (0x64e7980, 0x4221a90), (0x64e4ea8, 0x4524e40)]:
        require(image.relative()[slot] == dest, "stake slot")
        mem.statics[slot] = dest
    for slot in [0x64df480, 0x64df4a0]:
        mem.statics[slot] = image.relative()[slot]
    for at in (0x64fdaf8, 0x64fd9a8, 0x64fdad0, 0x64fdad8, 0x64fd998, 0x64fd9a0):
        mem.statics[at] = 0
    mem.statics[0x64dfb50] = x.MARK_BASE+1

    def allocate(cpu):
        require(cpu.regs[x.RDI] == 0x20, "collector allocation")
        cpu.regs[x.RAX] = VALUES

    def clear(cpu):
        mem.put_bytes(cpu.regs[x.RDI], bytes(24))

    def ignore(cpu):
        pass

    def compare_keys(cpu):
        a, b, n = [cpu.regs[r] for r in (x.RDI, x.RSI, x.RDX)]
        require(n == 20, "address size")
        left, right = mem.bytes_at(a, n), mem.bytes_at(b, n)
        cpu.regs[x.RAX] = int(left > right) - int(left < right)

    def diagnostic(cpu):
        require(cpu.regs[x.RSI] in (0x6443cd8, 0x6493948, 0x6492e68, 0x6483fe0), "diagnostic site")

    m.calls = {0x29ec3c0: ignore, 0x451eae0: clear, 0x22c08f0: clear, 0x2444c50: clear}
    m.slots = {x.MARK_BASE+1: compare_keys, mem.statics[0x64df480]: allocate,
               mem.statics[0x64df4a0]: ignore, mem.statics[0x64e4ea8]: diagnostic}
    return m


def prepare(mem, case, layout):
    extra, chain, link, tag, children, rows, owner, liquid, pending, amounts = case
    mem.reset(0x11000)
    mem.put_bytes(OWN, bytes(0x5000))
    mem.put_bytes(USER, key(1))
    mem.write(OWN+0xb9a, 1, chain)

    def words(at, *values):
        mem.put_bytes(at, struct.pack("<%dQ" % len(values), *values))

    if link:
        addr = OWN+0xe000
        if layout == 2:
            words(OWN+0x40a0, 1 << 63, addr, 0, 1)
            mem.put_bytes(addr+8, key(link))
            mem.write(addr+0xe6, 2, 1)
            mem.put_bytes(addr+0xe8, bytes([tag])+key(9))
        else:
            words(OWN+0x40a0, 1, addr, 0, 1)
            mem.put_bytes(addr, key(link) + bytes([tag]) + key(9))
    if children:
        sub, vec = OWN+0x5400, OWN+0x5500
        words(OWN+0x3c58, 1, sub, 1)
        words(sub, children, vec, children)
        mem.put_bytes(sub+0x20, key(1))
        for i in range(children):
            mem.put_bytes(vec+0x40*i+0x18, key(2+i))

    base = OWN+0x6000
    count = len(rows)-1
    words(OWN+0x7c8, base, count)
    for i, (who, scaled, raw) in enumerate(rows):
        spot = i == count
        dex = base+0x510*i
        if not spot:
            mem.write(dex+0x378, 8, 1 << 63)
        row = OWN+0x9000+0x100*i
        words(OWN+0x3f0 if spot else dex+0x60, int(bool(who)), row, int(bool(who)))
        mem.put_bytes(row+(0x58 if spot else 0x80), key(who))
        words(row+(0x40 if spot else 0x50), scaled, raw)

    if owner:
        def lookup(offset, addr, keys, length):
            if layout == 2:
                words(STAKE+offset, 1 << 63, addr, 0, 1)
                mem.write(addr+length, 2, 1)
                mem.put_bytes(addr+keys, key(owner))
                return addr+8 if offset == 0x228 else addr
            words(STAKE+offset, 1, addr, 0, 1)
            mem.put_bytes(addr, key(owner))
            return addr+0x18

        words(lookup(0x228, OWN+0xa000, 0x110, 0x1ee), liquid)
        words(lookup(0x268, OWN+0xb000, 0xb8, 0x196), pending)
        nested = lookup(0xf0, OWN+0xc000, 0x168, 0x246)
        num = len(amounts)
        head = num//2 if layout == 1 else 0
        words(nested, num, OWN+0xd000, head, num)
        for i, amount in enumerate(amounts):
            at = OWN+0xd000+((i+head) % num)*0x30
            mem.put_bytes(at, key(i+10))
            words(at+0x18, amount)


def evaluate(m, case, layout, control=False):
    mem = m.memory
    prepare(mem, case, layout)
    result = []
    for i in range(case[4]+1):
        mem.put_bytes(USER, key(i+1))
        scaled = m.run(VOLUME, {x.RDI: OWN, x.RSI: USER})
        result.extend([scaled, m.regs[x.RDX]])
    mem.put_bytes(USER, key(1))
    m.run(ACTIVE, {x.RDI: STAKE, x.RSI: USER, x.RDX: 0})
    balance = m.amount()
    m.required, m.balance, m.cap = "-", None, None
    m.run(GATE, {x.RDI: OUT, x.RSI: OWN, x.RDX: USER, x.RCX: case[0]})
    if not control:
        if m.required != "-":
            require(m.balance == balance, "stake returned to caller")
        if m.cap is not None:
            require(m.cap == min(MAX, sum(result[::2])), "volume returned to caller")
    return " ".join(map(str, [mem.read(OUT, 2), m.required, balance, *result]))


def cases():
    need = 50_000_000_000_000
    simple = [(1, 8, MAX), (2, 12, 31), (1, CAP-20, 1)]
    for link, tag in [(0, 0), (1, 0), (1, 1), (2, 1)]:
        for extra in (3, 4):
            yield extra, 3, link, tag, 1, simple, 1, need-2, 3, [1, 4]
    for owner, liquid, pending, amounts in [
            (0, 0, 0, []), (2, MAX, 2, [11]), (1, need, 0, []),
            (1, need-1, 0, []), (1, need+1, 0, []), (1, 8, 9, [1]),
            (1, 2, 3, [4, 5]), (1, 9, MAX, [22, 31]), (1, MAX, 0, [1]),
            (1, MAX, 1, [1]), (1, need, 1, [MAX, 1]), (1, 0, MAX, [MAX]),
            (1, 0, 1, [9, MAX-9]), (1, 1, 2, [MAX-3, 2, 1, 5])]:
        for extra in (3, 4):
            yield extra, 3, 0, 0, 1, simple, owner, liquid, pending, amounts
    for val in (0, CAP-1, CAP, CAP+1, MAX-1, MAX):
        for addr in (1, 2):
            for rows in [[(addr, val, MAX)], [(1, 1, 2), (addr, val, MAX)],
                         [(addr, 2, MAX), (addr, val, 3), (2, 1, 0)]]:
                yield 3, 3, 1, 0, 1, rows, 1, need, 0, []
    rng = random.Random(11559481)
    amount = lambda: rng.choice([0, 1, 2, need, need-1, MAX, rng.getrandbits(52)])
    for i in range(640):
        extra = i % 5
        chain = i // 5 % 4
        children = rng.randrange(4)
        rows = [(rng.randrange(0, children+3), rng.choice([0, 1, CAP, MAX, rng.randrange(CAP)]),
                 rng.getrandbits(64)) for _ in range(1+rng.randrange(6))]
        owner = rng.choice([0, 1, 1, 1, 1, 2])
        amounts = [amount() for _ in range(rng.randrange(10))] if owner else []
        yield (extra, chain, rng.choice([0, 1, 1, 2]), rng.randrange(2), children, rows,
               owner, amount(), amount(), amounts)


def encode(case):
    extra, chain, link, tag, children, rows, owner, liquid, pending, amounts = case
    return " ".join(map(str, [extra, chain, link, tag, children, len(rows)-1,
                             *(v for row in rows for v in row), owner, liquid, pending,
                             len(amounts), *amounts]))


def compare(image):
    m = configure(image)
    inputs = list(cases())
    payload = "".join(encode(c)+"\n" for c in inputs)
    rust = subprocess.check_output([build()], text=True, input=payload).splitlines()
    require(len(rust) == len(inputs), "Rust count")
    all_rows, tags = [], Counter()
    for i, (case, result) in enumerate(zip(inputs, rust, strict=True)):
        for layout in range(3):
            target = evaluate(m, case, layout)
            require(target == result, f"case {i} layout {layout} {case} node {target} Rust {result}")
            all_rows.append(target)
            tags[hex(int(target.split()[0]))] += 1
    entries = {}
    for a in sorted(m.real | {GATE}):
        _, end = image.exact_fde(a)
        code = x.decode_range(image, a, end)
        p = image.offset(a)
        entries[hex(a)] = dict(end=hex(end), decoded=len(code), visited=sum(r.va in m.seen for r in code),
                               sha256=digest(image.blob[p:p+end-a]))
    for name, data in [("inputs", payload), ("target", "\n".join(all_rows)), ("rust", "\n".join(rust))]:
        (WORK / f"stake-input-{name}.txt").write_text(data)
    stats = dict(cases=len(inputs), comparisons=len(all_rows), tags=dict(tags), mismatches=0,
                 inputs_sha256=digest(payload.encode()), target_sha256=digest("\n".join(all_rows).encode()),
                 rust_sha256=digest("\n".join(rust).encode()))
    print(stats, flush=True)
    return dict(node115_sha256=TARGET, entries=entries, results=stats), inputs, rust


def controls(image, inputs, rust):
    changes = {}
    for at, before, after, layout in [
        (0x2c5956b, 0, 1, 0), (0x2c5951a, 0, 1, 2),
        (0x2c595ed, 0x18, 0x10, 0), (0x2a8aedf, 0x50, 0x58, 0),
        (0x2a8afe4, 0x40, 0x48, 0), (0x2c59672, 0x76, 0x72, 0),
        (0x2c598df, 0x72, 0x76, 2), (0x434f473, 0x18, 0x20, 1),
        (0x4221c87, 0x45, 0x44, 1), (0x3c3c0dd, 0x93, 0x92, 2),
        (0x3c3c220, 0x42, 0x43, 0),
    ]:
        require(image.blob[image.offset(at)] == before, "control byte")
        m = configure(image, {at: after})
        for i, case in enumerate(inputs[:72]):
            result = evaluate(m, case, layout, control=True)
            if result != rust[i]:
                changes[hex(at)] = dict(original=before, mutation=after, layout=layout, index=i,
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
    print("node #115", TARGET, "stake inputs verified")


if __name__ == "__main__":
    main()
