"""RE-010 #3919. Interpret the two upper reserve reads on the same indexed accounts."""
import importlib.util
import itertools
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

import capstone

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
src = HERE.parent / "RE-010-node115-exchange-perp-trade-limits/verify.py"
spec = importlib.util.spec_from_file_location("trade", src)
v = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = v
spec.loader.exec_module(v)
x, require = v.x, v.require
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
PAIR, DEBIT = 0x4483860, 0x4483920
MASK = (1 << 64) - 1


class Replay(v.Replay):
    def __init__(self, image, patches=None):
        self.seen = set()
        super().__init__(image, patches)
        self.real = self.real | {0x3ed2d10, 0x3ee6af0}

    def step(self, row):
        self.seen.add(row.va)
        self.current = row.va
        return super().step(row)

    def log(self, c):
        require(c.regs[x.RDI] == 0 and c.regs[x.RSI] == 0x648ba68, "overflow Location")
        site = self.current
        self.logs.append({0x4483aa0:"A", 0x4483b4e:"S"}[site])

    def hashed(self, key):
        args = {x.RDI:v.ar.SEEDS[0], x.RSI:v.ar.SEEDS[1]}
        if isinstance(key, bytes):
            self.memory.put_bytes(v.USER, key)
            return self.run(0x4717440, {**args, x.RDX:v.USER})
        return self.run(0x47172c0, {**args, x.RDX:key})

    def table(self, owner, entries, ctrl, hashes):
        count = len(hashes)
        v.put(self.memory, owner, 2, entries, count, ctrl, 15, 14-count, count, *v.ar.SEEDS)
        tags = bytearray([255]*16)
        for i, h in enumerate(hashes):
            slot = h & 15
            while tags[slot] != 255:
                slot = (slot+1) & 15
            tags[slot] = h >> 57
            self.memory.write(ctrl-8*(slot+1), 8, i)
        self.memory.put_bytes(ctrl, tags*2)

    def check(self, user, key, side, accounts):
        m = self.memory
        self.logs = []
        m.reset(0xa000)
        m.put_bytes(v.STATE, bytes(0x9000))
        users = []
        for i, (aggregate, rows) in enumerate(accounts):
            u = user if i == len(accounts)-1 else user[:-1]+bytes([user[-1]^1])
            users.append(self.hashed(u))
            account = v.INDEX + i*112
            entries = v.ENTRY + i*0x300
            hashes = [self.hashed(k) for k, *_ in rows]
            self.table(account, entries, entries-0x40, hashes)
            v.put(m, account+0x48, aggregate, users[-1])
            m.put_bytes(account+0x58, u)
            for j, (asset, *fields) in enumerate(rows):
                v.put(m, entries+72*j, *fields, hashes[j], asset)
        self.table(v.CH+0xa8, v.INDEX, v.USERS, users)
        m.put_bytes(v.USER, user)
        args = {x.RDI:v.CH+0xa8, x.RSI:v.USER, x.RDX:key, x.RCX:side}
        a = self.run(PAIR, args)
        b = self.regs[x.RDX]
        amount = self.run(DEBIT, args)
        return f"{a} {b} {amount} [{''.join(self.logs)}]"


def fixtures(cpu):
    # Find two distinct keys with identical initial lane and seven-bit control tag.
    first = cpu.hashed(0)
    alias = next(k for k in range(1, 20000)
                 if (cpu.hashed(k) ^ first) & ((127 << 57) | 15) == 0)
    print("Probe collision", 0, alias, "lane", first & 15, "tag", first >> 57)
    peer = (0, 10, 700, 800, 4, 8, 3, 10)
    base = (48000, 1200000, 1800000, 25, 40, 5, 15)
    for user, side in itertools.product((v.ADDRESS, cpu.special), (0, 1)):
        for rows in (None, [], [peer], [peer, (alias, *base)]):
            for asset in (0, alias, MASK):
                yield user, asset, side, [] if rows is None else [(300000, rows)]
    for side, agg, fields in itertools.product((0, 1), (0, 300000, MASK), (
            base, (1, 0, 12, 0, 0, 1, 1), (1, 122, 60, 12, 10, -5, 3),
            (1, 123, 60, 12, 10, -7, 3), (2, 9, 21, 12, 10, 5, 2),
            (1, 0, MASK, 0, MASK, 1, 1), (1, MASK, 0, MASK, 0, 0, 1),
            (1, 1<<32, (1<<32)-1, 1, 3, 0, 7), (MASK, 2, 3, 1, 1, 2, 1),
            (2, MASK, 4, 2, 1, 1<<63, (1<<32)-1),
            (1, 10, 12345, 0, 100, 4, 7), (1, 10, 12345, 0, 100, 51, 7))):
        yield v.ADDRESS, alias, side, [(777, []), (agg, [peer, (alias, *fields)])]


def line(user, key, side, accounts):
    words = [user.hex(), key, side, len(accounts)]
    for agg, rows in accounts:
        words.extend([agg, len(rows)])
        for row in rows:
            words.extend(w & MASK for w in row)
    return " ".join(map(str, words))


def build(inputs):
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        subprocess.run(["cargo", "+1.95.0", "build", "--release", "--offline", "--locked",
                        "--quiet", "--target-dir", tmp], cwd=HERE, check=True)
        binary = Path(tmp) / "release/resting-debit"
        return v.digest(binary.read_bytes()), subprocess.check_output([binary], input=inputs)


def main():
    image = v.p.load()
    require(v.digest(image.blob) == SHA, "image")
    print(HERE.name, "node115", SHA, "capstone", capstone.__version__)
    print(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip())
    rel = image.relative()
    for parent, site, slot, callee in [(0x2ef3f00, 0x2ef3faa, 0x64e8ba0, PAIR),
                                       (0x447fe90, 0x4480c14, 0x64e8b38, DEBIT)]:
        call = v.blob(image, site, 6)
        require(image.fde(site)[0] == parent and call[:2] == b"\xff\x15"
                and site+6+struct.unpack_from("<i", call, 2)[0] == slot and rel[slot] == callee, "caller")
        print(hex(site), call.hex(), hex(slot), "->", hex(callee))
    require(rel[0x64e4ea8] == 0x4524e40 and rel[0x64e5ae8] == 0x421a520 and
            image.location(0x648ba68, rel) == ("l1/src/qtys/impl_ntl.rs", 26, 1), "hooks")
    cpu = Replay(image)
    cases = list(fixtures(cpu))
    results = [cpu.check(*case) for case in cases]
    inputs = ("\n".join(line(*case) for case in cases)+"\n").encode()
    expected = ("\n".join(results)+"\n").encode()
    require({0x3ed2d10, 0x3ee6af0, 0x4483a94, 0x4483b45} <= cpu.seen, "indexed and saturation paths")
    collision = Replay(image, {0x3ed2d94:0x74})
    require(v.blob(image, 0x3ed2d94, 1) == b"\x75" and cases[10][1] == 188, "collision control")
    wrong = collision.check(*cases[10])
    require(wrong == results[9] and wrong != results[10], "second row must skip the first")
    print("0x3ed2d94 jne -> je on key 188", results[10], "->", wrong)
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    for start, n in [(PAIR, 189), (DEBIT, 650)]:
        require(image.exact_fde(start) == (start, start+n), "extent")
        body = v.blob(image, start, n)
        insns = list(md.disasm_lite(body, start))
        require(sum(size for _, size, _, _ in insns) == n, "decode")
        missing = [hex(va) for va, *_ in insns if va not in cpu.seen]
        print(hex(start), v.digest(body), len(insns)-len(missing), "/", len(insns), "unvisited", missing)
    for pc, before, after in [(0x44838f7, 0x18, 8), (0x4483920+0xc9, 8, 0x18),
                              (0x4483a8c, 1, 0x31), (0x4483b41, 0x29, 1)]:
        require(v.blob(image, pc, 1)[0] == before, "control source")
        changed = Replay(image, {pc:after})
        i = next(i for i, case in enumerate(cases) if changed.check(*case) != results[i])
        print(hex(pc), hex(before), "->", hex(after), "case", i, results[i], "->", changed.check(*cases[i]))
    (ROOT / "work").mkdir(exist_ok=True)
    first = build(inputs)
    require(first == build(inputs), "two clean offline builds")
    require(first[1] == expected, "Rust differential")
    print("Two clean release builds agree.", len(cases), "pairs, debits and event traces match")
    print("input", v.digest(inputs), "output", v.digest(expected))
    for i, result in enumerate(results):
        print(i, result)


if __name__ == "__main__":
    main()
