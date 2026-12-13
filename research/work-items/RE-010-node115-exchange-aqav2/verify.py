"""Join authorizeAqav2Role to stake category 2 in the #115 instruction stream."""
from collections import Counter
import argparse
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
sys.path.insert(0, str(ROOT / "tools"))
import x86_115 as x
from byte_progress import digest, require

source = HERE.parent / "RE-010-node115-exchange-stake-gate/verify.py"
spec = importlib.util.spec_from_file_location("gate", source)
gate = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gate)
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
require(TARGET == gate.TARGET, "stake gate target")
HANDLER, INSERT, SHIFT = 0x2962880, 0x2dc20c0, 0x24e3510
OWN, USER, OUT, ROWS = gate.OWN, gate.USER, gate.OUT, gate.MEMBERS
MAP = OWN+0x3968
ACTION = OWN+0x15000
PRICE = [200_000, 50_000_000_000_000, 10_000_000_000, 50_000_000_000_000]


def configure(image, patches=None):
    m = gate.configure(image, patches)
    m.real = gate.REAL | {gate.accounts.GATE, INSERT, 0x24beb50, SHIFT}
    mem = m.memory
    mem.statics[0x64df568] = x.MARK_BASE+2

    def move(cpu):
        dst, src, n = [cpu.regs[r] for r in (x.RDI, x.RSI, x.RDX)]
        require(n % 40 == 0 and ROWS <= min(src, dst) and max(src, dst)+n <= ROWS+40*64,
                "role memmove bounds")
        mem.put_bytes(dst, mem.bytes_at(src, n))
        cpu.regs[x.RAX] = dst

    m.slots[x.MARK_BASE+2] = move
    return m


def key(i):
    return b"\x07"*18+(0x701+i).to_bytes(2, "big")


def prepare(m, case):
    chain, size, token, role, before, after, duplicate, head, balance, blocked, cost, tree = case
    account = (2, chain, 1, blocked, 0, [(0, 0, 0), (1, cost, 0)], 1, balance, 0, [])
    gate.prepare(m, (account, (0xfd0016, 60, 0), [], 0, 0, 0, 0, []), 0)
    mem = m.memory
    require(mem.bytes_at(USER, 20) == key(0), "identity")
    mem.write(OWN+0xb8, 8, size)
    mem.write(ACTION, 8, token)
    mem.write(ACTION+8, 1, role)
    keys = [*range(-before, 0), *([0] if duplicate else []), *range(1, after+1)]
    if tree:
        require(len(keys) <= 11, "leaf capacity")
        mem.put_bytes(MAP, struct.pack("<4Q", 1 << 63, ROWS, 0, len(keys)))
        mem.write(ROWS+0x196, 2, len(keys))
    else:
        mem.put_bytes(MAP, struct.pack("<4Q", 64, ROWS, head, len(keys)))
    for i, k in enumerate(keys):
        at = ROWS+40*((i+head) % 64)
        value = ROWS+8+i*16 if tree else at+24
        mem.put_bytes(ROWS+0xb8+i*20 if tree else at, key(k))
        mem.write(value, 8, 0)
        mem.write(value+8, 1, i % 2)


def evaluate(m, case, control=False):
    prepare(m, case)
    mem = m.memory
    tree = case[-1]
    before = mem.bytes_at(MAP, 32), mem.bytes_at(ROWS, 64*40)
    ptr = m.run(HANDLER, {x.RDI: OUT, x.RSI: ACTION, x.RDX: USER, x.RCX: OWN})
    require(ptr == OUT and set(m.allocations) == m.freed, "return contract")
    tag = mem.read(OUT, 1)
    error = mem.read(OUT+16, 2) if tag == 15 else 0
    require(tag in (14, 15), "action tag")
    if tag == 15 and not control:
        require(before == (mem.bytes_at(MAP, 32), mem.bytes_at(ROWS, 64*40)), "failed write")
    count = mem.read(MAP+24, 8)
    require(count <= 64 and mem.read(MAP+8, 8) == ROWS, "map layout")
    rows = []
    for i in range(count):
        at = ROWS+40*((mem.read(MAP+16, 8)+i) % 64)
        address = ROWS+0xb8+i*20 if tree else at
        value = ROWS+8+i*16 if tree else at+24
        rows.append(f"{mem.bytes_at(address,20).hex()}/{mem.read(value,8)}/{mem.read(value+8,1)}")
    member = m.run(gate.spot.START, {x.RDI: 2, x.RSI: OWN, x.RDX: USER, x.RCX: 0})
    return " ".join(map(str, [tag, error, member, *rows]))


def cases():
    for chain, need in enumerate(PRICE):
        for role in [0, 1]:
            for size, token in [(0, 0), (1, 1), (2, 1), (2, 2), (2, (1 << 64)-1), (1, 0)]:
                yield chain, size, token, role, 0, 0, 0, 0, need, 0, 0, 0
            for bal, link, cost in [(need-1, 0, 0), (need, 0, 0), (need+1, 0, 0),
                                    (need, 0, gate.accounts.CAP), (need, 0, gate.accounts.CAP+1),
                                    (need, 1, 0), (0, 1, gate.accounts.CAP+1)]:
                yield chain, 3, 0, role, 1, 2, 0, 63, bal, link, cost, 0
            for tree in (0, 1):
                for t in (0, 1, 2):
                    yield chain, 2, t, role, 5, 5, 1, 60, 0, 1, 1, tree
    rng = random.Random(115296)
    for n in range(64):
        for i in range(8):
            chain, role = i % 4, i // 4
            before = rng.randrange(n+1)
            head = rng.choice([0, 1, 63, rng.randrange(64)])
            yield chain, 1, 0, role, before, n-before, 0, head, PRICE[chain], 0, 0, 0


def build():
    lib = WORK / "build/release"
    cmd = ["cargo", "+1.95.0", "build", "--locked", "--offline", "--release", "-j3",
           "--message-format=json", "--manifest-path", "src/exchange/Cargo.toml",
           "--target-dir", lib.parent]
    result = subprocess.check_output(cmd, cwd=ROOT, text=True)
    staking, = [f for r in map(json.loads, result.splitlines())
                if r["reason"] == "compiler-artifact" and r["target"]["name"] == "node115_staking"
                for f in r["filenames"] if f.endswith(".rlib")]
    binary = WORK / "aqav2-compare"
    subprocess.run(["rustc", "+1.95.0", "--edition=2021", "-O", HERE / "compare.rs",
                    "--extern", f"exchange={lib}/libexchange.rlib", "--extern", f"node115_staking={staking}",
                    "-L", f"dependency={lib}/deps", "-o", binary], check=True, cwd=ROOT)
    return binary


def anchors(image):
    def read(va, n):
        p = image.offset(va)
        return image.blob[p:p+n]

    def disp(va):
        return struct.unpack("<i", read(va, 4))[0]

    traces = {}
    for site, table, arm in [(0x2bd0f06, 0x6098bc, 0x2bd0f87), (0x2bda83c, 0x609f00, 0x2bda85f),
                             (0x2bdbb1f, 0x60a360, 0x2bdbb39)]:
        require(read(site-15, 6) == bytes.fromhex("482d86000000"), "action base")
        require(site+7+disp(site+3) == table, "dispatch table")
        require(table+disp(table+4*(0xda-0x86)) == arm, "dispatch target")
        traces[hex(table)] = hex(arm)
    edges = {}
    for site, to in [(0x2bd0fe6, 0x29ac740), (0x29ac7ae, 0x25a0120), (0x29ac7d7, 0x25b3720),
                     (0x25b37da, 0x29ac100), (0x2bda86f, 0x2c05370), (0x2c05677, HANDLER),
                     (0x2bdbb5c, HANDLER), (0x29629bf, 0x24c53b0), (0x29629f7, gate.accounts.GATE),
                     (0x2962a25, INSERT), (0x2dc2345, 0x24beb50), (0x2c592d2, 0x24c53b0)]:
        require(read(site, 1) == bytes([0xe9 if site == 0x25b37da else 0xe8]) and
                site+5+disp(site+1) == to, f"call/jump {site:#x}")
        edges[hex(site)] = hex(to)
    labels = {}
    for site, addr, expected in [(0x2bd0fc9, 0x60c8e8, b"authorizeAqav2Role"),
                                 (0x29ac748, 0x602019, b"AuthorizeAqav2RoleAction"),
                                 (0x29ac79a, 0x601ed8, b"token"), (0x29ac7c3, 0x459e24, b"role"),
                                 (0x29ac14e, 0x601e91, b"technical"), (0x29ac125, 0x459218, b"treasury")]:
        require(site+7+disp(site+3) == addr and read(addr, len(expected)) == expected, "string")
        labels[hex(site)] = expected.decode()
    for site, encoded in [(0x2bd0f87, "4883c708"), (0x2bda85f, "4983c708"), (0x2bdbb39, "4983c408"),
                          (0x29ac7bf, "4883c308"), (0x29ac101, "803f01"), (0x29ac104, "752d"),
                          (0x29628d4, "488db968390000"), (0x2c592c5, "4881c368390000"),
                          (0x29629f2, "b902000000"), (0x2962a23, "31d2")]:
        expected = bytes.fromhex(encoded)
        require(read(site, len(expected)) == expected, f"field at {site:#x}")
    for slot, expected in [(0x64dfb50, b"memcmp\0"), (0x64df568, b"memmove\0")]:
        _, kind, delta, index = next(row for row in image.relocations() if row[0] == slot)
        sym = image.named[".dynsym"]["offset"]+index*24
        off = image.named[".dynstr"]["offset"]+struct.unpack_from("<I", image.blob, sym)[0]
        require((kind, delta, image.blob[off:off+len(expected)]) == (6, 0, expected), "import")
    return dict(tag="0xda", arms=traces, edges=edges, labels=labels)


def controls(image, inputs, rust):
    changes = {}
    for at, original, altered in [
        (0x29628a1, 0x73, 0x77), (0x29628a6, 0x74, 0x75), (0x29628ac, 1, 2),
        (0x29628b4, 0xfa, 0xfb), (0x29628cf, 8, 0), (0x2962993, 0x75, 0x74),
        (0x29629d4, 0x74, 0x75), (0x29629f3, 2, 1), (0x2962a03, 0x75, 0x74),
        (0x2962a3a, 2, 3), (0x2c592df, 0x94, 0x95),
    ]:
        require(image.blob[image.offset(at)] == original, f"original {at:#x}")
        m = configure(image, {at: altered})
        for i, case in enumerate(inputs[:38]):
            result = evaluate(m, case, control=True)
            if result != rust[i]:
                changes[hex(at)] = dict(original=original, altered=altered, index=i,
                                        unmodified=rust[i], observed=result)
                break
        else:
            raise ValueError(f"undetected change at {at:#x}")
    print(len(changes), "mutations changed the compared result", flush=True)
    return changes


def compare(image):
    static = anchors(image)
    m = configure(image)
    inputs = list(cases())
    payload = "".join(" ".join(map(str, c))+"\n" for c in inputs)
    rust = subprocess.check_output([build()], text=True, input=payload).splitlines()
    require(len(inputs) == len(rust), "Rust result length")
    target = []
    for i, case in enumerate(inputs):
        result = evaluate(m, case)
        require(result == rust[i], f"case {i}: {result} vs {rust[i]}")
        target.append(result)
    entries = {}
    for start in sorted((m.real | {HANDLER}) & m.seen):
        _, end = image.exact_fde(start)
        code = x.decode_range(image, start, end)
        p = image.offset(start)
        entries[hex(start)] = dict(end=hex(end), decoded=len(code), visited=sum(r.va in m.seen for r in code),
                                   sha256=digest(image.blob[p:p+end-start]))
    require({HANDLER, gate.accounts.GATE, INSERT, SHIFT, 0x24beb50, 0x24c53b0} <= m.seen, "reachability")
    counts = Counter(" ".join(row.split()[:2]) for row in target)
    stats = dict(cases=len(inputs), counts=dict(counts), mismatches=0)
    for name, data in [("inputs", payload), ("target", "\n".join(target)), ("rust", "\n".join(rust))]:
        (WORK / f"aqav2-{name}.txt").write_text(data)
        stats[name+"_sha256"] = digest(data.encode())
    print(stats, flush=True)
    return dict(node115_sha256=TARGET, static=static, entries=entries, results=stats,
                controls=controls(image, inputs, rust))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--save", action="store_true")
    args = parser.parse_args()
    result = compare(x.load_image(expected=TARGET))
    saved = HERE / "records.json"
    if args.save:
        saved.write_text(json.dumps(result, indent=2, sort_keys=True)+"\n")
    require(result == json.loads(saved.read_text()), "Aqav2 packet replay")
    print("node #115", TARGET, len(result["entries"]), "Aqav2 FDEs checked")


if __name__ == "__main__":
    main()
