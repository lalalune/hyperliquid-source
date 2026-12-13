"""Offline #115 stake gate replay with all four requirements and account records."""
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
sys.path.insert(0, str(ROOT / "tools"))
import x86_115 as x
from byte_progress import digest, require


def packet(suffix):
    source = HERE.parent / ("RE-010-node115-exchange-"+suffix) / "verify.py"
    spec = importlib.util.spec_from_file_location(suffix, source)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


accounts = packet("stake-inputs")
spot = packet("spot-stake")
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
require(accounts.TARGET == spot.TARGET == TARGET, "target mismatch")
OWN, USER, OUT = accounts.OWN, accounts.USER, accounts.OUT
key = accounts.key
REAL = accounts.REAL | spot.REAL | {0x2c59360, 0x29ec3c0}
SCHEMAS, OUTCOMES, MEMBERS = OWN+0x11000, OWN+0x12000, OWN+0x13000
PAIRS, TOKENS = OWN+0x14000, OWN+0x15000
EPOCHS, SIGNERS, FLAGS, TIMES, NAMES = [OWN+0x81000+0x100*i for i in range(5)]


def configure(image, patches=None):
    m = accounts.configure(image, patches)
    s = spot.configure(image, patches)
    m.real = REAL
    # Drop the empty market and error cleanup contracts in the account-only probe.
    m.calls = {}
    m.memory.statics.update(s.memory.statics)
    m.slots.update(s.slots)
    return m


def prepare(m, case, layout):
    account, now, dexs, member, outcome, validator, missing, tokens = case
    mem = m.memory
    mem.reset(0x84000)
    accounts.prepare(mem, account, layout)
    require(len(dexs)+2 == len(account[5]), "DEX and volume row count")

    def words(at, *values):
        mem.put_bytes(at, struct.pack(f"<{len(values)}Q", *values))

    def clock(at, date):
        mem.put_bytes(at, struct.pack("<III", *date))

    clock(OWN+0x60, now)
    for i, (owner, state, deploy) in enumerate(dexs, 1):
        dex = OWN+0x6000+0x510*i
        schema = SCHEMAS+0x100*i
        words(dex+0x378, 0)
        words(dex+0x4a0, schema)
        mem.put_bytes(schema+0x70, key(owner))
        mem.write(dex+0x468, 1, state)
        mem.write(dex+0x469, 1, 1)
        clock(dex+0x450, now)
        clock(dex+0x45c, deploy)

    if member:
        if layout == 2:
            words(OWN+0x3968, 1 << 63, MEMBERS, 0, 1)
            mem.put_bytes(MEMBERS+0xb8, key(member))
            mem.write(MEMBERS+0x196, 2, 1)
        else:
            words(OWN+0x3968, 1, MEMBERS, 0, 1)
            mem.put_bytes(MEMBERS, key(member))

    if outcome:
        if layout == 2:
            words(OWN+0x218, 1 << 63, OUTCOMES, 0, 1)
            mem.put_bytes(OUTCOMES+0x378, key(2 if outcome == 3 else 1))
            mem.write(OUTCOMES+0x456, 2, 1)
            at = OUTCOMES
        else:
            words(OWN+0x218, 1, OUTCOMES, 0, 1)
            mem.put_bytes(OUTCOMES, key(2 if outcome == 3 else 1))
            at = OUTCOMES+0x18
        mem.write(at+0x4c, 1, int(outcome != 1))

    if validator:
        store = OWN+0x3f08
        words(store, 1, EPOCHS, 0, 1)
        words(store+0x58, spot.EPOCH)
        words(EPOCHS, spot.EPOCH, 1, SIGNERS, 0, 1)
        mem.put_bytes(SIGNERS+0x40, key(validator))

    pairs = [k for k, *_ in tokens]
    if pairs:
        pairs.append(pairs[0])
    if missing:
        pairs.append(1400)
    words(OWN+0x90, len(pairs), PAIRS, len(pairs), 1393, TOKENS, 1393)
    for i, k in enumerate(pairs):
        words(PAIRS+0x20*i, i, k)
    flags, times = 0, 0
    for k, owner, name, disabled, date in sorted(tokens):
        row = TOKENS+0x158*k
        mem.put_bytes(NAMES+16*name, spot.NAMES[name])
        words(row+0x38, NAMES+16*name, len(spot.NAMES[name]))
        mem.write(row+0x142, 1, int(owner != 0))
        mem.put_bytes(row+0x143, key(owner))
        if disabled != 2:
            words(FLAGS+0x10*flags, k, disabled)
            flags += 1
        if date:
            words(TIMES+0x18*times, k)
            clock(TIMES+0x18*times+8, date)
            times += 1
    words(OWN+0x378, flags, FLAGS, 0, flags)
    words(OWN+0x358, times, TIMES, 0, times)
    m.allocations, m.freed = {}, set()
    m.required, m.balance, m.cap = "-", None, None


def evaluate(m, case, layout):
    prepare(m, case, layout)
    hip = [m.run(spot.START, {x.RDI: 0, x.RSI: OWN, x.RDX: USER, x.RCX: mode}) for mode in (0, 1)]
    try:
        m.run(accounts.GATE, {x.RDI: OUT, x.RSI: OWN, x.RDX: USER, x.RCX: case[0][0]})
    except x.Panicked:
        return f"{hip[0]} {hip[1]} missing"
    require(set(m.allocations) == m.freed, "unreleased allocation")
    return f"{hip[0]} {hip[1]} {m.memory.read(OUT, 2)} {m.required}"


def cases():
    start = spot.year_start(2024)
    def when(offset, nano=500):
        return spot.date_from_day(start+offset), 60, nano
    token = [(1391, 1, 0, 2, when(0)), (1, 0, 0, 1, None), (1390, 1, 0, 0, when(-1))]
    volumes = [(1, 7, accounts.MAX), (2, accounts.CAP-10, 7), (1, 3, 5)]
    for tag in range(4):
        for owner in (1, 2):
            for ns in (499, 500, 501):
                for extra in range(5):
                    account = (extra, 3, 1, 0, 1, volumes, 1, 200_000_000_000_000, 1, [1])
                    yield account, when(183, ns), [(owner, tag, when(0))], 1, 2, 0, 0, token
    for link, cost in [(1, 0), (0, accounts.CAP), (0, 3)]:
        for extra in [1, 4]:
            account = (extra, 3, 1, link, 1, [*volumes[:2], (1, cost, 0)], 1, 8, 1, [])
            yield account, when(183), [(1, 0, when(0))], 1, 2, 0, 1, token
    for amount in [190_000_000_000_000-1, 190_000_000_000_000, 190_000_000_000_000+1]:
        account = (4, 3, 1, 1, 1, volumes, 1, amount, 10, [7, 3])
        yield account, when(183), [(1, 1, when(0))], 1, 2, 0, 0, token
    for date in [spot.year_start(-262143), spot.year_start(-400)+59, spot.year_start(2000)+59,
                 spot.year_start(2024)+365, spot.year_start(262143)-1]:
        begin = spot.date_from_day(date), 86399, 1_000_000_033
        end = spot.date_from_day(min(date+183, spot.year_start(262143)-1)), 86399, 34
        account = (0, 2, 0, 0, 0, volumes, 1, accounts.MAX, 0, [])
        yield account, end, [(1, 1, begin)], 0, 0, 0, 0, []
    rng = random.Random(115458)
    for i in range(512):
        n = rng.randrange(5)
        rows = [(rng.randrange(3), rng.choice([1, 8, rng.randrange(10000), accounts.CAP]),
                 rng.getrandbits(64)) for _ in range(n+2)]
        amount = rng.choice([0, 10**15, accounts.MAX, rng.getrandbits(48)])
        account = (i % 5, i // 5 % 4, rng.randrange(3), rng.randrange(2), rng.randrange(3),
                   rows, 1, amount, rng.choice([0, 1, 5]), rng.choice([[], [2], [accounts.MAX, 1], [1, 2, 3]]))
        base = rng.choice([start, spot.year_start(1900)+59, spot.year_start(2000)+59,
                           spot.year_start(-400)+365, spot.year_start(0)+1, spot.year_start(2100)+100])
        at = lambda shift, ns: (spot.date_from_day(base+shift), 60, ns)
        dexs = [(rng.choice([1, 1, 2]), rng.randrange(4), at(rng.randrange(-1, 2), 500)) for _ in range(n)]
        tokens = [(k, rng.randrange(3), rng.randrange(4), rng.randrange(3),
                   rng.choice([None, at(0, 500)])) for k in rng.sample([0, 1, 1390, 1391, 1392], rng.randrange(4))]
        yield (account, at(183, rng.randrange(499, 502)), dexs, rng.randrange(3), rng.randrange(4),
               rng.randrange(3), 0, tokens)


def build():
    lib = WORK / "build/release"
    cmd = ["cargo", "+1.95.0", "build", "--locked", "--offline", "--release", "-j3",
           "--message-format=json", "--manifest-path", "src/exchange/Cargo.toml",
           "--target-dir", lib.parent]
    result = subprocess.check_output(cmd, cwd=ROOT, text=True)
    staking, = [f for r in map(json.loads, result.splitlines())
                if r["reason"] == "compiler-artifact" and r["target"]["name"] == "node115_staking"
                for f in r["filenames"] if f.endswith(".rlib")]
    binary = WORK / "stake-gate-compare"
    subprocess.run(["rustc", "+1.95.0", "--edition=2021", "-O", HERE / "compare.rs",
                    "--extern", f"exchange={lib}/libexchange.rlib", "--extern", f"node115_staking={staking}",
                    "-L", f"dependency={lib}/deps", "-o", binary], check=True, cwd=ROOT)
    return binary


def encode(case):
    account, now, dexs, member, outcome, validator, missing, tokens = case
    data = [*now, member, outcome, validator, missing, len(dexs)]
    for owner, state, date in dexs:
        data.extend([owner, state, *date])
    data.append(len(tokens))
    for k, owner, name, disabled, date in tokens:
        data.extend([k, owner, name, disabled, *(date or (0, 0, 0))])
    return accounts.encode(account)+" "+" ".join(map(str, data))


def compare(image):
    m = configure(image)
    inputs = list(cases())
    payload = "".join(encode(c)+"\n" for c in inputs)
    rust = subprocess.check_output([build()], text=True, input=payload).splitlines()
    require(len(rust) == len(inputs), "Rust count")
    all_rows, counts = [], Counter()
    for i, (case, result) in enumerate(zip(inputs, rust, strict=True)):
        for layout in range(3):
            target = evaluate(m, case, layout)
            require(target == result, f"case {i} layout {layout} {case} node {target} Rust {result}")
            all_rows.append(target)
            counts[target.split()[2]] += 1
    entries = {}
    for a in sorted(REAL | {accounts.GATE}):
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
        (WORK / f"stake-gate-{name}.txt").write_text(data)
        stats[name+"_sha256"] = digest(data.encode())
    print(stats, flush=True)
    return dict(node115_sha256=TARGET, entries=entries, results=stats), inputs, rust


def controls(image, inputs, rust):
    changes = {}
    for at, before, after, layout in [
        (0x292df5c, 0x74, 0x75, 0), (0x292df81, 0x68, 0x69, 2),
        (0x292df87, 3, 2, 0), (0x292df8c, 1, 2, 1), (0x292df92, 0x75, 0x74, 2),
        (0x292df98, 0x64, 0x58, 0), (0x292dfa4, 0x5c, 0x50, 1),
        (0x292dfcc, 1, 0, 2), (0x2c592df, 0x94, 0x95, 0),
        (0x2c58d95, 0x84, 0x85, 2), (0x420e636, 0x74, 0x75, 0),
        (0x2c5907b, 0x84, 0x85, 1), (0x2c5956b, 0, 1, 0),
        (0x2c59672, 0x76, 0x72, 0), (0x2c598df, 0x72, 0x76, 1),
    ]:
        require(image.blob[image.offset(at)] == before, f"control byte {at:#x}")
        m = configure(image, {at: after})
        for i, case in enumerate(inputs[:134]):
            result = evaluate(m, case, layout)
            if result != rust[i]:
                changes[hex(at)] = dict(original=before, mutation=after, layout=layout, index=i,
                                        unmodified=rust[i], observed=result)
                break
        else:
            raise ValueError(f"unobserved mutation at {at:#x}")
    print(f"{len(changes)} mutations changed a compared result")
    return changes


def serializer(image):
    # Follow the same DEX row through the serializer. These are static checks.
    def code(at, n):
        start = image.offset(at)
        return image.blob[start:start+n]
    offsets = {}
    for at, op, operand in [(0x4481941, "498d97", "78030000"), (0x44f72d3, "498db6", "d0000000"),
                            (0x449dc84, "498d6f", "14"), (0x449dd67, "410fb66f", "20")]:
        value = bytes.fromhex(op+operand)
        require(code(at, len(value)) == value, f"serializer offset {at:#x}")
        offsets[hex(at)] = value.hex()
    edges = {}
    for call, expected in [(0x448194e, 0x44f6f40), (0x44f7327, 0x449dbc0), (0x449dcee, 0x41b0e20)]:
        opcode, disp = struct.unpack("<Bi", code(call, 5))
        require(opcode == 0xe8 and call+5+disp == expected, "serializer edge")
        edges[hex(call)] = hex(expected)
    prefix, tail = code(0x449dcbd, 8), code(0x449dccd, 4)
    require(prefix == b"deploy_t" and tail == b"time", "deployment key")
    require(code(0x449dcc9, 4) == bytes.fromhex("c7443107"), "key write at +7")
    return dict(offsets=offsets, calls=edges, field=(prefix[:7]+tail).decode(),
                clock_offset=hex(0x378+0xd0+0x14), tag_offset=hex(0x378+0xd0+0x20))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--save", action="store_true")
    args = parser.parse_args()
    image = x.load_image(expected=TARGET)
    fields = serializer(image)
    record, inputs, rust = compare(image)
    record["serializer"] = fields
    record["controls"] = controls(image, inputs, rust)
    saved = HERE / "records.json"
    if args.save:
        saved.write_text(json.dumps(record, indent=2, sort_keys=True)+"\n")
    require(record == json.loads(saved.read_text()), "packet replay")
    print("node #115", TARGET, len(record["entries"]), "stake gate FDEs checked")


if __name__ == "__main__":
    main()
