"""Offline replay of node #115 haltTrading before and after DEX admission."""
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
OUTDIR = WORK / "halt"
sys.path.insert(0, str(ROOT / "tools"))
import x86_115 as x
from byte_progress import digest, require

source = HERE.parent / "RE-010-node115-exchange-stake-gate/verify.py"
spec = importlib.util.spec_from_file_location("gate", source)
gate = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gate)
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
require(gate.TARGET == TARGET, "stake gate digest")
OWN, OUT = gate.OWN, gate.OUT
ROWS, ACTION, COIN = OWN+0x6000, OWN+0x5600, OWN+0x5700
STACK = x.STACK_TOP-0x2000
START, SUCCESS, ERROR, INSERTED = 0x2c48732, 0x2c4b0a5, 0x2c4aaf4, 0x2bee86d
CALLER, RESOLVE, GUARD, HALT, RESUME = 0x2c47660, 0x2c4faf0, 0x2c4fa30, 0x2bf2c70, 0x2bee530
REAL = gate.REAL | {gate.accounts.GATE, RESOLVE, 0x43cd290, 0x446af70, 0x421a8b0,
                    GUARD, HALT, RESUME, 0x44e0810, 0x2bee760, 0x243fb20, 0x1d5e4a0,
                    0x1d4c230, 0x26dbd40, 0x1cb5110, 0x15ed960,
                    0x23e8000, 0x2d31e50, 0x2419810, 0x4473440, 0x276d4d0,
                    0x2370b00, 0x22b4eb0, 0x24b90a0, 0x2822f50, 0x451e030, 0x3dcffa0,
                    0x39094e0, 0x2370c80, 0x2779680, 0x24eab70, 0x242c6a0, 0x2442420, 0x294b130,
                    0x2c66560, 0x469e170, 0x4552d70, 0x2c9f730}
DEX = b"abc"
MARKETS = ((b"BTC", b"ETH", b":foo", b"x"*100, b"abc:A"),
           (b"abc:B", b"abc:A", b"abc:A", b"abc:A:B", b"abc:", b"abc:"+b"x"*96, "abc:金".encode()))
DATE = gate.spot.date_from_day(gate.spot.year_start(2024))
NOW, LAST = (DATE, 3660, 500), (DATE, 60, 500)


def configure(image, patches=None):
    m = gate.configure(image, patches)
    m.real = REAL
    mem = m.memory
    mem.statics[0x64f01d8] = 0
    for slot, dest in [(0x64e7990, 0x4473440), (0x64e6a68, 0x446af70), (0x64e69b8, 0x421a8b0), (0x64e0f70, 0x15ed960)]:
        require(image.relative()[slot] == dest, f"slot {slot:#x}")
        mem.statics[slot] = dest

    def args():
        return tuple(m.regs[r] for r in (x.RDI, x.RSI, x.RDX))

    def move(cpu):
        dst, src, size = args()
        if size:
            mem.copy(dst, src, size)
        cpu.regs[x.RAX] = dst

    def equal(cpu):
        a, b, n = args()
        cpu.regs[x.RAX] = int(n > 0 and mem.bytes_at(a, n) != mem.bytes_at(b, n))

    def alloc(cpu):
        size = cpu.regs[x.RDI]
        require(0 < size <= 104, "allocation size")
        at = gate.spot.ARENA+0x100*len(cpu.allocations)
        cpu.allocations[at] = size
        cpu.regs[x.RAX] = at

    def release(cpu):
        ptr, n, _ = args()
        if ptr == COIN:
            require(n == mem.read(ACTION+8, 8) and not m.dropped, "input coin drop")
            m.dropped = True
        else:
            require(m.allocations[ptr] == n and ptr not in m.freed, "release")
            m.freed.add(ptr)

    def missing(cpu):
        require(cpu.regs[x.R8] in (0x648b990, 0x648b9a8), "missing PDI location")
        require(mem.read(cpu.regs[x.RDX], 2) == 0x156, "PDI panic tag")
        raise x.Panicked()

    for i, (slot, hook) in enumerate([(0x64df9f8, equal), (0x64df568, move), (0x64df508, move),
                                      (0x64df6a0, missing)], 2):
        mem.statics[slot] = x.MARK_BASE+i
        m.slots[x.MARK_BASE+i] = hook
    m.slots[mem.statics[0x64df480]] = alloc
    m.slots[mem.statics[0x64df4a0]] = release
    return m


def fragment(m, full):
    pc = CALLER if full else START
    if full:
        m.regs[x.RSP] = STACK+0x778
        m.memory.write(m.regs[x.RSP], 8, x.RETURN_SENTINEL)
        m.regs[x.RDI], m.regs[x.RSI], m.regs[x.RDX], m.regs[x.RCX] = OUT, OWN, gate.USER, ACTION
        for reg in x.CALLEE_SAVED:
            m.regs[reg] = 0x1234_0000+reg
    for _ in range(30000):
        if pc == INSERTED:
            m.inserted = m.regs[x.R12]
            require(m.regs[x.R14] == m.inserted//10000 and m.regs[x.RBX] == OWN, "cleanup arguments")
        if pc in (0x23e8000, 0x2d31e50, 0x2419810, 0x4473440, 0x276d4d0):
            m.stages.append(pc)
        if full and pc == x.RETURN_SENTINEL:
            require(m.regs[x.RSP] == STACK+0x780 and m.regs[x.RAX] == OUT, "ABI return")
            require(all(m.regs[r] == 0x1234_0000+r for r in x.CALLEE_SAVED), "callee-saved")
            return SUCCESS if m.memory.read(OUT, 1) == 14 else ERROR
        if not full and pc in (SUCCESS, ERROR):
            return pc
        m.seen.add(pc)
        m.trace.add(pc)
        if pc == 0x15eda7e:
            # The shared decoder lacks this SHLD. XOR immediately replaces flags.
            require(m.read_code(pc, 6).hex() == "480fa5c731f6", "duration shift")
            pair = (m.regs[x.RDI] << 64) | m.regs[x.RAX]
            m.regs[x.RDI] = (pair << (m.regs[x.RCX] & 63) >> 64) & ((1 << 64)-1)
            pc += 4
            continue
        try:
            if pc not in m.cache:
                m.cache[pc] = x.decode(m.read_code, pc)
            pc = m.step(m.cache[pc])
        except x.Panicked:
            return None
        except Exception as e:
            raise ValueError(f"fragment at {pc:#x}") from e
    raise ValueError(f"step limit at {pc:#x}")


def evaluate(m, case, layout=0):
    coin, halt, chain, disabled, zero, amount, member, last, now, keys, pdi, mode = case
    account = (4, chain, 1, 1, 0, [(0, 0, 0)]*3, 1, amount, 0, [])
    gate.prepare(m, (account, now, [(1, disabled, (DATE, 0, 20))], member, 0, 0, 0, []), layout)
    mem = m.memory

    def words(at, *values):
        mem.put_bytes(at, struct.pack(f"<{len(values)}Q", *values))

    address = bytes(20) if zero else gate.key(1)
    schema = gate.SCHEMAS+0x100
    words(schema, len(DEX), COIN+0x100, len(DEX))
    mem.put_bytes(COIN+0x100, DEX)
    mem.put_bytes(schema+0x70, address)
    # 0 enters the inner path, 1 is the owner, 2..5 vary permission and key.
    caller = address if mode <= 1 else gate.key(2)
    mem.put_bytes(gate.USER, caller)
    permissions, leaf = OWN+0x38000, OWN+0x38100
    granted = mode >= 3
    words(schema+0x50, int(granted), permissions, 0, int(granted))
    words(permissions, 11 if mode == 4 else 12, leaf, 0, 1)
    words(leaf, 0)
    mem.put_bytes(leaf+8, gate.key(3 if mode == 5 else 2))
    mem.write(leaf+0xe6, 2, 1)
    mem.put_bytes(ROWS+0x510+0x450, struct.pack("<III", *last))
    books = OWN+0x32000
    words(OWN+0x3ac8, books, 2)
    for i, names in enumerate(MARKETS):
        dex = ROWS+0x510*i
        base = OWN+0x30000+i*0x1000
        # Empty market queues, no user rows and a valid oracle entry for every market.
        book = books+0x200*i
        markets = books+0x1000+0x1000*i
        mem.put_bytes(book, bytes(0x200))
        words(book, len(names), markets, len(names))
        mem.put_bytes(markets, bytes(0x120*len(names)))
        for j in range(len(names)):
            words(markets+0x120*j+0xe8, 1 << 63, 0, 0, 0)
        words(book+0x188, 0, 8, 0)
        words(book+0x1c0, 0, 8, 0, 0)
        prices = books+0x3000+0x1000*i
        words(dex+0x148, len(names), prices, len(names))
        mem.put_bytes(prices, bytes(len(names)*0x60))
        words(dex, len(names), base, len(names))
        words(dex+0x50, pdi if i else 0)
        for k, name in enumerate(names):
            ptr = base+0x200+0x100*k
            words(base+32*k, len(name), ptr, len(name))
            mem.put_bytes(ptr, name)
        local = [k for k in keys if k//10000 == i]
        leaf = base+0xa00
        words(dex+0x4c8, leaf if local else 0, 0, len(local))
        words(leaf, 0, *local)
        mem.write(leaf+0x62, 2, len(local))
    words(ACTION, 3+halt*256, len(coin), COIN, len(coin))
    mem.put_bytes(COIN, coin)
    words(STACK+0x10, ACTION)
    words(STACK+0x20, OUT)
    words(STACK+0x50, OWN)
    mem.put_bytes(OUT, bytes([0xa5])*128)
    m.dropped, m.trace, m.inserted, m.stages = False, set(), None, []
    m.regs = [x.POISON]*16
    m.regs[x.RSP], m.regs[x.R14] = STACK, ROWS+0x510
    stop = fragment(m, mode != 0)
    if START in m.trace:
        require(mem.bytes_at(STACK+0x2bc, 20) == address, "schema copy")
    order = [0x23e8000, 0x2d31e50, 0x2419810, 0x4473440, 0x276d4d0, 0x2419810]
    require(m.stages == (order if m.inserted is not None else []), "cleanup order")
    held, after, callback, payload = set(), [], "-", "-"
    for i in range(2):
        tree = ROWS+0x510*i+0x4c8
        root, height, size = struct.unpack("<3Q", mem.bytes_at(tree, 24))
        require(not height and size <= 11, "leaf dimensions")
        if root:
            require(mem.read(root+0x62, 2) == size, "leaf count")
            if root in m.allocations:
                held.add(root)
        else:
            require(size == 0, "missing root")
        for j in range(size):
            key = mem.read(root+8+j*8, 8)
            require(key//10000 == i, "key on wrong DEX")
            after.append(key)
    require(after == sorted(set(after)), "set ordering")
    if stop is None:
        status = "panic"
    else:
        require((mode or m.regs[x.RSP] == STACK) and m.dropped == bool(coin), "arm exit")
        if stop == SUCCESS:
            require(mem.read(OUT, 1) == 14, "success wrapper")
            if m.inserted is not None:
                callback = m.inserted
                require(callback in after, "missing new key")
                status = "inserted"
            else:
                status = "resumed" if len(after) < len(keys) else "unchanged"
        else:
            require(mem.read(OUT, 1) == 15, "error wrapper")
            if START in m.trace:
                require(mem.bytes_at(OUT+16, 112) == mem.bytes_at(STACK+0xf0, 112), "error copy")
            status = str(mem.read(OUT+16, 2))
            if status == "104":
                n, ptr, length = struct.unpack("<3Q", mem.bytes_at(OUT+24, 24))
                require(n == length == len(coin), "copied name length")
                if n:
                    held.add(ptr)
                    payload = mem.bytes_at(ptr, n).hex()
    require(set(m.allocations)-m.freed == held, "allocation balance")
    clock = struct.unpack("<3I", mem.bytes_at(ROWS+0x510+0x450, 12))
    return " ".join(map(str, [status, callback, payload, *clock, *after]))


def build():
    lib = WORK / "build/release"
    cmd = ["cargo", "+1.95.0", "build", "--locked", "--offline", "--release", "-j3",
           "--message-format=json", "--manifest-path", "src/exchange/Cargo.toml",
           "--target-dir", lib.parent]
    result = subprocess.check_output(cmd, cwd=ROOT, text=True)
    staking, = [f for r in map(json.loads, result.splitlines())
                if r["reason"] == "compiler-artifact" and r["target"]["name"] == "node115_staking"
                for f in r["filenames"] if f.endswith(".rlib")]
    binary = WORK / "halt-compare"
    subprocess.run(["rustc", "+1.95.0", "--edition=2021", "-O", HERE / "compare.rs",
                    "--extern", f"exchange={lib}/libexchange.rlib", "--extern", f"node115_staking={staking}",
                    "-L", f"dependency={lib}/deps", "-o", binary], check=True, cwd=ROOT)
    return binary


def inner_cases():
    # Distinguish name lookup from stake checks for both flag values.
    for coin in [name for universe in MARKETS for name in universe]+[
            b"abc:Z", b"", b"abc", b"A", b"ABC:A", b"abc:a", b" abc:A",
            b"x"*101, b"abc:"+b"x"*97, b"abc:"+b"y"*96, b"a"*32, b"a"*30+b":b",
            "abc:金".encode()*11, ("é"*50).encode(), ("é"*51).encode()]:
        for flag in (1, 0):
            for zero in range(2):
                yield coin, flag, 3, 0, zero, 0, 1, LAST, NOW, [1, 10001, 10003], 1
    for chain, price in enumerate([100000, 10**10, 10**10, 5*10**13]):
        wait = 300 if chain in (1, 2) else 3600
        for day, second in [(-1, 86399), (0, 59+wait), (0, 61+wait), (1, 0)]:
            now = gate.spot.date_from_day(gate.spot.year_start(2024)+day), second, 0
            yield b"abc:A", 1, chain, 0, 0, 0, 0, LAST, now, [10001], 1
        for disabled in range(4):
            for keys in ([], [10001], [0, 1, 10000, 10001, 10002], [0, 10000, 10002, 10003]):
                for ns in (499, 500, 501):
                    yield b"abc:A", 1, chain, disabled, 0, 0, 1, LAST, (DATE, 60+wait, ns), keys, 1
                for balance in [0, price-1, price, price+1, 10**15]:
                    for member in range(2):
                        yield b"abc:A", 0, chain, disabled, 0, balance, member, LAST, NOW, keys, 1
                yield b"abc:A", 0, chain, disabled, 1, 0, 1, LAST, NOW, keys, 1
        for day in [gate.spot.year_start(-400)+59, gate.spot.year_start(0)+365,
                    gate.spot.year_start(2025)-1, gate.spot.year_start(262143)-1]:
            last = (gate.spot.date_from_day(day), 86399, 1_000_000_500)
            for delta in (-1, 0, 1):
                now = ((gate.spot.date_from_day(day+1), wait-1, 500+delta)
                       if day < gate.spot.year_start(262143)-1 else (0x7fffd6de, 86399, 999_999_999+delta))
                yield b"abc:B", 1, chain, 0, 0, 0, 1, last, now, [], 1
        for pdi in [0, 2]:
            for flag in [0, 1]:
                yield b"abc:A", flag, chain, 0, 0, 10**15, 1, LAST, NOW, [0, 1, 10001], pdi


def cases():
    for case in inner_cases():
        yield (*case, 0)
    for mode in range(1, 6):
        for flag in (0, 1):
            for coin in (b"abc:A", b"abc:Z", b"BTC", b"other:A", b"abc:"+b"x"*97, b""):
                for state in range(4):
                    yield coin, flag, 3, state, 0, 10**15, 1, LAST, NOW, [10001], 1, mode
            for zero in (0, 1):
                for amount in (0, 5*10**13-1, 5*10**13):
                    for now in (NOW, (DATE, 3659, 500)):
                        for keys in ([], [10001]):
                            yield b"abc:A", flag, 3, 0, zero, amount, 0, LAST, now, keys, 1, mode


def encode(c):
    coin, flag, chain, state, zero, amount, member, last, now, keys, pdi, mode = c
    args = [flag, chain, state, zero, amount, member, *last, *now, pdi, mode, *keys]
    return coin.decode()+"|"+" ".join(map(str, args))


def blob(image, at, n):
    p = image.offset(at)
    return image.blob[p:p+n]


def binding(image):
    for table, expected in ((0x5fbecc, 0x28c58b4), (0x60a848, 0x2c48f3c),
                            (0x60a7a8, 0x2c478c3), (0x60a800, 0x2c48305)):
        require(table+struct.unpack("<i", blob(image, table+12, 4))[0] == expected, "arm three")
    for pc, target, text in [(0x28c58c5, 0x5fee86, b"haltTrading"), (0x28c5951, 0x459ec0, b"coin"),
                             (0x28c5977, 0x459ad8, b"isHalted")]:
        require(pc+7+struct.unpack("<i", blob(image, pc+3, 4))[0] == target, "wire field operand")
        require(blob(image, target, len(text)) == text, "wire field name")
    require(blob(image, 0x28c58fb, 4).hex() == "4d8d4608", "wire coin +8")
    require(blob(image, 0x28c5974, 3).hex() == "49ffc6", "wire flag +1")
    require(struct.unpack("<dd", blob(image, 0x455190, 16)) == (3600.0, 300.0), "chain delays")
    return dict(writer=hex(0x28c5160), selector=3, coin=8, isHalted=1, seconds=[3600, 300])


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--save", action="store_true")
    args = parser.parse_args()
    image = x.load_image(expected=TARGET)
    wire = binding(image)
    m = configure(image)
    inputs = list(cases())
    payload = "".join(encode(row)+"\n" for row in inputs)
    rust = subprocess.check_output([build()], input=payload, text=True).splitlines()
    require(len(rust) == len(inputs), "output count")
    target, counts, edges = [], Counter(), Counter()
    for i, (case, result) in enumerate(zip(inputs, rust, strict=True)):
        for layout in (0, 2):
            observed = evaluate(m, case, layout)
            require(observed == result, f"case {i} layout {layout} {case}, Rust {result}, target {observed}")
            target.append(observed)
            counts[observed.split()[0]] += 1
            for a in [CALLER, 0x2c66560, 0x469e170, 0x2c485e7, RESOLVE, GUARD, gate.accounts.GATE, HALT, RESUME, 0x2bee760, 0x243fb20, 0x26dbd40,
                      0x4473440, 0x4473b24, 0x276d4d0, 0x2beea4e]:
                edges[hex(a)] += a in m.trace
    print("node #115", TARGET, flush=True)
    print(len(inputs), "cases", len(target), "comparisons", dict(counts), "0 mismatches", flush=True)
    print("comparisons reaching each PC", dict(edges), flush=True)
    OUTDIR.mkdir(parents=True, exist_ok=True)
    streams = {}
    for name, text in [("inputs", payload), ("rust", "\n".join(rust)), ("target", "\n".join(target))]:
        (OUTDIR/(name+".txt")).write_text(text, encoding="utf-8")
        streams[name] = digest(text.encode())
    fdes = {}
    for start in sorted(REAL | {CALLER, 0x28c5160}):
        _, end = image.exact_fde(start)
        seen = sum(start <= pc < end for pc in m.seen)
        if seen or start == 0x28c5160:
            fdes[hex(start)] = dict(end=hex(end), visited=seen, sha256=digest(blob(image, start, end-start)))
    result = dict(node115_sha256=TARGET, writer=wire, fdes=fdes, streams=streams, counts=dict(counts),
                  reached=dict(edges), cases=len(inputs), comparisons=len(target), mismatches=0,
                  mutations=controls(image, inputs, rust))
    data = json.dumps(result, sort_keys=True, indent=2)+"\n"
    path = HERE/"records.json"
    if args.save:
        path.write_text(data, encoding="utf-8")
    require(path.read_text(encoding="utf-8") == data, "replay record drift")
    print(len(fdes), "bound FDEs including the serializer,", len(result["mutations"]), "mutations detected")


def controls(image, inputs, rust):
    changes = {}
    for at, old, new in [(0x2c4fb08, 0x64, 99), (0x2c4fb48, 58, 59), (0x2c4fbe0, 0x58, 0x59),
                         (0x2c48f96, 0x84, 0x85), (0x2c4aa46, 0x75, 0x74), (0x2bee598, 0x78, 0x79),
                         (0x2bee5a1, 0, 1), (0x2bf2cea, 2, 1), (0x2bf2d0a, 0x50, 0x5c),
                         (0x2bf2e45, 0x7d, 0x7e), (0x2bf2e49, 0x76, 0x72), (0x2bf2e54, 0x0f, 0),
                         (0x421a8d5, 0x10, 0x11), (0x2bf2e04, 0x9f, 0x9c), (0x4473b17, 0x74, 0xeb),
                         (0x2c48306, 12, 11), (0x2c48366, 0x74, 0x75), (0x2c485a3, 0x84, 0x85)]:
        require(blob(image, at, 1)[0] == old, f"mutation byte {at:#x}")
        machine = configure(image, {at: new})
        for i, case in enumerate(inputs):
            if (at in (0x2c48306, 0x2c48366, 0x2c485a3)) != bool(case[-1]):
                continue
            observed = evaluate(machine, case)
            if observed != rust[i]:
                changes[hex(at)] = dict(case=i, old=old, new=new, before=rust[i], after=observed)
                break
        else:
            raise ValueError(f"missed mutation {at:#x}")
    return changes


if __name__ == "__main__":
    main()
