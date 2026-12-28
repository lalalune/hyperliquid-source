#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""RE-012 #11361: which state and block context #115 gives eth_call, eth_estimateGas and the
four account reads. The pinned ELF is read as data and interpreted by tools/x86_115.py, never
executed.

1. Account reads: the block argument register is overwritten before it is read.
2. Simulation futures: the first poll of eth_call (0x2a2a0e0) and eth_estimateGas (0x2a225c0)
   runs up to the worker spawn with eight different block arguments. No access touches the
   argument and the spawned task is the same.
3. Block environment builder 0x433dc40, run whole.
4. Adapters 0x2a098b0 and 0x2a07040, run up to the transaction preparation 0x2a04660. For eth_call
   the block override comes from JSON text: the boxed reader 0x2b86ec0 runs on the text, with every
   callee in the image interpreted, and its box goes to the adapter.

Prints observations.txt and writes env-vectors.tsv and override-vectors.tsv.
"""
import pathlib
import struct
import sys

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[2] / "tools"))
import x86_115 as X  # noqa: E402
from capstone import CS_ARCH_X86, CS_MODE_64, Cs  # noqa: E402

H = X.HEAP_BASE
MEMCPY = 0x64DF508
HOOK = 0x7A000000                       # invented targets for relocated slots
U64 = (1 << 64) - 1


def require(ok, what):
    if not ok:
        raise SystemExit("FAIL " + what)


class Stop(Exception):
    pass


DATA, DATA_END = 0x64EFA20, 0x6728924              # writable load segment, bss included


class Watch(X.Memory):
    """Memory that records every read or write overlapping a watched range. The writable segment is
    a private copy. With `relocated` set, relocated words outside it read as their target."""
    def __init__(self, image):
        super().__init__(image)
        self.watch, self.hits, self.data = None, [], None
        self.relative, self.relocated = image.relative(), False

    def locate(self, addr, count):
        if self.watch and addr < self.watch[1] and self.watch[0] < addr + count:
            self.hits.append((addr, count))
        if DATA <= addr and addr + count <= DATA_END:
            if self.data is None:
                at = self.image.offset(DATA)
                self.data = bytearray(self.image.blob[at:at + 0x103E8]).ljust(DATA_END - DATA, b"\0")
                for va, target in self.relative.items():
                    if DATA <= va < DATA + 0x103E8:
                        self.data[va - DATA:va - DATA + 8] = target.to_bytes(8, "little")
            return self.data, addr - DATA
        return super().locate(addr, count)

    def bytes_at(self, addr, count):
        if self.relocated and count == 8 and addr in self.relative and addr not in self.statics and self.locate(addr, 8)[0] is None:
            return self.relative[addr].to_bytes(8, "little")
        return super().bytes_at(addr, count)


class Everything:
    """Machine.real: interpret every function of the image that has no hook."""
    def __init__(self, m):
        self.m = m

    def __contains__(self, va):
        return 0x1419300 <= va < 0x63F1BA0 and va not in self.m.calls and va not in self.m.slots


class Psubq:
    """0x2a0a04a psubq xmm0, xmm1: items and growth_left of the block-hash table, two 64-bit lanes."""
    va, size, next, op = 0x2A0A04A, 4, 0x2A0A04E, "psubq"


class Machine(X.Machine):
    def step(self, row):
        if row.op != "psubq":
            return super().step(row)
        a, b = self.xmm[0], self.xmm[1]
        self.xmm[0] = (a - b & U64) | ((a >> 64) - (b >> 64) & U64) << 64
        return row.next


def machine(img, patches=None):
    m = Machine(img, patches)
    require(bytes(m.read_code(Psubq.va, 4)) == b"\x66\x0f\xfb\xc1", "psubq bytes")
    m.cache[Psubq.va] = Psubq
    m.memory = Watch(img)
    m.next = HOOK

    def slot(va, hook):
        m.next += 16
        m.memory.statics[va] = m.next
        m.slots[m.next] = hook
    m.slot = slot

    def memcpy(m):
        m.memory.copy(m.regs[X.RDI], m.regs[X.RSI], m.regs[X.RDX])
        m.regs[X.RAX] = m.regs[X.RDI]

    def memset(m):
        m.memory.put_bytes(m.regs[X.RDI], bytes([m.regs[X.RSI] & 0xFF]) * m.regs[X.RDX])
        m.regs[X.RAX] = m.regs[X.RDI]

    def memcmp(m):
        left, right = (m.memory.bytes_at(m.regs[r], m.regs[X.RDX]) for r in (X.RDI, X.RSI))
        m.regs[X.RAX] = 0 if left == right else 1 if left > right else (1 << 32) - 1
    for va, hook in ((MEMCPY, memcpy), (0x64DF568, memcpy), (0x64DF750, memset), (0x64DF9F8, memcmp),
                     (0x64DFB50, memcmp)):
        slot(va, hook)
    m.calls[0x5C842E0] = lambda m: m.regs.__setitem__(X.RAX, 0x1111)      # Instant::now
    return m


def stop(m):
    raise Stop


def code(img, start):
    cs = Cs(CS_ARCH_X86, CS_MODE_64)
    cs.detail = True
    end = img.exact_fde(start)
    end = end[1] if isinstance(end, tuple) else end
    at = img.offset(start)
    return list(cs.disasm(bytes(img.blob[at:at + end - start]), start))


# ---- 1. account reads -------------------------------------------------------------------------
READS = [
    ("eth_getBalance", 0x2D009F0, 0x2D00C16, 0x2A2B890, "rcx"),
    ("eth_getCode", 0x2D00290, 0x2D004C1, 0x2A2C200, "rcx"),
    ("eth_getTransactionCount", 0x2CFFD50, 0x2CFFF68, 0x2A25500, "rcx"),
    ("eth_getStorageAt", 0x2D018B0, 0x2D01FD6, 0x2A1F3B0, "r8"),
]


def uses(img, start, reg, depth=0):
    """Every way the incoming value of `reg` can end, over all paths from the entry of `start`:
    ("read", va), ("overwritten", va), or ("call", va). A direct callee of the handler is followed
    one level, because the register is still intact there; a call through a slot is listed."""
    rows = {i.address: i for i in code(img, start)}
    todo, seen, out = [start], set(), set()
    while todo:
        va = todo.pop()
        if va in seen or va not in rows:
            continue
        seen.add(va)
        i = rows[va]
        read, written = i.regs_access()
        nxt = va + i.size
        if reg in {i.reg_name(r) for r in read}:
            out.add(("read", va))
        elif i.mnemonic == "call":
            if i.op_str.startswith("0x") and depth == 0:
                out |= uses(img, int(i.op_str, 16), reg, 1)
            else:
                out.add(("call", va))
        elif reg in {i.reg_name(r) for r in written}:
            out.add(("overwritten", va))
        elif i.mnemonic in ("ret", "ud2"):
            out.add(("dead", va))
        elif i.group(1):                                       # jump
            require(i.op_str.startswith("0x"), "direct jump")
            todo.append(int(i.op_str, 16))
            if i.mnemonic != "jmp":
                todo.append(nxt)
        else:
            todo.append(nxt)
    return out


def reads(img, lines):
    for name, callback, call, handler, reg in READS:
        rows = {i.address: i for i in code(img, callback)}
        require(rows[call].op_str == hex(handler), f"{name}: call site")
        lea = next(rows[a] for a in sorted(rows, reverse=True) if a < call and rows[a].op_str.startswith(reg + ","))
        require(lea.mnemonic == "lea", f"{name}: argument")
        ends = uses(img, handler, reg)
        require(ends and not any(kind == "read" for kind, _ in ends), f"{name}: {ends}")
        shown = ", ".join(f"{kind} {va:#x}" for kind, va in sorted(ends))
        lines.append(f"{name}: {callback:#x} passes the parsed block argument ({lea.address:#x} {lea.mnemonic} "
                     f"{lea.op_str}) to {handler:#x}; no path reads it ({shown})")
    require(any(k == "read" for k, _ in uses(img, 0x2A2B890, "rdx")), "control: the address argument is read")
    lines.append("control: the address argument rdx of 0x2a2b890 is read by the same scan")


# ---- 2. simulation futures --------------------------------------------------------------------
FUTURES = [
    ("eth_call", 0x2A2A0E0, 0x2B3C190),
    ("eth_estimateGas", 0x2A225C0, None),
]
BLOCK_IDS = [
    ("absent", b"\x02" + bytes(39)),
    ("latest", b"\x01" + bytes(7) + struct.pack("<2Q", 0, 0) + bytes(16)),
    ("earliest", b"\x01" + bytes(7) + struct.pack("<2Q", 3, 0) + bytes(16)),
    ("pending", b"\x01" + bytes(7) + struct.pack("<2Q", 4, 0) + bytes(16)),
    ("number 0", b"\x01" + bytes(7) + struct.pack("<2Q", 5, 0) + bytes(16)),
    ("number 12345", b"\x01" + bytes(7) + struct.pack("<2Q", 5, 12345) + bytes(16)),
    ("number 2^64-1", b"\x01" + bytes(7) + struct.pack("<2Q", 5, U64) + bytes(16)),
    ("hash", b"\x00\x01" + bytes([0xAB]) * 38),
]
FUTURE, SELF, INNER = H + 0x1000, H + 0x8000, H + 0x9000


def spawn_of(img, start):
    """The call that receives the 0x240-byte task: the only direct call after the last
    `mov edx, 0x240` copy."""
    rows = code(img, start)
    at = next(n for n, i in enumerate(rows) if i.mnemonic == "mov" and i.op_str == "edx, 0x240")
    return next(int(i.op_str, 16) for i in rows[at:] if i.mnemonic == "call" and i.op_str.startswith("0x"))


def poll(img, entry, spawn, block, patches=None):
    m = machine(img, patches)
    mem = m.memory
    mem.reset(0x20000)
    body = bytes((7 * n + 13) & 0xFF for n in range(0x840)) + block + bytes(0x80)
    mem.put_bytes(FUTURE, body)
    mem.write(FUTURE + 0x868, 8, SELF)
    for at in range(0x870, 0x8A8, 8):
        mem.write(FUTURE + at, 8, 0x5000 + at)
    mem.write(FUTURE + 0x898, 8, 0 if entry == 0x2A225C0 else 0x5898)
    mem.write(FUTURE + (0x898 if entry == 0x2A225C0 else 0x8A0), 1, 0)
    mem.write(SELF + 0x3D8, 8, INNER)
    mem.write(INNER, 8, 1)
    mem.watch = (FUTURE + 0x840, FUTURE + 0x868)
    got = {}

    def limiter(m):                     # permit acquired
        out = m.regs[X.RDI]
        m.memory.put_bytes(out, b"\x28" + bytes(0x5F))
        got["limiter"] = m.regs[X.RSI] - FUTURE

    def spawned(m):
        got["task"] = m.memory.bytes_at(m.regs[X.RDI], 0x240)
        raise Stop
    m.calls[0x2A04070] = limiter
    m.calls[0x29F5390] = lambda m: None
    m.calls[spawn] = spawned
    try:
        m.run(entry, {X.RDI: H + 0x100, X.RSI: FUTURE, X.RDX: H + 0x200})
    except Stop:
        pass
    return got["task"], list(mem.hits)


def futures(img, lines):
    for name, entry, spawn in FUTURES:
        spawn = spawn or spawn_of(img, entry)
        require(spawn_of(img, entry) == spawn, f"{name}: spawn")
        tasks = []
        for label, block in BLOCK_IDS:
            task, hits = poll(img, entry, spawn, block)
            require(not hits, f"{name} {label}: block argument read")
            tasks.append(task)
        require(len(set(tasks)) == 1, f"{name}: task depends on the block argument")
        lines.append(f"{name}: poll {entry:#x} to spawn {spawn:#x}: {len(tasks)} block arguments at future "
                     f"+0x840..+0x868, no access, same 0x240-byte task")
    # Control: point the self load (+0x868) at the block argument.
    row = next(i for i in code(img, 0x2A2A0E0) if i.op_str == "r12, qword ptr [rbx + 0x868]")
    try:
        _, hits = poll(img, 0x2A2A0E0, 0x2B3C190, BLOCK_IDS[0][1], {row.address + 3: 0x60})
    except X.Halt:
        hits = [1]
    require(hits, "control: a load of +0x860 is seen")
    lines.append(f"control: {row.address:#x} changed to load +0x860 is seen as an access")


# ---- 3. block environment ---------------------------------------------------------------------
STATE, EVM, CTX, SPEC, OUT = H + 0x10000, H + 0x20000, H + 0x30000, H + 0x31000, H + 0x33000
BUILD = 0x433DC40


def packed_date(year, ordinal, flags=0):
    return year << 13 | ordinal << 4 | flags


def env(img, *, big, date, secs, counter, parent, spec=0xD, patches=None):
    m = machine(img, patches)
    mem = m.memory
    mem.put_bytes(STATE, bytes(0x100))
    mem.write(STATE + 0x60, 4, date)
    mem.write(STATE + 0x64, 4, secs)
    mem.put_bytes(CTX, bytes(0x60))
    mem.write(CTX, 8, STATE)
    mem.put_bytes(EVM, bytes(0x4000))
    mem.write(EVM + 0x1D60, 8, counter)
    lane = 0x2278 if big else 0x1EC8
    other = 0x1EC8 if big else 0x2278
    for base, row in ((lane, parent), (other, (900_000_000, 1, 3))):    # the other lane must not matter
        if row:
            fee, limit, used = row
            mem.write(EVM + base, 4, 1)
            mem.write(EVM + base + 8, 8, fee)
            mem.write(EVM + base + 0x228, 8, limit)
            mem.write(EVM + base + 0x230, 8, used)
    mem.put_bytes(SPEC, bytes(0x900))
    mem.write(SPEC, 8, 1)
    mem.write(H + 0x32000, 8, SPEC)
    seen = {}

    def ret(value, rdx=0):
        def hook(m):
            m.regs[X.RAX], m.regs[X.RDX] = value, rdx
            m.keep_rdx = True
        return hook

    def spec_id(m):
        seen["spec"] = (m.regs[X.RSI], m.regs[X.RDX])
        m.regs[X.RAX] = spec
    m.slot(0x64E2200, ret(H + 0x32000))                          # chain spec of the selected chain
    m.slot(0x64E96D8, ret(0x7777))                               # gas table of the spec
    m.calls[0x41F9D50] = ret(0)                                  # no blob parent
    m.calls[0x432A680] = ret(0)
    m.calls[0x4309BF0] = lambda m: m.memory.put_bytes(m.regs[X.RDI], bytes(0x50))
    m.calls[0x47354F0] = spec_id
    mem.statics[0x64DF860] = 0x143E6D0                           # next base fee: the real function
    m.real = frozenset([0x143E6D0])

    def divide(m):                                               # __udivti3
        q = (m.regs[X.RDI] | m.regs[X.RSI] << 64) // (m.regs[X.RDX] | m.regs[X.RCX] << 64)
        m.regs[X.RAX], m.regs[X.RDX] = q & U64, q >> 64
        m.keep_rdx = True
    m.slot(0x143E726 + 0x50A13D2, divide)
    m.slots[0] = lambda m: None         # 0x433e57b: drop entry of an empty static Bytes, unrelocated here
    m.run(BUILD, {X.RDI: OUT, X.RSI: int(big), X.RDX: CTX, X.RCX: EVM})
    word = lambda at: mem.read(OUT + at, 8)                      # noqa: E731
    require(mem.bytes_at(OUT + 0x38, 24) + mem.bytes_at(OUT + 0x58, 24) == bytes(48), "upper words")
    require(mem.bytes_at(OUT + 0x70, 32) == bytes(32), "difficulty")
    require(mem.bytes_at(OUT + 0xA8, 20) == bytes(20), "coinbase")
    require(seen["spec"] == (word(0x50), word(0x30)), "spec selected from the timestamp and number")
    return {"number": word(0x30), "timestamp": word(0x50), "gas_limit": word(0x90), "base_fee": word(0x98),
            "tx_gas_cap": (mem.read(OUT + 0x120, 1), word(0x128) if mem.read(OUT + 0x120, 1) else 0),
            "flags": mem.bytes_at(OUT + 0x141, 4).hex()}


ENV_CASES = []
for _parent in (None, (100_000_000, 30_000_000, 0), (250_000_000, 30_000_000, 15_000_000),
                (250_000_000, 30_000_000, 30_000_000), (250_000_000, 30_000_000, 16_000_000),
                (1_000_000_000, 30_000_000, 21_000), (1_000_000_000, 3_000_000, 2_999_999)):
    ENV_CASES.append(dict(big=1, date=packed_date(2026, 100), secs=4321, counter=41, parent=_parent))
ENV_CASES += [
    dict(big=1, date=packed_date(1970, 1), secs=0, counter=0, parent=None),
    dict(big=1, date=packed_date(1969, 365), secs=86399, counter=7, parent=None),
    dict(big=1, date=packed_date(1970, 1), secs=1, counter=U64 - 1, parent=None),
    dict(big=0, date=packed_date(2026, 100), secs=4321, counter=41, parent=(250_000_000, 3_000_000, 3_000_000)),
]


def unix(date, secs):
    import datetime
    day = datetime.date(date >> 13, 1, 1) + datetime.timedelta(days=(date >> 4 & 0x1FF) - 1)
    return (day - datetime.date(1970, 1, 1)).days * 86400 + secs


def environment(img, lines, patches=None):
    rows = []
    for case in ENV_CASES:
        got = env(img, patches=patches, **case)
        t = unix(case["date"], case["secs"])
        require(got["timestamp"] == max(t, 0), "timestamp")
        require(got["number"] == case["counter"] + 1, "number")
        require(got["gas_limit"] == (30_000_000 if case["big"] else 3_000_000), "gas limit")
        p = case["parent"]
        rows.append([case["big"], case["counter"], t, "-" if p is None else "{} {} {}".format(*p),
                     got["number"], got["timestamp"], got["gas_limit"], got["base_fee"]])
    if lines is not None:
        lines.append(f"builder {BUILD:#x} run whole on {len(rows)} states: number = head + 1, timestamp = the state's "
                     "block time in seconds (0 before 1970), gas limit 30000000 with flag 1, difficulty and coinbase 0")
        lines.append("base fee = the next fee from the header of the flagged lane, floor 100000000 (env-vectors.tsv)")
    return rows


# ---- 4. adapters ------------------------------------------------------------------------------
REQ, EMPTY, SERVER = H + 0x40000, H + 0x41000, H + 0x42000
ADAPTERS = [("eth_call", 0x2A098B0, 0x2A099C1), ("eth_estimateGas", 0x2A07040, None)]
def block_hashes(mem, table):
    """Rows of the hashbrown table U256 -> B256 of the block-hash cache."""
    control, mask, _, items = struct.unpack("<4Q", mem.bytes_at(table, 32))
    rows = []
    for n in range(mask + 1):
        if mem.read(control + n, 1) < 0x80:
            row = mem.bytes_at(control - 64 * (n + 1), 64)
            rows.append(f"{int.from_bytes(row[:32], 'little')}=0x{row[32:].hex()}")
    require(len(rows) == items, "block-hash rows")
    return " ".join(sorted(rows, key=lambda r: int(r.split("=")[0]))) or "-"


def adapter(img, entry, *, gas=None, m=None, box=0, patches=None):
    m = m or machine(img, patches)
    mem = m.memory
    mem.put_bytes(REQ, bytes(0x218))
    if gas is not None:
        mem.write(REQ + 0x80, 8, 1)
        mem.write(REQ + 0x88, 8, gas)
    mem.write(REQ + 0x90, 8, 1)                                  # nonce Some(77)
    mem.write(REQ + 0x98, 8, 77)
    mem.write(REQ + 0x208, 8, box)
    # Option<B256> at box +0x116: the last field the reader stores, beaconRoot.
    mem.watch = (box + 0x116, box + 0x137) if box else None
    mem.write(REQ + 0x210, 8, SERVER)
    mem.put_bytes(SERVER, bytes(0x40))
    got = {}

    def build(m):
        got["build"] = (m.regs[X.RSI] & 0xFF, m.regs[X.RCX] - STATE, m.memory.read(m.regs[X.RDX], 8) - STATE)
        fill = bytearray(0x210)
        fill[0x30:0x38] = (1001).to_bytes(8, "little")
        fill[0x50:0x58] = (1002).to_bytes(8, "little")
        fill[0x90:0x98] = (30_000_000).to_bytes(8, "little")
        fill[0x98:0xA0] = (100_000_000).to_bytes(8, "little")
        fill[0xBC] = 1
        m.memory.put_bytes(m.regs[X.RDI], bytes(fill))

    def prepare(m):
        got["env"] = m.memory.bytes_at(m.regs[X.RSI], 0x150)
        got["request"] = m.memory.bytes_at(m.regs[X.RDX], 0x1E0)
        got["beacon"] = list(m.memory.hits)
        got["hashes"] = block_hashes(m.memory, m.regs[X.RCX] + 0x68)
        raise Stop
    m.slot(0x64E6E10, build)

    def cache(m):                       # empty CacheDB; block-hash table at +0x68 with no buckets
        m.memory.put_bytes(EMPTY, b"\xff" * 16)
        m.memory.put_bytes(m.regs[X.RDI], bytes(0x68) + EMPTY.to_bytes(8, "little") + bytes(0x20))
    m.slot(0x64E6F58, cache)
    m.calls[0x2A04660] = prepare
    try:
        m.run(entry, {X.RDI: H + 0x100, X.RSI: REQ, X.RDX: STATE})
    except Stop:
        pass
    return got


TEXT, PARSER, ARENA = H + 0x43000, H + 0x47000, H + 0x100000


def reader(m, text, entry=0x2B86EC0, out=None):
    """Run the boxed BlockOverrides reader on JSON text. Returns the box address, or None for an error.
    Another reader with a result pointer runs with `entry` and `out`.
    Hooks: malloc 0x6355830, realloc 0x635a7a0, free 0x635c6d0/0x635de30, and const-hex's checked decoder 0x167a9c0.
    The processor feature probe 0x5cadd50 (cpuid) answers "none", which selects the plain byte search,
    and the printer 0x5c55110 of the unexpected value in an error's text returns nothing."""
    mem = m.memory
    raw = text.encode()
    mem.put_bytes(TEXT, raw)
    # serde_json Deserializer<StrRead>: scratch Vec, then text, length, index; depth left at +0x49.
    mem.put_bytes(PARSER, struct.pack("<9Q", 0, 1, 0, TEXT, len(raw), 0, 0, 0, 0) + b"\0\x80" + bytes(6))
    m.top = ARENA

    def malloc(m):
        m.regs[X.RAX] = m.top
        m.top += (m.regs[X.RDI] + 31) // 16 * 16

    def realloc(m):
        old, size = m.regs[X.RDI], m.regs[X.RSI]
        data = mem.bytes_at(old, size)
        m.regs[X.RDI] = size
        malloc(m)
        mem.put_bytes(m.regs[X.RAX], data)

    def decode(m):
        out, src, size, dst, want = (m.regs[r] for r in (X.RDI, X.RSI, X.RDX, X.RCX, X.R8))
        digits = mem.bytes_at(src, size)
        status = 1 if size & 1 else None
        digits = digits[2:] if digits[:2] == b"0x" else digits
        if status is None and len(digits) // 2 != want:
            status = 2
        if status is None:
            status = 3 if all(c in b"0123456789abcdefABCDEF" for c in digits) else 0
        if status == 3:
            mem.put_bytes(dst, bytes.fromhex(digits.decode()))
        mem.write(out, 4, status)
        m.regs[X.RAX] = out
    def none(m):
        m.regs[X.RAX] = 0
    for va, hook in ((0x6355830, malloc), (0x635A7A0, realloc), (0x167A9C0, decode),
                     (0x635C6D0, lambda m: None), (0x635DE30, lambda m: None),
                     (0x5CADD50, none), (0x5C55110, none)):
        m.calls[va] = m.slots[va] = hook
    m.real, mem.relocated = Everything(m), True
    m.step_limit = 10 ** 7
    if out is not None:
        m.run(entry, {X.RDI: out, X.RSI: PARSER})
        return out
    m.run(entry, {X.RDI: PARSER})
    require(m.regs[X.RAX] in (0, 1), "reader result")
    return None if m.regs[X.RAX] else m.regs[X.RDX]


ENV_COLUMNS = {"number": (0x30, 32), "timestamp": (0x50, 32), "difficulty": (0x70, 32), "gas_limit": (0x90, 8),
               "base_fee": (0x98, 8), "coinbase": (0xA8, 20), "prevrandao": (0xBC, 33), "blob_base_fee": (0x10, 16)}
R20, R32 = "0x" + bytes(range(1, 21)).hex(), "0x" + bytes(range(0x40, 0x60)).hex()
JSON = [
    "{}", '{"unknown":[1,{"a":null}]}',
    '{"number":"0x5"}', '{"blockNumber":"0x5"}', '{"number":7}', '{"number":"12"}', '{"number":"0X1f"}',
    '{"number":"0b101"}', '{"number":"0o17"}', '{"number":"1_000"}', '{"number":"0x"}', '{"number":""}',
    '{"number":null}', '{"number":"0x400000000000000005"}', '{"number":-1}', '{"number":1.0}', '{"number":"zz"}',
    '{"number":"0x1" }', '{"number":"0x' + "f" * 65 + '"}', '{"number":true}',
    '{"number":1,"blockNumber":1}', '{"number":null,"number":1}',
    '{"difficulty":"0x9"}',
    '{"time":"0x4d"}', '{"time":"' + "0" * 62 + '10"}', '{"timestamp":77}', '{"time":0}', '{"time":"0xffffffffffffffff"}', '{"time":"0x10000000000000000"}',
    '{"gasLimit":"0x37"}', '{"gasLimit":18446744073709551615}', '{"gasLimit":18446744073709551616}', '{"gas":"0x37"}',
    '{"baseFee":"0x1"}', '{"baseFeePerGas":"0x2"}', '{"baseFee":"0xffffffffffffffff"}', '{"baseFee":"0x10000000000000000"}',
    '{"blobBaseFee":"0x3"}', '{"blobBaseFee":"0x' + "f" * 32 + '"}', '{"blobBaseFee":"0x1' + "0" * 32 + '"}',
    f'{{"coinbase":"{R20}"}}', f'{{"feeRecipient":"{R20}"}}', f'{{"feeRecipient":"{R20[2:]}"}}', '{"coinbase":"0x12"}',
    '{"coinbase":[1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20]}', '{"coinbase":[1,2,3]}',
    '{"coinbase":[1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21]}',
    '{"coinbase":[1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,256]}',
    f'{{"coinbase":"0X{R20[2:]}"}}', '{"number":"' + "1" * 64 + '"}', '{"number":"0b' + "1" * 62 + '"}', '{"number":"_"}',
    f'{{"random":"{R32}"}}', f'{{"prevRandao":"{R32}"}}', '{"random":"0x1"}',
    f'{{"beaconRoot":"{R32}"}}', f'{{"parentBeaconBlockRoot":"{R32}"}}',
    f'{{"number":1,"difficulty":2,"time":3,"gasLimit":4,"coinbase":"{R20}","random":"{R32}","baseFee":5,"blobBaseFee":6}}',
    f'[1,2,3,4,"{R20}","{R32}",5,6,null,null]', "[1,2]", "[]", "1",
    '{"blockHash":{}}', f'{{"blockHash":{{"0x5":"{R32}"}}}}', f'{{"blockHash":{{"5":"{R32}"}}}}',
    f'{{"blockHash":{{"7":"{R32}","18446744073709551615":"{R32}","7":"0x{"00" * 32}","6":"{R32}"}}}}',
    f'{{"blockHash":{{"18446744073709551616":"{R32}"}}}}',
    '{"blockHash":{"0x5":"0x1"}}', f'{{"blockHash":{{"x":"{R32}"}}}}', '{"blockHash":[]}', '{"blockHash":null}',
]


def overrides(img, patches=None):
    """JSON text, then the environment words that differ from those without an override."""
    def words(raw):
        return {k: raw[a:a + n] for k, (a, n) in ENV_COLUMNS.items()}
    base = words(adapter(img, 0x2A098B0, patches=patches)["env"])
    require(base["number"][:8] == (1001).to_bytes(8, "little"), "builder output kept")
    rows = []
    for text in JSON:
        m = machine(img, patches)
        at = reader(m, text)
        if at is None:
            rows.append([text, "error"] + ["-"] * (len(ENV_COLUMNS) + 1))
            continue
        got = adapter(img, 0x2A098B0, m=m, box=at, patches=patches)
        require(not got["beacon"], "beaconRoot is not read")
        now = words(got["env"])
        require(now["prevrandao"][0] == 1, "prevrandao present")
        shown = {k: "0x" + v.hex() if k == "coinbase" else "0x" + v[1:].hex() if k == "prevrandao" else
                 hex(int.from_bytes(v, "little")) for k, v in now.items()}
        rows.append([text, "ok"] + ["-" if now[k] == base[k] else shown[k] for k in ENV_COLUMNS] + [got["hashes"]])
    return rows


def adapters(img, lines):
    for name, entry, _ in ADAPTERS:
        got = adapter(img, entry)
        require(got["build"] == (1, 0x1C78, 0), f"{name}: builder arguments {got['build']}")
        cfg = got["env"][0xE0:0x150]
        flags, cap = cfg[0x61:0x65].hex(), (cfg[0x40], int.from_bytes(cfg[0x48:0x50], "little"))
        require(got["request"][0x90:0x98] == bytes(8), f"{name}: nonce kept")
        lines.append(f"{name}: adapter {entry:#x} builds the environment with flag 1 (30000000 gas) from state +0x1c78; "
                     f"request nonce cleared; cfg +0x61..+0x64 (nonce, block gas limit, EIP-3607, base fee checks "
                     f"disabled) = {flags}, cfg +0x40 (transaction gas cap) = {cap}")


def main():
    img = X.load_image()
    lines = [f"Linux x86-64 node #115 {X.SHA256}", "# account reads"]
    reads(img, lines)
    lines.append("# simulation futures")
    futures(img, lines)
    lines.append("# block environment")
    env_rows = environment(img, lines)
    lines.append("# adapters")
    adapters(img, lines)
    over = overrides(img)
    lines.append(f"eth_call: {len(over)} block override texts through the reader and the adapter "
                 f"(override-vectors.tsv), {sum(r[1] == 'error' for r in over)} refused by the reader; beaconRoot is not read")
    lines.append("# controls")
    for label, run in (
        ("block number: inc rbx -> dec rbx", lambda: environment(img, None, {0x433DE95: 0xCB})),
        ("gas limit select cmovne -> cmove", lambda: environment(img, None, {0x433DD3C: 0x44})),
        ("fee lane select cmovne -> cmove", lambda: environment(img, None, {0x433E58F: 0x44})),
        ("time override written to the number word", lambda: overrides(img, {0x2A0A1D2: 0x50})),
        ("base fee saturation cmove -> cmovne", lambda: overrides(img, {0x2A0A299: 0x45})),
        ("key \"time\" -> \"tide\" in the field reader", lambda: overrides(img, {0x299E435: 0x64})),
    ):
        try:
            require(run() in (over, env_rows), "vectors differ")
        except (SystemExit, X.Halt) as err:
            lines.append(f"control {label}: rejected ({str(err)[:48]})")
        else:
            raise SystemExit(f"FAIL control {label}")
    head = "big\thead\tblock_time\tparent_fee_limit_used\tnumber\ttimestamp\tgas_limit\tbase_fee"
    (HERE / "env-vectors.tsv").write_text("\n".join([head] + ["\t".join(map(str, r)) for r in env_rows]) + "\n", encoding="utf-8")
    head = "\t".join(["override", "reader", *ENV_COLUMNS, "block_hashes"])
    (HERE / "override-vectors.tsv").write_text("\n".join([head] + ["\t".join(r) for r in over]) + "\n", encoding="utf-8")
    print("\n".join(lines))


if __name__ == "__main__":
    main()
