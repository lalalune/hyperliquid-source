#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""RE-012 #11361: the state overrides of eth_call and eth_estimateGas in #115.

JSON text goes through #115's own reader 0x22a9ef0 (Option<StateOverride>, body 0x1e24360) and the
map it returns goes to the apply function 0x2a2ffe0, both interpreted whole with every callee in
the image. The pinned ELF is read as data and never executed. #115's own account cache runs too; only
the store below it, 0x43c8f80, answers from a fixed set of accounts. Prints observations.txt and
writes reader-vectors.tsv and apply-vectors.tsv.
"""
import importlib.util
import pathlib
import struct

HERE = pathlib.Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location(
    "simulation_errors", HERE.parent / "RE-012-i11361-simulation-errors" / "verify.py")
S = importlib.util.module_from_spec(spec)
spec.loader.exec_module(S)
V, X, H, require = S.V, S.X, S.H, S.require

READ, APPLY = 0x22A9EF0, 0x2A2FFE0
NEW_CACHE, LOOKUP = 0x5BE62F0, 0x43C8F80
MAP, OUT, CACHE = H + 0x50000, H + 0x51000, H + 0x52000
CALL, ESTIMATE = 0x2A098B0, 0x2A07040
REQ, SERVER, ARC = H + 0x40000, H + 0x42000, H + 0x4D000
TLS_LOW = (1 << 64) - 0x1000
KECCAK_EMPTY = bytes.fromhex("c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470")
ROW = 0xD8
NONCE_KEY = 0x2745367
CLEARED = {0x2950CB0: 1}

plain_decode = X.decode


class Lanes:
    """psubq (fb), paddb (fc) and pminub (da) between two xmm registers: 66 0f op /r."""
    op = "lanes"
    ACTIONS = {0xFB: (8, lambda a, b: a - b), 0xFC: (1, lambda a, b: a + b), 0xDA: (1, min)}

    def __init__(self, va, code):
        self.va, self.size, self.next = va, 4, va + 4
        self.width, self.action = self.ACTIONS[code[2]]
        self.a, self.b = code[3] >> 3 & 7, code[3] & 7

    def run(self, a, b):
        out, bits = 0, 8 * self.width
        for at in range(0, 128, bits):
            left, right = (a >> at) % (1 << bits), (b >> at) % (1 << bits)
            out |= self.action(left, right) % (1 << bits) << at
        return out


def decode(read, va):
    """Two additions: an fs: prefix (the thread block is at address 0) and three packed operations."""
    code = bytes(read(va, 4))
    if code[:2] == b"\x66\x0f" and code[2] in Lanes.ACTIONS and code[3] >= 0xC0:
        return Lanes(va, code)
    if code[0] != 0x64:
        return plain_decode(read, va)
    row = plain_decode(read, va + 1)
    row.va, row.size = va, row.size + 1
    return row


X.decode = decode


class Memory(V.Watch):
    def __init__(self, image):
        super().__init__(image)
        self.tls = bytearray(0x1000)

    def locate(self, addr, count):
        if addr >= TLS_LOW:
            return self.tls, addr - TLS_LOW
        return super().locate(addr, count)

    def bytes_at(self, addr, count):
        if count == 16 and self.relocated and (addr in self.relative or addr + 8 in self.relative):
            return super().bytes_at(addr, 8) + super().bytes_at(addr + 8, 8)
        return super().bytes_at(addr, count)


class Machine(S.Converter):
    def step(self, row):
        if row.op != "lanes":
            return super().step(row)
        self.xmm[row.a] = row.run(self.xmm[row.a], self.xmm[row.b])
        return row.next


def machine(img, patches=None):
    m = V.machine(img, patches)
    old, m.memory = m.memory, Memory(img)
    m.memory.statics = old.statics
    m.__class__ = Machine
    del m.cache[V.Psubq.va]
    return m


def table_rows(mem, control, mask, items, size):
    rows = [mem.bytes_at(control - size * (n + 1), size) for n in range(mask + 1) if mem.read(control + n, 1) < 0x80] \
        if items else []
    require(len(rows) == items, "table rows")
    return rows


def slots(mem, at):
    """Option<HashMap<B256, B256>>: None when the control pointer is 0."""
    control, mask, _, items = struct.unpack("<4Q", mem.bytes_at(at, 32))
    if not control:
        return None
    return sorted((r[:32].hex(), r[32:].hex()) for r in table_rows(mem, control, mask, items, 64))


def parse(m, text):
    """The map as {address: (balance, nonce, code, state, stateDiff, movePrecompileTo)}, None for null,
    "error" for a refusal."""
    mem, raw = m.memory, text.encode()
    S.heap(m)
    m.calls[0x5C55110] = m.slots[0x5C55110] = lambda m: m.regs.__setitem__(X.RAX, 0)    # prints a value in an error text
    mem.put_bytes(V.TEXT, raw)
    # serde_json Deserializer<StrRead>: scratch Vec, then text, length, index; depth left at +0x49.
    mem.put_bytes(V.PARSER, struct.pack("<9Q", 0, 1, 0, V.TEXT, len(raw), 0, 0, 0, 0) + b"\0\x80" + bytes(6))
    m.run(READ, {X.RDI: OUT, X.RSI: V.PARSER})
    if mem.read(OUT, 8):
        return "error"
    if not mem.read(OUT + 8, 8):
        return None
    mem.copy(MAP, OUT + 8, 40)
    control, mask, _, items = struct.unpack("<4Q", mem.bytes_at(MAP, 32))
    rows = {}
    for index in range(mask + 1 if items else 0):
        if mem.read(control + index, 1) >= 0x80:
            continue
        at = control - ROW * (index + 1)
        word = lambda o: mem.read(at + 0x18 + o, 8)                      # noqa: E731
        rows[mem.bytes_at(at, 20).hex()] = (
            mem.bytes_at(at + 0x20, 32)[::-1].hex() if word(0) else None,
            word(0x30) if word(0x28) else None,
            (mem.bytes_at(word(0x40), word(0x48)).hex() if word(0x48) else "") if word(0x38) else None,
            slots(mem, at + 0x18 + 0x58), slots(mem, at + 0x18 + 0x80),
            mem.bytes_at(at + 0xC1, 20).hex() if mem.read(at + 0xC0, 1) else None)
    require(len(rows) == items, "account rows")
    return rows


STATES = ("not existing", "touched", "storage cleared", "none")


def cached(mem, address):
    """The row of `address` in the accounts map of the cache at CACHE, as (state, balance, nonce,
    code hash, code, delegation flag, storage)."""
    control, mask, _, items = struct.unpack("<4Q", mem.bytes_at(CACHE + 0x18, 32))
    size = 0x18 + 0x28 + 0x58 + 8
    for row in table_rows(mem, control, mask, items, size):

        if row[:20].hex() != address:
            continue
        word = lambda o: int.from_bytes(row[0x18 + o:0x20 + o], "little")        # noqa: E731
        storage = [(r[:32][::-1].hex(), r[32:64][::-1].hex())
                   for r in table_rows(mem, word(0), word(8), word(0x18), 0x40)] if word(0x18) else []
        arc = word(0x70)
        code, delegation = "-", "-"                              # code still in the store
        if arc:
            size, delegation = mem.read(arc + 0x50, 8), mem.read(arc + 0x7C, 1)
            code = "0x" + (mem.bytes_at(mem.read(arc + 0x38, 8), size).hex() if size else "")
        return STATES[row[0x18 + 0x80]], row[0x40:0x60][::-1].hex(), word(0x68), row[0x60:0x80].hex(), code, \
            delegation, sorted(storage)
    return None


def apply(img, text, accounts, patches=None):
    """Read `text` and apply it to a new cache whose store holds `accounts`, a map from address to
    (balance, nonce, code hash). Returns the result bytes and the machine memory."""
    m = machine(img, patches)
    mem = m.memory
    require(isinstance(parse(m, text), dict), "map read")
    def lookup(m):                                              # the store: Option<AccountInfo>
        require(m.regs[X.RSI] == 0x7777, "store")
        address, out = mem.bytes_at(m.regs[X.RDX], 20).hex(), m.regs[X.RDI]
        mem.put_bytes(out, bytes(0x60))
        if address in accounts:
            balance, nonce, code_hash = accounts[address]
            mem.write(out, 8, 1)
            mem.put_bytes(out + 8, balance.to_bytes(32, "little") + code_hash + nonce.to_bytes(8, "little") + bytes(16))
    m.calls[LOOKUP] = m.slots[LOOKUP] = lookup
    m.run(NEW_CACHE, {X.RDI: CACHE})
    mem.write(CACHE + 0x90, 8, 0x7777)
    before = mem.bytes_at(MAP, 40)
    mem.put_bytes(OUT, bytes(0x20))
    m.run(APPLY, {X.RDI: OUT, X.RSI: MAP, X.RDX: CACHE})
    require(before == mem.bytes_at(MAP, 40), "map kept")
    return mem.bytes_at(OUT, 0x15), mem


def adapter(img, entry, text, patches=None):
    """Run a method adapter with the map read from `text` in its request. The environment builder and
    the cache constructor are models. Returns what the adapter did, in order, and the error record
    with its text, if it ended with an error."""
    m = machine(img, patches)
    mem, order, stored = m.memory, [], {}
    require(isinstance(parse(m, text), dict), "map read")
    mem.put_bytes(REQ, bytes(0x1E0) + mem.bytes_at(MAP, 40) + bytes(8) + SERVER.to_bytes(8, "little"))
    given = mem.bytes_at(MAP, 40)
    mem.put_bytes(SERVER, bytes(0x40))
    mem.write(ARC, 8, 1000)

    def build(m):
        order.append("environment")
        fill = bytearray(0x210)
        fill[0x90:0x98] = (30_000_000).to_bytes(8, "little")
        fill[0xBC] = 1
        for at in (0x130, 0x208):                                    # two shared tables
            fill[at:at + 8] = ARC.to_bytes(8, "little")
        mem.put_bytes(m.regs[X.RDI], bytes(fill))

    def cache(m):
        order.append("cache")
        stored["cache"] = m.regs[X.RDI]
        mem.put_bytes(m.regs[X.RDI], bytes(0x90))

    def apply_hook(m):
        order.append("state overrides")
        require(m.regs[X.RDX] == stored["cache"] and mem.bytes_at(m.regs[X.RSI], 40) == given, "apply arguments")
        out = m.regs[X.RDI]
        mem.put_bytes(CACHE, bytes(0x90))
        mem.put_bytes(out, stored["result"])

    def prepare(m):
        order.append("transaction")
        raise V.Stop
    m.slot(0x64E6E10, build)
    m.slot(0x64E6F58, cache)
    m.calls[APPLY], m.calls[0x2A04660] = apply_hook, prepare
    stored["result"] = apply(img, text, {})[0]
    try:
        m.run(entry, {X.RDI: OUT, X.RSI: REQ, X.RDX: H + 0x10000})
    except V.Stop:
        return order, None, b""
    if entry == ESTIMATE:
        record = mem.bytes_at(OUT, 0x60)
    else:                                                            # the poll hands on +0x10
        require(mem.read(OUT, 8) == 1 << 63 | 2, "error result")
        record = mem.bytes_at(OUT + 0x10, 0x60)
    words = struct.unpack("<3Q", record[8:32])
    return order, record, mem.bytes_at(words[1], words[2]) if record[0] == 0x1E else b""


def convert(img, record, text):
    """As S.convert, for every kind of error code: jsonrpsee's code tag at +0x30 (5 invalid parameters,
    6 internal error, 7 with the code at +0x34)."""
    m = machine(img)
    S.heap(m)
    mem = m.memory
    mem.put_bytes(OUT, bytes(0x40))
    record = bytearray(record)
    if text:
        mem.put_bytes(S.DATA, text)
        record[0x10:0x18] = S.DATA.to_bytes(8, "little")
    mem.put_bytes(S.REC, bytes(record))
    m.run(S.CONVERT, {X.RDI: OUT, X.RSI: S.REC})
    word = lambda at: mem.read(OUT + at, 8)                          # noqa: E731
    tag, code = mem.read(OUT + 0x30, 4), mem.read(OUT + 0x34, 4)
    code = {5: -32602, 6: -32603}[tag] if tag != 7 else code - (1 << 32) if code >> 31 else code
    require(word(0) == 2, "no data")
    return code, mem.bytes_at(word(0x20), word(0x28)).decode()


A, B = "0x" + bytes(range(1, 21)).hex(), "0xAbCdEf" + "09" * 16 + "Fe"
K5, K9, V6, V0 = ("0x" + n.to_bytes(32, "big").hex() for n in (5, 9, 6, 0))
VF = "0x" + "fe" * 32


def one(body, address=A):
    return f'{{"{address}":{{{body}}}}}'


READER = [
    "null", "{}", " { } ", "[]", "1", '"x"', "true",
    one("", A[2:]), one("", "0X" + A[2:]), one("", "0x12"), one("", A + "00"), one("", B), one("", A.replace("0x01", "0xzz")),
    f'{{"{A}":null}}', f'{{"{A}":1}}', f'{{"{A}":[]}}', f'{{"{A}":["0x1"]}}',
    f'{{"{A}":["0x1","0x2","0x6001",{{}},{{"{K5}":"{V6}"}},"{B}"]}}', f'{{"{A}":[null,null,null,null,null,null,null]}}',
    f'{{"{A}":{{}},"{A}":{{"nonce":"0x1"}}}}', f'{{"{A}":{{"balance":"0x1"}},"{A}":{{"nonce":"0x1"}}}}',
    f'{{"{A}":{{"balance":"0x1"}},"{B}":{{"nonce":"0x1"}}}}', f'{{"{A}":{{}},}}',
    *(one(f'"balance":{v}') for v in ("5", '"5"', '"0x"', '""', "null", '"0b11"', '"0o17"', '"1_000"', "-1", "1.0", '"zz"', "true",
                                      '"0x' + "f" * 64 + '"', '"0x1' + "0" * 64 + '"', "18446744073709551616")),
    one('"balance":null,"balance":"0x1"'), one('"balance":"0x1","balance":"0x1"'),
    *(one(f'"nonce":{v}') for v in ("5", '"5"', '"0x"', '""', "null", '"0x0007"', '"0xffffffffffffffff"', '"0x10000000000000000"',
                                    "18446744073709551615", "-1")),
    *(one(f'"code":{v}') for v in ('"0x"', '""', '"6001"', '"0x600"', '"0X6001"', "null", "[]", "[1,2]", "[256]", '"0xZZ"', "1",
                                   '"0x' + "5b" * 20 + '"', '"0x' + "5b" * 20 + 'gg"', '"0xAbCd"')),
    *(one(f'"{name}":{v}') for name in ("state", "stateDiff") for v in (
        "{}", "null", "[]", f'{{"{K5}":"{V6}"}}', f'{{"{K5[2:]}":"{V6[2:]}"}}', f'{{"0x5":"{V6}"}}', f'{{"{K5}":"0x6"}}',
        f'{{"5":"{V6}"}}', f'{{"{K5}":6}}', f'{{"{K5}":null}}', f'{{"{K5}":"{V6}","{K5}":"{V0}"}}',
        f'{{"{K9}":"{V6}","{K5}":"{VF}"}}')),
    one('"state":{},"stateDiff":{}'), one('"state_diff":{}'), one('"storage":{}'), one('"zz":1'), one('"Balance":"0x1"'),
    *(one(f'"{name}":{v}') for name in ("movePrecompileToAddress", "movePrecompileTo", "move_precompile_to") for v in (f'"{B}"', "null", '"0x1"')),
]


def shown(rows):
    if rows is None or rows == "error":
        return rows or "null"
    fields = ("balance", "nonce", "code", "state", "stateDiff", "movePrecompileToAddress")
    pairs = lambda v: ",".join(f"{k}:{w}" for k, w in v) if isinstance(v, list) else v        # noqa: E731
    return ";".join(" ".join([a] + [f"{n}={pairs(v)}" for n, v in zip(fields, row) if v is not None])
                    for a, row in sorted(rows.items())) or "{}"


def readers(img, texts=READER, patches=None):
    return [[text, shown(parse(machine(img, patches), text))] for text in texts]


ACCOUNTS = [("absent", None), ("funded", (1000, 3, KECCAK_EMPTY)), ("contract", (7, 1, b"\x11" * 32)),
            ("empty", (0, 0, KECCAK_EMPTY)), ("empty, zero hash", (0, 0, bytes(32))), ("nonce only", (0, 1, KECCAK_EMPTY))]
FIELDS = [
    "", '"balance":"0x5"', '"nonce":"0x9"', '"balance":"0x0","nonce":"0x0"', '"code":"0x600160005260206000f3"', '"code":"0x"',
    '"code":"0xef"', '"code":"0xef00"', f'"code":"0xef0100{A[2:]}"', '"code":"0xef01"', '"code":"0xef0100"',
    f'"code":"0xef0100{A[2:]}00"', f'"code":"0xef0101{A[2:]}"', '"state":{}', '"stateDiff":{}', f'"state":{{"{K5}":"{V6}"}}',
    f'"stateDiff":{{"{K5}":"{V6}","{K9}":"{VF}"}}', f'"stateDiff":{{"{K5}":"{V0}"}}', '"state":{},"stateDiff":{}',
    f'"balance":"0x1","stateDiff":{{"{K5}":"{V6}"}}', f'"nonce":"0x1","stateDiff":{{"{K5}":"{V6}"}}',
    f'"code":"0x00","stateDiff":{{"{K5}":"{V6}"}}', f'"code":"0x","balance":"0x0","nonce":0,"stateDiff":{{"{K5}":"{V6}"}}',
    f'"code":"0xef0101{A[2:]}","state":{{}},"stateDiff":{{}}', f'"movePrecompileToAddress":"{B}"',
]
ERRORS = {b"\x00\x00": "invalid length", b"\x00\x01": "invalid magic", b"\x00\x02": "unsupported version"}


def applied(img, patches=None):
    rows = []
    for name, account in ACCOUNTS:
        for body in FIELDS:
            result, mem = apply(img, one(body), {A[2:]: account} if account else {}, patches)
            if result[0] == 2:
                state, balance, nonce, code_hash, code, delegated, storage = cached(mem, A[2:])
                rows.append([name, body or "-", "ok", state, balance, nonce, code_hash, code, delegated,
                             ",".join(f"{k}:{v}" for k, v in storage) or "-"])
                continue
            text = f"both {result[1:21].hex()}" if result[0] == 1 else ERRORS[result[:2]]
            require(result[0] == 0 or result[1:21].hex() == A[2:], "address of the error")
            require(cached(mem, A[2:])[0] == ("not existing" if not account else "none"), "nothing committed")
            rows.append([name, body or "-", text] + ["-"] * 7)
    return rows


def main():
    img = X.load_image()
    lines = [f"Linux x86-64 node #115 {X.SHA256}", "# reader"]
    read = readers(img)
    lines.append(f"{len(read)} texts through {READ:#x}, {sum(r[1] == 'error' for r in read)} refused (reader-vectors.tsv)")
    lines.append("# apply")
    rows = applied(img)
    lines.append(f"{len(rows)} cases through {APPLY:#x} with the cache functions 0x294e890 and 0x2950340 "
                 f"(apply-vectors.tsv), {sum(r[2] != 'ok' for r in rows)} refused, results {sorted({r[2].split()[0] for r in rows})}")
    moved, plain = ([r[3:] for r in rows if r[1] == body] for body in (FIELDS[-1], "-"))
    require(moved == plain and len(moved) == len(ACCOUNTS), "a moved precompile changes the account")
    lines.append("movePrecompileToAddress: same cache as an override without fields")
    lines.append("# adapters")
    for name, entry in (("eth_call", CALL), ("eth_estimateGas", ESTIMATE)):
        order, record, _ = adapter(img, entry, one(""))
        require(record is None, "no error")
        lines.append(f"{name} {entry:#x}: {', '.join(order)}")
        for body, address in (('"code":"0xef0100"', A), (f'"code":"0xef0101{A[2:]}"', A), ('"state":{},"stateDiff":{}', B)):
            order, record, text = adapter(img, entry, one(body, address))
            require(order[-1] == "state overrides", "stops at the error")
            code, message = convert(img, record, text)
            lines.append(f"  {body}: {code} {message}")
    lines.append("# controls")
    for label, run in (
        ("reader key nonc -> nonb", lambda: readers(img, patches={NONCE_KEY + 3: 0x62}) == read),
        ("status touched -> none", lambda: applied(img, {0x2A30683: 0}) == rows),
        ("empty account with new slots: created -> touched only", lambda: applied(img, {0x2A309C8: 4}) == rows),
        ("delegation version 0 -> 1", lambda: applied(img, {0x2A30F33: 1}) == rows),
        ("delegation length 23 -> 24", lambda: applied(img, {0x2A30F1C: 0x18}) == rows),
        ("commit: storage cleared state 2 -> 1", lambda: applied(img, CLEARED) == rows),
    ):
        try:
            same = run()
        except (X.Halt, X.EvidenceError, SystemExit, struct.error) as err:
            lines.append(f"control {label}: stopped ({str(err)[:40]})")
            continue
        require(not same, f"control {label}")
        lines.append(f"control {label}: vectors differ")
    head = "\t".join(("text", "map"))
    (HERE / "reader-vectors.tsv").write_text("\n".join([head] + ["\t".join(r) for r in read]) + "\n", encoding="utf-8")
    head = "\t".join(("account", "override", "result", "state", "balance", "nonce", "code_hash", "code", "delegation", "storage"))
    (HERE / "apply-vectors.tsv").write_text("\n".join([head] + ["\t".join(map(str, r)) for r in rows]) + "\n", encoding="utf-8")
    print("\n".join(lines))


if __name__ == "__main__":
    main()
