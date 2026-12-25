#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""RE-012 #11361: whole /evm requests for 13 methods that read the current state, through node #115.

The request text enters the POST /evm handler 0x2e3cb60. A method table with one entry leads it to the
real method closure, which reads the parameters, takes the lock, reads the state and writes the reply.
Only the database reads, the chain spec getter and the hash of the method table are served from here.
Writes vectors.json with --write; otherwise compares with it. Prints observations.txt.
"""
import importlib.util
import json
import pathlib
import struct
import sys

HERE = pathlib.Path(__file__).resolve().parent
PACKETS = HERE.parent
spec = importlib.util.spec_from_file_location("limits", PACKETS / "RE-012-i11361-evm-request-limits/verify.py")
L = importlib.util.module_from_spec(spec)
spec.loader.exec_module(L)
S, X, require = L.S, L.X, L.require

TABLE_HASH, ACCOUNT, CODE, SLOT, SPEC = 0x2F1B310, 0x3D48970, 0x3D48830, 0x3D48700, 0x46F3EB0
MEMCMP_GOT, MEMCMP = 0x64DFB50, 0xFEEF0100
CTX, LOCK, CHAIN, VTABLE, CLOSURE, ENTRY, ROW, TEXT = (
    S.H + at for at in (0x20000, 0x22000, 0x30000, 0x24000, 0x24100, 0x25000, 0x26000, 0x40000))
METHODS = {
    "eth_chainId": 0x2D01390, "net_version": 0x2CFFB40, "web3_clientVersion": 0x2D01520,
    "eth_blockNumber": 0x2D00810, "eth_syncing": 0x2D00F80, "eth_maxPriorityFeePerGas": 0x2D01090,
    "eth_gasPrice": 0x2D011B0, "eth_bigBlockGasPrice": 0x2D016D0, "eth_getBalance": 0x2D009F0,
    "eth_getTransactionCount": 0x2CFFD50, "eth_getCode": 0x2D00290, "eth_getStorageAt": 0x2D018B0,
    "eth_usingBigBlocks": 0x2CFF780,
}
# The choices of implementation that memchr keeps in .bss.
L.MEMCHR_CHOICE += tuple(range(0x64FD900, 0x64FDA40, 8))

LANES = {0xFC: ("paddb", 1, lambda a, b: a + b), 0xDA: ("pminub", 1, min)}
base_decode = X.decode


def decode(read, va):
    """Also `paddb` and `pminub`, with the operands of `pcmpeqb`, and `lock xadd`, with those of `add`."""
    code = read(va, 16)
    at = int(code[0] in (0x66, 0xF0))
    at += 0x40 <= code[at] <= 0x4F
    if code[0] == 0x66 and code[at] == 0x0F and code[at + 1] in LANES:
        row = base_decode(lambda a, n: (code[:at + 1] + b"\x74" + code[at + 2:])[:n] if a == va else read(a, n), va)
        row.op, row.target = LANES[code[at + 1]][0], code[at + 1]
        return row
    if code[0] == 0xF0 and code[at:at + 2] == b"\x0f\xc1":
        row = base_decode(lambda a, n: (code[1:at] + b"\x01" + code[at + 2:])[:n] if a == va else read(a + 2, n), va)
        row.op, row.size, row.next = "xadd", row.size + 2, row.next + 2
        return row
    return base_decode(read, va)


X.decode = decode


def u256(value):
    return value.to_bytes(32, "little")


class State:
    """What the requests read. Accounts: address -> (balance, nonce, code hash)."""

    def __init__(self, chain=0, head=0, small=None, big=None, accounts=None, codes=None, slots=None, users=(), fail=()):
        self.chain, self.head, self.small, self.big = chain, head, small, big
        self.accounts, self.codes, self.slots = accounts or {}, codes or {}, slots or {}
        self.users, self.fail = users, fail


class Node(L.Handler):
    def __init__(self, image, patches=None):
        super().__init__(image, patches)
        m, step, write_bytes = self.m, self.m.step, self.m.memory.put_bytes
        require(image.relative()[0x64E2200] == SPEC, "the getter of the chain spec")

        def lanes(row):
            if row.op not in ("paddb", "pminub"):
                return step(row)
            _, _, act = LANES[row.target]
            a, b = m.xmm[row.a[1]].to_bytes(16, "little"), m.vector(row.b).to_bytes(16, "little")
            m.xmm[row.a[1]] = int.from_bytes(bytes(act(x, y) & 0xFF for x, y in zip(a, b)), "little")
            return row.next

        def put_bytes(address, data):
            write_bytes(address, data)
            if address == L.TABLE and data == bytes(0x100):
                write_bytes(L.TABLE + 0x10, struct.pack("<4Q", ENTRY + 0x40, 0, 0, 1))
        m.step, m.memory.put_bytes = lanes, put_bytes
        m.memory.statics[MEMCMP_GOT] = MEMCMP
        for target, hook in ((TABLE_HASH, self.zero), (ACCOUNT, self.account), (CODE, self.code),
                             (SLOT, self.slot), (SPEC, self.spec), (MEMCMP, self.order)):
            m.slots[target] = m.calls[target] = hook
            m.real = S.Without(m.real, target)
        self.native = m.real

    def zero(self, m):
        m.regs[X.RAX] = 0

    def order(self, m):
        a, b = (m.memory.bytes_at(m.regs[r], m.regs[X.RDX]) for r in (X.RDI, X.RSI))
        m.regs[X.RAX] = 0 if a == b else 1 if a > b else X.MASK[4]

    def account(self, m):
        """0x3d48970: 0 absent, 1 with an account of 0x48 bytes, 2 with an error (0: a kind without a drop)."""
        require(m.regs[X.RSI] == CHAIN + 0x1C98, "the account table")
        address, out = m.memory.bytes_at(m.regs[X.RDX], 20).hex(), m.regs[X.RDI]
        reply = struct.pack("<Q", 0)
        if address in self.state.fail:
            reply = struct.pack("<2Q", 2, 0)
        elif address in self.state.accounts:
            balance, nonce, code_hash = self.state.accounts[address]
            reply = struct.pack("<Q", 1) + u256(balance) + code_hash + struct.pack("<Q", nonce)
        m.memory.put_bytes(out, reply)
        m.regs[X.RAX] = out

    def code(self, m):
        """0x3d48830: 5 with an Arc of the bytecode or 0. The text has 33 bytes of padding."""
        require(m.regs[X.RSI] == CHAIN + 0x25A0, "the code table")
        code, out, at = self.state.codes.get(m.memory.bytes_at(m.regs[X.RDX], 32)), m.regs[X.RDI], 0
        if code is not None:
            at = CTX + 0x3800
            m.memory.put_bytes(TEXT, code + bytes(33))
            m.memory.put_bytes(at, struct.pack(
                "<11Q", 2, 1, 0, 0, 0, 0, S.E.BYTES_VTABLE_ADDR, TEXT, len(code) + 33, 0, len(code)))
        m.memory.put_bytes(out, struct.pack("<2Q", 5, at))
        m.regs[X.RAX] = out

    def slot(self, m):
        key, out = m.memory.bytes_at(m.regs[X.RDX], 0x34), m.regs[X.RDI]
        value = self.state.slots.get((key[32:].hex(), int.from_bytes(key[:32], "little")))
        m.memory.put_bytes(out, struct.pack("<Q", value is not None) + u256(value or 0))
        m.regs[X.RAX] = out

    def spec(self, m):
        """0x46f3eb0: the spec of the chain, with the id 996 + chain (0x4345010) at +0x388."""
        at = CTX + 0x3000
        m.memory.write(at, 8, at + 0x100)
        m.memory.write(at + 0x100 + 0x388, 8, 996 + (m.regs[X.RDI] & 0xFF))
        m.regs[X.RAX] = at

    def fresh(self):
        super().fresh()
        state, mem, name = self.state, self.m.memory, self.method.encode()
        put = mem.put_bytes
        put(ENTRY, bytes(0x100))
        put(ENTRY + 0x200, name)
        put(ENTRY + 0x18, struct.pack("<5Q", ENTRY + 0x200, len(name), 0, CLOSURE, VTABLE))
        put(ENTRY + 0x40, b"\0" + b"\xff" * 31)
        put(VTABLE, struct.pack("<6Q", 0, 8, 8, 0, 0, METHODS[self.method]))
        put(CLOSURE, struct.pack("<3Q", 1, 1, CTX))
        put(CTX, bytes(0x4000))
        mem.write(CTX + 0x3E8, 8, LOCK)
        mem.write(CTX + 0x3F8, 4, state.chain)
        if self.method in ("net_version", "web3_clientVersion"):
            mem.write(CTX + 0x10, 1, state.chain)
        put(LOCK, bytes(0x1000))
        mem.write(LOCK + 0x138, 4, 10 ** 9)
        mem.write(LOCK + 0xB10, 8, CHAIN)
        put(CHAIN, bytes(0x6000))
        mem.write(CHAIN + 0x39D8, 8, state.head)
        for at, parent in (0x3B40, state.small), (0x3EF0, state.big):
            if parent:
                fee, limit, used = parent
                put(CHAIN + at, struct.pack("<2Q", 1, fee))
                put(CHAIN + at + 0x228, struct.pack("<2Q", limit, used))
        if state.users:
            count = len(state.users)
            put(ROW, bytes(0x400))
            mem.write(ROW + 0x246, 2, count)
            for index, (address, flag) in enumerate(sorted(state.users)):
                put(ROW + 0x168 + 20 * index, bytes.fromhex(address))
                mem.write(ROW + 0x20 * index + 0x1C, 1, flag)
            put(CHAIN + 0x4B68, struct.pack("<4Q", 1 << 63, ROW, 0, count))

    def ask(self, state, method, params):
        self.state, self.method = state, method
        params = "" if params is None else ',"params":' + params
        status, reply = self.post(('{"jsonrpc":"2.0","id":1,"method":"%s"%s}' % (method, params)).encode())
        require(status == 200, "status")
        return reply.decode()


CONTRACT, FULL, POOR, NONE = ("%02x" % byte * 20 for byte in (0xA1, 0xC3, 0xA4, 0xB2))
TOP = 2 ** 256 - 1
EMPTY_HASH = bytes.fromhex("c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470")
STATES = {
    **{chain: State(chain=index) for index, chain in enumerate(("Local", "Sandbox", "Testnet", "Mainnet"))},
    "loaded": State(
        head=2, small=(400_000_000, 3_000_000, 0), big=(700_000_000, 30_000_000, 0),
        accounts={CONTRACT: (10 ** 20 + 5, 7, b"\xcc" * 32), FULL: (2 ** 128 - 1, 2 ** 64 - 1, EMPTY_HASH),
                  POOR: (1, 0, EMPTY_HASH)},
        codes={b"\xcc" * 32: bytes.fromhex("6001600a")}, slots={(CONTRACT, 1): 0xABCD, (CONTRACT, TOP): TOP,
               (NONE, 1): 0xEE},
        users=((CONTRACT, 0), (NONE, 1))),
}
NO_PARAMETERS = [None, "[]", "[1]", "{}", '{"a":1}', "null"]
BLOCKS = ["null", "1", "true", '"LATEST"', '"safe"', '"0x"', '"0X5"', '"0x+5"', '"0xg"', '"0x1%016x"' % 0, '""',
          '"0x%s"' % ("22" * 32), '"0x%sg"' % ("2" * 63), '"%s"' % ("2" * 66), "[]", '{"blockNumber":1}', '{"a":1}',
          '{"blockNumber":"0x1","blockHash":"0x1"}', '{"blockNumber":"0x1","blockNumber":"0x1"}',
          '{"blockNumber":"0x2","blockHash":null}', '{"blockHash":"0x%s","blockNumber":null}' % ("11" * 32),
          '{"blockNumber":"latest","requireCanonical":true}', '{"requireCanonical":true,"blockNumber":"latest"}',
          '{"requireCanonical":true}', '{"requireCanonical":1}', '{"requireCanonical":true,"requireCanonical":true}',
          '{"requireCanonical":true,"blockHash":"0x%s"}' % ("11" * 32), '{"blockHash":[1,2]}', '"latest"', '"pending"', '"0x5"', '"0x"', '"5"', '"zz"', "{}", '{"blockNumber":"0x1"}',
          '{"blockHash":"0x1"}', '{"blockHash":"0x%s"}' % ("11" * 32), "null,1"]
ADDRESSES = ['"%s"' % CONTRACT, '"0X%s"' % CONTRACT, '"0x%s"' % CONTRACT.upper(), '"0x%s"' % CONTRACT[:-1],
             '"0x%s00"' % CONTRACT, '"0x%sg"' % CONTRACT[:-1], '""', '"0x"', "1", "null", "[]", "{}", "true", "-1", "1.5",
             str([1] * 20), str([1] * 19), str([1] * 21), str([1] * 19 + [256]), str([1] * 19 + ["1"]).replace("'", '"'),
             str([1] * 20 + ["1"]).replace("'", '"'), ' "0x1"', '"0x%s\\n"' % CONTRACT[:-1], '"0x%s\u00e9"' % CONTRACT[:-2],
             '"0x%s\\u0061"' % CONTRACT[:-1]]
KEYS = ["1", '"1"', '"0x1"', '"0x01"', '"0x%064x"' % 1, '"%064x"' % 1, '"0x%x"' % TOP, '"0x1%x"' % TOP, '"0x"', '""',
        '"0xg"', "null", "-1", "1.5", "18446744073709551616", "{}", "[]", '"latest"', "2", "true", "-0", "0", "1.0", "1e0", str([0] * 31 + [1]), str([0] * 32 + [1]), str([0] * 31 + [256]), '"0b1"', '"0o1"', '"0x_1"',
        ' "1" ']


def requests():
    for chain in ("Local", "Sandbox", "Testnet", "Mainnet"):
        for method in ("eth_chainId", "net_version", "web3_clientVersion"):
            yield chain, method, "[]"
    for method in list(METHODS)[:8]:
        for params in NO_PARAMETERS:
            yield "loaded", method, params
    for method in ("eth_blockNumber", "eth_gasPrice", "eth_bigBlockGasPrice"):
        yield "Local", method, "[]"
    for method in list(METHODS)[8:]:
        yield "Local", method, '["0x%s"%s]' % (CONTRACT, ',"0x1"' if method == "eth_getStorageAt" else "")
        key, name = (',"0x1"', ',"index":"0x1"') if method == "eth_getStorageAt" else ("", "")
        address = '"0x%s"' % CONTRACT
        for params in (None, "[]", "null", "{}", "1", "[ ]", '"a"', "true", "[ %s ]" % address, "[ 1]", "[%s , 1]" % address):
            yield "loaded", method, params
        for other in (CONTRACT, FULL, POOR, NONE):
            yield "loaded", method, '["0x%s"%s]' % (other, key)
        for text in ADDRESSES:
            yield "loaded", method, "[%s%s]" % (text, key)
        for block in BLOCKS:
            yield "loaded", method, "[%s%s,%s]" % (address, key, block)
        for text in ('{"address":%s%s}', '{"address":%s%s,"block":"latest"}', '{"address":%s%s,"block":7}',
                     '{"x":1,"address":%s%s}', '{"Address":%s%s}', '{"address":%s%s,"blockId":"zz"}',
                     '{"address":%s%s,"block_id":"zz"}', '{"address":%s%s,"blockId":null}', '{"address":%s%s,"blockId":7}',
                     '{"address":%s%s,"blockId":"latest","block_id":"latest"}', '{ "address":%s%s,"blockId":{} }'):
            yield "loaded", method, text % (address, name)
        yield "loaded", method, '{"address":%s,"address":%s}' % (address, address)
        yield "loaded", method, '{"address":"0x1"%s}' % name
        yield "loaded", method, '{"address":null%s}' % name
    for key in KEYS:
        yield "loaded", "eth_getStorageAt", '["0x%s",%s]' % (CONTRACT, key)
        yield "loaded", "eth_getStorageAt", '{"address":"0x%s","index":%s}' % (CONTRACT, key)
    yield "loaded", "eth_getStorageAt", '["0x%s"]' % CONTRACT
    yield "loaded", "eth_getStorageAt", '["0x%s","0x%x"]' % (FULL, TOP)


# One changed instruction each, and the request whose reply it changes.
ONE = '["0x%s"]' % CONTRACT
CONTROLS = [
    ("the id of the chain from +0x380 (0x2d013c8)", {0x2D013CB: 0x80}, "Local", "eth_chainId", "[]"),
    ("the head from +0x39e0 (0x2a3ec3d, 0x2a3ed26)", {0x2A3EC40: 0xE0, 0x2A3ED29: 0xE0}, "loaded", "eth_blockNumber", "[]"),
    ("a floor of 100000001 wei (0x2a53721)", {0x2A53723: 1}, "Local", "eth_gasPrice", "[]"),
    ("the base fee from +0x3b50 (0x2a53730)", {0x2A53733: 0x50}, "loaded", "eth_gasPrice", "[]"),
    ("the nonce from +0x38 of the account (0x2a479f1)", {0x2A479F5: 0x90}, "loaded", "eth_getTransactionCount", ONE),
    ("a slot is read without an account (0x43c8a20)", dict.fromkeys(range(0x43C8A20, 0x43C8A26), 0x90), "loaded",
     "eth_getStorageAt", '["0x%s","0x1"]' % NONE),
    ("the choice of big blocks from +0x1d (0x2a38560, 0x2a386d6)", {0x2A38564: 0x1D, 0x2A386D9: 0x1D}, "loaded",
     "eth_usingBigBlocks", '["0x%s"]' % NONE),
]


def main():
    image = X.load_image()
    node = Node(image)
    rows, seen = [], set()
    for row in requests():
        if row not in seen:
            seen.add(row)
            rows.append([*row, node.ask(STATES[row[0]], *row[1:])])
    text = "[\n" + ",\n".join(json.dumps(row) for row in rows) + "\n]\n"
    if "--write" in sys.argv:
        (HERE / "vectors.json").write_text(text)
    require((HERE / "vectors.json").read_text() == text, "vectors.json")
    for method in METHODS:
        part = [json.loads(row[3]) for row in rows if row[1] == method]
        errors = sum("error" in reply for reply in part)
        print("%-26s closure %#x: %2d requests, %2d results, %2d errors" % (
            method, METHODS[method], len(part), len(part) - errors, errors))
    print("requests:", len(rows))
    print("the database fails to read the account:")
    failing = State(accounts=STATES["loaded"].accounts, fail=(CONTRACT,))
    for method in list(METHODS)[8:12]:
        key = ',"0x1"' if method == "eth_getStorageAt" else ""
        print("  %-24s" % method, node.ask(failing, method, '["0x%s"%s]' % (CONTRACT, key)))
    print("changes to the target:")
    for name, patches, *request in CONTROLS:
        expected = next(row[3] for row in rows if row[:3] == request)
        found = Node(image, patches).ask(STATES[request[0]], *request[1:])
        require(found != expected, "not noticed: " + name)
        print("  %s: %s gives %s, not %s" % (name, request[1], found[33:-1], expected[33:-1]))


if __name__ == "__main__":
    main()
