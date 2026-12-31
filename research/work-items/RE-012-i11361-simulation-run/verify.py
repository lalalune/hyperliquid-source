#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""RE-012 #11361: node #115 runs the transaction of an eth_call: blob transactions and the time limit.

The executor 0x2962aa0 is interpreted whole, with the opcode loop, the journal and the account cache of
the target. Before it, 0x2a04660 makes the transaction and 0x2a2fd10 the gas that the sender can pay for;
after it, 0x5bdbf30 writes the error text. Python answers the reads of accounts and code, the allocator,
memcpy and its relatives, and the clock (../RE-011-i3918-transaction-execution/node.py).
Writes vectors.json with --write; otherwise compares with it. Prints observations.txt.
"""
import importlib.util
import json
import pathlib
import struct
import sys

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-011-i3918-transaction-execution"))
import node as N  # noqa: E402
from cases import P, ops  # noqa: E402
from machine import RAX, RDI, RDX, RSI, RSP, X  # noqa: E402

TX_ENV, ALLOWANCE, EXECUTE, NEW_CACHE, TO_TEXT = 0x2A04660, 0x2A2FD10, 0x2962AA0, 0x5BE62F0, 0x5BDBF30
CLOCK_SLOT, NOW = 0x64E1248, 0x5C842E0
# Where the executor compares the elapsed time with the limit: return addresses, and the read in the opcode loop.
SITES = {0x22D8F86: "start", 0x22D9151: "step", 0x22D9512: "end"}
NONE, CAP, CHAIN, NICHE = 1 << 63, 30_000_000, 996, 1 << 63
A, B, C = b"\xa1" * 20, b"\xb2" * 20, b"\xc3" * 20
FEE = 100_000_000                                      # base fee of the block
BLOB = 131_072


def require(ok, what):
    if not ok:
        raise SystemExit("FAIL " + what)


class Simulation(N.Node):
    """One simulation on chain 996 with the block 100 of an empty state, as 0x2a098b0 sets it up."""

    def __init__(self, image, accounts, *, base=None, blob_base=None, limit=0.15, clock=None, patches=None):
        super().__init__(image, accounts, {}, chain=CHAIN, big=True, patches=patches)
        m, mem = self.m, self.mem
        decode = m.step_vector

        def vector(row, op):                           # cvtsi2sd from 32 bits, which the shared module leaves out
            if op != "cvtsi2sd" or m.encoding_rex(row) & 8:
                return decode(row, op)
            value = m.get(row.b, 4)
            return m.set_low(row.a[1], bits(float(value - (1 << 32) if value >> 31 else value)))
        m.step_vector = vector
        self.checks, self.clock_at = [], clock or (lambda n: 0)
        m.slots[m.imports[CLOCK_SLOT]] = self.tick
        m.hook(NOW, self.instant)
        env = bytearray(mem.bytes_at(self.ctx, 0x150))
        env[0x120], env[0x128:0x130], env[0x142:0x145] = 1, b"\xff" * 8, b"\1\1\1"     # as RE-012-i11361-simulation-context
        if base is not None:
            env[0x98:0xA0] = N.q(base)
        if blob_base is not None:
            env[0x10:0x20] = N.le(blob_base, 16)
        self.env = m.bump(0x150)
        mem.put_bytes(self.env, bytes(env))
        # The limit in seconds, the read context of the environment and the start of the simulation.
        self.context = m.bump(0x80)
        mem.put_bytes(self.context, N.q(bits(limit)) + mem.bytes_at(self.ctx + 0x1B8, 0x58) + N.q(1000, 0) + bytes(16))
        self.cache = m.bump(0x200)
        mem.put_bytes(self.cache, bytes(0x200))
        m.call(NEW_CACHE, self.cache)
        mem.write(self.cache + 0x90, 8, self.state)

    def now(self, site):
        """Seconds and nanoseconds. Reads that do not belong to the limit find the start."""
        nanos = 0
        if site in SITES:
            nanos = self.clock_at(len(self.checks))
            self.checks.append(SITES[site])
        return 1000 + nanos // 10**9, nanos % 10**9

    def tick(self, m):
        m.memory.put_bytes(m.regs[RSI], N.q(*self.now(m.last)))
        m.regs[RAX] = 0

    def instant(self, m):
        m.regs[RAX], m.regs[RDX] = self.now(m.memory.read(m.regs[RSP], 8))
        m.keep_rdx = True

    def request(self, r):
        """The request as the reader of the parameters leaves it (../RE-012-i11361-evm-simulation-params)."""
        w = bytearray(0x1E0)
        for at, name in ((0, "gasPrice"), (0x20, "maxFeePerGas"), (0x40, "maxPriorityFeePerGas"), (0x60, "maxFeePerBlobGas")):
            if name in r:
                w[at], w[at + 0x10:at + 0x20] = 1, N.le(r[name], 16)
        w[0x80:0x90] = N.q(1, min(r.get("gas", CAP), CAP))                                       # 0x2a09b53
        w[0xB0] = 2                                                                             # no sidecar
        w[0x100:0x120] = self.bytes_value(r.get("data", b""))
        w[0x140], w[0x148:0x168] = 1, N.le(r.get("value", 0))
        for at in (0x168, 0x180, 0x198):
            w[at:at + 8] = N.q(NONE)
        if "blobVersionedHashes" in r:
            rows = b"".join(r["blobVersionedHashes"])
            at = self.m.bump(len(rows))
            self.mem.put_bytes(at, rows)
            w[0x180:0x198] = N.q(len(rows) // 32, at, len(rows) // 32)
        w[0x1B2], w[0x1B3:0x1C7] = 1, A
        if r["to"]:
            w[0x1C7], w[0x1C8:0x1DC] = 1, r["to"]
        at = self.m.bump(len(w))
        self.mem.put_bytes(at, bytes(w))
        return at

    def room(self, size=0x200):
        at = self.m.bump(size)
        self.mem.put_bytes(at, bytes(size))
        return at

    def text(self, record):
        out, at = self.room(), self.room(0x60)
        self.mem.put_bytes(at, record)
        self.m.call(TO_TEXT, out, at)
        word = lambda o: self.mem.read(out + o, 8)  # noqa: E731
        require(word(0) == 2, "an error without data")
        code, = struct.unpack("<i", self.mem.bytes_at(out + 0x34, 4))
        return {"code": code, "message": self.mem.bytes_at(word(0x20), word(0x28)).decode()}

    def ask(self, r):
        m, mem, tx = self.m, self.mem, self.room()
        m.call(TX_ENV, tx, self.env, self.request(r), self.cache)
        if mem.read(tx, 1) == 2:
            return self.text(mem.bytes_at(tx + 0x10, 0x60))
        self.type = mem.read(tx + 0x111, 1)
        if mem.read(tx + 0x50, 16) and "gas" not in r:                                          # 0x2a0a59e
            limit = self.room()
            m.call(ALLOWANCE, limit, self.cache, tx)
            if mem.read(limit, 1):
                return self.text(b"\x0f" + bytes(15) + N.q(5) + mem.bytes_at(limit + 8, 0x40) + bytes(8))
            mem.write(tx + 0xD8, 8, min(CAP, mem.read(limit + 8, 8)))
        self.gas = mem.read(tx + 0xD8, 8)
        out = self.room()
        m.call(EXECUTE, out, self.context, self.cache, self.env, tx)
        raw = mem.bytes_at(out, 0xA0)
        if struct.unpack_from("<Q", raw)[0] == NICHE + 2:
            return self.text(raw[0x10:0x70])
        end = self.result(raw)
        return {"end": end["kind"], "used": end["spent"], "output": "0x" + end["output"].hex()}


def bits(value):
    return struct.unpack("<Q", struct.pack("<d", value))[0]


def word_ops(*parts):
    """Code that returns the words which the parts leave on the stack."""
    code = b"".join(part + ops(P(32 * n), 0x52) for n, part in enumerate(parts))
    return code + ops(P(32 * len(parts)), P(0), 0xF3)


def hash_of(index):
    return ops(P(index), 0x49)


# BLOBHASH of 0, 1, 2 and the largest index; BLOBBASEFEE, BALANCE of the caller, GASPRICE, GAS.
PROBE = word_ops(hash_of(0), hash_of(1), hash_of(2), hash_of((1 << 256) - 1), ops(0x4A), ops(0x33, 0x31), ops(0x3A), ops(0x5A))
# The same code in a call and in a static call, by C.
NESTED = b"".join(ops(P(64), P(at), P(0), P(0), *([P(0)] if op == 0xF1 else []), b"\x73" + B, 0x5A, op, 0x50)
                  for at, op in ((0, 0xF1), (64, 0xFA))) + ops(P(128), P(0), 0xF3)
H1, H2, H3 = (bytes([1]) + bytes([n]) * 31 for n in (0x22, 0x33, 0x44))
WRONG = b"\x02" + b"\x22" * 31
RICH = 1 << 100


def cases():
    """(request, balance of the sender, block changes)"""
    probe = lambda balance=RICH, block=(), **r: ({"to": B, "gas": 100_000, **r}, balance, dict(block))  # noqa: E731
    yield probe()
    for hashes in ([H1], [H1, H2], [H1, H2, H3], [H1] * 6, [H1] * 7, [H2] * 40):
        yield probe(blobVersionedHashes=hashes)
    yield probe(to=C, blobVersionedHashes=[H1, H2], gas=300_000)
    yield probe(to=None, data=PROBE, blobVersionedHashes=[H1, H2], gas=300_000)
    yield probe(to=B, value=7, blobVersionedHashes=[H1])
    # What the sender has to own: the cap of the blob fee counts, and the base fee is paid.
    for cap in (None, 0, 1, 2, 10, (1 << 128) - 1, (1 << 111), (1 << 111) - 1):
        for blob_base in (None, 0, 2, 10, 11):
            fees = {} if cap is None else {"maxFeePerBlobGas": cap}
            yield probe(block={} if blob_base is None else {"blobBaseFee": blob_base}, blobVersionedHashes=[H1, H2], **fees)
    for need in (2 * BLOB, 20 * BLOB):
        for balance in (need - 1, need, need + 5):
            yield probe(balance, blobVersionedHashes=[H1, H2], maxFeePerBlobGas=need // (2 * BLOB))
            yield probe(balance, blobVersionedHashes=[H1, H2], maxFeePerBlobGas=need // (2 * BLOB), value=5)
    for balance in (0, BLOB - 1, BLOB, BLOB + 100_000 * FEE - 1, BLOB + 100_000 * FEE, 3 * BLOB + 100_000 * FEE):
        yield probe(balance, blobVersionedHashes=[H1])
        yield probe(balance, blobVersionedHashes=[H1], maxFeePerGas=5 * FEE)
        yield probe(balance, blobVersionedHashes=[H1], maxFeePerGas=5 * FEE, maxFeePerBlobGas=3)
        yield probe(balance, blobVersionedHashes=[H1], gasPrice=FEE)
        # Without a gas limit the balance gives one: does the blob fee count?
        for fees in ({}, {"gasPrice": FEE}, {"maxFeePerGas": 2 * FEE}, {"gasPrice": FEE, "value": 3}):
            request, balance, block = probe(balance + 21_000 * FEE, blobVersionedHashes=[H1], **fees)
            del request["gas"]
            yield request, balance, block
    for hashes in ([], [WRONG], [H1, WRONG], [H1] * 6 + [WRONG], [H1] * 7):
        yield probe(0, blobVersionedHashes=hashes, maxFeePerBlobGas=0)
        yield probe(blobVersionedHashes=hashes)
    yield probe(0, blobVersionedHashes=[H1] * 7)
    yield probe(blobVersionedHashes=[H1] * 7, gas=20_000)
    yield probe(0, blobVersionedHashes=[H1], gas=20_000)
    yield probe(blobVersionedHashes=[H1], gas=20_000)
    yield probe(blobVersionedHashes=[WRONG], maxFeePerBlobGas=0)
    yield probe(0, blobVersionedHashes=[WRONG])
    yield probe(blobVersionedHashes=[H1], gasPrice=(1 << 128) - 1)
    yield probe(blobVersionedHashes=[H1], value=(1 << 256) - 1)


def accounts(balance):
    return {A: [0, balance, b""], B: [1, 0, PROBE], C: [1, 0, NESTED]}


def params(request, balance, block):
    """The parameters of eth_call that say the same."""
    shown = {"from": "0x" + A.hex()}
    for name, value in request.items():
        shown[name] = (hex(value) if isinstance(value, int) else ["0x" + row.hex() for row in value] if isinstance(value, list)
                       else value and "0x" + value.hex())
    state = {"0x" + A.hex(): {"balance": hex(balance)}, "0x" + B.hex(): {"code": "0x" + PROBE.hex()}, "0x" + C.hex(): {"code": "0x" + NESTED.hex()}}
    return json.dumps([shown, None, state] + ([{name: hex(value) for name, value in block.items()}] if block else []), separators=(",", ":"), sort_keys=True)


def run(image, request, balance, block, patches=None):
    sim = Simulation(image, accounts(balance), base=block.get("baseFee"), blob_base=block.get("blobBaseFee"), patches=patches)
    return sim, sim.ask(request)


LOOP = ops(0x5B, P(0), 0x56)                                                                    # JUMPDEST PUSH1 0 JUMP


def straight(count):
    """`count` steps, the STOP among them."""
    return b"\x5b" * (count - 1) + b"\0"


def loop_run(image, code, *, callee=b"\0", gas=100_000, patches=None, **kw):
    sim = Simulation(image, {A: [0, 0, b""], B: [1, 0, code], C: [1, 0, callee]}, patches=patches, **kw)
    return sim, sim.ask({"to": B, "gas": gas})


def time_limit(image):
    print("time limit: reads of the clock at the start of a frame, before a step, at the end of a frame")
    show = lambda sim: " ".join("%d" % sim.checks.count(site) for site in ("start", "step", "end"))  # noqa: E731
    print("  no code: " + show(loop_run(image, b"")[0]))
    for count in (1, 1023, 1024, 1025, 2048, 2049, 5000):
        print("  %d steps: %s" % (count, show(loop_run(image, straight(count))[0])))
    # The caller makes 1,020 steps up to its CALL and one after it. The callee goes on counting.
    call = ops(P(0), P(0), P(0), P(0), P(0), b"\x73" + C, P(20_000), 0xF1)
    for steps in (0, 3, 4):
        sim, _ = loop_run(image, b"\x5b" * 1012 + call + b"\0", callee=straight(steps) if steps else b"")
        print("  1,020 steps, a call to code with %d, 1 step: %s" % (steps, show(sim)))
    sim, _ = loop_run(image, ops(P(0), P(0), P(0), 0xF0, 0))
    print("  4 steps with a CREATE without code, 1 step: " + show(sim))
    print("time limit: elapsed time at every read, limit, reply")
    for limit in (0.15, 5.0, 0.0, 1.5, 1e-6, 0.0021):
        nanos = round(limit * 10**9)
        for elapsed in sorted({max(nanos - 1000, 0), nanos, nanos + 1000}):
            _, got = loop_run(image, straight(3), limit=limit, clock=lambda n, e=elapsed: e)
            print("  %.6f s of %s s: %s" % (elapsed / 10**9, limit, json.dumps(got, sort_keys=True)))
    print("time limit: passed from one read on")
    for name, end in {"success": b"\0", "revert": ops(P(0), P(0), 0xFD), "halt": b"\xfe"}.items():
        for first in range(5):
            sim, got = loop_run(image, b"\x5b" * 1500 + end, clock=lambda n, f=first: 10**9 if n >= f else 0)
            print("  %s, read %d: %s, %s" % (name, first, " ".join(sim.checks), json.dumps(got, sort_keys=True)))
    sim, got = loop_run(image, LOOP, gas=CAP, clock=lambda n: n * 10**7)
    print("  endless loop, each read 10 ms after the last: %d reads, %s" % (len(sim.checks), json.dumps(got, sort_keys=True)))


def load(name, packet):
    spec = importlib.util.spec_from_file_location(name, HERE.parent / packet / "verify.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def source_of_limit(image):
    """From the permit 0x2a04070 to the read context of the executor. The number in the permit is the one that
    0x175d497 takes from the settings of the selector, 16 bytes for each."""
    context = load("context", "RE-012-i11361-simulation-context")
    make = context.machine

    def machine(img, patches=None):
        m = make(img, patches)

        class Calls(dict):
            def __setitem__(self, va, hook):
                def permit(m):                         # 0x28 is a permit; its words are numbered
                    m.memory.put_bytes(m.regs[RDI], N.q(0x28, *(0x1111000 + 8 * n for n in range(1, 12))))
                super().__setitem__(va, permit if va == 0x2A04070 else hook)
        m.calls = Calls(m.calls)
        return m
    context.machine = machine
    print("time limit: where it comes from")
    for name, poll, spawn in (("eth_call", 0x2A2A0E0, 0x2B3C190), ("eth_estimateGas", 0x2A225C0, context.spawn_of(image, 0x2A225C0))):
        task, _ = context.poll(image, poll, spawn, context.BLOCK_IDS[0][1])
        at = [n for n in range(0, len(task) - 7, 8) if struct.unpack_from("<Q", task, n)[0] == 0x1111018]
        print("  %s: +0x18 of the permit is at %s of the task" % (name, ", ".join(hex(n) for n in at)))
    for what, va, code in (
            ("settings of selector r15 / 16 to the permit", 0x175D47F, "f2420f10443b20"),
            ("the permit in the closure of eth_call, 0x228 after the start 0x650", 0x2B2177F, "488d842478080000"),
            ("eth_call reads +0x10 of it", 0x2A098DF, "498b8610020000f30f7e4010"),
            ("eth_estimateGas reads the clock once, before its runs", 0x2A071D1, "e80ad12703")):
        at = image.offset(va)
        require(bytes(image.blob[at:at + len(code) // 2]).hex() == code, what)
        print("  %#x %s: %s" % (va, code, what))


# One changed byte each, and what it changes.
CONTROLS = [
    ("the clock is read every 512 steps", {0x22D90AB: 0x01}),
    ("the hash version is 2", {0x2B92FF6: 0x02}),
    ("the largest number of blobs is refused", {0x2B93006: 0x93}),
    ("65,536 gas for a blob in what the sender must own", {0x2973554: 0x10}),
    ("65,536 gas for a blob in what the sender pays", {0x2973727: 0x10}),
]


def main():
    image = X.load_image()
    rows, types = [], {}
    for request, balance, block in cases():
        sim, got = run(image, request, balance, block)
        types[getattr(sim, "type", None)] = types.get(getattr(sim, "type", None), 0) + 1
        rows.append([params(request, balance, block), got])
    text = "[\n" + ",\n".join(json.dumps(row, sort_keys=True) for row in rows) + "\n]\n"
    if "--write" in sys.argv:
        (HERE / "vectors.json").write_text(text)
    require((HERE / "vectors.json").read_text() == text, "vectors.json")
    print("requests:", len(rows))
    texts = {}
    for _, got in rows:
        key = "%d %s" % (got["code"], got["message"].split(": have")[0]) if "code" in got else got["end"]
        texts[key] = texts.get(key, 0) + 1
    for key, count in sorted(texts.items()):
        print("  %4d %s" % (count, key))
    time_limit(image)
    source_of_limit(image)
    print("changed bytes in the target: requests that end in another way, clock reads of 5,000 steps")
    chosen = [(case, row[1]) for case, row in zip(cases(), rows)][1::3]
    for name, patches in CONTROLS:
        other = sum(run(image, *case, patches=patches)[1] != got for case, got in chosen)
        reads = loop_run(image, straight(5000), patches=patches)[0].checks.count("step")
        require(other or reads != 5, "control: " + name)
        print("  %s: %d of %d, %d" % (name, other, len(chosen), reads))


if __name__ == "__main__":
    main()
