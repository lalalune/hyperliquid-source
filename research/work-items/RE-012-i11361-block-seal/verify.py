#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""RE-012 #11361: the header that node #115 seals for an EVM block, and the block and transaction replies.

Interprets, from the bytes of the pinned ELF, which is read as data and never executed:

1. 0x176d6c0, which makes an envelope of a transaction and its signature;
2. the header part of the block builder 0x29a6b90, from 0x29a8d15 to the seal at 0x29a9282, with the
   trie roots, the bloom filter and Keccak-256, and the seal 0x1426dc0 itself;
3. the block projection 0x1720370 and writer 0x299e250 of eth_getBlockByNumber and eth_getBlockByHash, with
   both transaction views;
4. the transaction projection 0x171fb30 and writer 0x22e0590 of the three single-transaction replies;
5. the block environment 0x433dc40: instruction bytes of the constants that reach the header.

Served: allocator, memcpy, and the recovery of the sender 0x1756b90, which gives the sender of the
model. Prints the observations and compares vectors.json, or writes it with --write.
"""
import importlib.util
import json
import pathlib
import struct
import sys

HERE = pathlib.Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location(
    "system_tx_builder_115", HERE.parent / "RE-011-i3922-system-tx-builder-115/emulate.py")
E = importlib.util.module_from_spec(spec)
spec.loader.exec_module(E)
X = E.x
sys.path.insert(0, str(HERE.parents[2] / "tools"))

H = X.HEAP_BASE
WIRE, SEAL, SEALED, VIEW, STATE, TXS = H + 0x1000, H + 0x1400, H + 0x4000, H + 0x5000, H + 0x20000, H + 0x180000
CONVERT, SEAL_SLOW, ENTER, SEAL_CALL = 0x176D6C0, 0x1426DC0, 0x29A8D15, 0x29A9282
PROJECT, WRITE, PROJECT_TX, WRITE_TX, RECOVER = 0x1720370, 0x299E250, 0x171FB30, 0x22E0590, 0x1756B90
ROW, FRAME = 0x150, 0x1B00                        # an envelope; the part of the builder's frame that is filled
LATEST = 0x1B40                                    # the latest block in the EVM state
ENV_FN = (0x433DC40, 0x433E79C)


def require(condition, what):
    if not condition:
        raise SystemExit("FAILED: " + what)


class Sealed(Exception):
    pass


class Without:
    """The native functions less some that are served."""
    def __init__(self, inner, *served):
        self.inner, self.served = inner, served

    def __contains__(self, va):
        return va not in self.served and va in self.inner


def log(address, topics, data):
    return dict(address=address, topics=topics, data=data)


def tx(kind, sender, nonce, to, gas_limit, value=0, input="", parity=0, r=1, s=1, **fees):
    row = dict(kind=kind, nonce=nonce, to=to, gas_limit=gas_limit, value=value, input=input, parity=parity, r=r, s=s, **fees)
    row["from"] = sender
    return row


ALICE, BOB, EMITTER, REVERTER = "a1" * 20, "b2" * 20, "e1" * 20, "f0" * 20
TOPICS = ["7a" * 32, "00" * 31 + "09"]
CHAIN, GWEI = 998, 10**9
EMITTED = [log(EMITTER, TOPICS, "00" * 64), log(EMITTER, [], "")]
# The gas amounts are what hl-node charges for these transactions. #115 only sums and shows them here.
MIXED = [
    (tx("legacy", ALICE, 0, BOB, 21_000, value=10**18, parity=1, chain_id=CHAIN, gas_price=GWEI, r=5, s=7), 1, 21_000, []),
    (tx("legacy", ALICE, 1, None, 90_000, input="6000", gas_price=2 * GWEI, r=2**255 + 9, s=2**250), 1, 53_025, []),
    (tx("eip2930", ALICE, 2, EMITTER, 50_000, input="ff" * 60, chain_id=CHAIN, gas_price=GWEI, r=2**248 - 1, s=2**248,
        access_list=[dict(address=EMITTER, storage_keys=["01" * 32, "00" * 32]), dict(address=BOB, storage_keys=[])]),
     1, 32_596, EMITTED),
    (tx("eip1559", ALICE, 3, EMITTER, 60_000, value=1, input="deadbeef", parity=1, chain_id=CHAIN, max_fee=3 * GWEI,
        priority_fee=5, r=2**256 - 1, s=2**128), 1, 23_100, EMITTED),
    (tx("eip1559", ALICE, 4, REVERTER, 60_000, chain_id=CHAIN, max_fee=GWEI, priority_fee=GWEI), 0, 21_006, []),
]
# 130 transactions: the keys of the tries have one byte up to 127 and two bytes from 128.
MANY = [(tx("legacy", ALICE, 5 + n, BOB, 21_000, value=n, chain_id=CHAIN, gas_price=GWEI + n, r=n + 1, s=n * 2**100 + 3), 1, 21_000, [])
        for n in range(130)]
# Creations with short encodings: a node of less than 32 bytes stands in its parent, not its hash.
SHORT = [(tx("legacy", ALICE, 135 + n, None, 60_000, input="00" * n, gas_price=GWEI), 1, 53_000 + 4 * n + 2 * (n > 0), [])
         for n in range(16)]
BLOCKS = [
    dict(name="empty", number=1, timestamp=1_700_000_000, big=False, base_fee=100_000_000, rows=[]),
    dict(name="mixed", number=2, timestamp=1_700_000_001, big=True, base_fee=123_456_789, rows=MIXED),
    dict(name="many", number=3, timestamp=1_700_000_002, big=False, base_fee=100_000_000, rows=MANY),
    dict(name="short", number=4, timestamp=1_700_000_003, big=False, base_fee=100_000_000, rows=SHORT),
]


class Run(E.SysTxRunner):
    def __init__(self, img, patches=None):
        super().__init__(img, patches)
        self.senders = []
        served = self.m.real
        self.m.calls[RECOVER] = self.m.slots[RECOVER] = self.recover
        self.m.real = Without(served, RECOVER)

    def recover(self, m):
        m.memory.put_bytes(m.regs[X.RDI], b"\0" + bytes.fromhex(self.senders.pop(0)))

    def fresh(self):
        mem = self.m.memory
        mem.reset(X.HEAP_SIZE)
        self.m.unsupported_flags = {"cf", "of", "zf", "sf", "pf"}
        self.bump, self.data_cursor = E.BUMP, E.DATA_BUF
        mem.put_bytes(E.BYTES_VTABLE_ADDR, bytes(0x30))
        mem.write(E.BYTES_VTABLE_ADDR, 8, E.BYTES_CLONE_MARK)
        mem.write(E.BYTES_VTABLE_ADDR + 0x20, 8, E.BYTES_DROP_MARK)

    def take(self, data):
        at = self.data_cursor
        self.m.memory.put_bytes(at, data + bytes(16))
        self.data_cursor = at + len(data) + 31 & ~15
        return at

    def envelopes(self, rows):
        for index, (spec, *_) in enumerate(rows):
            row = self.build_row(spec)[:0xE0] + spec["r"].to_bytes(32, "little") + spec["s"].to_bytes(32, "little")
            self.m.memory.put_bytes(WIRE, row + bytes([spec["parity"]]) + bytes(15))
            self.m.run(CONVERT, {X.RDI: TXS + ROW * index, X.RSI: WIRE})

    def receipts(self, rows):
        """Rows of 0x28 bytes: the logs, the gas of the block so far, the status
        (0x4314a6f) and the type (0x431483b)."""
        out, total = b"", 0
        for spec, status, gas, logs in rows:
            total += gas
            body = b""
            for entry in logs:
                row = bytearray(0x50)
                topics = self.take(bytes.fromhex("".join(entry["topics"])))
                struct.pack_into("<3Q", row, 0, len(entry["topics"]), topics, len(entry["topics"]))
                self.put_bytes_obj(row, 0x18, bytes.fromhex(entry["data"]))
                row[0x38:0x4C] = bytes.fromhex(entry["address"])
                body += row
            kind = ("legacy", "eip2930", "eip1559").index(spec["kind"])
            out += struct.pack("<4Q2B6x", len(logs), self.take(body), len(logs), total, status, kind)
        return self.take(out), total

    def seal(self, block, parent):
        """The header and its hash, as the builder makes them of the finished transactions and receipts."""
        m, mem, rows = self.m, self.m.memory, block["rows"]
        self.fresh()
        self.envelopes(rows)
        receipts, gas_used = self.receipts(rows)
        state = bytearray(LATEST + 0x378)
        struct.pack_into("<Q", state, LATEST + 0x220, block["number"] - 1)
        struct.pack_into("<QB", state, LATEST + 0x300, 2, 1)
        state[LATEST + 0x309:LATEST + 0x329] = parent
        mem.put_bytes(STATE, bytes(state))
        frame = bytearray(FRAME)

        def put(at, *values):
            struct.pack_into(f"<{len(values)}Q", frame, at - 8, *values)
        put(0x50, gas_used)
        put(0x58, STATE)
        put(0xF0, len(rows), TXS, len(rows))
        put(0x110, len(rows), receipts, len(rows))
        # The block environment at rsp+0x1420, as 0x433dc40 leaves it.
        put(0x14B0, 30_000_000 if block["big"] else 3_000_000, block["base_fee"])
        put(0x1570, block["timestamp"])
        frame[0x15AC - 8] = 1

        def stop(m):
            mem.put_bytes(SEALED, mem.bytes_at(m.regs[X.RSI], 0x300))
            raise Sealed
        native, m.real, m.slots[SEAL_SLOW] = m.real, Without(m.real, SEAL_SLOW), stop
        try:
            m.run(ENTER, {}, struct.unpack(f"<{FRAME // 8}Q", frame))
            require(False, "the seal is reached")
        except Sealed:
            m.real = native
            del m.slots[SEAL_SLOW]
        m.run(SEAL_SLOW, {X.RDI: SEAL, X.RSI: SEALED})
        digest, header = bytes(mem.bytes_at(SEAL, 32)), bytes(mem.bytes_at(SEALED, 0x300))
        tail = struct.pack("<QB", 2, 1) + digest + bytes(7)
        tail += struct.pack("<9Q", len(rows), TXS if rows else 16, len(rows), 0, 8, 0, 0, 8, 0)
        mem.put_bytes(SEALED + 0x300, tail)
        return digest, header, gas_used

    def text(self, function, view):
        mem = self.m.memory
        mem.put_bytes(E.WRITER, struct.pack("<4Q", E.JSON_CAP, E.JSON_BUF, 0, 1 << 32))
        mem.write(E.SER, 8, E.WRITER)
        require(self.m.run(function, {X.RDI: view, X.RSI: E.SER}) == 0, "a written object")
        size = mem.read(E.WRITER + 0x10, 8)
        require(size <= E.JSON_CAP, "the buffer")
        return mem.bytes_at(E.JSON_BUF, size).decode()

    def view(self, block, parent, full):
        digest, *_ = self.seal(block, parent)
        self.senders = [spec["from"] for spec, *_ in block["rows"]]
        self.m.run(PROJECT, {X.RDI: VIEW, X.RSI: SEALED, X.RDX: int(full)})
        return digest, self.text(WRITE, VIEW)

    def single(self, block, parent, index):
        self.seal(block, parent)
        self.senders = [block["rows"][index][0]["from"]]
        self.m.run(PROJECT_TX, {X.RDI: VIEW, X.RSI: SEALED, X.RDX: index})
        return self.text(WRITE_TX, VIEW)


def environment(img):
    """The constants of the block environment that the header takes over."""
    from capstone import CS_ARCH_X86, CS_MODE_64, Cs
    require(img.fde(ENV_FN[0])[:2] == ENV_FN, "FDE of 0x433dc40")
    start = img.offset(ENV_FN[0])
    code = {i.address: f"{i.mnemonic} {i.op_str}" for i in Cs(CS_ARCH_X86, CS_MODE_64).disasm(
        img.blob[start:start + ENV_FN[1] - ENV_FN[0]], ENV_FN[0])}
    rows = [
        (0x433DD30, "mov eax, 0x1c9c380", "gas limit of a big block"),
        (0x433DD35, "mov ecx, 0x2dc6c0", "gas limit of a small block"),
        (0x433E360, "xorps xmm0, xmm0", "zero for"),
        (0x433E377, "movups xmmword ptr [rsp + 0x398], xmm0", "the beneficiary (+0xa8), 16 bytes"),
        (0x433E37F, "mov dword ptr [rsp + 0x3a8], 0", "and its last 4"),
        (0x433E668, "xorps xmm0, xmm0", "zero for"),
        (0x433E679, "movups xmmword ptr [rbx + 0x158], xmm0", "the mix hash"),
        (0x433E672, "movups xmmword ptr [rbx + 0x168], xmm0", "its second half"),
        (0x433E68A, "mov byte ptr [rbx + 0x18c], 1", "a parent beacon root that is present"),
        (0x433E698, "movups xmmword ptr [rbx + 0x18d], xmm0", "and zero"),
        (0x433E691, "movups xmmword ptr [rbx + 0x19d], xmm0", "its second half"),
    ]
    for va, want, _ in rows:
        require(code[va] == want, f"{va:#x}")
    return rows


def main():
    img = X.load_image()
    run, blocks, parent = Run(img), [], bytes(32)
    run.m.step_limit = 60_000_000
    for block in BLOCKS:
        digest, hashes = run.view(block, parent, False)
        same, full = run.view(block, parent, True)
        require(same == digest, "one hash")
        rows = json.loads(full)["transactions"]
        require([row["hash"] for row in rows] == json.loads(hashes)["transactions"], "the hashes of both views")
        for index in range(0, len(rows), 1 if len(rows) < 10 else 43):
            alone = run.single(block, parent, index)
            require(alone in full and json.loads(alone) == rows[index], "a single transaction is that of the block")
        blocks.append(dict(block, parent=parent.hex(), hash=digest.hex(), rows=[
            dict(tx=dict(spec, r=f"{spec['r']:064x}", s=f"{spec['s']:064x}"), status=status, gas=gas, logs=logs) for spec, status, gas, logs in block["rows"]], hashes=hashes,
            full=full))
        parent = digest
    text = json.dumps(dict(chain_id=CHAIN, blocks=blocks), indent=1, sort_keys=True) + "\n"
    target = HERE / "vectors.json"
    if "--write" in sys.argv[1:]:
        target.write_text(text)
    require(target.read_text() == text, "vectors.json")
    print(f"node #115 {X.SHA256}")
    for block in blocks:
        view = json.loads(block["hashes"])
        print(f"block {block['name']}: {len(block['rows'])} transactions, size {int(view['size'], 16)}, hash {view['hash']}")
        print(f"  transactionsRoot {view['transactionsRoot']}\n  receiptsRoot     {view['receiptsRoot']}")
    print("keys of a block:", " ".join(json.loads(blocks[0]["hashes"])))
    rows = json.loads(blocks[1]["full"])["transactions"]
    for row in (rows[0], rows[2], rows[3]):
        print(f"keys of a transaction, type {row['type']}:", " ".join(row))
    print("block environment 0x433dc40:")
    for va, code, what in environment(img):
        print(f"  {va:#x} {code:<44} {what}")
    seen = sorted(run.m.seen)
    starts = sorted({img.fde(va)[0] for va in seen})
    print(f"interpreted: {len(seen)} instructions of {len(starts)} functions")
    print(" ".join(f"{va:#x}" for va in starts))
    # One-byte changes to the target, in the interpreter only.
    whole = blocks[1]["full"]
    for va, byte, label in CONTROLS:
        old = img.blob[img.offset(va)]
        require(old != byte, "a change")
        changed = Run(img, {va: byte})
        changed.m.step_limit = 60_000_000
        try:
            same = changed.view(BLOCKS[1], bytes.fromhex(blocks[0]["hash"]), True)[1] == whole
        except (SystemExit, X.Halt, X.Panicked, X.EvidenceError, UnicodeDecodeError, IndexError):
            same = False
        require(not same, label)
        print(f"rejected: {label}")


CONTROLS = (
    (0x29A9056, 0xC8, "0x29a9054 inc -> dec: the number"),
    (0x29A9143, 0x00, "0x29a913c 1 -> 0: a withdrawals root"),
    (0x431483E, 0x20, "0x431483b +0x21 -> +0x20: the type of a receipt"),
    (0x1720404, 0x08, "0x1720401 9 -> 8: the length of the header in the size"),
)

if __name__ == "__main__":
    main()
