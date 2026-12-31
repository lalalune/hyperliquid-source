#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""RE-012 #11361: receipts, logs, fee history and system transactions of node #115 for sealed blocks.

Takes the four chained blocks of RE-012-i11361-block-seal, whose envelopes, header and hash the
target code itself makes, and interprets on them, from the bytes of the pinned ELF, which is read
as data and never executed:

1. receipts: the assembler 0x171f7e0 on the sealed envelope and receipt rows, and its writer 0x299db20;
2. logs: the eth_getLogs poll 0x2a2cb70 with the header blooms, and the list writer 0x25bd2a0;
3. fee history: the future 0x2a1fd20 on the sealed headers, envelopes and receipts, and its writer 0x22e0850;
4. system transactions: the builder 0x232dff0 and its writer for a sealed block.

The interpreters are those of the packets named in HARNESS; what they serve is listed there. Prints
the observations and compares vectors.json, or writes it with --write.
"""
import importlib.util
import json
import pathlib
import struct
import sys

HERE = pathlib.Path(__file__).resolve().parent
ITEMS = HERE.parent
HARNESS = dict(
    seal="RE-012-i11361-block-seal/verify.py",
    scan="RE-011-i3922-get-logs-scan/scan.py",
    fees="RE-011-node115-fee-history-whole-future/verify.py",
)


def load(name):
    spec = importlib.util.spec_from_file_location("i11361_" + name, ITEMS / HARNESS[name])
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


S, L, F = load("seal"), load("scan"), load("fees")
X, E, require = S.X, S.E, S.require
ASSEMBLE, WRITE_RECEIPT, WRITE_LOGS, WRITE_HISTORY = 0x171F7E0, 0x299DB20, 0x25BD2A0, 0x22E0850
ADD_OVERFLOW, MUL_OVERFLOW, FORMAT_F64 = 0x64DF520, 0x64DF870, 0x5D0E4C0
META = S.H + 0x4800
ALICE, BOB, EMITTER, TOPICS = S.ALICE, S.BOB, S.EMITTER, S.TOPICS
OTHER = "11" * 32


class Receipts(S.Run):
    """One sealed block; the receipts of its transactions."""
    def replies(self, block, parent, hashes):
        mem, rows = self.m.memory, block["rows"]
        digest, header, _ = self.seal(block, parent)
        table = mem.read(TABLE, 8)
        require(header[0x220:0x228] == struct.pack("<Q", block["number"]), "the number at +0x220")
        # Metadata as 0x2a24126..0x2a24185 and 0x294cfc0 take it from the header record.
        out = []
        for index, (spec, *_) in enumerate(rows):
            meta = bytearray(0x78)
            meta[:0x10], meta[0x10:0x20] = header[:0x10], header[0x20:0x30]
            meta[0x20:0x40] = hashes[index]
            require(hashes[index] in mem.bytes_at(S.TXS + S.ROW * index, S.ROW), "the hash in the envelope")
            struct.pack_into("<Q", meta, 0x40, index)
            meta[0x48:0x68] = digest
            meta[0x68:0x70], meta[0x70:0x78] = header[0x220:0x228], header[0x238:0x240]
            mem.put_bytes(META, bytes(meta))
            self.senders = [spec["from"]]
            self.m.run(ASSEMBLE, {X.RDI: S.VIEW, X.RSI: S.TXS + S.ROW * index, X.RDX: META,
                                  X.RCX: table + 0x28 * index, X.R8: table, X.R9: len(rows)})
            out.append(self.text(WRITE_RECEIPT, S.VIEW))
        return out, header, [mem.bytes_at(S.TXS + S.ROW * i, S.ROW) for i in range(len(rows))]


class Logs(L.Scan):
    """The whole poll over rows that hold the logs, hashes, times and blooms of the sealed blocks."""
    def __init__(self, image, sealed, patches=None):
        super().__init__(image, patches)
        self.sealed = sealed

    def row(self, number, spec):
        block, header = self.sealed[number]
        mem, row = self.m.memory, bytearray(header[:0x300]) + bytes(L.ROW - 0x300)
        struct.pack_into("<Q", row, 0x40, L.VTABLE)
        struct.pack_into("<Q", row, 0x300, 2)
        row[0x309:0x329] = bytes.fromhex(block["hash"])
        txs = self.alloc(L.TX * max(len(block["rows"]), 1))
        receipts = self.alloc(L.RECEIPT * max(len(block["rows"]), 1))
        for i, one in enumerate(block["rows"]):
            mem.put_bytes(txs + L.TX * i + 0x10, bytes.fromhex(one["hash"]))
            logs = self.alloc(L.LOG * max(len(one["logs"]), 1))
            for j, log in enumerate(one["logs"]):
                topics = self.alloc(32 * max(len(log["topics"]), 1))
                mem.put_bytes(topics, bytes.fromhex("".join(log["topics"])) or b"\0")
                data = bytes.fromhex(log["data"])
                at = self.alloc(max(len(data), 1))
                mem.put_bytes(at, data or b"\0")
                count = len(log["topics"])
                mem.put_bytes(logs + L.LOG * j, struct.pack("<7Q", count, topics, count, L.VTABLE, at, len(data), 0)
                              + bytes.fromhex(log["address"]) + bytes(4))
            count = len(one["logs"])
            mem.put_bytes(receipts + L.RECEIPT * i, struct.pack("<5Q", count, logs, count, 0, 0))
        count = len(block["rows"])
        struct.pack_into("<QQ", row, 0x338, txs, count)
        struct.pack_into("<QQQ", row, 0x378, count, receipts, count)
        return bytes(row)

    def finish(self, result, mem, out):
        if mem.read(out, 8) != 3:
            return False
        logs, count = mem.read(out + 0x10, 8), mem.read(out + 0x18, 8)
        ser, writer, buffer = self.alloc(8), self.alloc(32), self.alloc(0x20000)
        mem.put_bytes(writer, struct.pack("<4Q", 0x20000, buffer, 0, 1 << 32))
        mem.write(ser, 8, writer)
        require(self.m.run(WRITE_LOGS, {X.RDI: logs, X.RSI: count, X.RDX: ser}) == 0, "a written list")
        result["outcome"] = "logs"
        result["json"] = mem.bytes_at(buffer, mem.read(writer + 0x10, 8)).decode()
        return True


def format_f64(m):
    """Shortest digits of a double, which 0x5d0e4c0 writes with vector instructions that the
    interpreter does not know. The result is the end of the text."""
    value = struct.unpack("<d", struct.pack("<Q", m.xmm[0] & X.MASK[8]))[0]
    require(value == 0 or 1e-4 <= value < 1e16, "a double without exponent")
    text = repr(value).encode()
    m.memory.put_bytes(m.regs[X.RDI], text)
    m.regs[X.RAX] = m.regs[X.RDI] + len(text)


class Fees(F.Run):
    """The whole future over the sealed headers and envelopes."""
    def __init__(self, image, sealed, patches=None):
        super().__init__(image, patches)
        self.sealed, self.writer = sealed, S.Run(image, patches)
        machine = self.writer.m
        machine.slots[FORMAT_F64] = format_f64
        machine.real = S.Without(machine.real, FORMAT_F64)

    def decoded_row(self, block):
        block, header = self.sealed[block["height"]]
        mem, row = self.m.memory, bytearray(header[:0x300]) + bytes([self.fill]) * (F.ROW - 0x300)
        count = len(block["rows"])
        txs = self.alloc(F.TX * count) if count else 0x10
        receipts = self.alloc(F.RECEIPT * count, 8) if count else 8
        total = 0
        for i, one in enumerate(block["rows"]):
            total += one["gas"]
            mem.put_bytes(txs + F.TX * i, one["envelope"])
            mem.put_bytes(receipts + F.RECEIPT * i, struct.pack("<4Q2B6x", 0, 8, 0, total, one["status"], 0))
        struct.pack_into("<QQQ", row, 0x330, count, txs, count)
        struct.pack_into("<QQQ", row, 0x378, count, receipts, count)
        return bytes(row)

    def history(self, newest, count, percentiles):
        blocks = [dict(height=n) for n in self.sealed]
        case = F.case("sealed", count, newest, blocks, percentiles)
        result = F.drive(self, case, F.FILLS[0])
        if result["outcome"] != "ok":
            return result["outcome"], None
        return "ok", self.written(result)

    def written(self, history):
        """The value in the text of the target's writer, run by the interpreter of the seal packet."""
        run, value = self.writer, bytearray(0x80)
        run.fresh()

        def put(at, items, size):
            data = b"".join(item.to_bytes(size, "little") for item in items)
            struct.pack_into("<3Q", value, at, len(items), run.take(data), len(items))
        put(0x00, history["base"], 16)
        put(0x18, history["ratio"], 8)
        put(0x30, history["blob"], 16)
        put(0x48, history["blobratio"], 8)
        if history["reward"] is None:
            struct.pack_into("<Q", value, 0x60, F.ERR_WORD)
        else:
            rows = b""
            for reward in history["reward"]:
                data = b"".join(item.to_bytes(16, "little") for item in reward)
                rows += struct.pack("<3Q", len(reward), run.take(data), len(reward))
            struct.pack_into("<3Q", value, 0x60, len(history["reward"]), run.take(rows), len(history["reward"]))
        struct.pack_into("<Q", value, 0x78, history["oldest"])
        run.m.memory.put_bytes(S.VIEW, bytes(value))
        return run.text(WRITE_HISTORY, S.VIEW)


# The receipts pointer is the last thing that seal() puts in the builder's frame; TABLE keeps it.
TABLE = S.H + 0x4900

FILTERS = [
    ("every log", dict(first=1, last=4)),
    ("one block", dict(first=2, last=2)),
    ("blocks without logs", dict(first=3, last=4)),
    ("the emitter", dict(first=1, last=4, addresses=[EMITTER])),
    ("another address", dict(first=1, last=4, addresses=[BOB])),
    ("either address", dict(first=1, last=4, addresses=[BOB, EMITTER])),
    ("the first topic", dict(first=1, last=4, topics=[[TOPICS[0]]])),
    ("any first, the second topic", dict(first=1, last=4, topics=[[], [OTHER, TOPICS[1]]])),
    ("the topics in the wrong order", dict(first=1, last=4, topics=[[TOPICS[1]], [TOPICS[0]]])),
    ("a third topic", dict(first=1, last=4, topics=[[TOPICS[0]], [], [OTHER]])),
    ("a block that is missing", dict(first=2, last=5)),
]
HISTORIES = [(4, 4, None), (4, 4, [0.0, 25.0, 50.0, 99.5, 100.0]), (2, 1, [10.0, 50.0, 90.0]), (3, 2, []), (1, 1, [50.0]),
             (4, 3, [0.0, 0.0]), (2, 2, None), (4, 5, None)]
SYSTEM = [
    dict(kind="legacy", chain_id=S.CHAIN, nonce=0, gas_price=0, gas_limit=21_000, to=BOB, value=10**18, input=""),
    dict(kind="legacy", chain_id=S.CHAIN, nonce=1, gas_price=0, gas_limit=200_000, to=EMITTER, value=0,
         input="a9059cbb" + "00" * 12 + BOB + f"{500:064x}"),
    dict(kind="legacy", chain_id=S.CHAIN, nonce=2, gas_price=0, gas_limit=200_000, to=EMITTER, value=0, input="01",
         **{"from": ALICE}),
]
REGISTRY = {EMITTER: 0x2A}


def sealed_blocks(img, patches=None):
    """The blocks of the seal packet with the replies of eth_getTransactionReceipt."""
    run, parent, sealed, out = Receipts(img, patches), bytes(32), {}, []
    run.m.step_limit = 60_000_000
    relative = img.relative()
    for slot, label in ((ADD_OVERFLOW, "add"), (MUL_OVERFLOW, "mul")):
        run.m.slots.setdefault(relative[slot], run.panic(label))
    take = run.receipts

    def keep(rows):
        table, total = take(rows)
        run.m.memory.write(TABLE, 8, table)
        return table, total
    run.receipts = keep
    vectors = json.loads((ITEMS / "RE-012-i11361-block-seal/vectors.json").read_text())["blocks"]
    for block, known in zip(S.BLOCKS, vectors):
        hashes = json.loads(known["hashes"])["transactions"]
        replies, header, envelopes = run.replies(block, parent, [bytes.fromhex(one[2:]) for one in hashes])
        parent = bytes.fromhex(known["hash"])
        rows = [dict(gas=gas, status=status, logs=logs, hash=one[2:], envelope=envelope)
                for (_, status, gas, logs), one, envelope in zip(block["rows"], hashes, envelopes)]
        sealed[block["number"]] = (dict(hash=known["hash"], rows=rows), header)
        out.append(dict(number=block["number"], receipts=replies))
    return run, sealed, out


def logs(img, sealed, patches=None):
    run = Logs(img, sealed, patches)
    L.address = L.topic = bytes.fromhex
    out = []
    for name, spec in FILTERS:
        case = {"name": name, "from": spec["first"], "to": spec["last"], "blocks": {str(n): {} for n in sealed},
                "addresses": spec.get("addresses", []), "topics": spec.get("topics", [])}
        got = run.run(case)
        if got["outcome"] == "logs":
            out.append(dict(name=name, **spec, result=got["json"]))
        else:
            require(got["outcome"] == "error", got["outcome"])
            out.append(dict(name=name, **spec, error=dict(code=got["code"], message=got["message"])))
    return run, out


def histories(img, sealed, patches=None):
    run, out = Fees(img, sealed, patches), []
    for newest, count, percentiles in HISTORIES:
        outcome, text = run.history(newest, count, percentiles)
        row = dict(newest=newest, count=count, percentiles=percentiles)
        # Tag 9 is the count mismatch that the log scan above answers with the same text.
        require(outcome in ("ok", "error:0x9"), outcome)
        row |= dict(result=text) if text else dict(error=dict(code=-32602, message="invalid block range"))
        out.append(row)
    return run, out


def system(img, sealed, patches=None):
    run = E.SysTxRunner(img, patches)
    got = run.run_case(dict(name="system", block_number=2, block_hash=sealed[2][0]["hash"], rows=SYSTEM,
                            tokens=REGISTRY))
    require(got["outcome"] == "ok", got["outcome"])
    return run, dict(number=2, registry=REGISTRY, rows=SYSTEM, result=got["json"])


# One-byte changes to the target, in the interpreter only: the part they change, and what they are.
CONTROLS = (
    ("receipts", 0x171F964, 0x18, "0x171f960 +0x10 -> +0x18: the first log index sums the gas"),
    ("receipts", 0x1717A49, 0x01, "0x1717a43 0 -> 1: removed logs"),
    ("logs", 0x16C0071, 0x05, "0x16c006e 3 -> 5: a toBlock number taken for earliest"),
    ("logs", 0x2A2D717, 0x00, "0x2a2d70f 4 -> 0: a scan step of one block"),
    ("histories", 0x2A215FB, 0x90, "0x2a215f8 the count for the oldest block"),
    ("histories", 0x234AF4D, 0x10, "0x234af4a +0x18 -> +0x10: the log count for the gas"),
    ("system", 0x2A35AC7, 0x21, "0x2a35ac7 0x20 -> 0x21: the prefix of a token sender"),
)


def controls(img, sealed, expected):
    make = dict(receipts=lambda patch: sealed_blocks(img, patch)[2], logs=lambda patch: logs(img, sealed, patch)[1],
                histories=lambda patch: histories(img, sealed, patch)[1], system=lambda patch: system(img, sealed, patch)[1])
    for part, va, byte, label in CONTROLS:
        require(img.blob[img.offset(va)] != byte, "a change")
        try:
            same = make[part]({va: byte}) == expected[part]
        except (SystemExit, X.Halt, X.Panicked, X.EvidenceError, AssertionError) as stop:
            same, label = False, f"{label} ({type(stop).__name__})"
        require(not same, label)
        print(f"rejected: {label}")


def main():
    img = X.load_image()
    first, sealed, blocks = sealed_blocks(img)
    second, found = logs(img, sealed)
    third, fees = histories(img, sealed)
    fourth, rows = system(img, sealed)
    text = json.dumps(dict(blocks=blocks, logs=found, histories=fees, system=rows), indent=1, sort_keys=True) + "\n"
    target = HERE / "vectors.json"
    if "--write" in sys.argv[1:]:
        target.write_text(text)
    require(target.read_text() == text, "vectors.json")
    print(f"node #115 {X.SHA256}")
    for block in blocks:
        print(f"block {block['number']}: {len(block['receipts'])} receipts")
    print("keys of a receipt:", " ".join(json.loads(blocks[1]["receipts"][0])))
    for one in found:
        print(f"logs, {one['name']}:", one["error"] if "error" in one else f"{len(json.loads(one['result']))} logs")
    for one in fees:
        print(f"fee history {one['count']} to {one['newest']}, {one['percentiles']}: {one.get('result') or one['error']}")
    print(f"system transactions: {len(json.loads(rows['result']))}, from", *(r["from"] for r in json.loads(rows["result"])))
    third.m.seen |= third.writer.m.seen
    for run, name in ((first, "receipts"), (second, "logs"), (third, "fee history"), (fourth, "system transactions")):
        print(f"interpreted for {name}: {len(run.m.seen)} instructions of {len({img.fde(va)[0] for va in run.m.seen})} functions")
    controls(img, sealed, dict(receipts=blocks, logs=found, histories=fees, system=rows))


if __name__ == "__main__":
    main()
