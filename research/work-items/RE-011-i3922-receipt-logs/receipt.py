#!/usr/bin/env python3
"""RE-011 #3922: interpret the node #115 transaction receipt builder and its JSON writer.

Static and offline: tools/x86_115.py decodes the pinned hl-node bytes; nothing is executed.
Each vector lays out one transaction, its 0x78-byte metadata and the block's 40-byte receipt
rows, then runs the receipt assembler 0x171f7e0 (the RELATIVE slot 0x64e2248 that the
eth_getTransactionReceipt poll calls at 0x2a27cf5 and the eth_getBlockReceipts mapper at
0x294d1dd), followed by the receipt writer 0x299db20 over jsonrpsee's bounded buffer.

Target code, not hooks, runs for: the assembler 0x171f7e0 (gas used and first log index),
the builder 0x16c1830, the receipt log map 0x17177d0, the bloom accrual it calls through GOT
0x64dfb88 (0x144f630, keccak included), the receipt writer 0x299db20 and every field writer
below it (the Log writer 0x299e070 included) and the buffer write 0x22f2f70.

Hooks serve only: jemalloc malloc/sdallocx/realloc, memcpy, memset (GOT 0x64df750), the
signer recovery 0x1756b90 (returns Ok with the vector's sender) and the panic entries (the
checked-add overflow slot 0x64df520 and the multiply overflow slot 0x64df870 included).

Layouts written by the vectors (inferences labelled by their consumers, see README):
  metadata  +0x00 Option<u64> base fee, +0x10 Option<u64> blob gas, +0x20 tx hash,
            +0x40 index, +0x48 block hash, +0x68 block number, +0x70 block timestamp
  receipt   +0x00 Vec<Log> {cap, ptr, len} (0x50-byte logs), +0x18 cumulative gas,
            +0x20 success byte, +0x21 type byte
  log       +0x00 topics {cap, ptr, len}, +0x18 Bytes {vtable, ptr, len, data}, +0x38 address
  legacy tx +0x00 tag 0, +0x40 gas price, +0x80 `to` present byte, +0x81 `to` address
  other tx  see TX_KINDS (tags 1-4); tag 3 blob hash count at +0xc0

    python3 -B receipt.py            # print the vectors as JSON lines
    python3 -B receipt.py --check    # compare with receipt_vectors.jsonl and run mutation controls
"""

import argparse
import json
import pathlib
import struct
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(ROOT / "research" / "work-items" / "RE-011-i3922-get-logs-limits"))
import x86_115 as x  # noqa: E402
import emulate as limits  # noqa: E402

ASSEMBLER, SIGNER, BUILDER, LOG_MAP, RECEIPT_WRITER = 0x171F7E0, 0x1756B90, 0x16C1830, 0x17177D0, 0x299DB20
ASSEMBLER_SLOT, MEMSET_SLOT, ADD_OVERFLOW_SLOT = 0x64E2248, 0x64DF750, 0x64DF520
MUL_OVERFLOW_SLOT = 0x64DF870  # 0x16c3393: RELATIVE -> 0x1681dc0 (message at 0x46eaf9)
RPC_LOG = 0xD8
BSR_NONCE = 0x16C2B78
EXPECTED_BYTES = {
    0x2A27CF5: "ff 15 4d a5 ab 03",              # call *0x64e2248 (eth_getTransactionReceipt poll)
    0x294D1DD: "ff 15 65 50 b9 03",              # call *0x64e2248 (eth_getBlockReceipts mapper)
    0x171FA7A: "e8 b1 1d fa ff",                 # call 0x16c1830 (builder)
    0x16C2EA9: "e8 22 49 05 00",                 # call 0x17177d0 (receipt log map)
    0x171F960: "49 03 44 35 10",                 # add 0x10(%r13,%rsi), %rax: sum earlier log counts
    0x1717945: "49 ff c6 4d 0f 44 f5",           # inc %r14; cmove %r13, %r14: saturating log index
    0x1717996: "48 c7 40 10 01 00 00 00",        # movq $1, 0x10(%rax): blockTimestamp Some
    0x1717A43: "c6 80 d2 00 00 00 00",           # movb $0, 0xd2(%rax): removed false
    0x1717A4D: "48 05 d8 00 00 00",              # addq $0xd8, %rax: Log stride
    0x16C2BA5: "c6 84 24 c1 01 00 00 94",        # movb $0x94, 0x1c1(%rsp): RLP header of the sender
    0x16C1922: "66 0f 74 05 06 3e d9 fe",        # pcmpeqb 0x455730, %xmm0: 16 bytes at tx+0 vs 03 00..00
    0x455730: "03" + " 00" * 15,                 # the compared constant
    0x16C1957: "75 7a",                          # jne 0x16c19d3: not tag 3 -> no blob gas
    0x16C1959: "49 8b b6 c0 00 00 00",           # movq 0xc0(%r14), %rsi: blob hash count
    0x16C1963: "48 c1 e8 2f 0f 85 1f 1a 00 00",  # shr $0x2f; jne 0x16c338c: count >= 2**47 panics
    0x16C196D: "48 c1 e6 11",                    # shl $0x11: blob gas used = count * 0x20000
    0x16C1971: "8b 02 44 21 c0 a8 01 74 7e",     # (%rdx) & meta+0x10 flag & 1, else 0x16c19f8
    0x16C1A02: "48 89 4c 24 30 48 c7 44 24 08 00 00 00 00",  # blobGasUsed Some, blobGasPrice None
    0x171FA5F: "0f 57 c0 0f 29 84 24 f0 00 00 00",  # assembler zeroes the builder's third argument
    0x171FA6F: "48 8d 94 24 f0 00 00 00",        # leaq 0xf0(%rsp), %rdx
}
MUTATIONS = {
    # the timestamp tag is stored as None (movq $1 -> $0): receipt logs would omit blockTimestamp
    "timestamp-tag-1-to-0": {0x171799A: 0x00},
    # removed stored as true
    "removed-0-to-1": {0x1717A49: 0x01},
    # first log index sums the earlier rows' cumulative gas (+0x18) instead of their log counts
    "log-count-sum-reads-cumulative": {0x171F964: 0x18},
    # log index increment without saturation (cmove -> cmovne: every later index becomes u64::MAX)
    "saturation-cmove-to-cmovne": {0x171794A: 0x45},
    # creation address RLP: sender string header 0x94 -> 0x95
    "create-rlp-sender-header": {0x16C2BAC: 0x95},
    # blob gas per blob 2**17 -> 2**16 (shl $0x11 -> shl $0x10 at 0x16c196d)
    "blob-gas-shift-17-to-16": {0x16C1970: 0x10},
    # the 4844 test inverted (jne -> je at 0x16c1957): 4844 rows lose blobGasUsed, every other row gains it
    "blob-test-inverted": {0x16C1957: 0x74},
}
H = x.HEAP_BASE
OUT, TX, META, ROWS, SELECTED, LOGS, TOPICS, DATA = (H + 0x100, H + 0x1000, H + 0x1400, H + 0x2000,
                                                     H + 0x3000, H + 0x4000, H + 0x6000, H + 0x8000)
WRITER, SER, BUF = H + 0xA000, H + 0xA100, H + 0x20000
BUF_CAP = 0x40000
BUMP = H + 0x100000
MEMSET_MARK = 0xFEEE0000


# Transaction envelope offsets per tag, read off the builder's tables: `to` flag/address from
# the jump table 0x47c428 (0x16c2ac5: +0x80, 0x16c2ad8: +0xa0), nonce from the table 0x47ca98
# (0x70, 0x78), gas price fields from the jump table 0x47c43c (0x16c306f: +0x40; 0x16c30e4:
# +0x50 max fee, +0x60 priority fee). Labels are inferences from these consumers.
# Tags 3 and 4 have no `to` flag (0x16c2ae4: address at +0xc8; 0x16c2ad1: +0xb8) and never reach
# the nonce table. Tag 3 is the only kind the builder tests before that dispatch: 0x16c191d
# compares the 16 bytes at +0x00 with 0x455730 (03 then 15 zero bytes) and reads the blob hash
# count at +0xc0.
TX_KINDS = {
    "legacy": {"tag": 0, "gas_price": 0x40, "to": 0x80, "nonce": 0x70},
    "eip2930": {"tag": 1, "gas_price": 0x50, "to": 0x90, "nonce": 0x68},
    "eip1559": {"tag": 2, "max_fee": 0x50, "priority_fee": 0x60, "to": 0xA0, "nonce": 0x78},
    "eip4844": {"tag": 3, "max_fee": 0x50, "priority_fee": 0x60, "to_bare": 0xC8, "blobs": 0xC0},
    "eip7702": {"tag": 4, "max_fee": 0x50, "priority_fee": 0x60, "to_bare": 0xB8},
}
LEGACY_CALL = {"kind": "legacy", "to": "33" * 20, "nonce": 0, "gas_price": 1_000_000_000,
               "max_fee": 0, "priority_fee": 0}


class Receipt(limits.Run):
    def __init__(self, image, patches=None):
        super().__init__(image, patches)
        m = self.m
        relative = image.relative()
        assert relative[ASSEMBLER_SLOT] == ASSEMBLER
        assert MEMSET_SLOT not in relative  # GLOB_DAT import, served by the hook below
        m.memory.statics[MEMSET_SLOT] = MEMSET_MARK
        m.slots[MEMSET_MARK] = self.memset
        m.slots[relative[ADD_OVERFLOW_SLOT]] = self.panic("add-overflow")
        m.slots[relative[MUL_OVERFLOW_SLOT]] = self.panic("mul-overflow")
        m.calls = {SIGNER: self.signer}
        hooked = frozenset(m.slots) | frozenset(m.calls)

        class Native:
            def __contains__(self, va):
                return va not in hooked

        m.real = Native()
        m.step_limit = 6_000_000
        self.sender = bytes(20)
        step = m.step

        def bsr_zero_keeps_destination(row):
            # The nonce RLP length at 0x16c2b78 runs `bsr` on the nonce before testing it. For
            # nonce 0 the destination is architecturally undefined; it is not used on that path
            # (0x16c2b89 picks 0x17 for any nonce below 0x80 and 0x16c2bed stores 0x80 for 0), so
            # the vectors keep it unchanged and set ZF, as AMD documents and Intel parts do.
            if row.va == BSR_NONCE and self.m.get(row.b, 8) == 0:
                self.m.zf = True
                self.m.unsupported_flags.update(("cf", "of", "sf", "pf"))
                return row.next
            return step(row)

        m.step = bsr_zero_keeps_destination

    def memset(self, m):
        m.memory.put_bytes(m.regs[x.RDI], bytes([m.regs[x.RSI] & 0xFF]) * m.regs[x.RDX])
        m.regs[x.RAX] = m.regs[x.RDI]

    def signer(self, m):
        # Result<Address, _>: tag byte 0 (Ok) at +0, the address at +1 (0x171f80d tests tag 1).
        m.memory.put_bytes(m.regs[x.RDI], b"\x00" + self.sender + bytes(11))

    def layout_logs(self, logs, at, topic_at, data_at):
        mem = self.m.memory
        for i, log in enumerate(logs):
            raw = bytearray(0x50)
            tps = [bytes.fromhex(t) for t in log.get("topics", [])]
            mem.put_bytes(topic_at, b"".join(tps) or b"\0")
            struct.pack_into("<QQQ", raw, 0x00, len(tps), topic_at, len(tps))
            topic_at += 32 * len(tps) + 32
            data = bytes.fromhex(log.get("data", ""))
            mem.put_bytes(data_at, data or b"\0")
            struct.pack_into("<QQQQ", raw, 0x18, 0, data_at, len(data), 0)
            data_at += len(data) + 16
            raw[0x38:0x4C] = bytes.fromhex(log["address"])
            mem.put_bytes(at + 0x50 * i, bytes(raw))
        return topic_at, data_at

    def build(self, case, index):
        m = self.m
        mem = m.memory
        m.memory.reset(x.HEAP_SIZE)
        m.unsupported_flags = {"cf", "of", "zf", "sf", "pf"}
        self.bump = BUMP
        block, rows = case["block"], case["rows"]
        self.sender = bytes.fromhex(case.get("sender", "5a" * 20))
        spec = dict(LEGACY_CALL, **case.get("tx", {}))
        kind = TX_KINDS[spec["kind"]]
        tx = bytearray(0x200)
        struct.pack_into("<Q", tx, 0x00, kind["tag"])
        for key in ("gas_price", "max_fee", "priority_fee"):
            if key in kind:
                struct.pack_into("<QQ", tx, kind[key], spec[key] & (2**64 - 1), spec[key] >> 64)
        if "nonce" in kind:
            struct.pack_into("<Q", tx, kind["nonce"], spec["nonce"])
        if "blobs" in kind:
            struct.pack_into("<Q", tx, kind["blobs"], spec.get("blobs", 0))
        struct.pack_into("<Q", tx, 0x08, spec.get("word8", 0))  # layout probe only (see TX_KINDS)
        if "to_bare" in kind:
            tx[kind["to_bare"]:kind["to_bare"] + 20] = bytes.fromhex(spec["to"])
        elif spec["to"] is not None:
            tx[kind["to"]] = 1
            tx[kind["to"] + 1:kind["to"] + 21] = bytes.fromhex(spec["to"])
        mem.put_bytes(TX, bytes(tx))
        meta = bytearray(0x78)
        base_fee = block.get("base_fee", 1)
        excess = block.get("excess_blob_gas")
        struct.pack_into("<QQQQ", meta, 0x00, int(base_fee is not None), base_fee or 0,
                         int(excess is not None), excess or 0)
        meta[0x20:0x40] = bytes.fromhex(rows[index].get("tx_hash", "%02x" % (0x10 + index) * 32))
        struct.pack_into("<Q", meta, 0x40, index)
        meta[0x48:0x68] = bytes.fromhex(block["hash"])
        struct.pack_into("<QQ", meta, 0x68, block["number"], block["timestamp"])
        mem.put_bytes(META, bytes(meta))
        topic_at, data_at = TOPICS, DATA
        packed = []
        for i, row in enumerate(rows):
            logs = row.get("logs", [])
            count = row.get("log_count", len(logs))  # rows other than the selected one: only the count is read
            at = LOGS + 0x400 * i
            if i == index:
                topic_at, data_at = self.layout_logs(logs, at, topic_at, data_at)
            raw = bytearray(0x28)
            struct.pack_into("<QQQQ", raw, 0, count, at, count, row["cumulative"])
            raw[0x20] = int(row.get("success", True))
            raw[0x21] = kind["tag"]  # receipt type byte
            packed.append(bytes(raw))
        mem.put_bytes(ROWS, b"".join(packed))
        mem.put_bytes(SELECTED, packed[index])
        try:
            m.run(ASSEMBLER, {x.RDI: OUT, x.RSI: TX, x.RDX: META, x.RCX: SELECTED, x.R8: ROWS, x.R9: len(rows)})
        except (x.Halt, x.Panicked) as stop:
            return {"outcome": "halt: %s" % stop}
        cap, ptr, count = struct.unpack_from("<QQQ", mem.bytes_at(OUT + 0x58, 24))
        tags = []
        for i in range(count):
            raw = mem.bytes_at(ptr + RPC_LOG * i, RPC_LOG)
            tags.append({"blockNumber": raw[0x00], "blockTimestamp": raw[0x10], "transactionIndex": raw[0x20],
                         "logIndex": raw[0x30], "blockHash": raw[0x90], "transactionHash": raw[0xB1],
                         "removed": raw[0xD2]})
        mem.put_bytes(BUF, bytes(64))
        mem.put_bytes(WRITER, struct.pack("<QQQQ", BUF_CAP, BUF, 0, 1 << 32))
        mem.write(SER, 8, WRITER)
        try:
            rax = m.run(RECEIPT_WRITER, {x.RDI: OUT, x.RSI: SER})
        except (x.Halt, x.Panicked) as stop:
            return {"outcome": "writer halt: %s" % stop}
        written = mem.read(WRITER + 0x10, 8)
        return {"outcome": "ok" if rax == 0 else "error", "log_tags": tags,
                "json": mem.bytes_at(BUF, written).decode()}

    def run(self, case):
        result = {"name": case["name"], "input": {k: v for k, v in case.items() if k != "name"}}
        indexes = case.get("indexes", [case.get("index", 0)])
        result["receipts"] = [self.build(case, i) for i in indexes]
        return result


def address(n):
    return bytes([0xA0 + n]) * 20


def topic(n):
    return bytes([0x70 + n]) * 32


def log(n, topics=1, data="c0de"):
    return {"address": address(n).hex(), "topics": [topic(n + t).hex() for t in range(topics)], "data": data}


BLOCK = {"hash": (struct.pack(">Q", 400) * 4).hex(), "number": 400, "timestamp": 1_700_000_000, "base_fee": 1}


def case(name, rows, index=0, **over):
    c = {"name": name, "block": dict(BLOCK), "rows": rows, "index": index}
    for key in ("number", "timestamp", "hash", "base_fee", "excess_blob_gas"):
        if key in over:
            c["block"][key] = over.pop(key)
    c.update(over)
    return c


def vectors():
    three = [{"log_count": 3, "cumulative": 21_000}, {"log_count": 1, "cumulative": 48_000},
             {"logs": [log(1, 2), log(2, 0, "")], "cumulative": 65_000}]
    return [
        case("first-tx-two-logs", [{"logs": [log(1), log(2, 3, "00ff")], "cumulative": 30_000}]),
        case("third-tx-after-four-logs", three, index=2),
        case("no-logs", [{"log_count": 2, "cumulative": 21_000}, {"logs": [], "cumulative": 42_000}], index=1),
        case("timestamp-zero", [{"logs": [log(1)], "cumulative": 21_000}], timestamp=0),
        case("u64-max-block", [{"logs": [log(1)], "cumulative": 21_000}], number=2**64 - 1, timestamp=2**64 - 1),
        case("failed-status", [{"logs": [log(3)], "cumulative": 50_000, "success": False}]),
        case("cumulative-below-prior", [{"log_count": 0, "cumulative": 90_000}, {"logs": [log(1)], "cumulative": 80_000}],
             index=1),
        case("log-index-saturates", [{"log_count": 2**64 - 2, "cumulative": 21_000},
                                     {"logs": [log(1), log(2), log(3)], "cumulative": 42_000}], index=1),
        case("log-count-sum-overflows", [{"log_count": 2**64 - 1, "cumulative": 21_000}, {"log_count": 1, "cumulative": 22_000},
                                         {"logs": [log(1)], "cumulative": 43_000}], index=2),
        case("legacy-create-nonce-7", [{"logs": [log(1)], "cumulative": 53_000}], tx={"to": None, "nonce": 7}),
        case("legacy-create-nonce-0", [{"logs": [], "cumulative": 53_000}], tx={"to": None, "nonce": 0}),
        case("legacy-create-nonce-0x1234", [{"logs": [], "cumulative": 53_000}], tx={"to": None, "nonce": 0x1234},
             sender="00" * 19 + "01"),
        case("legacy-price-u64-max", [{"logs": [], "cumulative": 21_000}], tx={"gas_price": 2**64 - 1}),
        case("eip1559-tip-below-cap", [{"logs": [log(1)], "cumulative": 21_000}],
             tx={"kind": "eip1559", "max_fee": 100, "priority_fee": 3}, base_fee=10),
        case("eip1559-capped-by-max-fee", [{"logs": [], "cumulative": 21_000}],
             tx={"kind": "eip1559", "max_fee": 12, "priority_fee": 5}, base_fee=10),
        case("eip1559-max-fee-below-base", [{"logs": [], "cumulative": 21_000}],
             tx={"kind": "eip1559", "max_fee": 7, "priority_fee": 5}, base_fee=10),
        case("eip1559-no-base-fee", [{"logs": [], "cumulative": 21_000}],
             tx={"kind": "eip1559", "max_fee": 100, "priority_fee": 3}, base_fee=None),
        case("eip2930-call", [{"logs": [log(1)], "cumulative": 26_000}],
             tx={"kind": "eip2930", "gas_price": 7_000_000_000}),
        case("eip2930-create-nonce-5", [{"logs": [], "cumulative": 60_000}],
             tx={"kind": "eip2930", "gas_price": 9, "to": None, "nonce": 5}),
        case("eip4844-one-blob", [{"logs": [log(1)], "cumulative": 21_000}],
             tx={"kind": "eip4844", "max_fee": 100, "priority_fee": 3, "blobs": 1}, base_fee=10,
             excess_blob_gas=0x60000),
        case("eip4844-six-blobs-no-excess", [{"logs": [], "cumulative": 21_000}],
             tx={"kind": "eip4844", "max_fee": 12, "priority_fee": 5, "blobs": 6}, base_fee=10),
        case("eip4844-zero-blobs", [{"logs": [], "cumulative": 21_000}],
             tx={"kind": "eip4844", "max_fee": 100, "priority_fee": 3, "blobs": 0}, base_fee=None,
             excess_blob_gas=1),
        case("eip4844-largest-blob-count", [{"logs": [], "cumulative": 21_000}],
             tx={"kind": "eip4844", "max_fee": 100, "priority_fee": 3, "blobs": 2**47 - 1}),
        case("eip4844-blob-count-overflows", [{"logs": [], "cumulative": 21_000}],
             tx={"kind": "eip4844", "max_fee": 100, "priority_fee": 3, "blobs": 2**47}),
        case("eip4844-word8-nonzero-probe", [{"logs": [], "cumulative": 21_000}],
             tx={"kind": "eip4844", "max_fee": 100, "priority_fee": 3, "blobs": 2, "word8": 1}),
        case("eip7702-call", [{"logs": [log(2)], "cumulative": 21_000}],
             tx={"kind": "eip7702", "max_fee": 100, "priority_fee": 3}, base_fee=10),
        case("block-of-three", [{"logs": [log(1)], "cumulative": 21_000}, {"logs": [], "cumulative": 42_000},
                                {"logs": [log(2), log(3, 2)], "cumulative": 70_000}], indexes=[0, 1, 2]),
    ]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--only")
    args = ap.parse_args()
    image = x.load_image()
    for va, text in EXPECTED_BYTES.items():
        want = bytes.fromhex(text)
        got = bytes(image.blob[image.offset(va):image.offset(va) + len(want)])
        assert got == want, (hex(va), got.hex())
    cases = [c for c in vectors() if not args.only or c["name"] == args.only]
    rows = [Receipt(image).run(c) for c in cases]
    if not args.check:
        for r in rows:
            print(json.dumps(r, sort_keys=True))
        return 0
    expected = [json.loads(line) for line in (HERE / "receipt_vectors.jsonl").read_text().splitlines()]
    if rows != expected:
        for a, b in zip(rows, expected):
            if a != b:
                print("MISMATCH got", a, "expected", b)
        return 1
    print("vectors: %d rows (%d receipts) equal to receipt_vectors.jsonl"
          % (len(rows), sum(len(r["receipts"]) for r in rows)))
    unnoticed = 0
    for name, patch in MUTATIONS.items():
        changed = sum(a != b for a, b in zip(rows, (Receipt(image, patch).run(c) for c in cases)))
        print("mutation %-34s changes %d of %d rows" % (name, changed, len(rows)))
        unnoticed += changed == 0
    return 1 if unnoticed else 0


if __name__ == "__main__":
    sys.exit(main())
