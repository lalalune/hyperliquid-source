#!/usr/bin/env python3
"""RE-011 #3922: interpret the node #115 JSON writer of the eth_getLogs reply Vec<Log>.

Static and offline: tools/x86_115.py decodes the pinned hl-node bytes; nothing is executed.
Each vector lays out `Vec<Log>` elements (0xd8 bytes, the layout the log collector 0x16bffa0
writes, RE-011-i3922-get-logs-scan) and runs the sequence writer 0x25bd2a0 (FDE
0x25bd2a0..0x25bd375) over jsonrpsee's bounded reply buffer. Target code, not hooks, runs for
the sequence writer, the Log writer 0x299e070, its field writers (quantity, B256, Address, Bytes,
topics, bool) and the buffer writer 0x22f2f70. Hooks serve only jemalloc and memcpy (the
RE-011-i3922-get-logs-limits hooks); nothing else is stubbed.

Buffer: BoundedWriter {cap +0x00, ptr +0x08, len +0x10, max_len +0x18} (0x22f2f70 compares
len + n with +0x18, then with cap - len, and copies to ptr + len); the serializer is one word
holding the writer pointer.

    python3 -B logjson.py            # print the vectors as JSON lines
    python3 -B logjson.py --check    # compare with log_json_vectors.jsonl and run mutation controls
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

SEQ_WRITER, LOG_WRITER = 0x25BD2A0, 0x299E070
LOG = 0xD8
EXPECTED_BYTES = {
    0x299E153: "48 83 7b 10 00",           # cmpq $0, 0x10(%rbx): blockTimestamp None -> key skipped
    0x299E1FE: "48 81 c3 d2 00 00 00",     # addq $0xd2, %rbx: `removed` bool at +0xd2
    0x25BD2E3: "4d 69 e7 d8 00 00 00",     # imulq $0xd8: element stride
}
MUTATIONS = {
    # blockTimestamp skip test reads the blockNumber tag instead (+0x10 -> +0x00)
    "timestamp-skip-reads-blockNumber": {0x299E156: 0x00},
    # logIndex key length 8 -> 7 ("logInde")
    "logIndex-key-len-8-to-7": {0x299E1EC: 0x07},
    # removed read from +0xd1 (last transactionHash byte) instead of +0xd2
    "removed-offset-d2-to-d1": {0x299E201: 0xD1},
    # transactionIndex reads the logIndex option (+0x20 -> +0x30)
    "transactionIndex-reads-logIndex": {0x299E1AD: 0x30},
}
H = x.HEAP_BASE
WRITER, SER, LOGS, TOPICS, DATA, BUF = H + 0x100, H + 0x140, H + 0x1000, H + 0x8000, H + 0xC000, H + 0x20000
BUF_CAP = 0x40000
BUMP = H + 0x100000


def address(n):
    return bytes([0xA0 + n]) * 20


def topic(n):
    return bytes([0x70 + n]) * 32


class Writer(limits.Run):
    def __init__(self, image, patches=None):
        super().__init__(image, patches)
        self.m.step_limit = 2_000_000

    def run(self, case):
        m = self.m
        mem = m.memory
        m.memory.reset(x.HEAP_SIZE)
        m.unsupported_flags = {"cf", "of", "zf", "sf", "pf"}
        self.bump = BUMP
        logs = case["logs"]
        topic_at, data_at = TOPICS, DATA
        for i, log in enumerate(logs):
            raw = bytearray(LOG)
            for off, key in ((0x00, "blockNumber"), (0x10, "blockTimestamp"), (0x20, "transactionIndex"),
                             (0x30, "logIndex")):
                value = log.get(key)
                struct.pack_into("<QQ", raw, off, 0 if value is None else 1, value or 0)
            tps = [bytes.fromhex(t) for t in log.get("topics", [])]
            mem.put_bytes(topic_at, b"".join(tps) or b"\0")
            struct.pack_into("<QQQ", raw, 0x40, len(tps), topic_at, len(tps))
            topic_at += 32 * len(tps) + 32
            data = bytes.fromhex(log.get("data", ""))
            mem.put_bytes(data_at, data or b"\0")
            struct.pack_into("<QQQQ", raw, 0x58, 0, data_at, len(data), 0)
            data_at += len(data) + 16
            raw[0x78:0x8C] = bytes.fromhex(log["address"])
            for tag_at, key in ((0x90, "blockHash"), (0xB1, "transactionHash")):
                value = log.get(key)
                if value is not None:
                    raw[tag_at] = 1
                    raw[tag_at + 1:tag_at + 33] = bytes.fromhex(value)
            raw[0xD2] = int(log.get("removed", False))
            mem.put_bytes(LOGS + LOG * i, bytes(raw))
        mem.put_bytes(BUF, bytes(64))
        struct.pack_into("<QQQQ", buf := bytearray(32), 0, BUF_CAP, BUF, 0, case.get("max_len", 1 << 32))
        mem.put_bytes(WRITER, bytes(buf))
        mem.write(SER, 8, WRITER)
        result = {"name": case["name"], "input": {k: v for k, v in case.items() if k != "name"}}
        try:
            rax = m.run(SEQ_WRITER, {x.RDI: LOGS, x.RSI: len(logs), x.RDX: SER})
        except (x.Halt, x.Panicked) as stop:
            result["outcome"] = "halt: %s" % stop
            return result
        written = mem.read(WRITER + 0x10, 8)
        result["outcome"] = "ok" if rax == 0 else "error"
        result["json"] = mem.bytes_at(BUF, written).decode()
        return result


def full(**over):
    log = {
        "address": address(1).hex(), "topics": [topic(1).hex(), topic(2).hex()], "data": "00ff10ab",
        "blockHash": (struct.pack(">Q", 100) * 4).hex(), "blockNumber": 100, "blockTimestamp": 1700000000,
        "transactionHash": ("7a" * 16) + struct.pack(">QQ", 100, 1).hex(), "transactionIndex": 1,
        "logIndex": 2, "removed": False,
    }
    log.update(over)
    return log


def vectors():
    mixed_case = "00" + "0a" * 9 + "ff" + "Ab".lower() * 9
    return [
        {"name": "empty-vec", "logs": []},
        {"name": "full-log", "logs": [full()]},
        {"name": "timestamp-none-key-omitted", "logs": [full(blockTimestamp=None)]},
        {"name": "timestamp-zero-present", "logs": [full(blockTimestamp=0)]},
        {"name": "transaction-hash-none-null", "logs": [full(transactionHash=None)]},
        {"name": "all-options-none", "logs": [full(blockHash=None, blockNumber=None, blockTimestamp=None,
                                                   transactionHash=None, transactionIndex=None, logIndex=None)]},
        {"name": "zero-quantities", "logs": [full(blockNumber=0, transactionIndex=0, logIndex=0)]},
        {"name": "u64-max-quantities", "logs": [full(blockNumber=2**64 - 1, blockTimestamp=2**64 - 1,
                                                     transactionIndex=2**64 - 1, logIndex=2**64 - 1)]},
        {"name": "leading-zero-nibbles", "logs": [full(blockNumber=0x10, transactionIndex=0x0F, logIndex=0x100)]},
        {"name": "no-topics-empty-data", "logs": [full(topics=[], data="")]},
        {"name": "four-topics", "logs": [full(topics=[topic(i).hex() for i in range(4)])]},
        {"name": "removed-true", "logs": [full(removed=True)]},
        {"name": "address-mixed-bytes", "logs": [full(address=mixed_case)]},
        {"name": "two-logs", "logs": [full(), full(logIndex=3, address=address(2).hex(), topics=[], data="01")]},
        {"name": "three-logs", "logs": [full(logIndex=i) for i in range(3)]},
        {"name": "bounded-buffer-overflow", "logs": [full()], "max_len": 40},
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
    rows = [Writer(image).run(c) for c in cases]
    if not args.check:
        for r in rows:
            print(json.dumps(r, sort_keys=True))
        return 0
    expected = [json.loads(line) for line in (HERE / "log_json_vectors.jsonl").read_text().splitlines()]
    if rows != expected:
        for a, b in zip(rows, expected):
            if a != b:
                print("MISMATCH got", a, "expected", b)
        return 1
    print("vectors: %d rows equal to log_json_vectors.jsonl" % len(rows))
    unnoticed = 0
    for name, patch in MUTATIONS.items():
        changed = sum(a != b for a, b in zip(rows, (Writer(image, patch).run(c) for c in cases)))
        print("mutation %-36s changes %d of %d rows" % (name, changed, len(rows)))
        unnoticed += changed == 0
    return 1 if unnoticed else 0


if __name__ == "__main__":
    sys.exit(main())
