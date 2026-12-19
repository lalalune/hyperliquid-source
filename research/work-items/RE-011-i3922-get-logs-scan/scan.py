#!/usr/bin/env python3
"""RE-011 #3922: interpret the node #115 eth_getLogs scan (0x2a2cb70 after 0x2a2d637).

Static and offline: tools/x86_115.py decodes the pinned hl-node bytes; nothing is executed.
Each vector builds the eth_getLogs future in its initial state (Filter at +0x000 with real
hashbrown address and topic sets) and polls it once, from the admission through the scan to the
returned Vec<Log> or error. Target code, not hooks, runs for the admission (as in
RE-011-i3922-get-logs-limits), the per-set bloom builders 0x1452d50 / 0x1452780 (keccak-asm
included), the header bloom prefilter, the block range loop, the per-block log collector
0x16bffa0 with the filter predicate 0x1450ad0 and the set lookups 0x1452520 / 0x1452650, the
response-size budget, the elapsed-time check (Timespec::sub 0x5c84210, Duration::from_secs_f64
0x15ed960), Vec growth, the jsonrpsee error builder 0x17024e0, format_inner and the error
converters 0x1705060 / 0x5bdbf30.

Hooks serve only: jemalloc, memcpy, the context lookup and head read, the block-hash index, the
range charge and the permit poll (as in the limits packet), the monotonic clock 0x5c842e0
(answers from the vector), the archive range read 0x2a0acc0 (rows from the vector; a missing
row returns its count-mismatch tag 9, RE-011-i3922-store-range), the transaction-hash accessor
0x1756f50 (returns the hash stored in the synthetic transaction), the semaphore release
0x5ce5310 (recorded), a synthetic bytes::Bytes vtable, and drop glue (frees are no-ops).

Set construction: the per-set foldhash seed (+0x20) and the global seed are fixed values; each
key's hash comes from running the target lookup up to 0x1452590 / 0x14526c0, and the key is
placed by hashbrown's probe rule. A set built wrongly would make the target lookup miss.

    python3 -B scan.py            # print the vectors as JSON lines
    python3 -B scan.py --check    # compare with scan_vectors.jsonl and run the mutation controls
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

POLL = limits.POLL
STORE_RANGE, CLOCK, TX_HASH, SEM_RELEASE, HEADER_HASH = 0x2A0ACC0, 0x5C842E0, 0x1756F50, 0x5CE5310, 0x172DFC0
ARC_DROP_SLOW = 0x64E21F8
CVTSI2SD_VA, CVTSI2SD_BYTES = 0x2A2DB60, "f2 0f 2a 84 24 40 02 00 00"
DROPS = (0x29EE290, 0x2827640, 0x24812E0, 0x29E67D0, 0x2327E80, 0x24AF750, 0x2310540, 0x29E7380,
         0x29E4C10, 0x29E8830, 0x247CE10, 0x24F9CD0, 0x29E8D50, 0x29F2CC0, 0x29F2DC0, 0x29E9590,
         0x29F1610, 0x29E0F20, 0x230BFA0, 0x29EFCC0)
ADDR_LOOKUP, ADDR_HASHED = 0x1452520, 0x1452590
TOPIC_LOOKUP, TOPIC_HASHED = 0x1452650, 0x14526C0
GLOBAL_SEED_SLOT = 0x64DFA78
SET_SEEDS = (0x0123456789ABCDEF, 0x1111111111111111, 0x2222222222222222, 0x3333333333333333,
             0x4444444444444444)
GLOBAL_SEED = 0x5DEECE66D5DEECE6
GLOBAL_SEEDS_AT = 0x64FFE90
ROW, RECEIPT, LOG, TX, OUT_LOG = 0x3E0, 0x28, 0x50, 0x150, 0xD8
FULL_BLOOM, EMPTY_BLOOM = b"\xff" * 256, bytes(256)
EXPECTED_BYTES = {
    0x2A2D67E: "49 c7 84 24 c8 05 00 00 00 00 10 00",  # movq $0x100000, 0x5c8(%r12) (response budget)
    0x2A2D70F: "49 c7 84 24 00 06 00 00 04 00 00 00",  # movq $4, 0x600(%r12) (step_by(5) - 1)
    0x2A2DBB5: "48 83 c0 04",                          # addq $4, %rax (chunk end = start + 4)
    0x16C016E: "48 01 c9",                             # addq %rcx, %rcx (2 x data length)
    0x16C0171: "48 81 c1 00 01 00 00",                 # addq $0x100, %rcx (256 per log)
    0x16C018A: "ba 42 00 00 00",                       # movl $0x42, %edx (66 per topic)
    0x16C048F: "be f8 82 ff ff",                       # movl $-32008, %esi
    0x16C006E: "48 83 f9 03",                          # cmpq $3, %rcx (toBlock earliest)
}
MUTATIONS = {
    "budget-1MiB-to-1MiB-minus-1KiB": {0x2A2D687: 0xFC, 0x2A2D688: 0x0F},
    "chunk-step-5-to-4": {0x2A2D717: 0x03},
    "per-log-256-to-255": {0x16C0174: 0xFF, 0x16C0175: 0x00},
    "per-topic-66-to-65": {0x16C018B: 0x41},
    "earliest-to-tag-3-to-4": {0x16C0071: 0x04},
}
H = x.HEAP_BASE
SEM = H + 0x3A00
VTABLE = H + 0x3B00
BYTES_CLONE, BYTES_DROP = 0xFEEE0000, 0xFEEE0100
MEMSET_SLOT, MEMSET_MARK = 0x64DF750, 0xFEEE0200  # GOT slot of the memset import (keccak padding)


def address(n):
    return bytes([0xA0 + n]) * 20


def topic(n):
    return bytes([0x70 + n]) * 32


def block_hash(number):
    return struct.pack(">Q", number) * 4


def tx_hash(number, index):
    return bytes([0x7A]) * 16 + struct.pack(">QQ", number, index)


class Scan(limits.Run):
    def __init__(self, image, patches=None, seed_shift=0):
        self.seed_shift = seed_shift
        super().__init__(image, patches)
        m = self.m
        # GOT 0x64dfa78 -> 0x64ffe90 (.bss): foldhash's process-wide seeds, filled at run time.
        # Fixed values stand in; the --check run repeats every vector with other seeds.
        seeds = m.image.relative()[GLOBAL_SEED_SLOT]
        assert seeds == GLOBAL_SEEDS_AT
        for i in range(8):
            m.memory.statics[seeds + 8 * i] = (GLOBAL_SEED * (i + 1) + self.seed_shift) & x.MASK[8]
        calls = dict(m.calls)
        del calls[limits.SCAN_CLOCK]
        calls.update({STORE_RANGE: self.store_range, CLOCK: self.clock, TX_HASH: self.tx_hash,
                      SEM_RELEASE: self.release, HEADER_HASH: self.unexpected("header hash")})
        for drop in DROPS:
            calls[drop] = self.nothing
        m.calls = calls
        assert m.image.blob[m.image.offset(MEMSET_SLOT):m.image.offset(MEMSET_SLOT) + 8] == bytes(8)  # import
        m.memory.statics[MEMSET_SLOT] = MEMSET_MARK
        m.slots[MEMSET_MARK] = self.memset
        m.slots[BYTES_CLONE] = self.bytes_clone
        m.slots[BYTES_DROP] = self.nothing
        m.slots[ARC_DROP_SLOW] = self.unexpected("Arc drop_slow")
        hooked = frozenset(m.slots) | frozenset(calls)

        class Native:
            def __contains__(self, va):
                return va not in hooked

        m.real = Native()
        m.step_limit = 3_000_000
        self.capture = None
        self.trail = []
        step = m.step

        def traced(row):
            self.trail.append(row.va)
            del self.trail[:-40]
            self.last = row.va
            if self.capture is not None and row.va == self.capture[0]:
                self.capture[1].append(m.regs[x.RDX])
            if row.va == CVTSI2SD_VA:
                # cvtsi2sdl 0x240(%rsp), %xmm0: the elapsed nanoseconds (u32 < 1e9) as a double.
                # x86_115 refuses 32-bit sources on purpose; this one site is converted here.
                nanos = m.memory.read(m.regs[x.RSP] + 0x240, 4)
                m.set_low(0, x.to_bits(float(nanos - (1 << 32) if nanos >> 31 else nanos)))
                return row.next
            return step(row)

        m.step = traced

    # -- hooks ----------------------------------------------------------------------------------
    def unexpected(self, label):
        def hook(m):
            raise x.Halt("unexpected call: " + label)
        return hook

    def permit(self, m):
        self.permit_polls += 1
        answer = self.case.get("permit")
        if answer is None:
            raise limits.Stop("permit-pending")
        out = m.regs[x.RDI]
        m.memory.put_bytes(out, bytes(0x60))
        m.memory.write(out, 1, {"acquired": 0x28, "rejected": 0x26}[answer])
        if answer == "acquired":
            m.memory.put_bytes(SEM, bytes(0x40))
            m.memory.write(SEM, 8, 2)  # Arc strong count stays above zero
            m.memory.write(out + 8, 8, SEM)
            m.memory.write(out + 0x10, 8, self.case.get("permits", 1))
            m.memory.put_bytes(out + 0x18, struct.pack("<d", self.case.get("budget", 10.0)))

    def clock(self, m):
        ticks = self.case.get("clock", [])
        at = ticks[min(self.clock_reads, len(ticks) - 1)] if ticks else 0.0
        self.clock_reads += 1
        secs = int(at)
        m.keep_rdx = True
        m.regs[x.RAX], m.regs[x.RDX] = 1000 + secs, round((at - secs) * 1e9)

    def release(self, m):
        self.released.append(m.regs[x.RSI])
        m.memory.write(SEM + 0x10, 1, 0)

    def tx_hash(self, m):
        m.regs[x.RAX] = m.regs[x.RDI] + 0x10

    def memset(self, m):
        dst, value, count = m.regs[x.RDI], m.regs[x.RSI] & 0xFF, m.regs[x.RDX]
        if count:
            m.memory.put_bytes(dst, bytes([value]) * count)
        m.regs[x.RAX] = dst

    def bytes_clone(self, m):
        out, ptr, length = m.regs[x.RDI], m.regs[x.RDX], m.regs[x.RCX]
        m.memory.write(out, 8, VTABLE)
        m.memory.write(out + 8, 8, ptr)
        m.memory.write(out + 0x10, 8, length)
        m.memory.write(out + 0x18, 8, 0)

    def store_range(self, m):
        out, fut = m.regs[x.RDI], m.regs[x.RSI]
        start, end = m.memory.read(fut + 0xD0, 8), m.memory.read(fut + 0xD8, 8)
        self.chunks.append([start, end])
        if len(self.chunks) > 64:
            raise x.Halt("too many chunks")
        answer = self.case.get("store", {}).get(str(start))
        if answer is not None:
            if answer == "pending":
                raise limits.Stop("store-pending")
            m.memory.write(out, 1, answer)
            return
        blocks = self.case.get("blocks", {})
        if any(str(n) not in blocks for n in range(start, end + 1)):
            m.memory.write(out, 1, 9)  # 0x2a0b0ec: row count differs from the inclusive count
            return
        rows = [self.row(n, blocks[str(n)]) for n in range(start, end + 1)]
        if str(start) in self.case.get("terminator", {}):
            rows.insert(self.case["terminator"][str(start)], None)
        base = self.alloc(ROW * len(rows))
        for i, row in enumerate(rows):
            m.memory.put_bytes(base + ROW * i, row if row is not None else struct.pack("<Q", 2) + bytes(ROW - 8))
        m.memory.write(out, 1, 0x28)
        m.memory.write(out + 8, 8, len(rows))
        m.memory.write(out + 0x10, 8, base)
        m.memory.write(out + 0x18, 8, len(rows))

    # -- synthetic archive rows -----------------------------------------------------------------
    def alloc(self, size):
        at = self.bump
        self.bump = (self.bump + max(size, 1) + 15) & ~15
        return at

    def row(self, number, spec):
        mem = self.m.memory
        row = bytearray(ROW)
        bloom = {"full": FULL_BLOOM, "empty": EMPTY_BLOOM}.get(spec.get("bloom", "full"))
        if bloom is None:
            bloom = bytes.fromhex(spec["bloom"])
        row[0x100:0x200] = bloom
        struct.pack_into("<Q", row, 0x40, VTABLE)  # header extra_data: bytes::Bytes, dropped via vtable +0x20
        struct.pack_into("<QQ", row, 0x220, number, 0)
        struct.pack_into("<Q", row, 0x238, spec.get("timestamp", 1_700_000_000 + number))
        struct.pack_into("<Q", row, 0x300, 2)
        row[0x309:0x329] = bytes.fromhex(spec["hash"]) if "hash" in spec else block_hash(number)
        receipts = spec.get("receipts", [])
        txs = spec.get("txs", len(receipts))
        tx_base = self.alloc(TX * max(txs, 1))
        for i in range(txs):
            mem.put_bytes(tx_base + TX * i + 0x10, tx_hash(number, i))
        struct.pack_into("<QQ", row, 0x338, tx_base, txs)
        rc_base = self.alloc(RECEIPT * max(len(receipts), 1))
        for i, logs in enumerate(receipts):
            lg_base = self.alloc(LOG * max(len(logs), 1))
            for j, log in enumerate(logs):
                topics = log.get("topics", [])
                tp_base = self.alloc(32 * max(len(topics), 1))
                for k, t in enumerate(topics):
                    mem.put_bytes(tp_base + 32 * k, topic(t))
                at = lg_base + LOG * j
                mem.put_bytes(at, struct.pack("<QQQQQQQ", len(topics), tp_base, len(topics), VTABLE,
                                              0xDA7A0000 + 0x100 * j, log.get("data", 0), 0))
                mem.put_bytes(at + 0x38, address(log["address"]) + bytes(4))
            mem.put_bytes(rc_base + RECEIPT * i, struct.pack("<QQQQQ", len(logs), lg_base, len(logs), 0, 0))
        struct.pack_into("<QQQ", row, 0x378, len(receipts), rc_base, len(receipts))
        return bytes(row)

    # -- hash sets ------------------------------------------------------------------------------
    def key_hash(self, key, seed):
        """Run the target lookup until the hash is formed and return it."""
        m = self.m
        lookup, at = (ADDR_LOOKUP, ADDR_HASHED) if len(key) == 20 else (TOPIC_LOOKUP, TOPIC_HASHED)
        table, ctrl, probe = H + 0x3C00, H + 0x3D00, H + 0x3E00
        m.memory.put_bytes(ctrl, b"\xff" * 32)
        m.memory.put_bytes(table, struct.pack("<QQQQQ", ctrl, 0, 0, 1, seed))
        m.memory.put_bytes(probe, key)
        self.capture = (at, [])
        found = m.run(lookup, {x.RDI: table, x.RSI: probe}) & 0xFF
        captured, self.capture = self.capture[1], None
        assert found == 0 and len(captured) == 1
        return captured[0]

    def build_set(self, keys, seed):
        """hashbrown RawTable {ctrl, bucket_mask, growth_left, items} plus the foldhash seed."""
        keys = list(dict.fromkeys(keys))
        if not keys:
            return struct.pack("<QQQQQ", 0x4A0000, 0, 0, 0, seed) + bytes(0x20)
        size = len(keys[0])
        buckets = 16
        while buckets * 7 // 8 < len(keys):
            buckets *= 2
        mask = buckets - 1
        data = self.alloc(size * buckets + buckets + 16)
        ctrl = data + size * buckets
        table = bytearray(b"\xff" * (buckets + 16))
        for key in keys:
            h = self.key_hash(key, seed)
            pos, stride = h & mask, 0
            while True:
                group = [table[(pos + i) % (buckets + 16)] if pos + i < buckets + 16 else 0 for i in range(16)]
                free = [i for i in range(16) if group[i] == 0xFF]
                if free:
                    index = (pos + free[0]) & mask
                    break
                stride += 16
                pos = (pos + stride) & mask
            table[index] = h >> 57
            if index < 16:
                table[buckets + index] = h >> 57
            self.m.memory.put_bytes(ctrl - size * (index + 1), key)
        self.m.memory.put_bytes(ctrl, bytes(table))
        return struct.pack("<QQQQQ", ctrl, mask, buckets * 7 // 8 - len(keys), len(keys), seed) + bytes(0x20)

    # -- one vector -----------------------------------------------------------------------------
    def run(self, case):
        m = self.m
        mem = m.memory
        mem.reset(x.HEAP_SIZE)
        self.bump = limits.BUMP
        self.chunks, self.released, self.clock_reads = [], [], 0
        self.case = case
        self.capture = None
        seeds = [(seed + self.seed_shift * 0x9E3779B97F4A7C15) & x.MASK[8] for seed in SET_SEEDS]
        sets = [self.build_set([address(a) for a in case.get("addresses", [])], seeds[0])]
        for i in range(4):
            position = case.get("topics", [[]] * 4)[i] if i < len(case.get("topics", [])) else []
            sets.append(self.build_set([topic(t) for t in position], seeds[i + 1]))
        mem.put_bytes(VTABLE, struct.pack("<QQQQQ", BYTES_CLONE, 0, 0, 0, BYTES_DROP))
        m.unsupported_flags = {"cf", "of", "zf", "sf", "pf"}
        self.charged, self.hash_queries, self.permit_polls = None, [], 0
        self.ip = bytes(range(1, 18))
        state = bytearray(limits.STATE_SIZE)
        if "hash" in case:
            state[0] = 1
            state[1:33] = bytes.fromhex(case["hash"])
        else:
            for off, sel in ((8, case.get("from")), (0x18, case.get("to"))):
                if sel is None:
                    tag, num = limits.NONE, 0
                elif isinstance(sel, str):
                    tag, num = limits.TAGS[sel], 0
                else:
                    tag, num = 5, sel
                struct.pack_into("<QQ", state, off, tag, num)
        for i, raw in enumerate(sets):
            state[limits.SET_BASE + limits.SET_STRIDE * i:limits.SET_BASE + limits.SET_STRIDE * (i + 1)] = raw
        struct.pack_into("<QQ", state, 0x190, limits.CTX, limits.CTXPP)
        mem.put_bytes(limits.STATE, bytes(state))
        mem.put_bytes(limits.CTX, bytes(0x400))
        mem.write(limits.CTX + 0x3E0, 8, limits.STORE)
        mem.write(limits.CTXPP, 8, limits.CTXP)
        out = limits.OUT
        result = {"name": case["name"], "input": {k: v for k, v in case.items() if k != "name"}}
        try:
            m.run(POLL, {x.RDI: out, x.RSI: limits.STATE, x.RDX: limits.WAKER})
            assert mem.read(limits.STATE + 0x790, 1) == 1  # Returned
            if not self.finish(result, mem, out):
                kind, code = mem.read(out + 0x30, 4), mem.read(out + 0x34, 4)
                ptr, length = mem.read(out + 0x20, 8), mem.read(out + 0x28, 8)
                result["outcome"] = "error"
                result["out_tag"] = mem.read(out, 8)
                result["code"] = code - (1 << 32) if code >> 31 else code
                result["kind"] = kind
                result["message"] = mem.bytes_at(ptr, length).decode()
                if mem.read(out, 8) == 1:  # Some(raw JSON data)
                    result["data"] = mem.bytes_at(mem.read(out + 8, 8), mem.read(out + 0x10, 8)).decode()
        except limits.Stop as stop:
            result["outcome"] = stop.args[0]
        except (x.Halt, x.EvidenceError) as halt:
            raise x.Halt("%s: %s (last instruction %#x)" % (case["name"], halt, self.last))
        result["charge"] = self.charged
        result["permit_polls"] = self.permit_polls
        result["chunks"] = self.chunks
        result["released"] = self.released
        return result

    def finish(self, result, mem, out):
        tag = mem.read(out, 8)
        if tag != 3:
            return False
        ptr, length = mem.read(out + 0x10, 8), mem.read(out + 0x18, 8)
        logs = []
        for i in range(length):
            at = ptr + OUT_LOG * i
            raw = mem.bytes_at(at, OUT_LOG)

            def opt(offset):
                return struct.unpack_from("<Q", raw, offset + 8)[0] if struct.unpack_from("<Q", raw, offset)[0] == 1 else None

            tp_ptr, tp_len = struct.unpack_from("<QQ", raw, 0x48)
            topics = [mem.bytes_at(tp_ptr + 32 * k, 32).hex() for k in range(tp_len)]
            vtable, dptr, dlen = struct.unpack_from("<QQQ", raw, 0x58)
            logs.append({
                "address": raw[0x78:0x8C].hex(), "topics": topics, "data_len": dlen,
                "block_number": opt(0x00), "block_timestamp": opt(0x10), "transaction_index": opt(0x20),
                "log_index": opt(0x30),
                "block_hash": raw[0x91:0xB1].hex() if raw[0x90] == 1 else None,
                "transaction_hash": raw[0xB2:0xD2].hex() if raw[0xB1] == 1 else None,
                "removed": raw[0xD2],
            })
        result["outcome"] = "logs"
        result["logs"] = logs
        return True


def vectors():
    def logs_block(*receipts, **kw):
        spec = {"receipts": [list(r) for r in receipts]}
        spec.update(kw)
        return spec

    lg = lambda a, *t, data=0: {"address": a, "topics": list(t), "data": data}  # noqa: E731
    mixed = {
        "100": logs_block([lg(1, 1), lg(2, 2)], [lg(1, 1, 2)]),
        "101": logs_block(),
        "102": logs_block([lg(3)], [lg(1, 3, 4, 5, 6)]),
    }
    cases = [
        {"name": "all-logs", "from": 100, "to": 102, "blocks": mixed},
        {"name": "address-1", "from": 100, "to": 102, "blocks": mixed, "addresses": [1]},
        {"name": "address-1-or-3", "from": 100, "to": 102, "blocks": mixed, "addresses": [1, 3]},
        {"name": "address-absent", "from": 100, "to": 102, "blocks": mixed, "addresses": [9]},
        {"name": "topic0-1", "from": 100, "to": 102, "blocks": mixed, "topics": [[1]]},
        {"name": "topic1-2-wildcard-topic0", "from": 100, "to": 102, "blocks": mixed, "topics": [[], [2]]},
        {"name": "topic0-1-or-3", "from": 100, "to": 102, "blocks": mixed, "topics": [[1, 3]]},
        {"name": "topic3-6", "from": 100, "to": 102, "blocks": mixed, "topics": [[], [], [], [6]]},
        {"name": "topic-position-beyond-log", "from": 100, "to": 102, "blocks": mixed, "topics": [[], [], [5]]},
        {"name": "address-and-topic", "from": 100, "to": 102, "blocks": mixed, "addresses": [1], "topics": [[1], [2]]},
        {"name": "five-topics-never-match", "from": 7, "to": 7,
         "blocks": {"7": logs_block([lg(1, 1, 2, 3, 4, 5), lg(1, 1, 2, 3, 4)])}},
        {"name": "zero-bloom-skips-block", "from": 100, "to": 102, "addresses": [1],
         "blocks": dict(mixed, **{"100": dict(mixed["100"], bloom="empty")})},
        {"name": "zero-bloom-no-filter", "from": 100, "to": 102,
         "blocks": dict(mixed, **{"100": dict(mixed["100"], bloom="empty")})},
        {"name": "receipt-without-tx", "from": 5, "to": 5, "blocks": {"5": logs_block([lg(1)], [lg(1)], txs=1)}},
        {"name": "missing-block-in-range", "from": 100, "to": 103, "blocks": mixed},
        {"name": "store-pending", "from": 100, "to": 102, "blocks": mixed, "store": {"100": "pending"}},
        {"name": "terminator-row-ends-chunk", "from": 100, "to": 102, "blocks": mixed, "terminator": {"100": 1}},
        {"name": "hash-filter-match", "hash": "00" * 24 + "0000000000000064", "hashes": {"00" * 24 + "0000000000000064": 100},
         "blocks": {"100": dict(mixed["100"], hash="00" * 24 + "0000000000000064")}},
        {"name": "hash-filter-row-hash-differs", "hash": "00" * 24 + "0000000000000064",
         "hashes": {"00" * 24 + "0000000000000064": 100}, "blocks": {"100": mixed["100"]}},
        {"name": "to-earliest", "from": "earliest", "to": "earliest", "blocks": {"0": mixed["100"]}},
        {"name": "to-latest-from-number", "from": HEAD - 1, "to": "latest",
         "blocks": {str(HEAD - 1): mixed["100"], str(HEAD): mixed["102"]}},
    ]
    # chunking with a permit and a time budget
    many = {str(n): logs_block([lg(1, n % 7)]) for n in range(200, 213)}
    cases += [
        {"name": "span-12-chunks", "from": 200, "to": 212, "blocks": many, "permit": "acquired", "budget": 10.0},
        {"name": "span-12-permits-3", "from": 200, "to": 212, "blocks": many, "permit": "acquired", "permits": 3},
        {"name": "timeout-second-chunk", "from": 200, "to": 212, "blocks": many, "permit": "acquired",
         "budget": 2.5, "clock": [0.0, 1.0, 2.5]},
        {"name": "timeout-just-below", "from": 200, "to": 212, "blocks": many, "permit": "acquired",
         "budget": 2.5, "clock": [0.0, 1.0, 2.499]},
        {"name": "timeout-first-chunk-zero-budget", "from": 200, "to": 212, "blocks": many, "permit": "acquired",
         "budget": 0.0, "clock": [0.0]},
        {"name": "span-4-no-permit-no-timer", "from": 200, "to": 204, "blocks": many, "clock": [0.0, 99.0]},
    ]
    # response-size budget: 256 + 2 * data + 66 * topics per matching log, 1 MiB per request
    edge = (1 << 20) - 256
    cases += [
        {"name": "size-exact-budget", "from": 9, "to": 9, "blocks": {"9": logs_block([lg(1, data=edge // 2)])}},
        {"name": "size-one-over", "from": 9, "to": 9, "blocks": {"9": logs_block([lg(1, data=edge // 2 + 1)])}},
        {"name": "size-topics-exact", "from": 9, "to": 9,
         "blocks": {"9": logs_block([lg(1, 1, 2, data=(edge - 132) // 2)])}},
        {"name": "size-topics-one-over", "from": 9, "to": 9,
         "blocks": {"9": logs_block([lg(1, 1, 2, data=(edge - 132) // 2 + 1)])}},
        {"name": "size-two-logs-one-over", "from": 9, "to": 9,
         "blocks": {"9": logs_block([lg(1, data=262144), lg(1, data=(edge - 256) // 2 + 1 - 262144)])}},
        {"name": "size-across-blocks", "from": 9, "to": 10,
         "blocks": {"9": logs_block([lg(1, data=edge // 4)]), "10": logs_block([lg(1, data=edge // 4 + 1)])}},
        {"name": "size-unmatched-logs-free", "from": 9, "to": 9, "addresses": [2],
         "blocks": {"9": logs_block([lg(1, data=edge), lg(2)])}},
    ]
    return cases


HEAD = limits.HEAD_VALUE


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--only")
    args = ap.parse_args()
    image = x.load_image()
    limits.check_bytes(image)
    for va, text in list(EXPECTED_BYTES.items()) + [(CVTSI2SD_VA, CVTSI2SD_BYTES)]:
        want = bytes.fromhex(text)
        got = bytes(image.blob[image.offset(va):image.offset(va) + len(want)])
        assert got == want, (hex(va), got.hex())
    cases = [c for c in vectors() if not args.only or c["name"] == args.only]
    rows = [Scan(image).run(c) for c in cases]
    if not args.check:
        for r in rows:
            print(json.dumps(r, sort_keys=True))
        return 0
    expected = [json.loads(line) for line in (HERE / "scan_vectors.jsonl").read_text().splitlines()]
    if rows != expected:
        for a, b in zip(rows, expected):
            if a != b:
                print("MISMATCH got", a, "expected", b)
        return 1
    print("vectors: %d rows equal to scan_vectors.jsonl" % len(rows))
    reseeded = [Scan(image, seed_shift=1).run(c) for c in cases]
    print("other foldhash seeds: %d of %d rows equal" % (sum(a == b for a, b in zip(rows, reseeded)), len(rows)))
    if reseeded != rows:
        return 1
    unnoticed = 0
    for name, patch in MUTATIONS.items():
        changed = sum(a != b for a, b in zip(rows, (Scan(image, patch).run(c) for c in cases)))
        print("mutation %-32s changes %d of %d rows" % (name, changed, len(rows)))
        unnoticed += changed == 0
    return 1 if unnoticed else 0


if __name__ == "__main__":
    sys.exit(main())
