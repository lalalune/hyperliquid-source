# SPDX-License-Identifier: MIT
"""Follow the same-count vault future and its untracked read wrapper offline."""
import sys
import struct
from hashlib import sha256
from pathlib import Path

base = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(base/'payload-iterator'), str(base/'builder-selection')]
from handoff import CACHE, PATHS, X, check, e, fragment, target
from compare_batch import Batch

FUTURE, INNER = e.H+0x8000, e.H+0x9000
WRAPPER, PAYLOAD = 0x29bb680, 0x2a4a560


class Ready(Batch):
    def __init__(self, img, path, patches=None):
        super().__init__(img, patches)
        self.path = path
        self.m.real |= {WRAPPER, PAYLOAD, e.COLLECT}
        self.direct = self.m.run
        self.m.run = self.route

    def produce(self, now, leader):
        self.now = now
        return super().produce(now, leader)

    def route(self, entry, args):
        if entry != e.COLLECT:
            return self.direct(entry, args)
        m = self.m
        mem = m.memory
        request = mem.bytes_at(e.REQUEST, 21)
        mem.put_bytes(e.ITER, bytes([0xcc])*32)
        mem.put_bytes(FUTURE, bytes([0xcd])*128)
        mem.write(FUTURE, 8, INNER)
        mem.write(INNER+8, 8, CACHE-0x708)
        mem.put_bytes(FUTURE+16, request)
        mem.write(FUTURE+0x25, 1, 0)
        mem.write(CACHE+0x150, 1, 0)
        mem.write(CACHE+0x118, 8, 0)
        mem.put_bytes(CACHE+0x6a8, struct.pack('<4Q', 16, 6, e.RECORDS, 6))
        m.regs = [X.POISON]*16
        m.regs[X.RSP] = X.STACK_TOP-0x108
        m.regs[X.RDI], m.regs[X.RSI] = args[X.RDI], FUTURE
        fragment(m, 0x2969340, 0x2969382)
        check(mem.bytes_at(FUTURE+0x26, 21), request)
        rsp = m.regs[X.RSP]
        # Supply the two count results and the clock's packed date.
        m.regs[X.RAX] = m.regs[X.R12] = 6
        fragment(m, 0x29694b4, 0x2969618)
        check(m.regs[X.RDI], rsp)
        sec, ms = divmod(self.now, 1000)
        mem.put_bytes(rsp, struct.pack('<III', e.date_word(1970, 1), sec, ms*10**6))
        fragment(m, 0x296961e, PAYLOAD)
        check(m.regs[X.RDI], rsp+0x60)
        captures = struct.unpack('<4Q', mem.bytes_at(m.regs[X.RSI], 32))
        check(captures, (CACHE, FUTURE+0x26, rsp+0x58, rsp+0x38))
        check(mem.read(rsp+0x58, 8), mem.read(e.CUTOFF, 8))
        check(mem.bytes_at(mem.read(rsp+0x40, 8), mem.read(rsp+0x48, 8)), b'small_vault_summaries_get')
        fragment(m, PAYLOAD, 0x2a4a5a6)
        start, call, stop = self.path
        fragment(m, start, call)
        it = struct.unpack('<4Q', mem.bytes_at(m.regs[X.RSI], 32))
        check(it, (e.RECORDS, e.RECORDS+720, *captures[1:3]))
        fragment(m, call, stop)
        staged = mem.bytes_at(m.regs[X.RSP]+0x70, 24)
        fragment(m, 0x2a4a8a4, 0x2969743)
        check(m.regs[X.RSP], rsp)
        check(mem.bytes_at(rsp+0x60, 24), staged)
        fragment(m, 0x2969743, 0x2969768)
        check(mem.bytes_at(e.OUT, 24), staged)
        check(mem.read(FUTURE+0x25, 1), 1)
        check(m.regs[X.RSP], X.STACK_TOP-0x108)


if __name__ == '__main__':
    img = target()
    for a, b in [(0x2969340, 0x29698c1), (WRAPPER, 0x29bbfe8)]:
        check(img.exact_fde(a), (a, b))
        off = img.offset(a)
        print(hex(a), hex(b), sha256(img.blob[off:off+b-a]).hexdigest())
    rows = Path(sys.argv[1]).read_text().splitlines()
    check(len(rows), 15)
    for path in PATHS:
        r = Ready(img, path)
        for i, row in enumerate(rows):
            result = r.produce(7199999+i//3, i%3-1)
            check(result, row)
            print(hex(path[1]), i, *row.split()[:3], sha256(result.encode()).hexdigest())
    for cached, live in [(0, 0), (5, 6), (6, 5), (6, 6), (2**64-1, 0)]:
        m = X.Machine(img)
        m.regs[X.RAX], m.regs[X.R12] = cached, live
        pc = m.step(X.decode(m.read_code, 0x29694b4))
        next_pc = m.step(X.decode(m.read_code, pc))
        check(next_pc, 0x2969615 if cached == live else 0x29694bd)
        print('count', cached, live, hex(next_pc))
    for va, old, new in [(0x2969381, 0x33, 0x32), (0x29696ea, 0x26, 0x10),
                         (0x2969747, 0x70, 0x60), (0x2969756, 1, 0)]:
        check(X.Machine(img).read_code(va, 1), bytes([old]))
        try:
            Ready(img, PATHS[0], {va:new}).produce(7200001, 1)
        except ValueError as exc:
            actual, expected = exc.args[0]
            check(actual != expected, True)
            print('rejected', hex(va), old, new, actual, expected)
        else:
            raise AssertionError('mutation passed')
