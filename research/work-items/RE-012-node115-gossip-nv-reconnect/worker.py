"""Join the #115 receive, replay, broadcast and timer paths, offline."""
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE.parent / ('RE-012-node115-gossip-nv-' + name))
                for name in ('channel', 'bootstrap')]
from bus import Bus, RECV, STATE, W, OUT, PAIR, SLOTS, OWN
from replay import (Replay, Done, F, ENTRY, WAKER, words, TIMER, RAX, RDI, RSI,
                    RDX, RCX, RSP, R14, R12, load_image, SHA256)
from streams import sample, gap
from staking_listed_set115 import RBP


class Worker(Bus, Replay):
    def __init__(self, im):
        super().__init__(im)
        m = self.machine
        self.normal = self.insn
        self.interleave = None
        self.raw_run = m.run
        m.run = self.drive
        for pc in (0x5a4b050, 0x5a404e0):
            m.real.skip.add(pc)
            m.calls[pc] = self.release_owner

    def h_malloc(self, m):
        if m.regs[RDI] == 1024 * 48:
            # Keep the ring outside the synthetic Client owners.
            m.regs[RAX] = SLOTS
            self.memory.put_bytes(SLOTS, bytes(1024 * 48))
        else:
            super().h_malloc(m)

    def release_owner(self, m):
        if m.regs[RDI] == F + 0x128:
            assert self.memory.read(self.shared + 0x38, 8) == 0
            self.events.append('cache')
        else:
            assert self.memory.read(m.regs[RDI], 1) == self.tag != 68
            self.events.append('error')

    def wake(self, m):
        Replay.wake(self, m)
        self.events.append('wake')

    def sleep(self, m):
        assert self.memory.read(self.shared + 0x38, 8) == 1
        Bus.sleep(self, m)

    def poll_timer(self, m):
        assert self.memory.read(self.shared + 0x38, 8) == 1
        m.regs[RAX] = int(self.left > 0)
        self.left -= m.regs[RAX]
        self.events.append('pending' if m.regs[RAX] else 'elapsed')

    def report(self, m):
        if m.regs[RCX] == 0x64b9228:
            assert m.regs[RSI] == 0x449fd0
            read = self.memory.read
            args = m.regs[RDX]
            fmt = read(args, 8)
            assert read(fmt, 8) == 0x445ff6
            assert read(read(read(fmt + 8, 8), 8), 1) == self.tag
            assert read(read(args + 32, 8), 8) == F + 0x1a0
            self.events.append('retry')
        else:
            Replay.report(self, m)

    def warn(self, m):
        if m.regs[RDI] == 0x43460d and self.tag == 57:
            assert self.memory.read(self.memory.read(m.regs[RSI] + 32, 8), 8) == 0x93b9a1
            self.events.append('end')
        elif m.regs[RDI] == 0x43bf66:
            Bus.warn(self, m)
        else:
            Replay.warn(self, m)

    def step(self, op):
        pc = self.pc = op.va
        m = self.machine
        r = m.regs
        read = self.memory.read
        put = self.memory.put_bytes
        if pc == 0x5a826b5 and self.initial:
            self.initial = False
            self.tag = None
            put(F + 0x118, words(STATE + 0x90, STATE))
            put(STATE, bytes(256))
            put(STATE + 0xa0, bytes([self.fixed]))
            return 0x5a860f2
        if pc == 0x5a861e2:
            self.shared = r[RBP]
            assert read(RECV, 8) == self.shared
            put(W + 0x98, words(self.shared))
            put(PAIR, self.memory.bytes_at(F + 0x2d70, 16))
            r[RDI], r[RSI], r[RDX] = OUT, W + 0x98, PAIR
            m.push(0x5a861e9)
            return 0x5963aa0
        if pc == 0x5a861e9:
            assert read(OUT, 8) == 0 and read(OUT + 8, 8) == 1
            if self.closed:
                self.memory.write(self.shared + 0x50, 1, 1)
            return 0x5a86db9
        if pc in (0x5a86efb, 0x5a86f90):
            return Bus.step(self, op)
        if pc == 0x5a8779e:
            self.tag = r[R14] & 255
            self.events.append('tag' + str(self.tag))
            return self.insn(op)
        if pc in (0x5a87a20, 0x5a87ec3):
            assert read(STATE + 0x10, 1) == 1
            assert read(STATE + 0x68, 1) == 0
            self.events.append('disconnect')
        if pc == 0x5969290:
            assert r[RDI] == RECV
            assert read(STATE + 0x68, 1) == 2 and read(STATE + 0x10, 1) == 0
            self.events.append('release')
        if pc in (0x5a84ac8, 0x5a84b4c, 0x5a87f3e):
            assert self.events[-1] == 'cache'
            self.label = {0x5a84ac8:'override', 0x5a84b4c:'fixed', 0x5a87f3e:'stop'}[pc]
            raise Done
        return Replay.step(self, op)

    def drive(self, pc, args):
        for _ in range(400):
            value = self.raw_run(pc, args)
            assert value & 255 == 1
            state = self.memory.read(F + 0x1a5, 1)
            self.events.append('state' + str(state))
            assert state in (5, 6, 7)
            if state == 7 and not self.closed:
                self.memory.put_bytes(OWN, words(2, 1))
                self.memory.put_bytes(PAIR, words(0, OWN))
                self.raw_run(0x5963aa0, {RDI:OUT, RSI:W + 0x98, RDX:PAIR})
                assert self.memory.bytes_at(OUT, 16) == words(0, 1)
                self.events.append('accepted')
                self.closed = True
        raise AssertionError('poll bound')

    def trace_case(self, case, fixed=0, waits=0, closed=True):
        self.left = waits
        self.fixed = fixed
        self.closed = closed
        assert case['pending'] == 0
        self.machine.cache.update(self.locks)
        result = self.check_block(**case)
        return (*result[:6], ','.join(self.events))


if __name__ == '__main__':
    run = Worker(load_image())
    for case in (sample(1), sample(2), sample(1, stop='closed'), sample(2, stop='sig1'),
                 gap(41, 101, [0, 0]), sample(2, owner='0'), sample(2, replies=['peer'])):
        print(run.trace_case(case, waits=2))
