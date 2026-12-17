"""Run the #115 candidate search, resuming after each simulated wait."""
import sys
from pathlib import Path
import struct

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-012-node115-gossip-nv-reconnect'))
from worker import Worker, F, RDI, RSI, RDX, RAX, RBP, RSP, RCX, W, STATE, words, sample, load_image, SHA256
from replay import Replay, WAKER
from bus import RECV
from staking_listed_set115 import Insn

CFG = W + 0xa00
ROOTS = CFG + 0x100
RNG = ROOTS + 0x100
PEERS = RNG + 0x200


def ip(tail):
    return (tail << 24) + 127


class Search(Worker):
    def __init__(self, im):
        super().__init__(im)
        m = self.machine
        assert m.read_code(0x5a84dba, 5) == bytes.fromhex("f0480fc101")
        m.cache[0x5a84dba] = Insn(0x5a84dba, 5, "xadd")
        for pc, hook in [(0x57d2f80,self.reload), (0x5a64aa0,self.connect),
                         (0x5a6a640,self.discover), (0x5a59110,self.discard),
                         (0x5a57e10,self.discard), (0x5a3c2b0,self.discard),
                         (0x5249e80,self.discard)]:
            m.real.skip.add(pc)
            m.calls[pc] = hook

    def grow(self,m):
        old, size = m.regs[RDI], m.regs[RSI]
        assert old == self.memory.read(F+0x258,8)
        previous = self.memory.read(F+0x250,8)*4
        assert 0 < previous < size <= 256
        m.regs[RDI] = size
        self.h_malloc(m)
        self.memory.copy(m.regs[RAX],old,previous)

    def snapshot(self):
        roots, discover, split = self.configs[self.index]
        put = self.memory.put_bytes
        p = CFG + (24 if self.fixed else 32)
        put(p, words(4, 5, len(roots), ROOTS, len(roots), 0, 8, 0) + bytes([discover,split,self.chain]))
        put(ROOTS, b''.join(struct.pack('<I',ip(t)) for t in roots))

    def reload(self, m):
        assert self.memory.read(CFG + 24, 8) == 8
        assert m.regs[RDI] == CFG+32 and m.regs[RSI] == 0x64aaee0
        self.events.append('reload')
        self.snapshot()

    def connect(self, m):
        read = self.memory.read
        assert m.regs[RSI] == F+0x2b0
        assert read(STATE+16, 1) == 0
        addr = read(F+0x2c0, 4)
        assert read(STATE+0x69, 4) == addr and read(STATE+0x68, 1) == 0
        self.current = addr >> 24
        assert addr == ip(self.current)
        chain, abci, split = self.memory.bytes_at(F+0x2ce,3)
        assert self.chain == chain and abci == 0
        tag = self.script[self.index][self.attempt]
        if self.pause('dial',m,4):
            return
        self.events.append(f'connect{self.current}.{chain}.{split}.{tag}')
        value = {'f':3,'m':2,'s':0,'t':1}[tag]
        self.memory.put_bytes(PEERS+0x400, words(2,1))
        self.memory.put_bytes(m.regs[RDI],words(value,36 if value==3 else 0,0,0,0,PEERS+0x400,0)+bytes(0x70))

    def pause(self, kind, m, tag):
        if self.wait and not self.resuming:
            self.resuming = True
            self.events.append(kind)
            self.memory.put_bytes(m.regs[RDI],words(tag))
            return True
        self.resuming = False
        return False

    def discover(self, m):
        read = self.memory.read
        assert read(STATE+16,1) == 0 and read(STATE+0x68,1) == 2
        assert m.regs[RSI] == F+0x2c0
        assert read(F+0x2c0,8) == 1
        assert read(read(F+0x2d8,8),4) == ip(self.current)
        if self.pause('query',m,69):
            return
        self.events.append('discover'+str(self.current))
        rows = self.mapping
        if rows is None:
            self.memory.put_bytes(m.regs[RDI],words(47)+bytes(72))
            return
        self.memory.put_bytes(PEERS,b''.join(words(ip(t),0,int(valid)) for t,valid in rows))
        self.memory.put_bytes(m.regs[RDI],words(68,4,len(rows),PEERS,0,len(rows),0,0,0,0))

    def warn(self,m):
        if m.regs[RDI] not in (0x43460d, 0x4413c9, 0x432be2) or self.tag == 57:
            return super().warn(m)

    def report(self,m):
        if m.regs[RCX] != 0x64b86d8:
            super().report(m)

    def release_owner(self,m):
        if self.connected:
            return super().release_owner(m)
        assert self.memory.read(m.regs[RDI],1) in (36,47)

    def sleep(self,m):
        if m.regs[RSI] == 0:
            return super().sleep(m)
        assert self.memory.read(STATE+16,1) == 0
        assert self.memory.read(STATE+0x68,1) == 2
        self.events.append(f'retry{m.regs[RSI]}.{m.regs[RDX]}')
        from bus import TIMER
        self.memory.put_bytes(m.regs[RDI], words(0,TIMER) + bytes(0x60))
        self.memory.write(TIMER,8,2)
        self.attempt += 1

    def poll_timer(self,m):
        m.regs[RAX] = int(self.pending)
        self.pending = False
        if self.connected:
            assert self.memory.read(self.shared+0x38,8) == 1

    def step(self, op):
        m = self.machine
        pc = self.pc = op.va
        r = m.regs
        read = self.memory.read
        put = self.memory.put_bytes
        if pc == 0x5a826b5 and self.initial:
            self.initial = False
            self.tag = None
            self.live_pair = self.memory.bytes_at(F+0x2d70,16)
            put(F+0x118, words(CFG,STATE))
            put(STATE, bytes(256))
            put(CFG, bytes(256))
            put(CFG+16, bytes([self.fixed]))
            put(RNG, words(1,1) + words(*self.random) + words(0))
            if self.fixed:
                self.snapshot()
        if pc in (0x5a84ac8,0x5a84b4c):
            return self.insn(op)
        if pc == 0x5a84dba:
            # Uncontended lock xadd [rcx], rax. The following AND overwrites flags.
            assert r[RCX] == CFG+24
            prev = read(r[RCX],8)
            put(r[RCX], words((prev+r[RAX]) % (1 << 64)))
            r[RAX] = prev
            return op.next
        if pc == 0x5a84c65:
            self.events.append('snapshot')
            assert self.fixed or read(CFG+24,8) == 16
        if pc == 0x564605a:
            self.insn(op)
            # Supply the already initialized thread-local word buffer.
            r[RAX] = RNG
            return 0x5646080
        if pc == 0x5a8a3d0:
            self.events.append('draw')
        if pc in (0x5a859aa,0x5a85664):
            assert read(STATE+16,1) == 1
            self.events.append('attempt' if pc == 0x5a85664 else 'failed')
        if pc == 0x5a860ec:
            assert r[RBP] == ip(self.current)
            assert read(STATE+0x68,1) == 0
            self.events.append('live'+str(self.current))
            self.connected = True
        if pc == 0x5a861e2:
            assert read(F+0x1a0,4) == ip(self.current)
            assert read(F+16,8) == 0
            self.shared = r[RBP]
            if self.index+1 < len(self.configs):
                self.memory.write(self.shared+0x50,1,1)
                return 0x5a86db9
            put(F+0x2d70,self.live_pair)
        if pc == 0x5a8511a:
            self.index += 1
            self.attempt = 0
            self.connected = False
            self.tag = None
        if pc in (0x5a869dd, 0x5a87a35):
            self.pending = self.wait
        return super().step(op)

    def drive(self, pc, args):
        for _ in range(64):
            val = self.raw_run(pc,args)
            assert val & 255 == 1
            state = self.memory.read(F+0x1a5,1)
            self.events.append('state'+str(state))
            assert state in (3,7)
        raise AssertionError('resumption limit')

    def search(self, configs, script, fixed=0, wait=0, chain=2, mapping=(), random=(0,)*32):
        self.script, self.configs, self.wait = script, configs, wait
        self.mapping, self.random, self.chain = mapping, random, chain
        self.connected = self.resuming = False
        self.index = self.attempt = 0
        try:
            out = self.trace_case(sample(1,stop='closed'), fixed)
        except Exception:
            print(configs, script, self.events[-16:])
            raise
        assert out[0] == 'stop' and self.index+1 == len(self.configs)
        return out[-1]


if __name__ == '__main__':
    run = Search(load_image())
    for cfg, plan, fixed, wait in [
        ([([1],0,0)],['s'],1,0), ([([1,2],0,1)],['fms'],0,1),
        ([([1,2],1,0),([4],0,1)],['fs','ms'],0,1),
    ]:
        for mapping in ([(3,1),(4,0)], None):
            print(run.search(cfg,plan,fixed,wait,mapping=mapping))
