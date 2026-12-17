"""Interpret the periodic caller including the ordinary same-pool slow read."""
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.with_name('RE-012-node115-visor-state-publication')))
from publication import BOX, Publication, Stop, require, x

RUNNER, ENGINE, TLS, WORKER, POOL = (BOX + i for i in (0x90, 0x2000, 0x6800, 0x6900, 0x6c00))
SHARED, COUNT = RUNNER + 0x6a8, RUNNER + 0xb50
LABEL = b'slow_abci_engine_read_increment'
LOCKS = {
    0x4fc4803: 'f0490fb10f',
    0x4fc4960: 'f0480fc107',
    0x4fc4b89: 'f0480fc107',
    0x5648457: 'f0410fb08d500b0000',
    0x56488b5: 'f0410fb08d500b0000',
}


def fields(raw):
    return raw[24:32]+raw[16:24], raw[32:40], raw[:16], raw[40:52]


class Reader(Publication):
    def __init__(self, im, patches=None):
        super().__init__(im, patches)
        self.real.update((0x5648400, 0x4e47060, 0x4f253f0, 0x4fc4770))
        del self.calls[0x5648400]
        self.calls.update({0x5aa1960: self.preflight, 0x5a39880: self.pool,
                           0x5c842e0: self.monotonic, 0x5c84210: self.elapsed})
        for va, encoded in LOCKS.items():
            size = len(encoded)//2
            require(self.read_code(va, size).hex() == encoded, 'atomic encoding')
            self.cache[va] = x.Insn(va, size, 'atomic')

    def preflight(self, m):
        a, b, location, _ = self.args()
        require(self.read(a,1) == self.read(b,1) == 0 and location == 0x649db00, 'TLS input')
        self.regs[x.RAX] = 0

    def pool(self, m):
        require(self.regs[x.RDI] == 0 and self.read(SHARED,8) == 16, 'pool lookup')
        self.regs[x.RAX] = TLS

    def monotonic(self, m):
        require(self.regs[x.RDI] == 1, 'monotonic selector')
        self.regs[x.RAX], self.regs[x.RDX] = 0, 0
        self.keep_rdx = True

    def elapsed(self, m):
        out, finish, start, _ = self.args()
        require(self.read(finish,12) == self.read(start,12) == 0, 'monotonic samples')
        self.memory.write(out,20,0)

    def clock(self, m):
        reader, counter = self.read(SHARED,8), self.read(COUNT,1)
        if 'wall' not in self.events:
            require((reader,counter) == (16,0), 'wall clock under shared guard')
            self.events.append('wall')
            self.store_bytes(self.regs[x.RDI], self.wall)
            # No further engine loads may contribute to this result.
            self.store_bytes(ENGINE, bytes([0xdd])*0x42c8)
        elif 'minute' not in self.events:
            require((reader,counter) == (0,1), 'counter after unlock')
            self.events.append('minute')
            self.store_bytes(self.regs[x.RDI], self.counter_time)
        else:
            super().clock(m)

    def enter(self):
        out, runner, key, length = self.args()
        require(runner == RUNNER and self.raw(key,length) == b'get_visor_state', 'slow read args')
        if 'read' in self.events:
            self.events.append('repeat')
            raise Stop
        self.events.append('read')
        self.out = out
        for at, width, value in (
            (RUNNER+0x118,8,0), (RUNNER+0x120,8,0), (RUNNER+0x128,4,0 if self.track else 10**9),
            (RUNNER+0x150,1,0), (SHARED,8,0), (RUNNER+0xb00,8,ENGINE),
            (RUNNER+0xb40,1,0), (RUNNER+0xb48,8,POOL), (TLS,8,WORKER), (WORKER+0x110,8,POOL),
        ):
            self.memory.write(at,width,value)
        self.store_bytes(COUNT, struct.pack('<4Q',0,60000,*self.before))
        for at, data in zip((0x10,0x28,0x10e8,0x60),self.inputs):
            self.store_bytes(ENGINE+at, data)

    def atomic(self, row):
        pc = row.va
        if pc in (0x4fc4960,0x4fc4b89):
            require(self.regs[x.RDI] == SHARED, 'shared release')
            old = self.read(SHARED,8)
            self.memory.write(SHARED,8,self.add_sub(old,self.regs[x.RAX],0,8,False))
            self.regs[x.RAX] = old
        else:
            at, width = ((self.regs[x.R15],8) if pc == 0x4fc4803
                         else (self.regs[x.R13]+0xb50,1))
            require(at == (SHARED if width == 8 else COUNT), 'cmpxchg address')
            self.add_sub(self.regs[x.RAX] & x.MASK[width],self.read(at,width),0,width,True)
            require(self.zf, 'uncontended acquisition or release')
            self.memory.write(at,width,self.regs[x.RCX])
        return row.next

    def step(self, row):
        pc = row.va
        if row.op == 'atomic':
            return self.atomic(row)
        if pc == 0x5648400:
            self.enter()
        elif pc == 0x4fc4770:
            out, ptr, _, _ = self.args()
            a,b,key = struct.unpack('<3Q',self.raw(ptr,24))
            tag,addr,size = struct.unpack('<3Q',self.raw(key,24))
            require(a == b == RUNNER and tag == 0 and self.raw(addr,size) == b'get_visor_state',
                    'closure inputs')
        elif pc == 0x4fc4c65:
            # Duration conversion and the inner lock observer end before the result moves.
            require(self.read(SHARED,8) == 0 and self.read(COUNT,1) == 0, 'inner unlock')
            return 0x4fc4d2c
        elif pc == 0x56485a2:
            # The counter reset happened. Stop short of constructing the timing map.
            stack = self.regs[x.RSP]
            name, n, first, second, due = struct.unpack('<QQddB', self.raw(stack+0x70,33))
            require(self.raw(name,n) == LABEL and (first,second,due) == (.01,.05,1), 'observer')
            require(self.read(COUNT+24,8) == 0, 'reset before record')
            self.events.append('reset')
            return 0x5648895
        elif pc == 0x5a396c9:
            require(self.read(COUNT,1) == self.read(SHARED,8) == 0, 'both unlocked')
            self.after = struct.unpack('<2Q', self.raw(COUNT+16,16))
            self.result = self.raw(self.out,64)
        return super().step(row)

    def sample(self, case, track, time, before):
        raw, formatted, stamp = case
        self.inputs, self.wall = fields(raw), raw[52:]
        self.counter_time, self.track, self.before = time, track, before
        snap, log, events = self.tick((None,formatted,stamp))
        require(self.result == raw, '64-byte state result')
        return self.after, events, self.result, snap, log
