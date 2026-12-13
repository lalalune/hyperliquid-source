"""Static scalar interpretation of ABCI timing paths on synthetic timestamps."""
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[2] / 'tools'))
import bole_rate115 as x
from byte_progress import require

SAMPLER = x.HEAP_BASE + 0x100
BLOCK = x.HEAP_BASE + 0x1100
START, STOP = 0x5a6e868, 0x5a6e918
FINISH, DIFF = 0x51c9a70, 0x162a290
EMPTY = 1 << 63
TAGS = {0: 0x64a3648, 0x260: 0x64a3618, 0x4c0: 0x64a3630}


def signed(word, bits):
    return (word ^ (1 << (bits-1))) - (1 << (bits-1))


class Timing(x.Machine):
    def __init__(self, im, patches=None):
        super().__init__(im, patches)
        self.memory.statics = im.relative().copy()
        self.real = {DIFF}
        self.slots = {0x1629690: self.now, 0x1547530: self.observe}
        self.calls = {0x4e3d2c0: self.write, 0x14c3950: self.open,
                      0x1533e80: self.flush, 0x14c4d00: self.release}
        # BOLE cannot decode signed one-operand IMUL. Bind this single
        # instruction only after checking its entire opcode and ModRM.
        require(self.read_code(0x162a39a, 3) == b'\x48\xf7\xea', 'signed rdx multiply')
        self.cache[0x162a39a] = x.Insn(0x162a39a, 3, 'imul_rdx')
        for start, end in [(FINISH, 0x51c9cad), (START, STOP), (DIFF, 0x162a42b)]:
            pc = start
            while pc < end:
                if pc not in self.cache:
                    self.cache[pc] = x.decode(self.read_code, pc)
                pc = self.cache[pc].next
            require(pc == end, 'instruction boundary')

    def step(self, row):
        if row.va == DIFF:
            self.pairs.append(tuple(self.memory.bytes_at(self.regs[i],12) for i in (x.RDI, x.RSI)))
        if row.op == 'imul_rdx':
            product = signed(self.regs[x.RAX], 64) * signed(self.regs[x.RDX], 64)
            self.regs[x.RAX] = product & x.MASK[8]
            self.regs[x.RDX] = (product >> 64) & x.MASK[8]
            self.of = self.cf = signed(self.regs[x.RAX], 64) != product
            return row.next
        if row.va in (0x51c9b4f, 0x51c9bc7, 0x5a6e8b2):
            # No REX.W. BOLE normally treats CVTSI2SD as signed qword.
            require(row.op == 'cvtsi2sd' and row.size == 4, 'signed dword conversion')
            self.set_low(row.a[1], x.to_bits(float(signed(self.get(row.b, 4), 32))))
            return row.next
        return super().step(row)

    def now(self, m):
        self.events.append('clock')
        m.memory.put_bytes(m.regs[x.RDI], self.clock)

    def observe(self, m):
        offset = m.regs[x.RDI] - self.base
        require(m.regs[x.RSI] == 1 and m.regs[x.RDX] == TAGS[offset], 'observer operands')
        self.events.append([offset, m.xmm[0] & x.MASK[8]])

    def write(self, m):
        require(m.regs[x.RDI] == SAMPLER+0x720, 'writer')
        require(m.memory.bytes_at(m.regs[x.RSI], 12) == self.clock, 'write timestamp')
        self.events.append('handoff')
        self.record = m.memory.bytes_at(m.regs[x.RDX], 56)

    def open(self, m):
        require(m.regs[x.RDI] == SAMPLER+0x768, 'stream')
        self.events.append('writer')
        m.regs[x.RAX] = BLOCK+0x100

    def flush(self, m):
        require(m.regs[x.RDI] == BLOCK+0x100, 'flush')
        self.events.append('flush')
        m.regs[x.RAX] = self.error

    def release(self, m):
        require(m.memory.read(m.regs[x.RDI], 8) == self.error, 'I/O error slot')
        self.events.append('drop')

    def begin(self, previous, now):
        self.events = []
        self.pairs = []
        self.memory.reset(0x2000)
        self.regs = [x.POISON]*16
        sp = x.STACK_TOP-0x2000
        self.regs[x.RSP] = sp
        self.base = sp+0x578
        self.memory.put_bytes(sp+0x60, now)
        self.memory.put_bytes(sp+0xd48, previous)
        pc = START
        for _ in range(256):
            if pc == STOP:
                break
            self.seen.add(pc)
            self.steps += 1
            pc = self.step(self.cache[pc])
        require(pc == STOP and self.regs[x.RSP] == sp, 'begin slice')
        return self.events, self.memory.bytes_at(sp+0xd48,12)

    def finish(self, anchor, descriptor, now, delay, enabled, failed):
        self.events, self.record = [], None
        self.pairs = []
        self.clock = now
        self.error = BLOCK+0x200 if failed else 0
        self.base = SAMPLER
        self.memory.reset(0x2000)
        self.memory.put_bytes(BLOCK, descriptor)
        self.memory.put_bytes(SAMPLER+0x7d0, anchor)
        self.memory.write(SAMPLER+0x768, 8, 0 if enabled else EMPTY)
        self.run(FINISH, {x.RDI: SAMPLER, x.RSI: BLOCK, x.RDX: int(delay)})
        require(self.memory.bytes_at(SAMPLER+0x7d0,12) == anchor, 'anchor overwritten')
        return self.events, self.record
