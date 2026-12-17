"""RE-005 #3912. Compare fixed-width signatures under both #115 writers."""
import hashlib
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
import action_wire_signing_digest_115 as model

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
BUILD = ROOT / 'work/action-wire-115/signature-rmp'
TARGET = ROOT / 'artifacts/node/115/hl-node'
ENTRIES = {'collection': 0x46e1500, 'sequence': 0x53d7120}
PARENTS = {0x46e1500: (0x419f340, 0x419f430, 0x419f469),
           0x53d7120: (0x527bc60, 0x527bd28, 0x527bd59)}
SUCCESS = 0x8000000000000004
ACT, OUT = model.ACT, model.OUT
RDI, RSI, RDX = model.RDI, model.RSI, model.RDX


def need(ok, why):
    if not ok:
        raise ValueError(why)


def sha(blob):
    return hashlib.sha256(blob).hexdigest()


class Writer:
    """Interpret the full serializer and callees. Only model allocation and libc copies."""
    def __init__(self, image, alloc=None):
        self.image = image
        self.cpu = cpu = model.Machine(image)
        cpu.memory.statics.update(image.relative())
        if alloc is None:
            need(image.relative()[0x64dfa60] == 0x6500098, 'feature cache')
            cpu.memory.statics[0x6500098] = 1
            alloc = [image.relative()[s] for s in (model.SLOT_ALLOC, model.SLOT_ALLOC_AL,
                                                   model.SLOT_REALLOC, model.SLOT_REALLOC_AL)]
        for addr in alloc[:2]:
            cpu.calls[addr] = cpu.slots[addr] = self.allocate
        for addr in alloc[2:]:
            cpu.calls[addr] = cpu.slots[addr] = self.reallocate
        for slot, name in model.glob_dat_names(image).items():
            if name in ('memcpy', 'memmove'):
                fake = 0xc0de0000 + slot
                cpu.memory.statics[slot] = fake
                cpu.slots[fake] = self.copy
        cpu.real = frozenset(image.fde_ends.keys() - cpu.calls.keys())

    @staticmethod
    def copy(cpu):
        dst, src, count = (cpu.regs[k] for k in (RDI, RSI, RDX))
        if count:
            cpu.memory.copy(dst, src, count)
        cpu.regs[model.RAX] = dst

    def allocate(self, cpu):
        need(self.state()[1] == 0, 'alloc with existing buffer')
        self.reserve(cpu, cpu.regs[RDI])

    def reallocate(self, cpu):
        addr, capacity, _ = self.state()
        need(capacity and cpu.regs[RDI] == addr, 'realloc address')
        self.reserve(cpu, cpu.regs[RSI])

    def reserve(self, cpu, size):
        addr, capacity, length = self.state()
        need(capacity < size < 65536, 'allocation size')
        self.requests.append((length, size))
        if len(self.requests) == self.fail:
            cpu.regs[model.RAX] = 0
            return
        new = self.heap
        self.heap += size
        if capacity:
            cpu.memory.copy(new, addr, capacity)
        cpu.regs[model.RAX] = new

    def state(self):
        cap, ptr, length = struct.unpack('<3Q', self.cpu.memory.bytes_at(self.vec, 24))
        need(length <= cap, 'length exceeds capacity')
        return ptr, cap, length

    def run(self, entry, records, named, cap, fail=0, parent=False, human=0, mode=0, pad=0x5a):
        cpu = self.cpu
        mem = cpu.memory
        mem.reset(0x40000)
        cpu.seen.clear()
        self.heap = model.HEAP_BASE + 0x20000
        self.requests = []
        self.fail = fail
        self.vec = vec = ACT + 0x600
        ser, data = ACT + 0x500, model.HEAP_BASE
        buf = model.HEAP_BASE + 0x10000 if cap else 1
        native = b''.join(r + bytes([pad])*7 for r in records)
        mem.put_bytes(data, native)
        mem.put_bytes(ser, struct.pack('<Q5B', vec, 0, 0, human, named, mode))
        mem.put_bytes(vec, struct.pack('<3Q', cap, buf, 0))
        mem.put_bytes(OUT, b'\xcc'*32)
        args = {RDI: OUT, RSI: data, RDX: ser}
        if parent:
            n = len(records)
            mem.put_bytes(ACT, struct.pack('<3Q', n, data, n))
            args = {RDI: OUT, RSI: ser, RDX: ACT}
            if entry == 0x46e1500:
                args.update({RDX: 0x7d39d4, model.RCX: 21, model.R8: ACT})
            entry = PARENTS[entry][0]
        cpu.run(entry, args)
        need(mem.bytes_at(data, len(native)) == native, 'modified input')
        ptr, capacity, length = self.state()
        result = struct.unpack('<3Q', mem.bytes_at(OUT, 24))
        if result[0] == SUCCESS:
            result = result[:1]
        return (mem.bytes_at(ptr, length) if length else b'', result, capacity, self.requests)
