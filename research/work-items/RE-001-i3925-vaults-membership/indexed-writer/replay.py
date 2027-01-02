"""Offline writer comparison from entry, with detached synthetic index and one leaf."""
import hashlib
import struct
import subprocess
import risk_position_update115 as cpu
from risk_position_update115 import RAX, RDI, RSI, RDX

if not __debug__:
    raise SystemExit("assertions required")
IMAGE = cpu.load_image()
CTX, USER, ROW, CTRL, ROOT = [cpu.HEAP_BASE + 4096*i for i in range(5)]
PARTS = [(CTX, 320), (ROW, 456), (CTRL-512, 592), (ROOT, 232)]


class Miss(Exception):
    pass


class Writer(cpu.Machine):
    def step(self, ins):
        if ins.va in (0x4472f3c, 0x447dbdc):
            raise Miss
        return super().step(ins)


def compare(m):
    if not (m.regs[RDX] == 20):
        raise AssertionError()
    a, b = (m.memory.bytes_at(m.regs[i], 20) for i in (RDI, RSI))
    m.regs[RAX] = ((a > b)-(a < b)) & 0xffffffff


def copy(m):
    dst, src, size = (m.regs[i] for i in (RDI, RSI, RDX))
    m.memory.put_bytes(dst, m.memory.bytes_at(src, size))
    m.regs[RAX] = dst


def build():
    vm = cpu.Machine(IMAGE)
    vm.real = {0x45927a0}
    mem = vm.memory
    for i in range(96):
        key = bytes((i*13+j*31)%256 for j in range(20))
        mem.put_bytes(USER, key)
        x, y = 314159+i*7919, 2**63+i*3571
        h = vm.run(0x4717440, {RDI:x, RSI:y, RDX:USER})
        tag, start = h >> 57, h & 63
        idx = i%3
        for depth in range(4):
            pos = (start+8*depth*(depth+1)) & 63
            slot = (pos+15) & 63
            for credit in (0, 1):
                for mode in ('insert', 'duplicate', 'miss'):
                    ledger = bytearray(320)
                    struct.pack_into('<9Q', ledger, 96, 3, ROW, 3, CTRL, 63, 8, 2, x, y)
                    struct.pack_into('<3Q', ledger, 296, ROOT, 0, 1)
                    rows = bytearray(bytes(range(152))*3)
                    off = idx*152
                    rows[off+128:off+148] = key
                    other = (idx+1)%3
                    rows[other*152+128:other*152+148] = key
                    rows[other*152+128+i%20] ^= 1
                    edge = 2**63-1 if credit else -2**63
                    struct.pack_into('<q', rows, off+72, edge if i%2 else i)
                    slots = [0]*64
                    slots[pos], slots[slot] = other, idx
                    ctrl = bytearray([128]*64)
                    ctrl[pos] = tag
                    ctrl[(pos+1)%64] = 255
                    ctrl[slot] = tag if mode != 'miss' else 255
                    table = struct.pack('<64Q', *slots[::-1])+ctrl+ctrl[:16]
                    leaf = bytearray(232)
                    leaf[8:28] = key if mode == 'duplicate' else bytes([255])*20
                    leaf[230] = 1
                    yield struct.pack('<BQ', credit, i+1)+key+ledger+rows+table+leaf


def execute(inputs, patches=None):
    vm = Writer(IMAGE, patches=patches)
    vm.real = {0x45927a0, 0x4717440, 0x3ee6740, 0x4717ed0, 0x3708fc0, 0x3506430}
    mem = vm.memory
    outputs = []
    for data in inputs:
        mem.reset(0x6000)
        credit, units = struct.unpack_from('<BQ', data)
        key = data[9:29]
        mem.put_bytes(USER, key)
        offset = 29
        for addr, size in PARTS:
            mem.put_bytes(addr, data[offset:offset+size])
            offset += size
        event = bytearray(17)

        def report(m):
            if not (not event[0] and m.regs[RDI] == 0):
                raise AssertionError()
            if not (m.regs[RSI] == (0x648b9c0 if credit else 0x648ba50)):
                raise AssertionError()
            row = ROW+152*((units-1)%3)
            event[:] = b'\1'+mem.bytes_at(row+72, 8)+mem.bytes_at(CTX+312, 8)

        vm.slots = {0x64e4ea8:report, 0x64dfb50:compare, 0x64df568:copy, 0x64df508:copy}
        mem.statics.update({slot:slot for slot in vm.slots})
        try:
            vm.run(0x4472ea0 if credit else 0x447db40, {RDI:CTX, RSI:USER, RDX:units})
            status = int(mem.read(CTX+312, 8) != 1)
        except Miss:
            status = 2
        outputs.append(bytes([status])+event+b''.join(mem.bytes_at(*part) for part in PARTS))
    return outputs, vm


inputs = list(build())
expected, vm = execute(inputs)
if not ({0x47175aa, 0x3ee6851, 0x4717f88, 0x44730cd, 0x447dd6d} <= vm.seen):
    raise AssertionError()
actual = subprocess.check_output(['work/vleaf/indexed'], input=b''.join(inputs))
if not (actual == b''.join(expected)):
    raise AssertionError()
print(cpu.SHA256, len(inputs), 'cases', len(actual), 'equal bytes', hashlib.sha256(actual).hexdigest())
print('duplicate, inserted, vacant stops', [sum(o[0] == s for o in expected) for s in range(3)])
print('overflow events', sum(o[1] for o in expected))
for va, old, new in [(0x4472ed9, 0x98, 0xa0), (0x447db80, 0xa0, 0x98)]:
    if not (vm.read_code(va, 1) == bytes([old])):
        raise AssertionError()
    mutant, _ = execute(inputs, {va:new})
    changed = sum(a != b for a,b in zip(expected, mutant))
    if not (changed):
        raise AssertionError()
    print(hex(va), hex(old), '->', hex(new), changed, 'different snapshots')
