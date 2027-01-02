"""Interpret #115 on synthetic ledger allocations, never execute the image."""
import hashlib
import struct
import subprocess
import risk_position_update115 as cpu
from risk_position_update115 import RAX, RDI, RSI, RDX

if not __debug__:
    raise SystemExit("assertions required")
IMAGE = cpu.load_image()
CTX, USER, ROW, CTRL, ROOT = [cpu.HEAP_BASE + 4096*i for i in (0,1,2,5,6)]
PARTS = [(CTX, 320), (ROW, 8512), (CTRL-512, 592), (ROOT, 232)]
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
    for i in range(64):
        key = bytes((i*13+j*31)%256 for j in range(20))
        vm.memory.put_bytes(USER, key)
        x, y = 314159+i*7919, 2**63+i*3571
        h = vm.run(0x4717440, {RDI:x, RSI:y, RDX:USER})
        tag, start = h >> 57, h & 63
        for depth in range(4):
            for mode in ('empty','deleted','hit'):
                ctrl = bytearray([255]*64)
                lane = i%8
                n = 16*depth + lane
                slots = [0]*64
                rows = bytearray([0xad]*8512)
                for j in range(n+1):
                    group, offset = divmod(j,16)
                    slot = (start+8*group*(group+1)+offset)&63
                    if j == n and mode != 'hit':
                        if mode == 'deleted':
                            ctrl[slot] = 128
                        break
                    ctrl[slot] = tag if j == n else tag^1
                    slots[slot] = j
                    if j == n:
                        rows[j*152+128:j*152+148] = key
                        n += 1
                table = struct.pack('<64Q', *slots[::-1])+ctrl+ctrl[:16]
                ledger = bytearray(320)
                growth = 0 if mode == 'deleted' else 56-n
                struct.pack_into('<9Q', ledger, 96, 56, ROW, n, CTRL, 63, growth, n, x, y)
                struct.pack_into('<3Q', ledger, 296, ROOT, 0, 1)
                leaf = bytearray(232)
                leaf[8:28] = key if i%2 else bytes([255])*20
                leaf[230] = 1
                for credit in (0,1):
                    units = [0,1,123456,2**63-1][i//2%4]
                    yield struct.pack('<BQ',credit,units)+key+ledger+rows+table+leaf


def execute(inputs, patches=None):
    vm = cpu.Machine(IMAGE, patches=patches)
    vm.real = {0x45927a0,0x4717440,0x3ee6740,0x4717ed0,0x3ec8320,0x3708fc0,0x3506430}
    mem = vm.memory
    outputs = []
    for data in inputs:
        mem.reset(0x8000)
        credit, units = struct.unpack_from('<BQ', data)
        mem.put_bytes(USER, data[9:29])
        offset = 29
        for addr, size in PARTS:
            mem.put_bytes(addr, data[offset:offset+size])
            offset += size
        event = bytearray(17)

        def report(m):
            row = ROW+152*(mem.read(CTX+112,8)-1)
            event[:] = b'\1'+mem.bytes_at(row+72,8)+mem.bytes_at(CTX+312,8)

        vm.slots = {0x64e4ea8:report, 0x64dfb50:compare, 0x64df568:copy, 0x64df508:copy}
        mem.statics.update({slot:slot for slot in vm.slots})
        vm.run(0x4472ea0 if credit else 0x447db40, {RDI:CTX, RSI:USER, RDX:units})
        status = int(mem.read(CTX+312,8) != 1)
        outputs.append(bytes([status])+event+b''.join(mem.bytes_at(*part) for part in PARTS))
    return outputs, vm


if __name__ == '__main__':
    inputs = list(build())
    expected, vm = execute(inputs)
    raw = expected.copy()
    print("raw target sha256", hashlib.sha256(b"".join(raw)).hexdigest())
    if not ({0x3ec8574,0x4717f7f,0x44730cd,0x447dd6d,0x3ec838b} <= vm.seen):
        raise AssertionError()
    actual = subprocess.check_output(['work/vleaf/vacant'], input=b''.join(inputs))
    for i, data in enumerate(inputs):
        n = struct.unpack_from("<Q", data, 29+112)[0]
        if struct.unpack_from("<Q", expected[i], 18+112)[0] > n:
            out = bytearray(expected[i])
            for pad in (116,148):
                start = 338+152*n+pad
                out[start:start+4] = data[start+11:start+15]
            expected[i] = bytes(out)
    target = b''.join(expected)
    print("raw different bytes",sum(a!=b for a,b in zip(actual,b"".join(raw))))
    if not (actual == target):
        raise AssertionError(next((i,a,b) for i,(a,b) in enumerate(zip(actual,target)) if a!=b))
    print(cpu.SHA256, len(inputs), 'cases', len(actual), 'bytes after padding mask', hashlib.sha256(actual).hexdigest())
    for va, old, new in [(0x4717f20,0x1a,0x1b),(0x3ec847e,57,56)]:
        if not (vm.read_code(va, 1) == bytes([old])):
            raise AssertionError()
        mutant, _ = execute(inputs[:96], {va:new})
        changed = sum(a != b for a,b in zip(raw, mutant))
        if not (changed):
            raise AssertionError()
        print(hex(va), hex(old), '->', hex(new), changed, 'different snapshots of 96')
