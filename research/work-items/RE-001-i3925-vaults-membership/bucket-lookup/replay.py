"""Compare bucket end addresses and reverse indices with interpreted #115 instructions."""
import hashlib
import struct
import subprocess
import risk_position_update115 as cpu
from risk_position_update115 import RDI, RSI, RDX

if not __debug__:
    raise SystemExit("assertions required")
IMAGE = cpu.load_image()
CTX, KEY, ROW, CTRL, ARGS = [cpu.HEAP_BASE + 4096*i for i in range(5)]
key = bytes(range(20))


def case(n, start, tag, depth, lane, changed, mode):
    h = (tag << 57) | start
    ledger = bytearray(136)
    struct.pack_into('<4Q', ledger, 104, ROW, 3, CTRL, n-1)
    rows = bytearray(key.rjust(148, b'!') + bytes(4))*3
    rows[128+changed] ^= 1
    rows[152+128+(changed+1)%20] ^= 2
    slots = [0]*n
    ctrl = bytearray([128]*n)
    pos = (start+8*depth*(depth+1)) % n
    ctrl[(pos+((lane+1)%16))%n] = 255
    if lane and lane != 15:
        ctrl[pos] = tag
        slots[pos] = 1
    idx = (pos+lane)%n
    ctrl[idx] = tag
    slots[idx] = dict(hit=2, miss=0, invalid=3)[mode]
    if lane >= 2:
        ctrl[(pos+1)%n] = 255
    table = struct.pack('<%dQ'%n, *slots[::-1])+ctrl+ctrl[:16]
    return struct.pack('<Q', h)+ledger+key+rows+table


class Bounds(Exception):
    pass


def bounds(m):
    if not (m.regs[RDI] == m.regs[RSI] == 3):
        raise AssertionError()
    raise Bounds


def replay(inputs, patches=None):
    vm = cpu.Machine(IMAGE, patches=patches)
    mem = vm.memory
    vm.slots = {0x64df620: bounds}
    mem.statics[0x64df620] = 0x64df620
    results = []
    for data in inputs:
        mem.reset(0x10000)
        h, = struct.unpack_from('<Q', data)
        n = (len(data)-636)//9
        mem.put_bytes(CTX, data[8:144])
        mem.put_bytes(KEY, data[144:164])
        mem.put_bytes(ROW, data[164:620])
        mem.put_bytes(CTRL-8*n, data[620:])
        mem.put_bytes(ARGS, struct.pack('<3Q', KEY, ROW, 3))
        try:
            end = vm.run(0x3ee6740, {RDI:CTX+120, RSI:h, RDX:ARGS})
            index = mem.read(end-8, 8) if end else 0
        except Bounds:
            end, index = (1<<64)-1, 0
        results.append(struct.pack('<QQ', end, index))
    return results, vm


cases = [case(n, start, tag, depth, lane, i%20, mode)
         for n in (16, 32, 64, 128)
         for start in (0, n-1, n-7)
         for depth in range(n//16)
         for tag in (0, 63, 127)
         for i, lane in enumerate(range(16), depth*16+start)
         for mode in ('hit', 'miss', 'invalid')]
expected, vm = replay(cases)
if not ({0x3ee6869, 0x3ee6829, 0x3ee6807, 0x3ee681a, 0x3ee6851} <= vm.seen):
    raise AssertionError()
actual = subprocess.check_output(['work/vleaf/bucket'], input=b''.join(cases))
if not (actual == b''.join(expected)):
    raise AssertionError()
print(cpu.SHA256, len(cases), 'cases', len(actual), 'equal bytes', hashlib.sha256(actual).hexdigest())
for va, old, new in [(0x3ee674a, 57, 58), (0x3ee67ef, 0x90, 0x91), (0x3ee67dc, 128, 127)]:
    if not (vm.read_code(va, 1) == bytes([old])):
        raise AssertionError()
    outputs, _ = replay(cases, {va:new})
    changed = sum(a != b for a,b in zip(expected, outputs))
    if not (changed):
        raise AssertionError()
    print(hex(va), hex(old), '->', hex(new), changed, 'differences')
