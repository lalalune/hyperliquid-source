"""MIT. Static #115 settlement slice, both callees through return."""
import sys
import struct
import hashlib
import subprocess
from pathlib import Path
from collections import Counter
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'displaced-writes'))
from sequence import fixtures, lanes, IMAGE, CTX, USER, ROW, CTRL, ROOT, copy, compare, cpu

if not (__debug__):
    raise AssertionError()
minimum = -(1<<63)
maximum = (1<<63)-1


def cases():
    for i,data in enumerate(fixtures()):
        x,y,z = data[448:468],data[600:620],data[1761:1781]
        if not (len({bytes(k) for k in (x,y,z)}) == 3):
            raise AssertionError()
        for source,vault in ((z,x),(y,z),(z,z),(y,x),(y,y)):
            delta = [0,1,123,maximum][i%4]
            balance = [minimum,minimum+delta,minimum+delta-1 if delta else 0,maximum][i//4%4]
            yield (data[:320]+bytes(872)+struct.pack('<q',balance)+data[320:1752]
                   +source+vault+struct.pack('<q',delta))


def analyze(inputs, patches=None):
    vm = cpu.Machine(IMAGE,patches=patches)
    lanes(vm)
    vm.real = {0x45927a0,0x4717440,0x3ee6740,0x4717ed0,0x3ec8320,
               0x3708fc0,0x3506430,0x43bd550,0x3edb5d0,0x4472ea0,0x447db40}
    mem = vm.memory

    def report(m):
        kind = {0x447df09:1,0x44af15f:2,0x4473267:3,0x44af18e:4}[pc]
        if not (m.regs[cpu.RDI] == 0):
            raise AssertionError()
        if not (m.regs[cpu.RSI] == (0x648b9c0 if kind>=3 else 0x648ba50)):
            raise AssertionError()
        events.append(kind)

    vm.slots = {0x64dfb50:compare,0x64df568:copy,0x64df508:copy,0x64e4ea8:report}
    mem.statics.update({slot:slot for slot in vm.slots})
    mem.statics.update({0x64e6320:0x3edb5d0,0x64e7170:0x447db40})
    for data in inputs:
        mem.reset(0xc000)
        events = []
        stack = cpu.STACK_TOP-512
        vm.regs = [cpu.POISON]*16
        vm.regs[cpu.RSP] = stack
        vm.regs[cpu.R15] = CTX
        vm.regs[cpu.RBP] = USER
        vm.regs[cpu.R13] = int.from_bytes(data[-8:],'little')
        mem.put_bytes(CTX,data[:1200])
        mem.put_bytes(ROW,data[1200:1808])
        mem.put_bytes(CTRL-512,data[1808:2400])
        mem.put_bytes(ROOT,data[2400:2632])
        mem.put_bytes(stack+48,data[-48:-28])
        mem.put_bytes(USER+140,data[-28:-8])
        pc = 0x44aed88
        seen = set()
        steps = 0
        while pc != 0x44aedfc:
            steps += 1
            if not (steps < 50000):
                raise AssertionError()
            seen.add(pc)
            if pc not in vm.cache:
                vm.cache[pc] = cpu.decode(vm.read_code,pc)
            pc = vm.step(vm.cache[pc])
        if not ({0x44730cd,0x447dd6d,0x44aedac,0x44aedf5} <= seen):
            raise AssertionError()
        if not (vm.regs[cpu.RSP] == stack):
            raise AssertionError()
        yield (bytes(events)+bytes(3-len(events))+mem.bytes_at(CTX,1200)
               +mem.bytes_at(ROW,608)+mem.bytes_at(CTRL-512,592)+mem.bytes_at(ROOT,232))


inputs = list(cases())
raw = list(analyze(inputs))
print('events',sorted(Counter(tuple(r[:3]) for r in raw).items()))
expected = bytearray()
for r in raw:
    out = bytearray(r)
    if struct.unpack_from('<Q',r,115)[0] == 3:
        for pad in (116,148):
            start = 1203+304+pad
            out[start:start+4] = bytes([173])*4
    expected.extend(out)
wire = b''.join(inputs)
actual = subprocess.check_output(['work/vsettle'],input=wire)
for name,data in [('inputs',wire),('static',b''.join(raw)),('masked',expected),('Rust',actual)]:
    print(name,len(inputs),len(data),hashlib.sha256(data).hexdigest())
print('raw differences',sum(a!=b for a,b in zip(actual,b''.join(raw),strict=True)))
if not (actual == expected):
    raise AssertionError(next((i,a,b) for i,(a,b) in enumerate(zip(actual,expected)) if a!=b))
for va in (0x44aedaf,0x44aedf8):
    if not (cpu.Machine(IMAGE).read_code(va,1) == bytes([168])):
        raise AssertionError()
    changed = sum(x!=y for x,y in zip(raw,analyze(inputs,{va:160}),strict=True))
    if not (changed):
        raise AssertionError()
    print(hex(va),'aggregate store -8',changed,'changed')
