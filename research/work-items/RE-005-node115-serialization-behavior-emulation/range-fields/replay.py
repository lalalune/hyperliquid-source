"""Static #115 Range field differential. Run from repository root."""
import sys
import struct
import hashlib, subprocess, capstone
from pathlib import Path
sys.path.insert(0, "tools")
import x86_115 as X

img = X.load_image()
rel = img.relative()
pad = rel[0x6407910]
integral = rel[0x64dfa00]
outer, inner, number = 0x1609100, 0x1607c70, 0x1608170
seen = set()

def run(values, flags, fail, patches=None):
    m = X.Machine(img, patches)
    m.real = {inner, number, pad, integral, 0x1686260, 0x167d950}
    mem = m.memory
    for slot in (0x6407910, 0x64dfa00, 0x6403300, 0x64031c0, 0x64dfad0, 0x64e00a0):
        mem.statics[slot] = rel[slot]
    arg, enum, data, fmt, vt, sink = [X.HEAP_BASE+i*256 for i in range(1,7)]
    mem.write(arg, 8, enum)
    mem.put_bytes(enum, struct.pack('<QII', 0, *values))
    mem.put_bytes(fmt, struct.pack('<QQQ', sink, vt, flags))
    mem.write(vt+24, 8, 0xf0000010)
    calls = []
    def write(cpu):
        assert cpu.regs[X.RDI] == sink
        calls.append(mem.bytes_at(cpu.regs[X.RSI], cpu.regs[X.RDX]).hex())
        cpu.regs[X.RAX] = int(len(calls) == fail)
    m.slots[0xf0000010] = write
    m.run(outer, {X.RDI:arg, X.RSI:fmt})
    seen.update(m.seen)
    return m.regs[X.RAX]&255, calls

assert (pad, integral) == (0x1686bd0, 0x167e9d0)
assert X.SHA256 == 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
print('RE-005 Linux x86-64 #115', X.SHA256)
print(sys.version.split()[0], 'capstone', capstone.__version__)
print(subprocess.check_output(['rustc','-V'], text=True).strip())
for path in ('src/bincode-fork/src/error.rs','tools/x86_115.py'):
    print(path, hashlib.sha256(Path(path).read_bytes()).hexdigest())
print('RELATIVE 0x6407910 ->', hex(pad), '0x64dfa00 ->', hex(integral))
modes = dict(compact=0, pretty=1<<23, lower=1<<25, upper=1<<26, lower_alt=0x2800000, upper_alt=0x4800000)
for slot, dest in [(0x6403300,inner),(0x64031c0,number),(0x64dfad0,0x167d950),(0x64e00a0,pad)]:
    assert rel[slot] == dest
    print("RELATIVE",hex(slot),hex(dest))
for va, literal in [(0x46aa1b,b"Rangeminmax"),(0x455d40,b"0123456789abcdef"),(0x450b60,b"0123456789ABCDEF"),(0x4790cd,b"0x")]:
    off = img.offset(va)
    assert img.blob[off:off+len(literal)] == literal
    print(hex(va),literal.hex())
cases, target = [], []
for values in ([0,0], [0,4294967295], [4294967295,1], [99,100], [10000,999999999]):
    for mode, flags in modes.items():
        status, writes = run(values, flags, 0)
        assert status == 0
        for fail in range(len(writes)+2):
            err, actual = run(values, flags, fail)
            assert err == int(0 < fail <= len(writes))
            assert actual == writes[:fail or None]
            cases.append(' '.join(map(str,[mode,fail,*values])))
            target.append(f"{err} {','.join(actual)}")
rust = subprocess.check_output([sys.argv[1]], input='\n'.join(cases)+'\n', text=True).splitlines()
for case, expected, got in zip(cases,target,rust,strict=True):
    assert expected == got, (case,expected,got)
    print(case,expected,got,sep='\t')
print('matched',len(cases),'failures',sum(row.startswith('1 ') for row in target))
md = capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
remaining = seen.copy()
for start in (outer,inner,number,integral,0x1686260,pad,0x167d950):
    _,end = img.exact_fde(start)
    offset = img.offset(start)
    body = img.blob[offset:offset+end-start]
    ins = list(md.disasm(body,start))
    assert sum(i.size for i in ins) == len(body)
    print(hex(start),hex(end),hashlib.sha256(body).hexdigest(),sum(i.address in seen for i in ins),'of',len(ins))
    for i in ins:
        if i.address in seen:
            remaining.remove(i.address)
            print(hex(i.address),i.bytes.hex(),i.mnemonic + (" " + i.op_str if i.op_str else ""))
assert not remaining
for va, old, new in [(0x1609195,8,12),(0x1609199,12,8),(0x16091ae,5,4)]:
    assert img.blob[img.offset(va)] == old
    bad = run([17,23],0,0,{va:new})
    assert bad != run([17,23],0,0)
    print('rejected',hex(va),old,new,bad)
