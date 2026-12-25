"""Offline RE-010 #3914 caller and data comparison, Linux x86-64."""
import hashlib
import re
import struct
import subprocess
import sys
from pathlib import Path

from elftools.elf.elffile import ELFFile

assert __debug__
w = Path(sys.argv[1])
target = Path('artifacts/node/115/hl-node').read_bytes()
sha = lambda b: hashlib.sha256(b).hexdigest()
assert sha(target) == 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
print('RE-010 #3914 #115', sha(target))
exe = ELFFile((w/'linked').open('rb'))
def data(addr, size):
    offset, = exe.address_offsets(addr, size)
    exe.stream.seek(offset)
    return exe.stream.read(size)

def symbol(name):
    sym, = [s for s in exe.get_section_by_name('.symtab').iter_symbols()
            if s.name.startswith('_ZN6linked') and name in s.name]
    return sym['st_value'], sym['st_size']

def fde(va, start, length):
    delta, extent = struct.unpack_from('<iI', target, va + 8)
    assert (va + 8 + delta, extent) == (start, length)
    print('FDE', hex(va), hex(start), length)

def destination(buf, start, field):
    return start + field + 4 + struct.unpack_from('<i', buf, field)[0]

def mutate(b, i):
    return b[:i] + bytes([b[i] ^ 1]) + b[i+1:]

objects = sorted(w.glob('linked.linked.*.rcgu.o'))
relocs = subprocess.check_output(['objdump','-rC',*objects],text=True)
helper, size = symbol('10event_hash')
print('event_hash', hex(helper), size, data(helper,size).hex())
fde(0x1297afc,0x421dc00,1393)
fde(0x132dc48,0x51ca4e0,740)
for start, length, frame, call in [(0x51fbe10,344,0xf621d8,0x51fbe8e),
                                  (0x51fc5d0,378,0xf62228,0x51fc656),
                                  (0x51fc750,405,0xf62278,0x51fc7c8)]:
    fde(frame,start,length)
    name = f'log_{start:x}'
    addr, n = symbol(name)
    assert n == length
    original = target[start-4096:start-4096+n]
    built = data(addr,n)
    print('target',original.hex())
    print('source',hex(addr),built.hex())
    block, = re.findall(r'RELOCATION RECORDS FOR \[\.text\.[^\n]*'+name+r'[^\n]*\n(.*?)\n\n',relocs,re.S)
    fields = [(int(i,16),k,v) for i,k,v in re.findall(r'^([0-9a-f]+)\s+R_X86_64_(\w+)\s+(.+)$',block,re.M)]
    assert [k for i,k,v in fields] == ['GOTPCREL','PLT32','PC32','PC32','PC32','PLT32','PC32','GOTPCREL']
    mask = set()
    for j,(i,k,v) in enumerate(fields):
        assert v.endswith('-0x0000000000000004') and i+4 <= n
        mask.update(range(i,i+4))
        t,s = destination(original,start,i),destination(built,addr,i)
        print(hex(i),k,v,hex(t),hex(s))
        if j == 1:
            assert 'event_hash' in v and start+i-1 == call
            assert original[i-1] == built[i-1] == 0xe8 and (t,s) == (0x421dc00,helper)
            assert destination(mutate(built,i),addr,i) != helper
        if j == 5:
            assert (t,s) == (0x51ca4e0,symbol('4send')[0])
        if 2 <= j <= 4:
            assert t == [0x451210,0x450170,0x7cab68][j-2]
            width = 2048 if j == 4 else 16
            b = data(s,width)
            assert b == target[t:t+width] and mutate(b,width-1) != target[t:t+width]
            print('data',width,sha(b))
    diff = [i for i in range(n) if original[i]!=built[i]]
    print('raw',n-len(diff),'of',n,'outside fields',n-len(mask),'mismatch',sorted(set(diff)-mask))
    assert len(mask)==32 and set(diff)<=mask
    assert any(mutate(built,0)[i]!=original[i] for i in range(n) if i not in mask)
print('PASS three direct edges, opcode, displacement and final data byte controls')
