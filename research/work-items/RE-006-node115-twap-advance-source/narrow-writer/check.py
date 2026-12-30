"""Full unaligned extents. Resolve numeric references by content and multiplicity."""
import json
from pathlib import Path
import runpy
import subprocess
import sys
from collections import defaultdict

p = Path(__file__).resolve().parent
w = Path(sys.argv[1])
obj = w/'a.o'
c = runpy.run_path(str(p.parent/'start-tracker/check.py'))['c']
digest, get = c['digest'], c['get']
va, n = 0x5182b60, 1202
target = get(va,n)
refs = defaultdict(list)
slots = []
for i in c['decode'](va,n):
    if '[rip ' in i.op_str:
        dest = i.address+i.size+i.disp
        if i.mnemonic == 'call':
            slots.append(dest)
        elif dest < 0x1000000:
            length = 2048 if dest == 0x91b7c0 else i.operands[-1].size
            refs[get(dest,length)].append((i.address,dest))
    elif i.mnemonic=='call':
        assert i.operands[0].imm == 0x63f0a50
assert slots == [0x64df480,0x64df508,0x64df830,0x64e1890,0x64df830,0x64df848,0x64df498,0x64df4a0]
for slot,addr in [(slots[0],0x6355830),(slots[-2],0x141e264),(slots[-1],0x635de30)]:
    c['relative'](slot,addr)
line, = [r for r in c['rels'] if r.startswith(f'{slots[1]:016x} ')]
assert 'GLOB_DAT' in line and 'memcpy@GLIBC_2.14' in line
print(line)

def dump(*args):
    return subprocess.check_output(['objdump',*args,obj],text=True)

def section(name):
    subprocess.run(['objcopy','-O','binary','-j',name,obj,w/'part'],check=True)
    return (w/'part').read_bytes()

print(dump('--version').splitlines()[0],digest(obj.read_bytes()))
sec = '.text.describe'
raw = section(sec)
assert len(raw)==1095
print(dump('-drw','-Mintel','-j',sec).split('Disassembly')[1].rstrip())
syms = {}
for line in dump('-t').splitlines():
    f = line.split()
    if len(f)>=5 and f[-3].startswith('.rodata'):
        syms[f[-1]] = (f[-3],int(f[0],16))
rel = []
controls = 0
for line in dump('-r','-j',sec).split('OFFSET')[1].splitlines()[1:]:
    if not line.strip():
        continue
    off,kind,expr = line.split()
    off = int(off,16)
    assert expr.endswith('-0x0000000000000004') and raw[off:off+4]==bytes(4)
    r = dict(offset=off,kind=kind,expression=expr)
    rel.append(r)
    symbol = expr.split('-')[0]
    if symbol in syms:
        name,start = syms[symbol]
        length = 2048 if 'SCALE' in name else int(name.split('cst')[1])
        data = section(name)[start:start+length]
        site,dest = refs[data].pop(0)
        assert len(data)==length and data==get(dest,length)
        bad = bytearray(data)
        bad[-1]^=1
        assert bad!=get(dest,length)
        controls+=1
        r.update(target_use=site,data_va=dest,length=length,sha256=digest(data))
        print(hex(off),hex(site),hex(dest),length,digest(data))
assert not any(refs.values()) and controls==17 and len(rel)==29
record = dict(component='orderbook',label='TWAP narrow detail',dependency=None,
    start=va,end=va+n,size=n,target_sha256=digest(c['data']),target_body_sha256=digest(target),
    source_sha256=digest((p/'writer.rs').read_bytes()),section=sec,offset=0,source_size=len(raw),
    compiler_hex=raw.hex(),compiler_body_sha256=digest(raw),raw_equal=False,
    raw_equal_positions=None,relocations=rel)
(w/'candidate.json').write_text(json.dumps(record,indent=2)+'\n', encoding="utf-8")
print('different extents',len(raw),n,'numeric references and mutations',controls)
