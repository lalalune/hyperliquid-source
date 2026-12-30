"""Static schema call closure and independent fragment oracle."""
import hashlib
import json
from pathlib import Path
import runpy
import subprocess
import sys

support = runpy.run_path(str(Path(__file__).parent.parent/'metadata-dispatch/check.py'))
image, ends = support['load']()
batch = support['batch']
start = 0x2bc1520


def body(a):
    return support['body'](image, ends, a, ends[a])


parent = body(0x2bc1e40)
writer = body(start)
present = body(0x226a660)
nil = body(0x226a420)
formatter = body(0x2eabb50)
slot = 0x64e4d08
info, target, pos = image.relocs()[slot]
print('rela.dyn', hex(pos), image.data[pos:pos+24].hex(), hex(target))
assert (info,target) == (8,0x2eabb50)


def expect(rows, a, text):
    i = rows[a]
    assert i.mnemonic+' '+i.op_str == text, hex(a)


expect(parent,0x2bc212c,'mov rsi, qword ptr [r14 + 0x128]')
expect(parent,0x2bc213b,'call 0x2bc1520')
expect(writer,0x2bc1531,'mov r14, rsi')
for rows,a in [(writer,0x2bc1660),(present,0x226a69a)]:
    i = rows[a]
    assert i.bytes[:2] == b'\xff\x15' and a+i.size+i.disp == slot
    expect(rows,a-13,'mov esi, 0x2a')
    expect(rows,a-8,'mov ecx, 0x14')
    expect(rows,a-3,'xor r8d, r8d')
    expect(rows,a+12,'call 0x25e8750')
assert nil[0x226a454].bytes.hex() == 'c60431c0'
assert formatter[0x2eabb62].bytes.hex() == '66c7073078'
for a in [0x2eabb89,0x2eabbaa]:
    i = formatter[a]
    assert a+i.size+i.disp == 0x455d40
digits = image.get(0x455d40,16)
print('digits',digits.hex())
assert digits == b'0123456789abcdef'

r, = (r for r in json.loads((batch/'records.json').read_text(encoding="utf-8"))['records'] if r['start']==start)
assert r['end']==ends[start]==0x2bc17b8
size = ends[start]-start
offset = r['source_offset']
src = (batch/'bodies.bin').read_bytes()[offset:offset+size]
dst = image.get(start,size)
for data,key in [(src,'source'),(dst,'target')]:
    digest = hashlib.sha256(data).hexdigest()
    assert digest == r[key+'_body_sha256']
    print(key,digest)
placed = bytearray(src)
labels = []
covered = set()
for rel in r['relocations']:
    off = rel['offset']
    dest = int(rel['destination'],16)
    i, = (i for i in writer.values() if i.address+i.size == start+off+4)
    assert rel['addend']==-4 and off not in covered
    covered.add(off)
    if rel['type']==4:
        assert i.bytes[0]==0xe8 and i.operands[0].imm==dest in ends
    elif rel['type']==9:
        assert i.address==0x2bc1660 and dest==slot
        assert int(rel['function'],16)==target
    else:
        assert rel['type']==2 and i.mnemonic=='lea' and 'rip' in i.op_str
        assert i.address+i.size+i.disp==dest
        length = writer[i.address+i.size]
        assert length.op_str.startswith('edx,')
        label = image.get(dest,length.operands[1].imm)
        assert label==rel['value'].encode()
        labels.append(label)
    print(hex(i.address),rel['type'],hex(dest),rel.get('value','call'))
    placed[off:off+4] = (dest-start-off-4).to_bytes(4,'little',signed=True)
assert len(covered)==22 and placed==dst
print('raw equal',sum(a==b for a,b in zip(src,dst)),'of',size,'placed equal',size)
assert labels[2:]==[b'deployer',b'oracle_updater',b'fee_recipient']
for a,jump,other in [(0x2bc169c,0x2bc16d7,0x2bc16dd),(0x2bc1711,0x2bc173f,0x2bc1745)]:
    assert writer[a].mnemonic=='cmp' and writer[a].operands[1].imm==1
    expect(writer,a+8,f'jne {jump:#x}')
    expect(writer,a+23,'call 0x226a660')
    expect(writer,other,'call 0x226a420')
    assert writer[a+10].disp==writer[a].disp+1
offsets = [writer[a].disp for a in [0x2bc163b,0x2bc16a6,0x2bc171b]]
assert offsets == [0x70,0x85,0x9a]


def oracle(row, keyed, tags=(1,), order=offsets, trim=False):
    buf = bytearray()
    for n,off in enumerate(order):
        if keyed:
            name = labels[n+2]
            buf.extend(bytes([0xa0+len(name)])+name)
        if n and row[off-1] not in tags:
            buf.append(nil[0x226a454].bytes[-1])
        else:
            text = row[off:off+20].hex().encode()
            if trim:
                text = text.lstrip(b'0')
            buf.extend(bytes([0xd9,len(text)+2])+b'0x'+text)
    return buf.hex()


rows = []
for v in range(256):
    for a,b in [(v,1),(1,v),(v,v),(0,0)]:
        row = bytearray(0xae)
        for j in range(0x70,0xae):
            row[j] = (v+j-0x70)%256
        row[0x84],row[0x99] = a,b
        rows.append(row)
result = subprocess.run([sys.argv[1]],input=b''.join(rows),stdout=subprocess.PIPE,check=True)
actual = result.stdout.decode().splitlines()
assert len(actual)==2*len(rows)
pairs = [(row,m) for row in rows for m in (0,1)]
assert actual==[oracle(row,m) for row,m in pairs]
print(len(actual),'wire outputs passed',hashlib.sha256(result.stdout).hexdigest())
for label,kwargs in [('nonzero',dict(tags=range(1,256))),('swap',dict(order=[0x70,0x9a,0x85])),
                     ('trim',dict(trim=True))]:
    count = sum(oracle(row,m,**kwargs)!=out for (row,m),out in zip(pairs,actual))
    assert count
    print(label,count,'mismatches')
