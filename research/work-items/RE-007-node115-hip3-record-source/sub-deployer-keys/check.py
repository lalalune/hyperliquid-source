"""Follow both relative tables to the strings actually passed to the writer."""
from pathlib import Path
import runpy, struct, subprocess, sys

s = runpy.run_path(str(Path(__file__).parents[1]/'metadata-dispatch/check.py'))
image, ends = s['load']()
ins = {}
for a in (0x2255a40,0x2bc8a50,0x2bc6090,0x25e7670,0x25e8750):
    ins.update(s['body'](image,ends,a,ends[a]))

def rip(a):
    i = ins[a]
    return a+i.size+i.disp

def table(a,n):
    base = rip(a)
    raw = image.get(base,n*4)
    print('table',hex(base),raw.hex())
    return [base+d for d in struct.unpack(f'<{n}i',raw)]

def string(a):
    start = a
    addr = length = None
    for _ in range(12):
        i = ins[a]
        if i.mnemonic=='lea' and i.op_str.startswith('rsi, [rip'):
            addr = rip(a)
        if i.mnemonic=='mov' and i.op_str.startswith('edx, '):
            length = i.operands[1].imm
        if i.mnemonic=='call' and i.op_str=='0x25e8750':
            value = image.get(addr,length)
            print('path',hex(start),hex(a),hex(addr),length,value.hex(),value)
            assert length < 256
            return (bytes([160+length]) if length<32 else bytes([217,length]))+value
        a = i.operands[0].imm if i.mnemonic=='jmp' else a+i.size
    raise ValueError(hex(start))

outer = table(0x2bc8a72,16)
inner = table(0x2bc60a7,8)
labels = [string(a) for a in outer[:-1]]
prefix = string(outer[-1])
children = [string(a) for a in inner]

import hashlib, json

for a, raw in {
    0x2255d56:'4c89fe',0x2255d5c:'e8ef2c9700',0x2bc8a5f:'0fb606',
    0x2bc8a62:'2c08',0x2bc8a67:'b90f000000',0x2bc8a6c:'0f43c8',
    0x2bc8b7e:'ba01000000',0x2bc8b83:'e8e8eaa1ff',0x2bc8bb7:'4c89fe',
    0x2bc8bbd:'e8ced4ffff',0x2bc60a4:'0fb60e',0x25e768f:'bd80000000',
    0x25e8766:'83fa20',0x25e8777:'b3d9'
}.items():
    assert ins[a].bytes.hex()==raw,hex(a)
assert outer[-1]==0x2bc8b75 and prefix==b'\xa8hip3Star'
assert len(set(outer))==16 and len(set(inner))==8
assert children[7]==labels[1] and children[1][:2]==b'\xd9\x20'

def compare(folder,start):
    p = s['items']/folder
    r, = (r for r in json.loads((p/'records.json').read_text(encoding="utf-8"))['records'] if r['start']==start)
    assert ends[start]==r['end']
    n = r['end']-start
    pos = r['source_offset']
    src = (p/'bodies.bin').read_bytes()[pos:pos+n]
    dst = image.get(start,n)
    print(folder,hex(start),r['source_body_sha256'])
    for name,b in [('source',src),('target',dst)]:
        assert hashlib.sha256(b).hexdigest()==r[name+'_body_sha256']
    buf = bytearray(src)
    seen = set()
    for rel in r['relocations']:
        off = rel['offset']
        assert rel['addend']==-4 and off not in seen
        seen.add(off)
        i, = (i for a,i in ins.items() if a+i.size==start+off+4)
        if rel.get('type',rel.get('kind'))==4:
            assert i.mnemonic=='call' and i.imm_size==4
            dest = i.operands[0].imm
            assert dest in (0x25e8750,0x25e7670,0x2bc6090)
        else:
            assert i.mnemonic=='lea' and 'rip' in i.op_str and i.disp_size==4
            dest = rip(i.address)
            if 'anchor_vas' in r:
                assert hex(dest) in r['anchor_vas'] or dest==0x609284
            elif 'value' in rel:
                v = rel['value'].encode()
                assert image.get(dest,len(v))==v
            else:
                assert dest==0x60942c
        if 'destination' in rel:
            assert dest==int(rel['destination'],16)
        print(hex(i.address),off,hex(dest))
        buf[off:off+4]=struct.pack('<i',dest-start-off-4)
    assert buf==dst
    print('raw',sum(a==b for a,b in zip(src,dst)),'placed',n,'of',n,'relocations',len(seen))
    buf[min(seen)] ^= 1
    assert buf!=dst

compare('RE-007-node115-dex-registry-identity-batch-5',0x2bc8a50)
compare('RE-001-node115-first-party-serialize-census',0x2bc6090)
valid = [b'\x81'+prefix+v for v in children]+labels
assert len(set(valid))==23
actual = subprocess.check_output([sys.argv[1]]).decode().splitlines()
assert actual==([v.hex() for v in valid]+['']*233)*3
for tag,value in enumerate(valid):
    print('tag',tag,value.hex())
print('valid',23*3,'outside-domain rejections',233*3,'unwrapped differences',
      sum(v!=w for v,w in zip(valid,children))*3)
