"""Static controls for the paired withdrawal continuation."""
import hashlib
from pathlib import Path
import subprocess
import sys

from capstone import Cs, CS_ARCH_X86, CS_MODE_64

sys.path.insert(0, "tools")
from elf_index import sections
from fde_extents import eh_frame_records

here = Path(__file__).resolve().parent
target = Path("artifacts/node/115/hl-node")
data = target.read_bytes()
digest = hashlib.sha256(data).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("RE-005 #3917 node #115", digest)
sec = sections(data)
text = next(s for s in sec if s["name"] == ".text")
_, fdes = eh_frame_records(data, sec)
md = Cs(CS_ARCH_X86, CS_MODE_64)
md.detail = True
ops = {}
def extent(start):
    f, = (f for f in fdes if f["start"]==start)
    offset = text["offset"]+start-text["address"]
    b = data[offset:offset+f["end"]-start]
    print("FDE",hex(start),hex(f["end"]),hex(offset),hashlib.sha256(b).hexdigest())
    return b

import json
from itertools import product
from struct import pack
root = Path(sys.argv[1])
def run(*args):
    return subprocess.check_output(args,text=True)
def sha(b):
    return hashlib.sha256(b).hexdigest()
def got(path):
    line,=[s for s in run('readelf','-rW',path).splitlines() if s.startswith('00000000064dfb50 ')]
    assert 'R_X86_64_GLOB_DAT' in line and line.split()[4].split('@')[0]=='memcmp'
    print(line)

got(target)
print(run('ld','--version').splitlines()[0])
for va,sites in [(0x44d7210,[0x44d763b,0x44d7640,0x44d7648,0x44d77b2,0x44d77b7,0x44d77ba,0x44d77c0,0x44d7765,0x44d776e]),
                 (0x368acd0,[0x368b197,0x368b25c,0x368b3d5])]:
    for i in md.disasm(extent(va),va):
        if i.address in sites:
            ops[i.address]=i
            print(hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str)
src=Path('src/node115-bridge-request-abi/src')
records=[]
blob=b''
for name,va,refs in [('nested_position',0x45541a0,[0x44d77b2,0x368b25c,0x368b3d5]),
                     ('outer_position',0x455a430,[0x44d763b,0x368b197])]:
    assert all(ops[a].mnemonic=='call' and ops[a].operands[0].imm==va for a in refs)
    body=extent(va)
    ins=list(md.disasm(body,va))
    assert sum(i.size for i in ins)==len(body)
    for i in ins:
        print(hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str or '-')
    calls=[i for i in ins if i.mnemonic=='call']
    assert calls and all(i.address+i.size+i.operands[0].mem.disp==0x64dfb50 for i in calls)
    offsets=[i.address+2-va for i in calls]
    builds=[]
    for build in range(2):
        for module in ['lib','pair']:
            obj=root/(module+'.o')
            subprocess.run(['rustc','--edition=2021','--crate-type=lib','-O','--emit=obj',src/(module+'.rs'),'-o',obj],check=True)
            elf=obj.read_bytes()
            s,=[s for s in sections(elf) if s['name'].startswith('.text.') and name in s['name']]
            raw=elf[s['offset']:s['offset']+s['size']]
            block,=[b for b in run('readelf','-rW',obj).split('\n\n') if '.rela'+s['name'] in b]
            reloc=[l.split() for l in block.splitlines() if 'R_X86' in l]
            assert [int(r[0],16) for r in reloc]==offsets
            assert all(r[2]=='R_X86_64_GOTPCREL' and r[4:]==['memcmp','-','4'] for r in reloc)
            print(module,block.strip())
            if module=='lib': crate=raw
            assert raw==crate and len(raw)==len(body)
        print('object',sha(raw),'differences',[i for i,(x,y) in enumerate(zip(raw,body)) if x!=y])
        for shift in [8,0]:
            script=root/'layout.ld'
            script.write_text((here/'place.ld').read_text(encoding="utf-8").replace('0x64dfb50',hex(0x64dfb50+shift)), encoding="utf-8")
            linked=root/'pair.so'
            subprocess.run(['ld','-shared','-T',script,obj,'-o',linked],check=True)
            sym,=[l for l in run('nm','-S',linked).splitlines() if name in l]
            assert [int(v,16) for v in sym.split()[:2]]==[va,len(body)]
            frame,=[l for l in run('readelf','-wf',linked).splitlines() if f'pc={va:016x}..{va+len(body):016x}' in l]
            print(sym,frame)
            elf=linked.read_bytes()
            s,=[s for s in sections(elf) if s['name']=='.text']
            off=s['offset']+va-s['address']
            candidate=elf[off:off+len(body)]
            diff=[i for i,(x,y) in enumerate(zip(candidate,body)) if x!=y]
            print(build,shift,diff)
            if shift: assert diff==offsets
            else:
                got(linked)
                assert candidate==body
                builds.append(candidate)
    assert builds[0]==builds[1]
    for pos in [0,offsets[0],len(body)-1]:
        bad=bytearray(candidate)
        bad[pos]^=1
        assert bad!=body
        print('reject flip',pos)
    records.append(dict(label=name,target_sha256=digest,component='bridge',dependency='rust-alloc',
        va=hex(va),size=len(body),compiler_size=len(candidate),target_offset=0,compiler_offset=len(blob),
        source=str(src/'pair.rs'),source_sha256=sha((src/'pair.rs').read_bytes()),
        compiler_sha256=sha(candidate),target_body_sha256=sha(body),raw_equal=candidate==body,
        calls_memcmp_got=offsets,callers=list(map(hex,refs))))
    blob+=candidate
for filename,content in [('linked.hex',blob.hex()+'\n'),('records.json',json.dumps(records,indent=2)+'\n')]:
    if '--write' in sys.argv: (here/filename).write_text(content, encoding="utf-8")
    assert (here/filename).read_text(encoding="utf-8")==content
assert ops[0x44d77c0].operands[1].imm==0x94
assert ops[0x44d776e].operands[1].imm==0x1a2
assert ops[0x44d7765].operands[0].imm==0x368acd0
expected=bytearray()
hits=0
for n,head in product(range(12),range(11)):
    keys=[divmod(2*i+1,6) for i in range(n)]
    def position(x):
        k=divmod(x,6)
        return keys.index(k) if k in keys else 128+sum(v<k for v in keys)
    for x,y in product(range(2*n+2),repeat=2):
        i,j=position(x),position(y)
        hit=i<128 and j<128
        hits+=hit
        expected.extend([i,j,i if i<128 else 255,j if hit else 255,int(hit)])
        expected.extend(pack('<H',0x1a2 if hit else 0x94)+b'\x77'*110)
for level in [0,3]:
    actual=subprocess.check_output([root/f'probe{level}'])
    assert actual==expected
    print('opt',level,'cases',len(actual)//117,'hits',hits,'bytes',len(actual),sha(actual))
