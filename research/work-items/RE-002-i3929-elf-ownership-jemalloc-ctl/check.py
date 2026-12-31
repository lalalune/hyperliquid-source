#!/usr/bin/env python3
"""MIT. Offline relocation/control-tree crosswalk; never executes the target."""
import bisect
import hashlib
import json
import struct
import sys
from pathlib import Path
import capstone
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP
ROOT = Path(__file__).resolve().parents[3]
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / 'tools'))
from elf_index import sections
from fde_extents import fde_extents
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
raw = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
assert hashlib.sha256(raw).hexdigest() == SHA
secs = sorted((s for s in sections(raw) if s['address']), key=lambda s:s['address'])
starts = [s['address'] for s in secs]
def section(a):
    i = bisect.bisect_right(starts, a)-1
    if i >= 0 and a < starts[i]+secs[i]['size']: return secs[i]
    return None
def read(a,n):
    s = section(a)
    assert s and a+n <= s['address']+s['size'], ('range',hex(a),n)
    o = s['offset']+a-s['address']
    return raw[o:o+n]
def sn(a):
    s=section(a)
    return s['name'] if s else None
rel, r64, relocation_raw = {}, set(), {}
s=next(s for s in secs if s['name']=='.rela.dyn')
for o in range(s['offset'],s['offset']+s['size'],24):
    a,i,t=struct.unpack_from('<QQq',raw,o)
    if i & 0xffffffff == 8:
        rel[a]=t
        relocation_raw[a]={'file_offset':hex(o),'bytes':raw[o:o+24].hex()}
    elif i & 0xffffffff == 1:r64.add(a)
fde={r['start']:r for r in fde_extents(raw)[1]}
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64);md.detail=True
def instructions(f):
    b=read(f,fde[f]['end']-f)
    ins=list(md.disasm(b,f))
    assert sum(i.size for i in ins)==len(b), ('decode',hex(f))
    return ins
# Independently reproduce precisely the RR04 self_other_relro predicate.
residual={a:t for a,t in rel.items() if sn(a)=='.data.rel.ro' and sn(t)=='.data.rel.ro'
          and t not in r64 and t-8 not in r64
          and rel.get(t) not in fde and rel.get(t+24) not in fde
          and sn(rel.get(t,0))!='.rodata'}
assert len(residual)==69

def graph(relocs=rel, overrides=None, stride=40):
    overrides=overrides or {}
    def q(a):return overrides.get(a,relocs.get(a,struct.unpack('<Q',read(a,8))[0]))
    seen=set();edges=[];leaves=[];indexed=[]
    def walk(a,path):
        assert a not in seen, ('duplicate/cycle',hex(a))
        seen.add(a)
        assert q(a)==1, ('named tag',hex(a))
        assert a+8 in relocs and sn(q(a+8))=='.rodata'
        n,c,h=q(a+16),q(a+24),q(a+32)
        if not n:
            assert c==0 and h in fde and a+32 in relocs, ('leaf',hex(a))
            leaves.append([path,hex(a),hex(h),hex(fde[h]['end'])])
            return
        assert 0<n<=65 and h==0 and a+24 in relocs
        assert sn(c)=='.data.rel.ro'
        edge={'path':path,'node':hex(a),'slot':hex(a+24),'target':hex(c),
              'count':n,'kind':'named-array' if q(c)==1 else 'indexed-resolver',
              'node_file_offset':hex(section(a)['offset']+a-section(a)['address']),'node_bytes':read(a,40).hex(),'relocation':relocation_raw[a+24]}
        edges.append(edge)
        if q(c)==1:
            for i in range(n):
                b=c+i*stride
                assert q(b)==1 and b+8 in relocs
                name=read(q(b+8),128).split(b'\0')[0].decode('ascii')
                assert name and all(ch.isalnum() or ch=='_' for ch in name)
                walk(b,path+'.'+name)
        else:
            assert q(c)==0 and n==1 and c+8 in relocs
            f=q(c+8);assert f in fde
            candidates=[]
            for ins in instructions(f):
                if ins.mnemonic=='lea':
                    for op in ins.operands:
                        if op.type==X86_OP_MEM and op.mem.base==X86_REG_RIP:
                            t=ins.address+ins.size+op.mem.disp
                            if sn(t)=='.data.rel.ro':candidates.append((ins.address,t))
            assert len(candidates)==1, ('resolver targets',hex(f))
            site,t=candidates[0]
            indexed.append({'path':path+'.<index>','descriptor':hex(c),'bytes':read(c,16).hex(),
                            'callback':hex(f),'lea_site':hex(site),'lea_bytes':read(site,7).hex(),'returned_node':hex(t)})
            walk(t,path+'.<index>')
    walk(0x64da4c0,'root')
    assert {int(e['slot'],16):int(e['target'],16) for e in edges}==residual
    assert len(seen)==464 and len(leaves)==395 and len(indexed)==11
    return sorted(edges,key=lambda e:int(e['slot'],16)),sorted(indexed,key=lambda e:e['path']),sorted(leaves)

def function_record(f):
    ins=instructions(f);end=fde[f]['end'];branches=[];calls=[]
    for i in ins:
        if i.group(capstone.CS_GRP_JUMP) or i.group(capstone.CS_GRP_CALL):
            target=i.operands[0].imm if i.operands[0].type==X86_OP_IMM else None
            row=[hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str]
            if i.group(capstone.CS_GRP_CALL):calls.append(row)
            else:branches.append(row+[target is not None and f<=target<end])
    return {'start':hex(f),'end':hex(end),'fde_file_offset':hex(fde[f]['fde']),
            'sha256':hashlib.sha256(read(f,end-f)).hexdigest(),'instruction_count':len(ins),
            'branches':branches,'calls':calls}
edges,indexed,leaves=graph()
functions=sorted({int(i['callback'],16) for i in indexed}|{0x636e340,0x63a88a0,0x63a8ff0})
# The named entry starts at 0x63a88a0 in this target; it passes the static root.
assert all(f in fde for f in functions)
anchors={
  0x636e39f:'4d8b4e18', # parent children +24
  0x636e3ab:'41803900', # named/indexed tag
  0x636e3b8:'498b7610', # child count +16
  0x636e452:'4983c428', # named stride 40
  0x636e5cc:'49837d2000', # handler +32
  0x636e680:'ff5508', # indexed callback +8
  0x63a891c:'e81f5afcff', # named resolver call
  0x63a892f:'488b4020', # leaf callback +32
  0x63792ea:'4889d8', # indexed result rbx -> rax
  0x637989c:'4889e8', # indexed result rbp -> rax
  0x637997c:'4889e8', # indexed result rbp -> rax
  0x63a890c:'488d35ad1b1300', # root LEA prefix, full operand decoded below
}
for a,b in anchors.items():assert read(a,len(bytes.fromhex(b)))==bytes.fromhex(b),(hex(a),read(a,7).hex())
rootrefs=[]
for f in functions:
    for i in instructions(f):
        for op in i.operands:
            if op.type==X86_OP_MEM and op.mem.base==X86_REG_RIP:
                t=i.address+i.size+op.mem.disp
                if t in (0x64da4c0,0x64da500):rootrefs.append([hex(i.address),i.bytes.hex(),hex(t)])
assert rootrefs
out={'target_sha256':SHA,'residual_count':69,'named_array_edges':sum(e['kind']=='named-array' for e in edges),'indexed_edges':len(indexed),
     'named_nodes':464,'leaf_nodes':395,'leaf_binding_sha256':hashlib.sha256(json.dumps(leaves, sort_keys=True).encode()).hexdigest(),
     'edges':edges,'indexed':indexed,'functions':[function_record(f) for f in functions],
     'anchors':{hex(a):b for a,b in anchors.items()},'root_references':rootrefs}
if '--write' in sys.argv:
    (HERE/'observations.json').write_text(json.dumps(out,indent=2, sort_keys=True)+'\n')
else:
    assert out==json.loads((HERE/'observations.json').read_text()), 'record drift'
# Semantic mutations are applied after authentication, only to in-memory models.
controls=[]
def reject(name,fn):
    try:fn()
    except (AssertionError,UnicodeError,ValueError):controls.append(name);return
    raise AssertionError('accepted mutation: '+name)
r=dict(rel);r[0x64da5e0]+=8
reject('misaligned child relocation',lambda:graph(r))
r=dict(rel);r[0x64da5e0],r[0x64da608]=r[0x64da608],r[0x64da5e0]
reject('swap config and opt arrays',lambda:graph(r))
reject('zero child count on branch',lambda:graph(overrides={0x64da5d8:0}))
reject('count crosses array end',lambda:graph(overrides={0x64da5d8:13}))
reject('wrong named stride 32',lambda:graph(stride=32))
reject('indexed tag treated as named',lambda:graph(overrides={0x64ddf50:1}))
r=dict(rel);r[0x64ddf58]+=1
reject('callback inside FDE instead of start',lambda:graph(r))
r=dict(rel);r[0x64da4d8]=0x64da4c0
reject('cycle back to root',lambda:graph(r))
print(json.dumps({'sha256':SHA,'capstone':capstone.__version__,'edges':len(edges),'named':58,'indexed':11,
                  'nodes':464,'leaves':395,'negative_controls':controls,'status':'PASS'},indent=2, sort_keys=True))
