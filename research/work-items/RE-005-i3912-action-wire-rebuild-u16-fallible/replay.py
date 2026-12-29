#!/usr/bin/env python3
"""Static evidence validation; executes independently authored Rust only."""
import hashlib, json, subprocess, sys, tempfile
from pathlib import Path
import capstone as cs
if not __debug__: raise SystemExit('Assertions must be enabled')
P=Path(__file__).resolve().parent
ROOT=P.parents[2]
sys.path.insert(0,str(ROOT/'tools'))
from elf_index import sections
from fde_extents import eh_frame_records
for name,digest in json.loads((P/'inputs.json').read_text(encoding="utf-8")).items():
    assert hashlib.sha256((ROOT/name).read_bytes()).hexdigest()==digest, name
r=json.loads((P/'records.json').read_text(encoding="utf-8"))
data=(ROOT/'artifacts/node/115/hl-node').read_bytes()
assert hashlib.sha256(data).hexdigest()==r['target_sha256']
secs=sections(data);_,fdes=eh_frame_records(data,secs)
extents={f['start']:f['end'] for f in fdes}
for a,b in r['fdes'].items(): assert extents[int(a,16)]==b
md=cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_64);md.detail=True
all_ins=[]
for rec in r['ranges']:
    a,b=rec['start'],rec['end']
    sec=next(s for s in secs if s['flags']&4 and s['address']<=a<b<=s['address']+s['size'])
    off=sec['offset']+a-sec['address']; raw=data[off:off+b-a]
    assert raw.hex()==rec['hex']
    ins=list(md.disasm(raw,a));assert sum(i.size for i in ins)==b-a
    all_ins+=ins
assert '\n'.join(f'{i.address:#x} {i.bytes.hex()} {i.mnemonic} {i.op_str}'.rstrip() for i in all_ins)+'\n'==(P/'observations.txt').read_text(encoding="utf-8")
a,b=0x3d51d10,0x3d51e9d
body={i.address:i for i in all_ins if a<=i.address<b}
seen=set();todo=[a]
while todo:
    pc=todo.pop()
    if pc in seen:continue
    seen.add(pc);i=body[pc]
    if i.group(cs.CS_GRP_RET):continue
    if i.group(cs.CS_GRP_JUMP):
        assert i.operands[0].type==cs.x86.X86_OP_IMM
        todo.append(i.operands[0].imm)
        if i.mnemonic=='jmp':continue
    todo.append(pc+i.size)
assert seen==set(body)
calls={i.address:i.operands[0].imm for i in all_ins if i.mnemonic=='call'}
assert calls=={0x3d51d9c:0x43bd550,0x3d51e1d:0x43bd550,0x3d51e63:0x43bd910,0x3d51e8c:0x43bd910,0x3d5184a:a,0x46abfa4:0x3d517e0,0x46abfde:0x3d517e0}
# Independent semantic anchors, distinct from the whole-range digest check.
anchors={0x3d51d37:'c60401cd',0x3d51d46:'48894710',0x3d51d50:'4983f801',0x3d51d56:'4883c203',0x3d51d5a:'41be01000000',0x3d51d67:'488d0409',0x3d51d6e:'480f47c2',0x3d51d76:'41bf08000000',0x3d51da1:'833c2401',0x3d51db0:'4c893b',0x3d51dc9:'66c1c608',0x3d51dd1:'66893401',0x3d51dd5:'4883471002',0x3d51dda:'41be02000000',0x3d51df0:'488d0c00',0x3d51df8:'bb08000000',0x3d51e28:'4531f6'}
raw=bytes.fromhex(r['ranges'][0]['hex'])
def check_anchors(blob):
    assert len(blob)==b-a
    for pc,h in anchors.items():assert blob[pc-a:pc-a+len(bytes.fromhex(h))].hex()==h
check_anchors(raw)
for pc in anchors:
    bad=bytearray(raw);bad[pc-a]^=1
    try:check_anchors(bad)
    except AssertionError:pass
    else:raise AssertionError('missed static corruption')
try:check_anchors(raw[:-1])
except AssertionError:pass
else:raise AssertionError('missed truncation')

def expected(c,n,f,v):
    output=bytes((i*37)&255 for i in range(n));requests=[];cap=c
    def grow(required):
        nonlocal cap
        new=max(8,cap*2,required);requests.append((cap,new))
        if len(requests)==f:return False
        cap=new;return True
    if cap==n and not grow(n+1):return 0,cap,requests,output
    output+=bytes([205])
    if cap<n+3 and not grow(n+3):return 1,cap,requests,output
    return 2,cap,requests,output+bytes([v//256,v%256])

def check(text):
    count=0;statuses=[0,0,0]
    for row in text.splitlines():
        c,n,f,v,s,cap,trace,h=row.split(' ')
        c,n,f,v,s,cap=map(int,(c,n,f,v,s,cap))
        es,ec,et,eb=expected(c,n,f,v)
        assert (s,cap,trace,h)==(es,ec,','.join(f'{x}:{y}' for x,y in et),eb.hex()), row
        count+=1;statuses[s]+=1
    assert count==147902
    return count,statuses
source=ROOT/'src/node115-twap-action-wire/u16_fallible.rs'
version=subprocess.check_output(['rustc','--version'],text=True).strip()
assert version.startswith('rustc 1.95.0 ')
work=ROOT/'work/u16-fallible';work.mkdir(parents=True,exist_ok=True)
with tempfile.TemporaryDirectory(dir=work) as temp:
    temp=Path(temp);(temp/'probe.rs').write_bytes((P/'probe.rs').read_bytes())
    def run(src,opt):
        (temp/'candidate.rs').write_text(src, encoding="utf-8")
        subprocess.run(['rustc','--edition=2024','-C',f'opt-level={opt}','-C','overflow-checks=yes',str(temp/'probe.rs'),'-o',str(temp/'probe')],check=True)
        return subprocess.check_output([str(temp/'probe')],text=True)
    original=source.read_text(encoding="utf-8")
    first=run(original,0);count,statuses=check(first)
    second=run(original,3);check(second);assert first==second
    subprocess.run(['rustc','--edition=2024','--test',str(source),'-o',str(temp/'unit')],check=True)
    subprocess.run([str(temp/'unit')],check=True)
    mutants=[('marker','push(0xcd)','push(0xcc)'),('endian','to_be_bytes()','to_le_bytes()'),('growth','max(8)','max(16)'),('failure','return Status::PayloadFailure','return Status::MarkerFailure'),('width','checked_add(2)','checked_add(3)')]
    for name,old,new in mutants:
        assert old in original
        bad=run(original.replace(old,new),3)
        try:check(bad)
        except AssertionError:pass
        else:raise AssertionError('missed Rust mutation '+name)
print(json.dumps({'target':r['target_sha256'],'fde':[hex(a),hex(b)],'instructions':len(body),'calls':len(calls),'cases_per_build':count,'status_counts':statuses,'static_mutations':len(anchors),'truncation_rejected':True,'rust_mutants':len(mutants),'output_sha256':hashlib.sha256(first.encode()).hexdigest(),'rustc':version,'capstone':cs.__version__,'compiler_byte_identity':False},sort_keys=True))
