#!/usr/bin/env python3
"""Static target checks and native execution of independent Rust only."""
import hashlib, json, os, subprocess, sys, tempfile
from pathlib import Path
import capstone as cs
ROOT = Path(__file__).resolve().parents[3]
PACKET = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / 'tools'))
from elf_index import sections
from fde_extents import eh_frame_records
if not __debug__: raise SystemExit('Assertions must be enabled')
os.chdir(ROOT)
for path,digest in json.loads((PACKET/'inputs.json').read_text(encoding="utf-8"))['files'].items():
    assert hashlib.sha256(Path(path).read_bytes()).hexdigest() == digest, path
TARGET = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
data = Path('artifacts/node/115/hl-node').read_bytes()
assert hashlib.sha256(data).hexdigest() == TARGET
secs = sections(data)
_, fdes = eh_frame_records(data, secs)
ranges = {f['start']: f['end'] for f in fdes}
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64); md.detail = True

def body(a,b):
    s = next(s for s in secs if s['flags'] & 4 and s['address'] <= a < b <= s['address']+s['size'])
    off = s['offset']+a-s['address']
    return data[off:off+b-a]

start,end=0x3d520d0,0x3d52264
assert ranges[start] == end
raw=body(start,end)
ins={i.address:i for i in md.disasm(raw,start)}
assert sum(i.size for i in ins.values()) == end-start
seen=set(); todo=[start]
while todo:
    pc=todo.pop()
    if pc in seen: continue
    seen.add(pc); i=ins[pc]
    if i.group(cs.CS_GRP_RET): continue
    if i.group(cs.CS_GRP_JUMP):
        assert i.operands[0].type == cs.x86.X86_OP_IMM
        todo.append(i.operands[0].imm)
        if i.mnemonic=='jmp': continue
    todo.append(pc+i.size)
assert seen == set(ins)
calls={a:i.operands[0].imm for a,i in ins.items() if i.mnemonic=='call'}
assert calls=={0x3d5215e:0x43bd550,0x3d521e1:0x43bd550,0x3d52229:0x43bd910,0x3d52253:0x43bd910}
# Byte anchors cover state accesses, committed marker, both request sizes,
# growth refusal, capacity updates, endian conversion and all return tags.
anchors={
0x3d520db:'488b1f',0x3d520de:'488b4710',0x3d520f8:'c60401cf',
0x3d52107:'4c894f10',0x3d52111:'4883fa07',0x3d52117:'4883c109',
0x3d5211b:'41be01000000',0x3d52124:'727c',0x3d52129:'488d1400',
0x3d52130:'480f47d1',0x3d52138:'41bf08000000',0x3d52163:'833c2401',
0x3d52172:'4c893b',0x3d5218c:'480fce',0x3d52193:'4a893408',
0x3d52197:'4883471008',0x3d5219c:'41be02000000',
0x3d521b4:'488d0c00',0x3d521bc:'bb08000000',0x3d521ec:'4531f6',
0x3d521fd:'49891f'}
def validate_anchors(buf):
    for a,h in anchors.items(): assert buf[a-start:a-start+len(bytes.fromhex(h))]==bytes.fromhex(h)
validate_anchors(raw)
for a in anchors:
    bad=bytearray(raw);bad[a-start]^=1
    try: validate_anchors(bad)
    except AssertionError: pass
    else: raise AssertionError('undetected operand mutation')
xrefs={0x46abfa4:0x3d517e0,0x46abfde:0x3d517e0,0x3d51880:start}
for a,dest in xrefs.items():
    i=next(md.disasm(body(a,a+5),a));assert i.mnemonic=='call' and i.operands[0].imm==dest
assert ranges[0x46abec0]==0x46ac018 and ranges[0x3d517e0]==0x3d51a52
observations='\n'.join(f'{a:#x} {i.bytes.hex()} {i.mnemonic} {i.op_str}'.rstrip() for a,i in ins.items())+'\n'
assert ranges[0x43bd550] == 0x43bd639
assert body(0x43bd56d,0x43bd580).hex() == '48b900000000000000804c29f94939ce0f97c1'
observations+='\n'.join(f'xref {a:#x} {body(a,a+5).hex()} -> {dest:#x}' for a,dest in xrefs.items())+'\n'
assert observations == (PACKET/'observations.txt').read_text(encoding="utf-8")

def expected(cap,n,fail,value):
    requests=[];current=cap;prefix=bytes([0xa5])*n
    if n==cap:
        new=max(8,2*cap);requests.append((cap,new))
        if fail==1:return 0,cap,requests,prefix
        current=new
    prefix+=b'\xcf'
    if current < n+9:
        new=max(8,2*current,n+9);requests.append((current,new))
        if fail==len(requests):return 1,current,requests,prefix
        current=new
    return 2,current,requests,prefix+value.to_bytes(8,'big')

def check_output(output):
    count=0;statuses=[0,0,0]
    for line in output.splitlines():
        c,n,f,v,status,cap,trace,h=line.split('\t')
        c,n,f,v,status,cap=map(int,(c,n,f,v,status,cap))
        e,ec,et,eb=expected(c,n,f,v)
        assert (status,cap,trace,h)==(e,ec,','.join(f'{a}:{b}' for a,b in et),eb.hex())
        statuses[status]+=1;count+=1
    assert count==20664
    return count,statuses

source=ROOT/'src/node115-twap-action-wire/u64_growth.rs'
probe=(PACKET/'probe.rs').read_text(encoding="utf-8")
work=ROOT/'work/round8-16';work.mkdir(parents=True,exist_ok=True)
version=subprocess.check_output(['rustc','--version'],text=True).strip()
assert version.startswith('rustc 1.95.0 ')
with tempfile.TemporaryDirectory(prefix='u64-growth-',dir=work) as temp:
    temp=Path(temp)
    def build_run(text,opt):
        (temp/'candidate.rs').write_text(text, encoding="utf-8")
        (temp/'probe.rs').write_text(probe.replace('../../../src/node115-twap-action-wire/u64_growth.rs','candidate.rs'), encoding="utf-8")
        subprocess.run(['rustc','--edition=2024','-C',f'opt-level={opt}','-C','overflow-checks=yes',str(temp/'probe.rs'),'-o',str(temp/'probe')],check=True)
        return subprocess.check_output([str(temp/'probe')],text=True)
    subprocess.run(['rustc','--edition=2024','--test',str(source),'-o',str(temp/'unit')],check=True)
    subprocess.run([str(temp/'unit')],check=True)
    original=source.read_text(encoding="utf-8")
    first=build_run(original,0);count,statuses=check_output(first)
    second=build_run(original,3);assert second==first
    sample='\n'.join(line+'-' if line.endswith('\t') else line for line in first.splitlines() if tuple(map(int,line.split('\t')[:4])) in {(0,0,0,0x0123456789abcdef),(0,0,1,0x0123456789abcdef),(0,0,2,0x0123456789abcdef),(8,0,1,0x0123456789abcdef),(9,0,1,0x0123456789abcdef),(8,8,1,0x0123456789abcdef),(8,8,2,0x0123456789abcdef),(17,8,0,0x0123456789abcdef)})+'\n'
    assert sample == (PACKET/'cases.tsv').read_text(encoding="utf-8")
    controls=[('marker','push(0xcf)','push(0xce)'),('endian','to_be_bytes()','to_le_bytes()'),('growth','max(8)','max(16)'),('failure','return WriteStatus::DataFailure','return WriteStatus::MarkerFailure')]
    for name,a,b in controls:
        assert a in original
        mutated=build_run(original.replace(a,b),3)
        try:check_output(mutated)
        except AssertionError:pass
        else:raise AssertionError('undetected source mutation '+name)
print(json.dumps({'target':TARGET,'body_sha256':hashlib.sha256(raw).hexdigest(),'fde':[hex(start),hex(end)],'reachable_instructions':len(seen),'direct_calls':len(calls),'xrefs':len(xrefs),'static_mutations_rejected':len(anchors),'rust_cases_per_build':count,'status_counts':statuses,'rust_source_mutations_rejected':len(controls),'rustc':version,'capstone':cs.__version__,'raw_identity_claim':False},sort_keys=True))
