#!/usr/bin/env python3
"""Static target checks and independent Rust builds; never runs the captured ELF."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import capstone
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP
P = Path(__file__).resolve().parent
R = P.parents[2]
os.chdir(R)
spec = importlib.util.spec_from_file_location('prior', R/'research/work-items/RE-010-node115-l1-shared-hash-byte-matches/verify.py')
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
W = R/'work/round8-40-replay'
W.mkdir(parents=True, exist_ok=True)
SOURCE = Path('src/node115-token-id/src/vacant_index.rs')
BOUNDS = {0x3f19f10:0x3f19f9d, 0x3f1a750:0x3f1a7b3,
          0x3706900:0x3706a1e, 0x454caa0:0x454cb9d, 0x3c48b40:0x3c49212}
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True

def decode(image, start, end):
    body = image.read(start,end-start)
    ins = list(md.disasm(body,start))
    if not (sum(i.size for i in ins)==len(body)):
        raise AssertionError()
    boundaries = {i.address for i in ins}
    branches=[]; calls=[]
    for i in ins:
        if i.group(capstone.CS_GRP_JUMP):
            if not (i.operands[0].type==X86_OP_IMM):
                raise AssertionError()
            dest=i.operands[0].imm
            if not (dest in boundaries):
                raise AssertionError()
            branches.append([hex(i.address),hex(dest)])
        if i.mnemonic=='call':
            o=i.operands[0]
            if o.type==X86_OP_IMM:
                calls.append({'site':hex(i.address),'target':hex(o.imm)})
            else:
                if not (o.type==X86_OP_MEM and o.mem.base==X86_REG_RIP):
                    raise AssertionError()
                slot=i.address+i.size+o.mem.disp
                calls.append({'site':hex(i.address),'slot':hex(slot),
                              'target':hex(image.relative[slot]) if slot in image.relative else 'imported'})
    return {'start':hex(start),'end':hex(end),'sha256':m.sha(body),
            'bytes':body.hex(),'branches':branches,'calls':calls},ins

def validate(image, ext):
    if not (all(ext[a]==b for a,b in BOUNDS.items())):
        raise AssertionError('FDE bounds')
    row,_=decode(image,0x3f19f10,0x3f19f9d)
    if not (row['calls']==[{'site':'0x3f19f44','target':'0x3706900'},
                          {'site':'0x3f19f78','target':'0x454caa0'}]):
        raise AssertionError('callee binding')
    # The duplicate-rejected caller supplies index from its saved word and
    # consumes the returned occupied position through the value accessor.
    ins=list(md.disasm(image.read(0x3c48fdf,0x21),0x3c48fdf))
    if not ([(i.mnemonic,i.op_str) for i in ins[:6]]==[
        ('lea','rsi, [rsp + 0xa8]'),('lea','rdi, [rsp + 0x60]'),
        ('mov','rdx, qword ptr [rsp + 8]'),('call','0x3f19f10'),
        ('lea','rdi, [rsp + 0x60]'),('call','0x3f1a750')]):
        raise AssertionError('caller arguments')
    return row

image=m.Image((R/'artifacts/node/115/hl-node').read_bytes())
ext={f['start']:f['end'] for f in m.eh_frame_records(image.data,image.sections)[1]}
validate(image,ext)
rows=[]; lines=[]
for a,b in BOUNDS.items():
    # Retain the complete small helper bodies; caller is a bounded excerpt.
    if a==0x3c48b40: continue
    row,ins=decode(image,a,b); rows.append(row)
    lines.extend(f'{i.address:08x}  {i.bytes.hex():30} {i.mnemonic} {i.op_str}'.rstrip() for i in ins)
caller=image.read(0x3c48fdf,0x21)
lines.extend(f'{i.address:08x}  {i.bytes.hex():30} {i.mnemonic} {i.op_str}'.rstrip() for i in md.disasm(caller,0x3c48fdf))

builds=[]
for name in ['a','b']:
    out=Path(tempfile.mkdtemp(prefix=name+'-', dir=W))
    subprocess.run(['rustc','+1.95.0','--crate-name','vacant_index','--edition=2021',
        '--crate-type=lib','-Copt-level=3','-Ccodegen-units=16','--emit=obj',
        str(SOURCE),'--out-dir',str(out)],check=True)
    candidates=[]
    for path in out.glob('*.o'):
        for symbol,body,rels in m.functions(path):
            if m.demangle(symbol)=='vacant_index::insert':
                candidates.append({'bytes':body.hex(),'sha256':m.sha(body),'size':len(body),'relocations':rels})
    if not (len(candidates)==1):
        raise AssertionError()
    builds.append(candidates[0])
if not (builds[0]==builds[1]):
    raise AssertionError('fresh builds differ')
source=builds[0]
source['status']='extent-mismatch' if source['size']!=141 else 'unqualified'
if not (source['status']=='extent-mismatch'):
    raise AssertionError('review changed compiler result')
controls=[]
def reject(label, callback):
    try: callback()
    except (AssertionError, ValueError): controls.append(label)
    else: raise AssertionError('control accepted: '+label)
reject('wrong FDE end',lambda: validate(image,{**ext,0x3f19f10:0x3f19f9c}))
class Altered:
    relative=image.relative
    def __init__(self,address): self.address=address
    def read(self,address,length):
        data=bytearray(image.read(address,length))
        if address<=self.address<address+length:data[self.address-address]^=1
        return bytes(data)
reject('wrong direct callee',lambda:validate(Altered(0x3f19f45),ext))
reject('wrong caller value load',lambda:validate(Altered(0x3c48ff0),ext))
reject('wrong target digest',lambda:m.Image(image.data[:-1]+bytes([image.data[-1]^1])))
reject('opcode mutation',lambda:m.need(m.sha(Altered(0x3f19f10).read(0x3f19f10,141))==rows[0]['sha256'],'body changed'))
record={'target_sha256':m.SHA256,'bounds':{hex(a):hex(b) for a,b in BOUNDS.items()},
        'source_sha256':m.sha(SOURCE.read_bytes()),'target':rows,'caller_hex':caller.hex(),
        'compiler':subprocess.check_output(['rustc','+1.95.0','-vV'],text=True).strip(),
        'candidate':source,'controls':controls}
if '--record' in sys.argv:
    (P/'records.json').write_text(json.dumps(record,indent=2)+'\n')
    (P/'observations.asm').write_text('\n'.join(lines)+'\n')
else:
    if not (record==json.loads((P/'records.json').read_text())):
        raise AssertionError('record changed')
    if not ('\n'.join(lines)+'\n'==(P/'observations.asm').read_text()):
        raise AssertionError()
for release in [False,True]:
    cmd=['cargo','+1.95.0','test','--manifest-path','src/node115-token-id/Cargo.toml',
         '--offline','--locked','-j2','--target-dir',str(W/'cargo')]
    if release:cmd.append('--release')
    subprocess.run(cmd,check=True)
print(json.dumps({'target_size':141,'source_size':source['size'],'status':source['status'],
                  'matching_fresh_builds':2,'static_controls':controls,'rust_tests':'debug and release passed'},indent=2))
