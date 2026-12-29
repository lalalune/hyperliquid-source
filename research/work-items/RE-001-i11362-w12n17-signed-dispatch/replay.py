#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Static target validation and offline independently authored Rust tests. No target execution."""
import hashlib, io, json, random, struct, subprocess, sys, tempfile
from pathlib import Path
import capstone
from elftools.elf.elffile import ELFFile
sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
ROOT = Path.cwd()
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'

def check(ok, why):
    if not ok: raise ValueError(why)

def reject(fn):
    try: fn()
    except ValueError: return
    raise AssertionError('corruption accepted')

def digest(b): return hashlib.sha256(b).hexdigest()
inputs = json.loads((HERE/'inputs.json').read_text(encoding="utf-8"))
binary = (ROOT/'artifacts/node/115/hl-node').read_bytes()
check(digest(binary) == SHA == inputs['target_sha256'], 'target digest')
reject(lambda: check(digest(binary[:-1]) == SHA, 'truncated target'))
for name, sha in inputs['tools'].items(): check(digest((ROOT/name).read_bytes()) == sha, 'parser digest')
sys.path.insert(0,str(ROOT/'tools'))
from fde_extents import fde_extents
fde = {f['start']: f for f in fde_extents(binary)[1]}
for row in inputs['fdes']: check(fde[row['start']] == row, 'FDE record')
e = ELFFile(io.BytesIO(binary))
rel = {r['r_offset']:dict(r.entry) for r in e.get_section_by_name('.rela.dyn').iter_relocations()}
for row in inputs['relocations']: check(rel[row['r_offset']] == row, 'relocation record')

def binding(slot, addr):
    check(rel[slot]['r_info_type'] == 8 and rel[slot]['r_addend'] == addr and addr in fde, 'dispatch binding')
for op,addr in [(0x12,0x546ba50),(0x13,0x546b6f0)]:
    slot=0x649eea0+8*op
    binding(slot,addr)
    reject(lambda: binding(slot,addr+1))
    reject(lambda: binding(slot+8,addr))
    saved=rel[slot]['r_info_type'];rel[slot]['r_info_type']=6
    reject(lambda: binding(slot,addr));rel[slot]['r_info_type']=saved
# Anchors are focused copied registry records, not ownership by proximity.
for anchor in json.loads((HERE/'anchor-subset.json').read_text(encoding="utf-8")):
    start,end=anchor['start'],anchor['end']
    check(fde[start]['end']==end,'anchor FDE')
    sec=e.get_section_by_name('.text');off=sec['sh_offset']+start-sec['sh_addr']
    check(digest(binary[off:off+end-start])==anchor['target_body_sha256'],'anchor bytes')
    opcode={0x546a5a0:1,0x546bc20:0x16,0x546c1d0:0x56}[start]
    binding(0x649eea0+8*opcode,start)
copyrel=rel[0x64df508]
check(copyrel['r_info_type']==6 and e.get_section_by_name('.dynsym').get_symbol(copyrel['r_info_sym']).name=='memcpy','copy import')
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64);md.detail=True
bodies={}
disassembly=[]
controls=0
for row in inputs['records']:
    raw=binary[row['offset']:row['offset']+row['size']]
    check(raw.hex()==row['hex'] and digest(raw)==row['sha256'],'focused bytes')
    # Every byte of focused code/data participates in the comparison.
    for i in range(len(raw)):
        bad=bytearray(raw);bad[i]^=1
        reject(lambda:check(digest(bad)==row['sha256'],'changed byte'));controls+=1
    if row['kind']=='unwind': continue
    ins=list(md.disasm(raw,row['va']))
    check(sum(i.size for i in ins)==len(raw),'complete decode')
    disassembly += [f'{i.address:#x} {i.bytes.hex()} {i.mnemonic} {i.op_str}'.rstrip() for i in ins]
    if row['kind']=='table_copy':
        check([(i.mnemonic,i.op_str) for i in ins[:3]]==[
            ('lea','rsi, [rip + 0x159deb7]'),('lea','rdi, [rsp + 0x38]'),('mov','edx, 0x800')],'table copy arguments')
        check(ins[0].address+ins[0].size+ins[0].disp==0x649eea0,'table base')
        check(ins[3].mnemonic=='call' and ins[3].address+ins[3].size+ins[3].disp==0x64df508,'copy call')
        continue
    bodies[row['kind']]=raw
    starts={i.address for i in ins}
    for i in ins:
        check(i.mnemonic!='call','unexpected helper')
        if i.group(capstone.CS_GRP_JUMP):
            check(i.operands[0].type==capstone.x86.X86_OP_IMM and i.operands[0].imm in starts,'nonlocal branch')
    check(ins[-2].mnemonic=='mov' and ins[-2].op_str=='al, 0x2c' and ins[-1].mnemonic=='ret','underflow return')
    check(sum(i.mnemonic=='ret' for i in ins)==2,'two return paths')
check([i for i,(a,b) in enumerate(zip(bodies['SLT'],bodies['SGT'])) if a!=b]==[148,194],'peer differences')
check(bodies['SLT'][148]==0x9c and bodies['SGT'][148]==0x9f and bodies['SLT'][194]==0x95 and bodies['SGT'][194]==0x94,'signed compare predicates')
check((HERE/'target.asm').read_text(encoding="utf-8")=='\n'.join(disassembly)+'\n','raw disassembly')

# Independent mathematical oracle versus a static scalar transcription of the
# observed sign-class / SUB-SBB / borrow+nonzero dataflow. This never runs target code.
MASK=(1<<64)-1
MOD=1<<256

def signed(a):
    u=sum(v<<(64*i) for i,v in enumerate(a));return u-MOD if u>>255 else u

def dataflow(a,b,greater):
    def sign(v): return -1 if v[3]>>63 else int(any(v))
    sa,sb=sign(a),sign(b)
    if sa!=sb:return sa>sb if greater else sa<sb
    borrow=0;diff=[]
    for x,y in zip(a,b):
        d=x-y-borrow;borrow=int(d<0);diff.append(d&MASK)
    return bool(any(diff)) and bool(1-borrow if greater else borrow)

values=[0,1,2,(1<<255)-1,1<<255,(1<<255)+1,MOD-1,MOD-2]
for k in [32,63,64,65,127,128,129,191,192,193,254]:values += [(1<<k)-1,1<<k,(1<<k)+1]
rng=random.Random(1136217)
pairs=[(a,b) for a in values for b in values]+[(rng.getrandbits(256),rng.getrandbits(256)) for _ in range(1500)]
def limbs(x):return [(x>>(64*i))&MASK for i in range(4)]
lines=[];expected=[]
mutant_sign=mutant_reverse=mutant_equal=0
for a,b in pairs:
    al,bl=limbs(a),limbs(b)
    for greater in [False,True]:
        oracle=int(signed(al)>signed(bl) if greater else signed(al)<signed(bl))
        check(dataflow(al,bl,greater)==bool(oracle),'static dataflow oracle')
        mutant_sign+=oracle!=int(a>b if greater else a<b)
        mutant_reverse+=oracle!=int(signed(bl)>signed(al) if greater else signed(bl)<signed(al))
        mutant_equal+=oracle!=int(signed(al)>=signed(bl) if greater else signed(al)<=signed(bl))
        # Layout: a is the top at index 2; b is its predecessor at index 1.
        lines.append(' '.join(f'{x:x}' for x in [greater,3,*bl,*al]))
        words=[[0xabcdef0123456789]*4,[oracle,0,0,0],al,[0xfedcba9876543210]*4]
        expected.append([0,2,*sum(words,[])])
# Exact depth-two transition: predecessor is index zero, top index one.
for top in values:
    for greater in [0,1]:
        a=limbs(top);b=[0xabcdef0123456789]*4
        yes=int(signed(a)>signed(b) if greater else signed(a)<signed(b))
        lines.append(' '.join(f'{x:x}' for x in [greater,2,*a,*limbs(MOD-1)]))
        expected.append([0,1,yes,0,0,0,*a,*limbs(MOD-1),*([0xfedcba9876543210]*4)])
for n in [0,1]:
    for greater in [0,1]:
        lines.append(' '.join(f'{x:x}' for x in [greater,n,*limbs(MOD-1),*limbs(1<<255)]))
        expected.append([44,n,*([0xabcdef0123456789]*4),*limbs(MOD-1),*limbs(1<<255),*([0xfedcba9876543210]*4)])
check(min(mutant_sign,mutant_reverse,mutant_equal)>0,'ineffective semantic controls')
with tempfile.TemporaryDirectory(prefix='.build-',dir=HERE) as td:
    td=Path(td);obj=td/'handlers.o';exe=td/'driver'
    flags=['rustc','+1.95.0','--edition=2021','-O','-C','panic=abort']
    subprocess.run(flags+['--crate-type=lib','--emit=obj',str(HERE/'handlers.rs'),'-o',str(obj)],check=True)
    first=obj.read_bytes()
    subprocess.run(flags+['--crate-type=lib','--emit=obj',str(HERE/'handlers.rs'),'-o',str(obj)],check=True)
    check(obj.read_bytes()==first,'two builds differ')
    outelf=ELFFile(io.BytesIO(first));comparison=[]
    for name,key in [('op_slt','SLT'),('op_sgt','SGT')]:
        sec=outelf.get_section_by_name('.text.'+name);raw=sec.data()
        reloc=outelf.get_section_by_name('.rela.text.'+name)
        check(reloc is None or reloc.num_relocations()==0,'candidate helpers')
        comparison.append(dict(name=name,target_length=len(bodies[key]),source_length=len(raw),target_sha256=digest(bodies[key]),source_sha256=digest(raw),raw_equal=raw==bodies[key],masks=[],source_hex=raw.hex(),overlap_different_offsets=[i for i,(a,b) in enumerate(zip(raw,bodies[key])) if a!=b]))
    subprocess.run(flags+[str(HERE/'driver.rs'),'-o',str(exe)],check=True)
    out=subprocess.run([str(exe)],input='\n'.join(lines)+'\n',text=True,capture_output=True,check=True)
    got=[[int(v,16) for v in line.split()] for line in out.stdout.splitlines()]
    check(got==expected,'Rust full state mismatch')
result=dict(target_sha256=SHA,bindings={'0x12':'0x546ba50','0x13':'0x546b6f0'},byte_corruption_controls=controls,table_controls=6,rust_cases=len(expected),null_underflow_cases=4,static_dataflow_cases=len(pairs)*2,semantic_mutant_detections={'unsigned':mutant_sign,'reversed':mutant_reverse,'non_strict':mutant_equal},comparisons=comparison,tools={'rustc':subprocess.check_output(['rustc','+1.95.0','--version'],text=True).strip(),'capstone':capstone.__version__},target_executed=False)
if '--write' in sys.argv: (HERE/'results.json').write_text(json.dumps(result,indent=2)+'\n', encoding="utf-8")
else:check(result==json.loads((HERE/'results.json').read_text(encoding="utf-8")),'recorded results differ')
print(json.dumps({k:v for k,v in result.items() if k!='comparisons'},sort_keys=True))
print('Full-body comparisons:',[(r['name'],r['target_length'],r['source_length'],r['raw_equal']) for r in comparison])
