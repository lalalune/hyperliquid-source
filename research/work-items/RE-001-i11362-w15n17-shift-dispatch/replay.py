#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Static ELF proof and native tests of independent Rust only. Run at repo root."""
import hashlib, io, json, random, struct, subprocess, sys, tempfile
from pathlib import Path
import capstone
from elftools.elf.elffile import ELFFile
sys.dont_write_bytecode=True
HERE=Path(__file__).resolve().parent
ROOT=Path.cwd()
SHA='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
def check(ok,why):
    if not ok: raise ValueError(why)
def reject(fn):
    try: fn()
    except ValueError: return
    raise AssertionError('negative control accepted')
def digest(b):return hashlib.sha256(b).hexdigest()
x=json.loads((HERE/'inputs.json').read_text(encoding="utf-8"))
b=(ROOT/'artifacts/node/115/hl-node').read_bytes()
check(digest(b)==SHA==x['target_sha256'],'artifact identity')
for name,h in x['tools'].items():check(digest((ROOT/name).read_bytes())==h,'parser identity')
sys.path.insert(0,str(ROOT/'tools'))
from fde_extents import fde_extents
fs={f['start']:f for f in fde_extents(b)[1]}
e=ELFFile(io.BytesIO(b));rels={r['r_offset']:dict(r.entry) for r in e.get_section_by_name('.rela.dyn').iter_relocations()}
for f in x['fdes']:check(fs[f['start']]==f,'FDE extent and metadata')
for r in x['relocations']:check(rels[r['r_offset']]==r,'relocation record')
def binding(r,slot,addr):
    check(r['r_offset']==slot and r['r_info_type']==8 and r['r_addend']==addr and addr in fs,'table binding')
for op,a in [(0x1b,0x546b7e0),(0x1c,0x546b920)]:
    slot=0x649eea0+op*8;r=rels[slot];binding(r,slot,a)
    for key,val in [('r_offset',slot+8),('r_addend',a+1),('r_info_type',6)]:
        bad=dict(r);bad[key]=val;reject(lambda:binding(bad,slot,a))
for anchor in x['anchors']:
    a=anchor['start'];end=anchor['end'];sec=e.get_section_by_name('.text');o=sec['sh_offset']+a-sec['sh_addr']
    check(fs[a]['end']==end and digest(b[o:o+end-a])==anchor['target_body_sha256'],'anchor code')
    op={0x546a5a0:1,0x546bc20:0x16,0x546c1d0:0x56}[a]
    binding(rels[0x649eea0+op*8],0x649eea0+op*8,a)
r=rels[0x64df508]
check(r['r_info_type']==6 and e.get_section_by_name('.dynsym').get_symbol(r['r_info_sym']).name=='memcpy','copy import')
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64);md.detail=True
check(fs[x['constructor_fde']['start']]==x['constructor_fde'],'constructor FDE')
sec=e.get_section_by_name('.text');start=x['constructor_prefix_start'];end=x['constructor_prefix_end'];o=sec['sh_offset']+start-sec['sh_addr']
prefix=b[o:o+end-start]
check(digest(prefix)==x['constructor_prefix_sha256'],'constructor prefix digest')
pre=list(md.disasm(prefix,start));check(sum(i.size for i in pre)==len(prefix) and 0x4f00fe2 in {i.address for i in pre},'copy instruction from true FDE start')
for addr,names in x['exact_symbol_names'].items():
    found=[sym.name for sec in e.iter_sections() if sec['sh_type'] in ('SHT_SYMTAB','SHT_DYNSYM') for sym in sec.iter_symbols() if sym['st_value']==int(addr,16)]
    check(found==names==[],'unlabeled target entry')

bodies=[];assembly=[];byte_controls=0
for row in x['records']:
    raw=b[row['offset']:row['offset']+row['size']]
    check(raw.hex()==row['hex'] and digest(raw)==row['sha256'],'focused evidence')
    for i in range(len(raw)):
        bad=bytearray(raw);bad[i]^=1
        reject(lambda:check(digest(bad)==row['sha256'],'byte corruption'));byte_controls+=1
    reject(lambda:check(digest(raw[:-1])==row['sha256'],'truncation'))
    if row['kind'] not in ['body','table_copy']:continue
    ins=list(md.disasm(raw,row['va']));check(sum(i.size for i in ins)==len(raw),'complete decoding')
    assembly += [f'{i.address:#x} {i.bytes.hex()} {i.mnemonic} {i.op_str}'.rstrip() for i in ins]
    if row['kind']=='table_copy':
        check([(i.mnemonic,i.op_str) for i in ins[:3]]==[('lea','rsi, [rip + 0x159deb7]'),('lea','rdi, [rsp + 0x38]'),('mov','edx, 0x800')],'table copy arguments')
        check(ins[0].address+ins[0].size+ins[0].disp==0x649eea0,'table source')
        check(ins[3].mnemonic=='call' and ins[3].address+ins[3].size+ins[3].disp==0x64df508,'table copy call')
        continue
    bodies.append(raw)
    check(ins[0].mnemonic=='cmp' and ins[0].op_str=='byte ptr [rdi + 0x1a9], 5','revision first')
    check(ins[1].mnemonic=='jb','unsigned revision gate')
    check(ins[2].op_str=='rcx, qword ptr [rdi + 0x30]','stack count')
    check(ins[3].op_str=='rcx, 1' and ins[4].mnemonic=='jbe','underflow gate')
    check(sum(i.mnemonic=='ret' for i in ins)==3,'three returns')
    check([(i.mnemonic,i.op_str) for i in ins[-4:]]==[('mov','al, 0x2b'),('ret',''),('mov','al, 0x2c'),('ret','')],'error return values')
    starts={i.address for i in ins}
    for i in ins:
        check(i.mnemonic!='call','helper-free body')
        if i.group(capstone.CS_GRP_JUMP):check(i.operands[0].type==capstone.x86.X86_OP_IMM and i.operands[0].imm in starts,'closed branch')
        check(not any(o.type==capstone.x86.X86_OP_MEM and o.mem.base==capstone.x86.X86_REG_RIP for o in i.operands),'no external data')
    for a in range(row['va']+1,row['va']+row['size']):check(a not in fs,'interior not FDE start')
assembly='\n'.join(assembly)+'\n'
if '--record' in sys.argv:(HERE/'target.asm').write_text(assembly, encoding="utf-8")
else:check((HERE/'target.asm').read_text(encoding="utf-8")==assembly,'disassembly replay')
# Arbitrary-precision oracle, independent of Rust's two-u128 implementation.
MASK=(1<<256)-1;LIMB=(1<<64)-1
rng=random.Random(113621517)
values=[0,1,MASK,1<<255,1<<127,1<<128,1<<63,1<<64]
values += [rng.getrandbits(256) for _ in range(8)]
amounts=list(range(258))+[1<<64,1<<128,1<<192,MASK]
def limbs(v):return [(v>>(64*i))&LIMB for i in range(4)]
# Scalar equations for target pairwise SHLD/SHRD + CMOV dataflow.
# This evaluates mathematical expressions; it does not execute/emulate target bytes.
def pair_left(a,b,n):
    c=n&63
    lo=(a<<c)&LIMB
    hi=((b<<c)|(a>>(64-c) if c else 0))&LIMB
    return (0,lo) if n&64 else (lo,hi)
def pair_right(a,b,n):
    c=n&63
    lo=(a>>c)|((b<<(64-c))&LIMB if c else 0)
    hi=b>>c
    return (hi,0) if n&64 else (lo,hi)
def target_equations(value,amount,right):
    if amount>=256:return 0
    n=amount;v=limbs(value)
    back=(128-n)&0xffffffff;forward=(n-128)&0xffffffff
    if not right:
        a,b=pair_left(v[0],v[1],n);c,d=pair_left(v[2],v[3],n)
        e,f=pair_right(v[0],v[1],back) if back<128 else (0,0)
        g,h=pair_left(v[0],v[1],forward) if forward<128 else (0,0)
        out=(0,0,g,h) if n>127 else (a,b,c|e,d|f)
    else:
        a,b=pair_right(v[2],v[3],n);c,d=pair_right(v[0],v[1],n)
        e,f=pair_left(v[2],v[3],back) if back<128 else (0,0)
        g,h=pair_right(v[2],v[3],forward) if forward<128 else (0,0)
        out=(g,h,0,0) if n>127 else (c|e,d|f,a,b)
    return sum(v<<(64*i) for i,v in enumerate(out))
static_cases=0
for right in [0,1]:
    for value in values:
        for amount in amounts:
            want=0 if amount>=256 else (value>>amount if right else (value<<amount)&MASK)
            check(target_equations(value,amount,right)==want,'target scalar equations')
            static_cases+=1

lines=[];expected=[]
def add(direction,revision,count,null,amount,value):
    words=[[0xabcdef0123456789]*4 for _ in range(4)];idx=max(count-1,0)
    words[idx]=limbs(amount)
    if count>=2:words[idx-1]=limbs(value)
    rc=43 if revision<5 else (44 if count<2 else 0)
    if rc==0:
        result=0 if amount>=256 else ((value<<amount)&MASK if direction==0 else value>>amount)
        words[idx-1]=limbs(result)
    lines.append(' '.join(f'{v:x}' for v in [direction,revision,count,null,*limbs(amount),*limbs(value)]))
    expected.append([rc,count-int(rc==0),*sum(words,[])])
for direction in [0,1]:
    for value in values:
        for amount in amounts:add(direction,5,3,0,amount,value)
    for revision in range(256):
        for count in range(4):add(direction,revision,count,int(revision<4 or count<2),127,MASK)
    for value in values:
        for amount in [0,1,63,64,65,127,128,129,191,192,193,255,256,MASK]:add(direction,255,2,0,amount,value)
input_text='\n'.join(lines)+'\n'
def output(path, text=None):
    p=subprocess.run([str(path)],input=input_text if text is None else text,text=True,capture_output=True)
    check(p.returncode==0,'Rust driver execution: '+p.stderr)
    return [[int(v,16) for v in line.split()] for line in p.stdout.splitlines()]
flags=['--edition=2021','-O','-C','panic=abort']
results=[];mutants=[]
with tempfile.TemporaryDirectory(prefix='replay-',dir=HERE) as tmp:
    tmp=Path(tmp)
    for name in ['handlers.rs','driver.rs']:(tmp/name).write_bytes((HERE/name).read_bytes())
    for k in range(2):subprocess.run(['rustc',*flags,'--crate-type=lib','--emit=obj',str(tmp/'handlers.rs'),'-o',str(tmp/f'body{k}.o')],check=True)
    check((tmp/'body0.o').read_bytes()==(tmp/'body1.o').read_bytes(),'two builds')
    obj=ELFFile(io.BytesIO((tmp/'body0.o').read_bytes()))
    for name,target in zip(['shift_left','shift_right'],bodies):
        sym=obj.get_section_by_name('.symtab').get_symbol_by_name(name)[0];sec=obj.get_section(sym['st_shndx']);raw=sec.data()[sym['st_value']:sym['st_value']+sym['st_size']]
        check(not any(s['sh_type']=='SHT_RELA' and s['sh_info']==sym['st_shndx'] and s.num_relocations() for s in obj.iter_sections()),'candidate helper/data relocations')
        results.append(dict(name=name,target_length=len(target),candidate_length=len(raw),raw_equal=raw==target,target_sha256=digest(target),candidate_sha256=digest(raw),candidate_hex=raw.hex(),comparison='raw-equal' if raw==target else ('extent-mismatch' if len(raw)!=len(target) else 'byte-mismatch'),differing_aligned_offsets=[i for i,(a,b) in enumerate(zip(raw,target)) if a!=b]))
    subprocess.run(['rustc',*flags,str(tmp/'driver.rs'),'-o',str(tmp/'driver')],check=True)
    check(output(tmp/'driver')==expected,'complete state oracle')
    # Retain revision-four null-pointer early-return checks separately: the
    # deliberately wrong revision mutant may enter its success path at four.
    old_length=len(lines)
    for direction in [0,1]:
        for count in [2,3]:add(direction,4,count,1,127,MASK)
    check(output(tmp/'driver','\n'.join(lines[old_length:])+'\n')==expected[old_length:],'revision-four null early return')
    del lines[old_length:];del expected[old_length:]
    original=(HERE/'handlers.rs').read_text(encoding="utf-8")
    for label,old,new in [('revision-boundary','revision < 5','revision < 4'),('shift-boundary','amount[0] < 256','amount[0] < 255'),('count-update','(*s).count = n - 1','(*s).count = n'),('direction','shift::<true>(s)','shift::<false>(s)')]:
        check(old in original,'mutation applicability');(tmp/'handlers.rs').write_text(original.replace(old,new), encoding="utf-8")
        subprocess.run(['rustc',*flags,str(tmp/'driver.rs'),'-o',str(tmp/'mutant')],check=True)
        actual=output(tmp/'mutant');different=sum(a!=b for a,b in zip(actual,expected));check(different>0,'mutant not detected')
        mutants.append(dict(name=label,distinguished_cases=different))
report=dict(target_sha256=SHA,comparison=results,cases=len(expected),revision_four_null_cases=4,static_equation_cases=static_cases,byte_corruptions=byte_controls,table_corruptions=6,semantic_mutants=mutants,compiler=subprocess.check_output(['rustc','--version'],text=True).strip(),flags=flags)
if '--record' in sys.argv:(HERE/'results.json').write_text(json.dumps(report,indent=2)+'\n', encoding="utf-8")
else:check(report==json.loads((HERE/'results.json').read_text(encoding="utf-8")),'saved results')
print(json.dumps({k:v for k,v in report.items() if k!='comparison'},indent=2))
for row in results:print(row['name'],row['comparison'],row['candidate_length'],row['target_length'])
