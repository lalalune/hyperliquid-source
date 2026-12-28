#!/usr/bin/env python3
"""No-argument offline replay from repository root; never executes captured code."""
import hashlib, io, json, os, pathlib, subprocess, sys, tempfile
import capstone
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP
from elftools.elf.elffile import ELFFile
P=pathlib.Path(__file__).resolve().parent
R=P.parents[2]
sys.path.insert(0,str(R/'tools'))
from fde_extents import eh_frame_records
SHA='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START,END=0x5b2fd20,0x5b30155
capture='--capture' in sys.argv
if not capture and (P/'MANIFEST.sha256').exists():
    for line in (P/'MANIFEST.sha256').read_text(encoding="utf-8").splitlines():
        digest, name = line.split('  ', 1)
        assert hashlib.sha256((P/name).read_bytes()).hexdigest() == digest, name
sha=lambda b:hashlib.sha256(b).hexdigest()
def record(name,data):
    text=json.dumps(data,indent=2,sort_keys=True)+'\n'
    if capture: (P/name).write_text(text, encoding="utf-8")
    else: assert (P/name).read_text(encoding="utf-8")==text,name
blob=(R/'artifacts/node/115/hl-node').read_bytes()
assert sha(blob)==SHA
elf=ELFFile(io.BytesIO(blob))
def read(va,n):
    for s in elf.iter_segments():
        if s['p_type']=='PT_LOAD' and s['p_vaddr']<=va and va+n<=s['p_vaddr']+s['p_filesz']:
            off=s['p_offset']+va-s['p_vaddr'];return blob[off:off+n]
    raise AssertionError(hex(va))
_,fdes=eh_frame_records(blob)
fde=next(f for f in fdes if f['start']==START)
assert fde['end']==END
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64);md.detail=True
ins=list(md.disasm(read(START,END-START),START));by={i.address:i for i in ins}
assert sum(i.size for i in ins)==END-START
raw='\n'.join(f'{i.address:#x} {i.bytes.hex()} {i.mnemonic} {i.op_str}'.rstrip() for i in ins)+'\n'
if capture:(P/'native.txt').write_text(raw, encoding="utf-8")
else:assert (P/'native.txt').read_text(encoding="utf-8")==raw
# Focused facts independently selected from objdump before authoring Rust.
facts={0x5b2fd77:'add rbx, 0x20',0x5b2fd7b:'mov qword ptr [r15 + 8], rbx',
0x5b2fd8d:'call 0x5a31640',0x5b2fd9a:'cmp r14, 2',0x5b2fd9e:'jne 0x5b2fde2',
0x5b2fdaa:'mov qword ptr [rbx], 0',0x5b2fdb1:'mov qword ptr [rbx + 8], 8',0x5b2fdb9:'mov qword ptr [rbx + 0x10], 0',
0x5b2fe52:'mov edi, 0x1c0',0x5b2fec0:'mov qword ptr [rsp], 4',0x5b2fecd:'mov qword ptr [rsp + 0x10], 1',
0x5b2ff57:'add rbx, 0x20',0x5b2ff5b:'mov qword ptr [rsp + 0x38], rbx',0x5b2ff6e:'call 0x5a31640',0x5b2ff7b:'cmp r12, 2',
0x5b2ffeb:'cmp rbx, qword ptr [rsp]',0x5b2ffef:'jne 0x5b30011',0x5b2fff1:'mov edx, 1',0x5b2fff6:'mov ecx, 8',0x5b2fffb:'mov r8d, 0x70',
0x5b30007:'call 0x5963a10',0x5b30011:'imul rax, rbx, 0x70',0x5b3007b:'inc rbx',0x5b30083:'mov qword ptr [rsp + 0x10], rbx',
0x5b300b4:'shl rsi, 5',0x5b300ea:'mov edi, 8',0x5b300ef:'mov esi, 0x1c0',0x5b3012c:'imul rsi, rax, 0x70',0x5b30141:'shl rsi, 5'}
def check_facts(rows):
    for a,v in facts.items():assert a in rows and rows[a].mnemonic+' '+rows[a].op_str==v,hex(a)
check_facts(by)
for a in facts:
    changed=bytearray(by[a].bytes);changed[-1]^=1
    mut=dict(by); ds=list(md.disasm(bytes(changed),a))
    if ds:mut[a]=ds[0]
    else:del mut[a]
    try:check_facts(mut)
    except AssertionError:pass
    else:raise AssertionError('missed corruption '+hex(a))
branches=[]
for i in ins:
    if i.group(capstone.CS_GRP_JUMP):
        assert i.operands[0].type==X86_OP_IMM and i.operands[0].imm in by
        branches.append([hex(i.address),i.mnemonic,hex(i.operands[0].imm)])
# LSDA header/call table parser, same supported encodings as existing MIT packets.
b=read(fde['lsda'],128);pos=0
assert b[0]==255; pos=2
assert b[1] in (255,155)
def uleb():
    global pos
    value=0;shift=0
    while True:
        byte=b[pos];pos+=1;value|=(byte&127)<<shift
        if byte<128:return value
        shift+=7
if b[1]==155:uleb()
assert b[pos]==1;pos+=1
size=uleb();limit=pos+size;lsda=[]
while pos<limit:
    a,n,p,act=[uleb() for _ in range(4)]
    lsda.append([START+a,n,START+p if p else 0,act])
assert pos==limit
relocs={r['r_offset']:dict(r.entry) for r in elf.get_section_by_name('.rela.dyn').iter_relocations()}
calls=[]
for i in ins:
    if i.mnemonic!='call':continue
    o=i.operands[0];item={'site':hex(i.address),'bytes':i.bytes.hex()}
    if o.type==X86_OP_IMM:item['target']=hex(o.imm)
    else:
        assert o.type==X86_OP_MEM and o.mem.base==X86_REG_RIP
        slot=i.address+i.size+o.mem.disp;item.update(slot=hex(slot),relocation=relocs[slot])
    rows=[r for r in lsda if r[0]<=i.address<r[0]+r[1]];assert len(rows)<=1
    item['lsda']=rows[0] if rows else None;calls.append(item)
caller=next(f for f in fdes if f['start']==0x5a15720)
ci=list(md.disasm(read(caller['start'],caller['end']-caller['start']),caller['start']))
edge=next(i for i in ci if i.address==0x5a15b6d)
assert edge.mnemonic=='call' and edge.operands[0].imm==START
record('native.json',{'sha256':SHA,'fde':fde,'length':END-START,'body_sha256':sha(read(START,END-START)), 'instructions':len(ins),'branches':branches,'calls':calls,'lsda_bytes':b[:limit].hex(),'lsda_rows':lsda,'caller_fde':caller,'caller_edge':[hex(edge.address),edge.bytes.hex(),edge.op_str]})
# Prove input-only versus input-then-output cleanup CFG order.
def paths(a,seq=()):
    i=by[a];n=a+i.size
    if i.mnemonic=='call':
        o=i.operands[0]
        if o.type==X86_OP_IMM and o.imm==0x63f0a50:return [list(seq)+['resume']]
        assert o.type==X86_OP_MEM and i.address+i.size+o.mem.disp==0x64df4a0
        seq=seq+(hex(i.address),)
    if i.mnemonic.startswith('j'):
        found=paths(i.operands[0].imm,seq)
        return found if i.mnemonic=='jmp' else found+paths(n,seq)
    return paths(n,seq)
cleanup={hex(p):paths(p) for p in (0x5b300fc,0x5b300fe)}
assert cleanup['0x5b300fe']==[['resume'],['0x5b30147','resume']]
assert cleanup['0x5b300fc']==[['resume'],['0x5b30147','resume'],['0x5b30118','resume'],['0x5b30118','0x5b30147','resume']]
# Each relevant call's native unwind pad, with half-open endpoint controls.
expected={0x5b2fd8d:0x5b30132,0x5b2ff6e:0x5b30100,0x5b30007:0x5b300fc,0x5b300f4:0x5b300fe}
for site,pad in expected.items():
    row=next(r for r in lsda if r[0]<=site<r[0]+r[1]);assert row[2]==pad
    assert row[0]<=row[0]+row[1]-1<row[0]+row[1]
    assert not row[0]<=row[0]+row[1]<row[0]+row[1]
record('cleanup.json',cleanup)
inputs={p:sha((R/p).read_bytes()) for p in ['tools/fde_extents.py','tools/elf_index.py']}
record('inputs.json',{'target':{'path':'artifacts/node/115/hl-node','sha256':SHA},'support':inputs})
work=R/'work';work.mkdir(exist_ok=True)
env=dict(os.environ,CARGO_BUILD_JOBS='2')
def command(args,**kw):return subprocess.run(args,check=True,text=True,capture_output=True,env=env,**kw)
version=command(['rustc','+1.95.0','--version']).stdout.strip();assert version.startswith('rustc 1.95.0 ')
with tempfile.TemporaryDirectory(prefix='w22-collector-',dir=work) as tmp:
    t=pathlib.Path(tmp);results=[]
    for opt in (0,3):
        exe=t/f'test-{opt}'
        command(['rustc','+1.95.0','--edition=2021','--test',str(P/'candidate.rs'),f'-Copt-level={opt}','-o',str(exe)])
        results.append(command([str(exe),'--test-threads=1']).stdout)
    # Semantic corruptions compile; unchanged test suite must reject each.
    source=(P/'candidate.rs').read_text(encoding="utf-8")
    mutants=[('sentinel','row.0[0] != 2','row.0[0] != 1'),
             ('later_sentinel','row.0[0] == 2','row.0[0] == 1'),
             ('input_cleanup','drop(input);','core::mem::forget(input);'),
             ('payload','pointer.write(first);','pointer.write(Row([0;14]));'),
             ('empty_sentinel','pointer: 8usize as *mut Row','pointer: 16usize as *mut Row')]
    for name,old,new in mutants:
        assert old in source
        (t/'candidate.rs').write_text(source.replace(old,new), encoding="utf-8");(t/'tests.rs').write_text((P/'tests.rs').read_text(encoding="utf-8"), encoding="utf-8")
        command(['rustc','+1.95.0','--edition=2021','--test',str(t/'candidate.rs'),'-o',str(t/'mutant')])
        r=subprocess.run([str(t/'mutant'),'--test-threads=1'],capture_output=True,text=True,env=env)
        assert r.returncode!=0,name
    objects=[]
    for name in ('first','second'):
        obj=t/(name+'.o')
        command(['rustc','+1.95.0','--edition=2021','--crate-type=lib','--emit=obj','-Copt-level=3','-Cpanic=unwind',str(P/'candidate.rs'),'-o',str(obj)])
        e=ELFFile(io.BytesIO(obj.read_bytes()));sym=e.get_section_by_name('.symtab').get_symbol_by_name('collect')[0]
        sec=e.get_section(sym['st_shndx']);body=sec.data()[sym['st_value']:sym['st_value']+sym['st_size']]
        rr=[]
        for s in e.iter_sections():
            if s['sh_type']=='SHT_RELA' and s['sh_info']==sym['st_shndx']:
                st=e.get_section(s['sh_link'])
                for r in s.iter_relocations():rr.append({'offset':r['r_offset'],'type':r['r_info_type'],'addend':r['r_addend'],'symbol':st.get_symbol(r['r_info_sym']).name})
        objects.append((body,rr))
    assert objects[0]==objects[1]
    body,rr=objects[0]
    decoded_candidate=list(md.disasm(body,0))
    assert sum(i.size for i in decoded_candidate)==len(body)
    for r in rr:
        inst=next(i for i in decoded_candidate if i.address<=r['offset']<i.address+i.size)
        if r['symbol']=='slice':
            assert inst.mnemonic=='mov' and inst.op_str=='rbp, qword ptr [rip]'
            assert [(i.address,i.op_str) for i in decoded_candidate if i.mnemonic=='call' and i.op_str=='rbp']==[(0x78,'rbp'),(0x21e,'rbp')]
            assert not any('rbp' in [i.reg_name(reg) for reg in i.regs_access()[1]] for i in decoded_candidate if 0x39<=i.address<0x2d3)
        else: assert inst.mnemonic in ('call','jmp')
        assert inst.address+inst.size==r['offset']+4
        assert r['addend']==-4 and r['type'] in (4,9)
    expected_symbols={'allocate','allocation_error','slice','grow','release','_Unwind_Resume'}
    assert {r['symbol'] for r in rr}==expected_symbols
    bindings={'slice':'0x5a31640','grow':'0x5963a10','allocate':hex(relocs[0x64df480]['r_addend']),'release':hex(relocs[0x64df4a0]['r_addend']),'allocation_error':hex(relocs[0x64df498]['r_addend']),'_Unwind_Resume':'0x63f0a50'}
    record('comparison.json',{'compiler':version,'flags':['--edition=2021','--crate-type=lib','--emit=obj','-Copt-level=3','-Cpanic=unwind'],'candidate_length':len(body),'candidate_sha256':sha(body),'target_length':END-START,'target_sha256':sha(read(START,END-START)),'comparison':'extent-mismatch' if len(body)!=END-START else 'unequal','raw_equal':body==read(START,END-START),'masks':[],'compiler_relocations':rr,'proposed_helper_bindings':bindings,'two_build_bodies_and_relocations_equal':True})
    candidate_raw='\n'.join(f'{i.address:#x} {i.bytes.hex()} {i.mnemonic} {i.op_str}'.rstrip() for i in md.disasm(body,0))+'\n'
    if capture:(P/'candidate.txt').write_text(candidate_raw, encoding="utf-8")
    else:assert (P/'candidate.txt').read_text(encoding="utf-8")==candidate_raw
    print(json.dumps({'target_sha256':SHA,'native_bytes':END-START,'candidate_bytes':len(body),'instruction_controls':len(facts),'compiled_mutants':len(mutants),'test_profiles':[0,3],'tests_per_profile':5,'target_executed':False},sort_keys=True))
