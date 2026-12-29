#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Static target inspection; executes only freshly compiled independent Rust."""
import hashlib, io, json, pathlib, random, struct, subprocess, tempfile
import capstone
from capstone.x86 import X86_REG_RIP
from elftools.elf.elffile import ELFFile
P = pathlib.Path(__file__).resolve().parent
ROOT = P.parents[2]
J = json.loads((P/'target.json').read_text(encoding="utf-8"))
TARGET = ROOT/'artifacts/node/115/hl-node'
data = TARGET.read_bytes()
assert hashlib.sha256(data).hexdigest() == J['target_sha256']
elf = ELFFile(io.BytesIO(data))
def read(va,n):
    for s in elf.iter_segments():
        if s['p_type']=='PT_LOAD' and s['p_vaddr']<=va and va+n<=s['p_vaddr']+s['p_filesz']:
            o=s['p_offset']+va-s['p_vaddr'];return data[o:o+n]
    raise AssertionError(hex(va))
spans={s['label']:s for s in J['spans']}
for s in spans.values(): assert read(s['va'],len(bytes.fromhex(s['hex']))) == bytes.fromhex(s['hex'])
rel={r['r_offset']:r['r_addend'] for r in elf.get_section_by_name('.rela.dyn').iter_relocations()}
for a,v in J['relocations'].items(): assert rel[int(a,16)]==v
for label,start,end in [('helper_fde',J['start'],J['end']),('caller_fde',0x17457f0,0x17480df)]:
    s=spans[label];b=bytes.fromhex(s['hex']);assert s['va']+8+struct.unpack_from('<i',b,8)[0]==start
    assert struct.unpack_from('<I',b,12)[0]==end-start
    assert s['va']+4-struct.unpack_from('<I',b,4)[0]==0x103d604
    if label=='helper_fde': assert s['va']+17+struct.unpack_from('<i',b,17)[0]==0x28d44c
cs=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64);cs.detail=True
caller={i.address:i for i in cs.disasm(read(0x17457f0,10479),0x17457f0)}
for label in ['caller_call_1','caller_call_2','caller_source_lea']:
    s=spans[label];i=caller[s['va']];assert i.bytes.hex()==s['hex']
    mem=next(o.mem for o in i.operands if o.type==capstone.CS_OP_MEM)
    assert mem.base==X86_REG_RIP
    assert i.address+i.size+mem.disp==(0x640ed28 if label.endswith('lea') else 0x64dfd80)
assert struct.unpack('<QQII',read(0x640ed28,24))[1:]==(45,558,85)
assert read(rel[0x640ed28],45)==b'z_forks/hyper-fork/src/client/connect/http.rs'
body=read(J['start'],107)
ins={i.address-J['start']:i for i in cs.disasm(body,J['start'])}
assert sum(i.size for i in ins.values())==107
# Offsets are actual relocations of the compiled candidate; their roles are
# checked again below. Target destinations are independently decoded, not masked.
roles={19:(4,0x2e8ac00),55:(9,0x64df4a0),95:(9,0x64df4a0),103:(4,0x63f0a50)}
mask={x for o in roles for x in range(o,o+4)}
def compare(candidate,target):
    if len(candidate)!=107 or len(target)!=107:return False
    if any(a!=b for n,(a,b) in enumerate(zip(candidate,target)) if n not in mask):return False
    return all(J['start']+o+4+struct.unpack_from('<i',target,o)[0]==dest for o,(_,dest) in roles.items())
# Deliberately small instruction interpreter; target bytes are never executable.
# External payload/free/unwind boundaries produce events. Stack spill operations
# have no effect on observable allocation state in this single-thread model.
def observe(present,weak,fail):
    regs={'rdi':0x2000,'rbx':0,'rax':0,'r14':0,'rsi':0,'rdx':0,'rsp':0x8000}
    memory={0x2000:0x1000,0x1030:present,0x1008:weak}
    pc=0;zero=False;events=[]
    def regname(o):
        n=cs.reg_name(o.reg);return {'esi':'rsi','edx':'rdx'}.get(n,n)
    def addr(o):return regs[cs.reg_name(o.mem.base)]+o.mem.disp
    def val(o):
        if o.type==capstone.CS_OP_REG:return regs[regname(o)]
        if o.type==capstone.CS_OP_IMM:return o.imm & ((1<<64)-1)
        return memory[addr(o)]
    for _ in range(100):
        i=ins[pc];pc+=i.size;op=i.operands;m=i.mnemonic
        if m in ['push','pop']:continue
        if m=='mov':regs[regname(op[0])]=val(op[1])
        elif m=='lea':regs[regname(op[0])]=addr(op[1])
        elif m=='cmp':zero=val(op[0])==val(op[1])
        elif m=='xor':regs[regname(op[0])]=0
        elif m=='add':regs[regname(op[0])]+=val(op[1])
        elif m=='lock dec':
            a=addr(op[0]);memory[a]=(memory[a]-1)&((1<<64)-1);zero=memory[a]==0
        elif m in ['je','jne']:
            if zero==(m=='je'):pc=op[0].imm-J['start']
        elif m in ['call','jmp']:
            if op[0].type==capstone.CS_OP_IMM:
                dest=op[0].imm
                if dest==0x2e8ac00:
                    assert regs['rdi']==0x1038;events.append('payload')
                    if fail:pc=0x43 # exact LSDA landing pad, checked below
                else:
                    assert dest==0x63f0a50;events.append('resume');break
            else:
                assert i.address+i.size+op[0].mem.disp==0x64df4a0
                assert (regs['rdi'],regs['rsi'],regs['rdx'])==(0x1000,160,0)
                events.append('free')
                if m=='jmp':break
        elif m=='ret':break
        else:raise AssertionError((m,i.op_str))
    else:raise AssertionError('instruction budget exceeded')
    return memory[0x1008],','.join(events) or '-'
lsda=read(0x28d44c,12)
assert lsda==bytes.fromhex('ffff01081205430017540000') # call [0x12,0x17), cleanup 0x43
rng=random.Random(11533)
cases=[(p,w,f) for p in [0,1,2,255,1<<32,(1<<64)-1] for w in [0,1,2,3,255,1<<63,(1<<64)-1] for f in [False,True]]
cases += [(rng.getrandbits(64),rng.choice([0,1,2,rng.getrandbits(64)]),bool(rng.randrange(2))) for _ in range(512)]
fixture=''.join(f'{p} {w} {int(f)} {observe(p,w,f)[0]} {observe(p,w,f)[1]}\n' for p,w,f in cases)
def run(cmd,**kw):return subprocess.run(cmd,check=True,text=True,capture_output=True,**kw).stdout
with tempfile.TemporaryDirectory(prefix='.replay-', dir=P) as tmp:
    t=pathlib.Path(tmp);(t/'vectors.txt').write_text(fixture, encoding="utf-8")
    flags=['rustc','+1.95.0','--edition=2021','-C','opt-level=3','-C','panic=unwind']
    run(flags+['--crate-name','candidate','--crate-type=lib','--emit=obj',str(P/'candidate.rs'),'-o',str(t/'candidate.o')])
    obj=ELFFile(io.BytesIO((t/'candidate.o').read_bytes()));section=obj.get_section_by_name('.text.shared_release');candidate=section.data()
    rs=obj.get_section_by_name('.rela.text.shared_release');sym=obj.get_section(rs['sh_link'])
    actual=[]
    for r in rs.iter_relocations():
        symbol=sym.get_symbol(r['r_info_sym']);name=symbol.name
        if not name and isinstance(symbol['st_shndx'],int):name=obj.get_section(symbol['st_shndx']).name
        actual.append((r['r_offset'],r['r_info_type'],name,r['r_addend']))
    assert [(o,k) for o,k,_,_ in actual]==[(o,k) for o,(k,_) in roles.items()]
    assert all(a==-4 for _,_,_,a in actual)
    assert 'drop_payload' in actual[0][2] and actual[1][2]==actual[2][2]=='release_allocation' and actual[3][2]=='_Unwind_Resume'
    assert obj.get_section_by_name('.gcc_except_table.shared_release').data()==lsda
    assert compare(candidate,body)
    rejected=0
    for n in range(107):
        bad=bytearray(body);bad[n]^=1
        assert not compare(candidate,bad);rejected+=1
    assert not compare(candidate,body[:-1]) and not compare(candidate,body+b'\x00')
    run(flags+[str(P/'tests.rs'),'-o',str(t/'tests')])
    print(run([str(t/'tests'),str(t/'vectors.txt')]).strip())
    mutations=[('present != 0','present == 0'),('== 1 {','== 2 {'),('160, 0','159, 0')]
    for old,new in mutations:
        source=(P/'candidate.rs').read_text(encoding="utf-8");assert old in source
        (t/'candidate.rs').write_text(source.replace(old,new), encoding="utf-8");(t/'tests.rs').write_text((P/'tests.rs').read_text(encoding="utf-8"), encoding="utf-8")
        run(flags+[str(t/'tests.rs'),'-o',str(t/'mutant')])
        bad=subprocess.run([str(t/'mutant'),str(t/'vectors.txt')],stdout=subprocess.PIPE,stderr=subprocess.PIPE)
        assert bad.returncode!=0
    print(json.dumps({'target_sha256':J['target_sha256'],'target_extent':107,'candidate_extent':len(candidate),'raw_equal':candidate==body,'normalization_offsets':sorted(roles),'normalized_equal':True,'lsda_equal':True,'target_corruptions_rejected':rejected,'extent_controls_rejected':2,'rust_mutants_rejected':len(mutations),'cases':len(cases),'candidate_body_hex':candidate.hex(),'raw_difference_offsets':[n for n,(a,b) in enumerate(zip(candidate,body)) if a!=b],'fixture_sha256':hashlib.sha256(fixture.encode()).hexdigest()},sort_keys=True))
    print(run(['rustc','+1.95.0','--version']).strip())
    print('capstone',capstone.__version__)
