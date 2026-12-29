"""Offline static comparison; run from repository root with no arguments."""
import argparse, hashlib, importlib.util, json, re, struct, subprocess, sys
from pathlib import Path
import capstone
HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[2]
sys.path.insert(0,str(HERE.parent/'RE-009-node115-abci-round-outcome-map'))
import record as elf
spec=importlib.util.spec_from_file_location('prior_split',HERE.parent/'RE-009-node115-abci-history-split-off/record.py')
prior=importlib.util.module_from_spec(spec);spec.loader.exec_module(prior)
START=0x4de4a60
FLAGS=[*elf.BASE,'-Ccodegen-units=8','-Clto=thin','--crate-name=split','--emit=obj']
EXPECTED={0x58:0x4ca3ca0,0x78:0x4ca3a30,0x23e:0x917351,0x245:0x649cd88,
0x250:0x64df6b8,0x278:0x5b9b710,0x307:0x51e06d0,0x3bf:0x5b9b710,
0x407:0x51e06d0,0x46e:0x64df498,0x487:0x64df480,0x508:0x64df508,
0x564:0x64df508,0x5c8:0x64a36b8,0x5ce:0x64df830,0x5dd:0x64df498,
0x628:0x4dfc890,0x630:0x63f0a50,0x636:0x64df4c0}
CODE={0x4ca3ca0:'9split_off17h',0x4ca3a30:'17calc_split_length17h',
0x5b9b710:'9from_iter17h',0x51e06d0:'10dying_next17h',0x4dfc890:'drop_in_place'}
GOT={**elf.GOT,0x64df498:(0x141e264,'7raw_vec12handle_error')}
def sha(b):return hashlib.sha256(b).hexdigest()
def build(out,text):
    folder=out/'split';folder.mkdir(parents=True,exist_ok=True)
    text=text.replace('../RE-009-node115-abci-history-split-off/',str(HERE.parent/'RE-009-node115-abci-history-split-off')+'/')
    (folder/'split.rs').write_text(text, encoding="utf-8")
    subprocess.run([*FLAGS,str(folder/'split.rs'),'--out-dir',str(folder)],check=True)
    units=list(elf.functions(folder,'_ZN'))
    selected=[u for u in units if '18L1Map$LT$K$C$V$GT$9split_off17h' in u[1]]
    assert len(selected)==1,len(selected)
    return selected[0],units

def mask_fields(body,fields):
    b=bytearray(body)
    for f,_,_ in fields:b[f['offset']:f['offset']+4]=bytes(4)
    return bytes(b)

def region(off):return 0xbf<=off<0x13a or 0x1cc<=off<0x1e5 or 0x433<=off<0x437
SWAP={'rdi':'rsi','rsi':'rdi','edi':'esi','esi':'edi'}
def renamed(s):return re.sub(r'\b(rdi|rsi|edi|esi)\b',lambda m:SWAP[m[0]],s)
def alpha_equal(t,source,native,fields):
    if len(source)!=1594 or len(native)!=1594:return False
    allowed={193,199,206,212,231,234,264,269,272,277,300,461,463,469,477,484,1078}
    a0=mask_fields(source,fields);b0=mask_fields(native,fields)
    if any(a!=b and i not in allowed for i,(a,b) in enumerate(zip(a0,b0))):return False
    try:
        a=list(t.disassemble(START,a0));b=list(t.disassemble(START,b0))
    except ValueError:return False
    if sum(i.size for i in a)!=1594 or len(a)!=len(b):return False
    ra=[];rb=[]
    for x,y in zip(a,b):
        off=y.address-START
        if x.address!=y.address or x.size!=y.size:return False
        ra.append((off,x.mnemonic,x.op_str))
        rb.append((off,y.mnemonic,renamed(y.op_str) if region(off) else y.op_str))
    # Two independent zero writes in opposite order, same final flags.
    for rows in (ra,rb):
        pair=[(m,o) for off,m,o in rows if off in (0x1cc,0x1ce)]
        if set(pair)!={('xor','eax, eax'),('xor','esi, esi')}:return False
        normalized=sorted(pair)
        for k,(off,m,o) in enumerate(rows):
            if off in (0x1cc,0x1ce):rows[k]=(off,*normalized[(off-0x1cc)//2])
    return ra==rb

def rootreg(name):
    if name in ('edi','di','dil'):return 'rdi'
    if name in ('esi','si','sil'):return 'rsi'
    return name

def liveness(t,native):
    ins={i.address-START:i for i in t.disassemble(START,native)}
    assert sum(i.size for i in ins.values())==len(native)
    succ={};reads={};writes={}
    for off,i in ins.items():
        nxt=off+i.size
        edges=[] if i.group(capstone.CS_GRP_RET) else ([nxt] if nxt in ins else [])
        if i.group(capstone.CS_GRP_JUMP):
            assert i.operands[0].type==capstone.x86_const.X86_OP_IMM
            dest=i.operands[0].imm-START;assert dest in ins
            edges=([dest] if i.mnemonic=='jmp' else [dest,*edges])
        succ[off]=edges
        r,w=i.regs_access()
        reads[off]={rootreg(i.reg_name(x)) for x in r}&{'rdi','rsi'}
        writes[off]={rootreg(i.reg_name(x)) for x in w}&{'rdi','rsi'}
        if i.mnemonic=='xor' and len(i.operands)==2 and i.operands[0].type==capstone.x86_const.X86_OP_REG and i.operands[1].type==capstone.x86_const.X86_OP_REG and i.operands[0].reg==i.operands[1].reg:
            reads[off]=set()
        if i.group(capstone.CS_GRP_CALL):
            # Conservative SysV argument reads, before caller-saved clobbers.
            reads[off]|={'rdi','rsi'};writes[off]|={'rdi','rsi'}
    live={off:set() for off in ins}
    changed=True
    while changed:
        changed=False
        for off in reversed(ins):
            new=reads[off]|(set().union(*(live[d] for d in succ[off]))-writes[off])
            if new!=live[off]:live[off]=new;changed=True
    exits=[(off,d) for off,ds in succ.items() for d in ds if region(off) and not region(d)]
    entries=[(off,d) for off,ds in succ.items() for d in ds if not region(off) and region(d)]
    assert entries and exits
    assert all(not live[d] for _,d in entries),[(hex(a),hex(b),live[b]) for a,b in entries]
    assert all(not live[d] for _,d in exits),[(hex(a),hex(b),live[b]) for a,b in exits]
    assert not any(ins[o].group(capstone.CS_GRP_CALL) for o in ins if region(o))
    return {'decoded_instructions':len(ins),'renamed_region_entries':entries,'renamed_region_exits':exits,
            'entry_and_exit_swapped_registers_dead':True,'normal_cfg_only':True}

class CorruptTarget:
    def __init__(self,target,address):self.target=target;self.address=address
    def __getattr__(self,name):return getattr(self.target,name)
    def read(self,address,size):
        data=bytearray(self.target.read(address,size))
        if address<=self.address<address+size:data[self.address-address]^=1
        return bytes(data)

def bindings(t,out,unit,units):
    obj,_,body,fields=unit
    native=t.body(START)
    edges=elf.operands(t.disassemble(START,native),START,START+len(native))
    assert {k:v for k,(_,v) in edges.items()}==EXPECTED
    assert set(edges)=={f['offset'] for f,_,_ in fields}
    prior.conv.OUT=out
    plt=elf.imports(t);glob=elf.globs(t)
    rows=[]
    for f,s,place in fields:
        va=EXPECTED[f['offset']]
        row={**f,'source_symbol':s.split('.llvm.')[0],'target':hex(va)}
        if va in CODE:
            assert CODE[va] in s
            found=[u for u in units if u[1]==s.removeprefix('.text.')]
            row['callee_fde']=t.fdes[va]
            row['source_callee_sizes']=[len(u[2]) for u in found]
            row['callee_equal_outside_relocations']=any(len(u[2])==len(t.body(va)) and mask_fields(u[2],u[3])==mask_fields(t.body(va),u[3]) for u in found) if found else None
            row['closure']='typed destination binding; no recursive linked identity'
        elif f['kind']==2:
            if s.startswith('anon.') and not place[0]:place=(s,place[1])
            row['constant']=prior.constant(obj,*place,t,va)
            mutations=[va] if va==0x917351 else [va+8,va+16,va+20,t.relative[va]]
            for address in mutations:
                try:prior.constant(obj,*place,CorruptTarget(t,address),va)
                except (ValueError,AssertionError):pass
                else:raise AssertionError(('accepted constant corruption',hex(address)))
            row['constant_byte_mutations_rejected']=[hex(a) for a in mutations]
        elif va in GOT:
            dest,token=GOT[va];assert t.relative[va]==dest and token in s
            row['got_pointee']=hex(dest)
        elif s=='memcpy':
            assert glob[va]=='memcpy';row['import']='memcpy'
        else:
            assert s=='_Unwind_Resume' and plt[va]==s;row['import']=s
        rows.append(row)
    return rows

def run(out):
    original=(HERE/'split.rs').read_text(encoding="utf-8");t=elf.Target()
    assert sha(t.data)=='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
    unit,units=build(out/'first',original);again,_=build(out/'repeat',original)
    _,sym,body,fields=unit;native=t.body(START)
    assert body==again[2] and [(r,s.split('.llvm.')[0]) for r,s,_ in fields]==[(r,s.split('.llvm.')[0]) for r,s,_ in again[3]]
    assert alpha_equal(t,body,native,fields)
    cfg=liveness(t,native)
    assert cfg==liveness(t,body)
    links=bindings(t,out/'first',unit,units)
    mask={i for f,_,_ in fields for i in range(f['offset'],f['offset']+4)}
    dif=[i for i,(a,b) in enumerate(zip(body,native)) if a!=b and i not in mask]
    assert len(dif)==17
    # Reject every unmasked byte corruption, including register choices and CFG.
    for off in range(len(native)):
        if off in mask:continue
        bad=bytearray(native);bad[off]^=1
        assert not alpha_equal(t,body,bad,fields),off
    for f,_,_ in fields:
        bad=bytearray(native);bad[f['offset']]^=1
        assert alpha_equal(t,body,bad,fields)
        edges=elf.operands(t.disassemble(START,bad),START,START+len(bad))
        assert edges[f['offset']][1]!=EXPECTED[f['offset']]
    assert not alpha_equal(t,body,native+b'\xcc',fields)
    controls=[]
    for label,old,new in [('outlined-library-search','partition(rows, |(k, _)| k < key)','rows.partition_point(|(k, _)| k < key)'),('equal-key-goes-low','k < key','k <= key'),('demote-at-31','t.len() < 32','t.len() < 31'),('skip-returned-demotion','        tail.demote();','')]:
        assert old in original
        changed,_=build(out/label,original.replace(old,new))
        assert not alpha_equal(t,changed[2],native,changed[3])
        controls.append({'name':label,'bytes':len(changed[2]),'rejected':True})
    subprocess.run([*elf.BASE,'--test',str(HERE/'split.rs'),'-o',str(out/'cases')],check=True)
    tests=subprocess.check_output([str(out/'cases'),'--nocapture'],text=True);print(tests)
    (out/'tests.txt').write_text(tests, encoding="utf-8")
    callers=[]
    for start in (0x5a046f0,0x5a04e40):
        for i,d in elf.operands(t.disassemble(start,t.body(start)),start,start+len(t.body(start))).values():
            if d==START:callers.append({'caller_fde':t.fdes[start],'site':hex(i.address),'bytes':i.bytes.hex()})
    assert callers
    sec=t.section(START)
    result={'target_sha256':sha(t.data),'fde':t.fdes[START],'file_offset':hex(sec['offset']+START-sec['address']),
      'compiler':subprocess.check_output(['rustc','+1.95.0','-Vv'],text=True),'flags':FLAGS,
      'capstone':capstone.__version__,'pyelftools':__import__('elftools').__version__,'source_symbol':sym,'source_sha256':sha(body),'native_sha256':sha(native),
      'source_inputs':{str(p.relative_to(ROOT)):sha(p.read_bytes()) for p in [HERE/'split.rs',HERE/'cases.rs',HERE.parent/'RE-009-node115-abci-history-split-off/probe/alloc.rs']},
      'bytes':len(body),'raw_equal_bytes':sum(a==b for a,b in zip(body,native)),
      'relocation_fields':len(fields),'non_relocation_bytes':len(body)-len(mask),
      'non_relocation_differences':dif,'relocation_qualified':False,'register_renaming_cfg_check':cfg,
      'bindings':links,'callers':callers,'controls':controls,
      'byte_mutations_rejected':len(body)-len(mask),'operand_mutations_detected':len(fields),'full_identity':False}
    (out/'comparison.json').write_text(json.dumps(result,indent=2)+'\n', encoding="utf-8")
    (out/'compiler.bin').write_bytes(body)
    lines=['ELF VA; complete FDE hash in comparison.json; selected original search and demotion instructions:']
    for i in t.disassemble(START,native):
        off=i.address-START
        if region(off) or off in (0x15f,0x163,0x332) or any(off<=d<off+i.size for d in dif):
            lines.append(f'{i.address:08x} {i.bytes.hex():30} {i.mnemonic} {i.op_str}')
    (out/'target.txt').write_text('\n'.join(line.rstrip() for line in lines)+'\n', encoding="utf-8")
    return result

if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--out',type=Path,default=ROOT/'work/abci-mixed-split-replay');p.add_argument('--write',action='store_true')
    args=p.parse_args();out=args.out.resolve();out.mkdir(parents=True,exist_ok=True)
    r=run(out)
    for name in ('comparison.json','compiler.bin','target.txt'):
        if args.write:(HERE/name).write_bytes((out/name).read_bytes())
        else:assert (HERE/name).read_bytes()==(out/name).read_bytes(),name
    print(json.dumps({k:r[k] for k in ('bytes','raw_equal_bytes','non_relocation_bytes','non_relocation_differences','byte_mutations_rejected','operand_mutations_detected','full_identity')},sort_keys=True))
