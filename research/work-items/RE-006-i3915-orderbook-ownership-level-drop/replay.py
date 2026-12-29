#!/usr/bin/env python3
"""Static complete-body comparison; no captured instructions execute or emulate."""
import hashlib, io, json, re, subprocess, sys, tempfile
from pathlib import Path
import capstone
from elftools.elf.elffile import ELFFile
HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[2]
sys.path.insert(0,str(ROOT/'tools'))
from fde_extents import eh_frame_records
from grow_family_panic_static import _decode_lsda
PIN='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
BASE=0x5946f70
D=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64);D.detail=True

def need(x,m):
    if not x: raise ValueError(m)
def sha(b):return hashlib.sha256(b).hexdigest()
def run(*args):return subprocess.check_output(args,cwd=ROOT,text=True,stderr=subprocess.STDOUT)
class Image:
    def __init__(self,b):self.b=b;self.e=ELFFile(io.BytesIO(b))
    def read(self,a,n):
        ss=[s for s in self.e.iter_sections() if s['sh_type']!='SHT_NOBITS' and s['sh_addr']<=a and a+n<=s['sh_addr']+s['sh_size']]
        need(len(ss)==1,'unique VA mapping');s=ss[0];o=s['sh_offset']+a-s['sh_addr'];return o,self.b[o:o+n]
    def get(self,a,n):return self.read(a,n)[1]
def object_body(path):
    e=ELFFile(io.BytesIO(path.read_bytes()));syms=e.get_section_by_name('.symtab')
    s,=[s for s in syms.iter_symbols() if s.name=='release_level'];sec=e.get_section(s['st_shndx'])
    need(s['st_value']==0,'source symbol start')
    rr=[]
    for rsec in e.iter_sections():
        if rsec['sh_type']=='SHT_RELA' and rsec['sh_info']==s['st_shndx']:
            for r in rsec.iter_relocations():
                sym=syms.get_symbol(r['r_info_sym']);name=sym.name
                if not name and isinstance(sym['st_shndx'],int):name=e.get_section(sym['st_shndx']).name
                role='next' if 'dying_next' in name else name
                rr.append([r['r_offset'],r['r_info_type'],r['r_addend'],role])
    ls=e.get_section_by_name('.gcc_except_table.release_level')
    return sec.data()[:s['st_size']],rr,ls.data() if ls else b''

def rows(b):
    r=list(D.disasm(b,0));need(sum(i.size for i in r)==len(b),'complete decode');return r

def canonical(i,source,relocs):
    m,o=i.mnemonic,i.op_str
    # Calls/tail calls are bound to checked ELF relocation roles, never arbitrary masks.
    if source and any(i.address<=r[0]<i.address+i.size for r in relocs):
        r,=[r for r in relocs if i.address<=r[0]<i.address+i.size]
        need((r[1],r[2]) in [(9,-4),(4,-4)],'relocation kind/addend')
        expected='next' if m=='call' and i.bytes[0]==0xe8 and r[3]=='next' else r[3]
        return m+' '+expected
    if not source and m in ['call','jmp']:
        if i.operands[0].type==capstone.x86.X86_OP_MEM:
            slot=BASE+i.address+i.size+i.operands[0].mem.disp
            need(slot==0x64df4a0,'deallocator slot');return m+' sdallocx'
        if m=='call':
            a=BASE+i.operands[0].imm
            need(a in [0x51da3a0,0x63f0a50],'direct helper');return m+(' next' if a==0x51da3a0 else ' _Unwind_Resume')
    labels=({0x37:'tree',0xc2:'release',0x75:'empty',0x79:'finish',0xe4:'return',0x10c:'resume'} if source else {0x34:'tree',0xa3:'release',0x72:'empty',0x76:'finish',0xc5:'return',0xeb:'resume'})
    if m.startswith('j'):
        a=i.operands[0].imm;need(a in labels,'known branch target');return m+' '+labels[a]
    def stack(match):
        x=match.group(1);off=int(x,0) if x else 0
        if source:
            need(0x18<=off<0x60,'iterator stack range');off-=0x18
        else:need(off<0x48,'iterator stack range')
        return '[iterator+'+str(off)+']'
    o=re.sub(r'\[rsp(?: \+ (0x[0-9a-f]+|[0-9]+))?\]',stack,o)
    return m+' '+o

PAIRS=[(0,0x34,0,0x37),(0x34,0x72,0x37,0x75),(0x72,0x76,0x75,0x79),(0x76,0x84,0x79,0x88),(0xa3,0xcf,0xc2,0xee),(0xcf,0xf3,0xf0,0x114)]
TL=['lea r14, [rsp + 0x48]','mov r15, rsp','nop dword ptr [rax]','mov rdi, r14','mov rsi, r15','call next','cmp qword ptr [rsp + 0x48], 0','jne 0x90']
SL=['mov rdi, rsp','lea rsi, [rsp + 0x18]','call next','cmp qword ptr [rsp], 0','je 0xc2','mov r14, rsp','lea r15, [rsp + 0x18]','nop word ptr cs:[rax + rax]','mov rdi, r14','mov rsi, r15','call next','cmp qword ptr [rsp], 0','jne 0xb0']

def compare(tb,sb,rels):
    need(len(tb)==243 and len(sb)==276,'complete extents')
    need(rels==[[46,9,-4,'sdallocx'],[145,4,-4,'next'],[183,4,-4,'next'],[224,9,-4,'sdallocx'],[264,9,-4,'sdallocx'],[272,4,-4,'_Unwind_Resume']],'complete source relocation roles')
    tr,sr=rows(tb),rows(sb);covered_t=set();covered_s=set()
    for a,b,c,d in PAIRS:
        t=[i for i in tr if a<=i.address<b];s=[i for i in sr if c<=i.address<d]
        need(t[0].address==a and t[-1].address+t[-1].size==b,'target block boundary')
        need(s[0].address==c and s[-1].address+s[-1].size==d,'source block boundary')
        need([canonical(i,False,[]) for i in t]==[canonical(i,True,rels) for i in s],f'paired block {a:x}')
        covered_t.update(i.address for i in t);covered_s.update(i.address for i in s)
    for rr,a,b,want,source in [(tr,0x84,0xa3,TL,False),(sr,0x88,0xc2,SL,True)]:
        selected=[i for i in rr if a<=i.address<b];got=[]
        for i in selected:
            if i.mnemonic=='call':got.append(canonical(i,source,rels))
            else:got.append(i.mnemonic+' '+i.op_str)
        need(got==want,'complete loop expansion '+str(got))
        (covered_s if source else covered_t).update(i.address for i in selected)
    tramp=[i for i in sr if 0xee<=i.address<0xf0]
    need(len(tramp)==1 and tramp[0].mnemonic=='jmp' and tramp[0].operands[0].imm==0xf0,'unwind trampoline')
    covered_s.add(0xee)
    need(covered_t=={i.address for i in tr} and covered_s=={i.address for i in sr},'full instruction coverage')
    return len(tr),len(sr)

def main():
    b=(ROOT/'artifacts/node/115/hl-node').read_bytes();need(sha(b)==PIN,'target digest');im=Image(b)
    _,fs=eh_frame_records(b);f,=[f for f in fs if f['start']==BASE];need(f['end']==BASE+243,'FDE extent')
    tb=im.get(BASE,243)
    ls,entries=_decode_lsda(im.read,f['lsda'],BASE)
    need(entries==[(BASE+0x90,11,BASE+0xcf,0),(BASE+0x9b,88,0,0)],'target unwind coverage')
    # The call is in the cleanup range, both half-open endpoints checked.
    for a,expected in [(BASE+0x8f,False),(BASE+0x90,True),(BASE+0x96,True),(BASE+0x9a,True),(BASE+0x9b,False)]:
        need(any(s<=a<s+n and p==BASE+0xcf for s,n,p,_ in entries)==expected,'LSDA endpoints')
    owner,=[f for f in fs if f['start']==0x58e1400]
    caller=im.get(0x58e1aba,0x58e1af2-0x58e1aba)
    # Decode at the owner start, not a guessed window boundary.
    rr=list(D.disasm(im.get(owner['start'],owner['end']-owner['start']),owner['start']))
    sel=[i for i in rr if 0x58e1aba<=i.address<0x58e1af2]
    need(sel[0].address==0x58e1aba and sel[-1].address+sel[-1].size==0x58e1af2,'caller boundaries')
    ins={i.address:i.mnemonic+' '+i.op_str for i in sel}
    need(ins=={0x58e1aba:'test byte ptr [rsp + 0x1e0], 1',0x58e1ac2:'je 0x58e1af2',0x58e1ac4:'lea rdi, [rsp + 0xd0]',0x58e1acc:'lea rdx, [rsp + 0x70]',0x58e1ad1:'mov rsi, qword ptr [rsp + 8]',0x58e1ad6:'call 0x4dded40',0x58e1adb:'cmp dword ptr [rsp + 0xd0], 2',0x58e1ae3:'je 0x58e1af2',0x58e1ae5:'lea rdi, [rsp + 0xd0]',0x58e1aed:'call 0x5946f70'},'full caller removal/ownership gate')
    # Bind the allocation slot to the symbol via actual dynamic relocation.
    r,=[r for r in im.e.get_section_by_name('.rela.dyn').iter_relocations() if r['r_offset']==0x64df4a0]
    target_slot=dict(r.entry);need(r['r_info_type']==8 and r['r_addend']==0x635de30,'deallocator relocation binding')
    print('target authenticated; complete FDE/CFG and caller edge; 5 LSDA endpoint checks')
    work=ROOT/'work';work.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='level-drop-',dir=work) as td:
        td=Path(td);objs=[]
        for k in range(2):
            p=td/f'build{k}.o';run('rustc','--crate-name','level_drop','--crate-type','lib','--edition','2021','-C','opt-level=3','-C','panic=unwind','--emit=obj',str(HERE/'candidate.rs'),'-o',str(p));objs.append(object_body(p))
        need(objs[0]==objs[1],'two fresh builds');sb,rels,sls=objs[0]
        counts=compare(tb,sb,rels)
        _,se=_decode_lsda(lambda a,n:(a-0x1000,sls[a-0x1000:a-0x1000+n]),0x1000,0)
        need(se==[(0x88,13,0xee,0),(0xb0,11,0xf0,0),(0xbb,89,0,0)],'source cleanup coverage')
        for call,pad in [(0x90,0xee),(0xb6,0xf0)]:
            need(any(a<=call<a+n and p==pad for a,n,p,_ in se),'source next unwind')
        # Every one-bit opcode/operand alteration outside genuine relocations must be rejected.
        mutations=0; equivalent_encodings=[]
        for which,body in [('target',tb),('source',sb)]:
            masks=set()
            if which=='source':masks={n for r in rels for n in range(r[0],r[0]+4)}
            else:
                for i in rows(tb):
                    if i.mnemonic=='call' or (i.mnemonic=='jmp' and i.operands[0].type==capstone.x86.X86_OP_MEM):
                        masks.update(range(i.address+i.size-4,i.address+i.size))
            for n in range(len(body)):
                if n in masks:continue
                mutant=bytearray(body);mutant[n]^=1
                try:compare(bytes(mutant) if which=='target' else tb,bytes(mutant) if which=='source' else sb,rels)
                except (ValueError,IndexError):mutations+=1
                else:equivalent_encodings.append([which,hex(n)])
        need(equivalent_encodings==[['target','0x8d'],['source','0xa9']],'only two known equivalent NOP encodings')
        for k in range(len(rels)):
            bad=[r[:] for r in rels];bad[k][1]=1
            try:compare(tb,sb,bad)
            except ValueError:pass
            else:raise ValueError('relocation corruption accepted')
        print(f'complete structural comparison: target {len(tb)} bytes/{counts[0]} instructions; source {len(sb)} bytes/{counts[1]} instructions')
        print(f'two identical fresh builds; {mutations} non-relocation byte mutations and 6 relocation-kind controls rejected; equivalent instruction encodings: {equivalent_encodings}')
        exe=td/'tests';run('rustc','--edition','2021','-C','opt-level=2','--test',str(HERE/'candidate.rs'),'-o',str(exe));print(run(str(exe),'--test-threads=1'))
        # Compile a real ownership-order mutant: omit index release (no double free).
        mutant=td/'mutant.rs';mutant.write_text((HERE/'candidate.rs').read_text(encoding="utf-8").replace('unsafe { ManuallyDrop::drop(&mut self.index) }','std::hint::black_box(&mut self.index);'), encoding="utf-8")
        run('rustc','--edition','2021','-C','opt-level=2','--test',str(mutant),'-o',str(exe))
        r=subprocess.run([str(exe),'--test-threads=1','all_owned_allocations_once_index_before_queue'],capture_output=True,text=True)
        need(r.returncode!=0 and 'FAILED' in r.stdout,'compiled leak mutant rejected');print('compiled omitted-index-release mutant rejected')
        record={'target':PIN,'fde':f,'body_sha256':sha(tb),'target_instructions':[[hex(i.address),i.bytes.hex(),(i.mnemonic+' '+i.op_str).rstrip()] for i in D.disasm(tb,BASE)],'caller_fde':owner,'caller_fde_sha256':sha(im.get(owner['start'],owner['end']-owner['start'])),'caller':[[hex(i.address),i.bytes.hex(),(i.mnemonic+' '+i.op_str).rstrip()] for i in sel],'lsda':ls,'deallocator_slot':target_slot,'source_sha256':sha(sb),'source_bytes':len(sb),'source_instructions':[[hex(i.address),i.bytes.hex(),(i.mnemonic+' '+i.op_str).rstrip()] for i in rows(sb)],'source_relocations':rels,'source_lsda_hex':sls.hex(),'next_fde':[f for f in fs if f['start']==0x51da3a0][0],'next_sha256':sha(im.get(0x51da3a0,938)),'tools':{'rustc':run('rustc','--version').strip(),'capstone':capstone.__version__},'support':{p:sha((ROOT/p).read_bytes()) for p in ['tools/fde_extents.py','tools/elf_index.py','tools/grow_family_panic_static.py','tools/foundation_millis.py']}}
        if '--capture' in sys.argv:(HERE/'records.json').write_text(json.dumps(record,indent=2)+'\n', encoding="utf-8")
        else:need(record==json.loads((HERE/'records.json').read_text(encoding="utf-8")),'record replay')
    print('PASS; no raw-byte identity or whole-component gate claim')
if __name__=='__main__':main()
