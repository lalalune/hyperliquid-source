#!/usr/bin/env python3
"""Offline structural comparison of one #115 priority reset region. MIT."""
import hashlib,io,json,re,subprocess,sys,tempfile
from pathlib import Path
import capstone
from elftools.elf.elffile import ELFFile
HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[2]
sys.path.insert(0,str(ROOT/'tools'))
from fde_extents import eh_frame_records
from grow_family_panic_static import _decode_lsda
PIN='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
BASE=0x518ef4f
D=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64);D.detail=True

def need(ok,msg):
    if not ok:raise ValueError(msg)
def sha(b):return hashlib.sha256(b).hexdigest()
def run(*args):return subprocess.check_output(args,cwd=ROOT,text=True,stderr=subprocess.STDOUT)
class Image:
    def __init__(self,b):self.b=b;self.e=ELFFile(io.BytesIO(b))
    def read(self,a,n):
        ss=[s for s in self.e.iter_sections() if s['sh_type']!='SHT_NOBITS' and s['sh_addr']<=a and a+n<=s['sh_addr']+s['sh_size']]
        need(len(ss)==1,'unique file-backed mapping');s=ss[0];o=s['sh_offset']+a-s['sh_addr'];return o,self.b[o:o+n]
    def get(self,a,n):return self.read(a,n)[1]
def rows(b,base=0):
    rr=list(D.disasm(b,base));need(sum(i.size for i in rr)==len(b),'complete decoding');return rr
def objects(p):
    e=ELFFile(io.BytesIO(p.read_bytes()));syms=e.get_section_by_name('.symtab')
    s,=[s for s in syms.iter_symbols() if s.name=='reset_priority'];sec=e.get_section(s['st_shndx'])
    need(s['st_value']==0,'symbol begins section');rels=[]
    for rs in e.iter_sections():
        if rs['sh_type']=='SHT_RELA' and rs['sh_info']==s['st_shndx']:
            for r in rs.iter_relocations():
                sym=syms.get_symbol(r['r_info_sym']);name=sym.name
                if not name and isinstance(sym['st_shndx'],int):name=e.get_section(sym['st_shndx']).name
                rels.append([r['r_offset'],r['r_info_type'],r['r_addend'],'next' if 'dying_next' in name else name])
    nxt,=[x for x in e.iter_sections() if x.name.startswith('.text.') and 'dying_next' in x.name]
    return sec.data()[:s['st_size']],rels,e.get_section_by_name('.gcc_except_table.reset_priority').data(),{'bytes':nxt['sh_size'],'sha256':sha(nxt.data())}

def canon(i,source,rels):
    m,o=i.mnemonic,i.op_str
    if source and any(i.address<=r[0]<i.address+i.size for r in rels):
        r,=[r for r in rels if i.address<=r[0]<i.address+i.size]
        need(i.bytes[-4:]==b'\0'*4,'unlinked relocation contents')
        need(m=='call' and ((r[3]=='sdallocx' and bytes(i.bytes[:2])==b'\xff\x15' and i.size==6) or (r[3] in ['next','_Unwind_Resume'] and i.bytes[0]==0xe8 and i.size==5)),'relocated call encoding')
        return m+' '+r[3]
    if not source and m=='call':
        op=i.operands[0]
        if op.type==capstone.x86.X86_OP_MEM:
            need(op.mem.base==capstone.x86.X86_REG_RIP and op.mem.index==0,'RIP-relative allocator call')
            need(BASE+i.address+i.size+op.mem.disp==0x64df4a0,'deallocator slot');return 'call sdallocx'
        a=BASE+op.imm;need(a in [0x51da3a0,0x63f0a50],'direct call target')
        return 'call '+('next' if a==0x51da3a0 else '_Unwind_Resume')
    if m.startswith('j'):
        labels=({0x75:'empty',0x79:'iter',0xc2:'reset',0xe8:'head'} if source else {0x62:'empty',0x66:'iter',0x94:'reset',0xbc:'head'})
        need(i.operands[0].imm in labels,'branch destination');return m+' '+labels[i.operands[0].imm]
    if source and i.address==0xc:o=o.replace('[rdi + 0x50]','[rbx + 0x50]')
    def stack(mt):
        off=int(mt.group(1),0);off-=0x18 if source else 0x20
        need(0<=off<72,'iterator field range');return '[iterator+'+str(off)+']'
    o=re.sub(r'\[rsp \+ (0x[0-9a-f]+|[0-9]+)\]',stack,o)
    # These instructions implement bitwise zero / unaligned 128-bit store.
    m={'xorps':'zero128','xorpd':'zero128','movups':'store128','movupd':'store128'}.get(m,m)
    return m+' '+o

PAIRS=[(0,0xa,0xc,0x16),(0xc,0x4a,0x37,0x75),(0x4a,0x62,0x18,0x37),(0x62,0x75,0x75,0x88),(0x94,0xc4,0xc2,0xf0),(0xc9,0xea,0xfc,0x11b)]
TL=['lea r14, [rsp + 0x68]','lea r15, [rsp + 0x20]','nop','mov rdi, r14','mov rsi, r15','call next','cmp qword ptr [rsp + 0x68], 0','jne 0x81']
SL=['mov rdi, rsp','lea rsi, [rsp + 0x18]','call next','cmp qword ptr [rsp], 0','je 0xc2','mov r14, rsp','lea r15, [rsp + 0x18]','nop word ptr cs:[rax + rax]','mov rdi, r14','mov rsi, r15','call next','cmp qword ptr [rsp], 0','jne 0xb0']
def compare(tb,sb,rels):
    need(len(tb)==234 and len(sb)==283,'bounded extents')
    need(rels==[[46,9,-4,'sdallocx'],[145,4,-4,'next'],[183,4,-4,'next'],[279,4,-4,'_Unwind_Resume']],'all source relocations')
    tr,sr=rows(tb),rows(sb);ct=set();cs=set()
    def sel(rr,a,b):
        x=[i for i in rr if a<=i.address<b];need(x and x[0].address==a and x[-1].address+x[-1].size==b,'instruction boundaries');return x
    for a,b,c,d in PAIRS:
        t,s=sel(tr,a,b),sel(sr,c,d)
        need([canon(i,False,[]) for i in t]==[canon(i,True,rels) for i in s],f'paired block {a:x}')
        ct.update(i.address for i in t);cs.update(i.address for i in s)
    for rr,a,b,want,source in [(tr,0x75,0x94,TL,False),(sr,0x88,0xc2,SL,True)]:
        x=sel(rr,a,b);got=[]
        for i in x:
            if i.mnemonic=='call':got.append(canon(i,source,rels))
            else:got.append((i.mnemonic+' '+i.op_str).rstrip())
        need(got==want,'complete loop '+str(got));(cs if source else ct).update(i.address for i in x)
    # Reordered representation branch, exact ABI scaffold, and region continuation.
    for rr,a,b,want,covered in [
        (tr,0xa,0xc,['jno 0x4a'],ct),(sr,0x16,0x18,['jo 0x37'],cs),
        (tr,0xc4,0xc9,['jmp 0xfffffffffffff78f'],ct),
        (sr,0,0xc,['push r15','push r14','push rbx','sub rsp, 0x60','mov rbx, rdi'],cs),
        (sr,0xf0,0xfa,['add rsp, 0x60','pop rbx','pop r14','pop r15','ret'],cs),
        (sr,0xfa,0xfc,['jmp 0xfc'],cs)]:
        x=sel(rr,a,b);need([(i.mnemonic+' '+i.op_str).rstrip() for i in x]==want,'scaffold '+str(a));covered.update(i.address for i in x)
    need(ct=={i.address for i in tr} and cs=={i.address for i in sr},'every selected instruction accounted')
    return len(tr),len(sr)

def main():
    b=(ROOT/'artifacts/node/115/hl-node').read_bytes();need(sha(b)==PIN,'full target digest');im=Image(b)
    _,fs=eh_frame_records(b);f,=[f for f in fs if f['start']==0x518e690];need(f['end']==0x518f039,'owner FDE')
    whole=rows(im.get(f['start'],f['end']-f['start']),f['start'])
    target=[i for i in whole if BASE<=i.address<f['end']];need(target[0].address==BASE,'decoded reset boundary')
    # The entire owner keeps the same level receiver in RBX across calls (SysV).
    writes=[i for i in whole if capstone.x86.X86_REG_RBX in i.regs_access()[1] and i.mnemonic!='pop']
    need([(i.address,i.mnemonic,i.op_str) for i in writes]==[(0x518e6aa,'mov','rbx, rdi')],'level receiver liveness')
    context_ranges=[(0x518e6ad,0x518e6eb),(0x518eda5,0x518edcf),(0x518ebee,0x518ec00)]
    context=[i for i in whole if any(a<=i.address<z for a,z in context_ranges)]
    ci={i.address:(i.mnemonic+' '+i.op_str).rstrip() for i in context}
    need(ci[0x518e6be]=='jae 0x518e6d6' and ci[0x518e6d0]=='jne 0x518ec00' and ci[0x518e6d6]=='mov qword ptr [rbx + 0x20], 0','initial invalid slot bypasses reset')
    need(ci[0x518eda5]=='mov rsi, qword ptr [r15 + 0x10]' and ci[0x518eda9]=='mov rcx, qword ptr [r15 + 0x18]' and ci[0x518edad]=='mov qword ptr [rbx + 0x20], rsi' and ci[0x518edb1]=='mov qword ptr [rbx + 0x28], rcx' and ci[0x518edb5]=='cmp rsi, 1','reset follows first cursor publication')
    need(ci[0x518e6de]=='mov r15, qword ptr [rbx + 0x48]' and ci[0x518e6e2]=='test r15, r15' and ci[0x518e6e5]=='je 0x518ebee','zero queue continuation returns')
    need([ci[i.address] for i in context if 0x518ebee<=i.address<0x518ec00]==['add rsp, 0xd8','pop rbx','pop r12','pop r13','pop r14','pop r15','pop rbp','ret'],'owner return scaffold')
    caller,=[x for x in fs if x['start']==0x58e1400]
    cr=rows(im.get(caller['start'],caller['end']-caller['start']),caller['start'])
    cr=[i for i in cr if 0x58e1a27<=i.address<0x58e1a5e]
    need(cr[-1].address==0x58e1a59 and cr[-1].op_str=='0x518e690','cancellation caller edge')
    need(any(i.mnemonic=='mov' and i.op_str=='rdi, r12' for i in cr),'selected level caller argument')
    tb=im.get(BASE,234)
    ls,entries=_decode_lsda(im.read,f['lsda'],f['start'])
    need(entries==[(0x518e690,2368,0,0),(0x518efd0,11,0x518f018,0),(0x518efdb,94,0,0)],'complete owner LSDA')
    # Incoming reset edges are located by decoding the complete owner, not byte search.
    incoming=[]
    for i in whole:
        if i.mnemonic.startswith('j') and i.operands[0].type==capstone.x86.X86_OP_IMM and i.operands[0].imm==BASE:incoming.append([hex(i.address),i.mnemonic])
    need(incoming==[['0x518edc9','jne'],['0x518ef2e','jb'],['0x518ef45','jmp']],'all explicit reset entries in owner')
    edge=[i for i in whole if 0x518ef00<=i.address<BASE]
    need(edge[-1].address==0x518ef47 and edge[-1].mnemonic=='mov' and edge[-1].op_str=='qword ptr [rbx + 0x20], 0','invalid-successor fallthrough')
    need(any(i.address==0x518ef03 and i.op_str=='0x518ef47' for i in edge) and any(i.address==0x518ef11 and i.op_str=='0x518ef47' for i in edge),'bounds/tag invalid successor edges')
    slot,=[dict(r.entry) for r in im.e.get_section_by_name('.rela.dyn').iter_relocations() if r['r_offset']==0x64df4a0]
    need(slot['r_info_type']==8 and slot['r_addend']==0x635de30,'allocator relocation identity')
    endpoint_controls=0
    for a,expected in [(0x518efcf,False),(0x518efd0,True),(0x518efd6,True),(0x518efda,True),(0x518efdb,False)]:
        need(any(s<=a<s+n and p==0x518f018 for s,n,p,_ in entries)==expected,'half-open target LSDA');endpoint_controls+=1
    work=ROOT/'work';work.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='priority-reset-',dir=work) as td:
        td=Path(td);builds=[]
        for k in range(2):
            p=td/f'b{k}.o';run('rustc','--crate-name','priority_reset','--crate-type','lib','--edition','2021','-C','opt-level=3','-C','panic=unwind','--emit=obj',str(HERE/'candidate.rs'),'-o',str(p));builds.append(objects(p))
        need(builds[0]==builds[1],'two fresh builds');sb,rels,sls,source_next=builds[0]
        counts=compare(tb,sb,rels)
        _,se=_decode_lsda(lambda a,n:(a-4096,sls[a-4096:a-4096+n]),4096,0)
        need(se==[(0x88,13,0xfa,0),(0xb0,11,0xfc,0),(0xbb,96,0,0)],'source unwind routing')
        rejected=0;accepted=[]
        for which,body in [('target',tb),('source',sb)]:
            for n in range(len(body)):
                mutant=bytearray(body);mutant[n]^=1
                try:compare(bytes(mutant) if which=='target' else tb,bytes(mutant) if which=='source' else sb,rels)
                except (ValueError,IndexError):rejected+=1
                else:accepted.append([which,hex(n)])
        for k in range(len(rels)):
            bad=[r[:] for r in rels];bad[k][1]=1
            try:compare(tb,sb,bad)
            except ValueError:pass
            else:raise ValueError('relocation mutation accepted')
        print(f'target authenticated; reset {len(tb)} bytes/{counts[0]} instructions within 2473-byte owner')
        print(f'source {len(sb)} bytes/{counts[1]} instructions; two identical fresh builds; complete selected-region structural comparison')
        print(f'byte controls: {rejected} rejected / {len(tb)+len(sb)}; equivalent normalized instructions accepted: {accepted}; 4 relocation-kind controls rejected')
        print(f'3 direct reset entries plus invalid-successor fallthrough; {endpoint_controls} target LSDA boundary controls; both source iterator calls route to index replacement')
        exe=td/'tests';run('rustc','--edition','2021','-C','opt-level=2','--test',str(HERE/'candidate.rs'),'-o',str(exe));print(run(str(exe),'--test-threads=1'))
        # Test two plausible wrong ownership operations without touching the target.
        for name,replacement in [('retain_index','std::hint::black_box(&mut level.index);'),('release_queue','level.queue = VecDeque::new();')]:
            text=(HERE/'candidate.rs').read_text(encoding="utf-8")
            text=text.replace('level.index = Index::Ring(VecDeque::new());',replacement) if name=='retain_index' else text.replace('level.queue.clear();',replacement)
            mutant=td/(name+'.rs');mutant.write_text(text, encoding="utf-8")
            run('rustc','--edition','2021','-C','opt-level=2','--test',str(mutant),'-o',str(exe))
            r=subprocess.run([str(exe),'--test-threads=1','index_released_queue_retained'],capture_output=True,text=True)
            need(r.returncode!=0 and 'FAILED' in r.stdout,'ownership mutant '+name);print('compiled '+name+' mutant rejected')
        record={'target_sha256':PIN,'owner_fde':f,'owner_sha256':sha(im.get(f['start'],2473)),'selected_range':[hex(BASE),hex(f['end'])],'target_instructions':[[hex(i.address),i.bytes.hex(),(i.mnemonic+' '+i.op_str).rstrip()] for i in target],'incoming':incoming,'context_instructions':[[hex(i.address),i.bytes.hex(),(i.mnemonic+' '+i.op_str).rstrip()] for i in context],'caller_fde':caller,'caller_window':[[hex(i.address),i.bytes.hex(),(i.mnemonic+' '+i.op_str).rstrip()] for i in cr],'successor_window':[[hex(i.address),i.bytes.hex(),(i.mnemonic+' '+i.op_str).rstrip()] for i in edge],'lsda':ls,'allocator_slot':slot,'target_next_fde':[x for x in fs if x['start']==0x51da3a0][0],'target_next_sha256':sha(im.get(0x51da3a0,938)),'source_next':source_next,'source_sha256':sha(sb),'source_instructions':[[hex(i.address),i.bytes.hex(),(i.mnemonic+' '+i.op_str).rstrip()] for i in rows(sb)],'source_relocations':rels,'source_lsda_hex':sls.hex(),'controls':{'byte_rejected':rejected,'equivalent_decode':accepted,'relocation_rejected':4,'lsda_endpoints':endpoint_controls},'tools':{'rustc':run('rustc','--version').strip(),'capstone':capstone.__version__},'support':{p:sha((ROOT/p).read_bytes()) for p in ['tools/fde_extents.py','tools/elf_index.py','tools/grow_family_panic_static.py','tools/foundation_millis.py']}}
        if '--capture' in sys.argv:(HERE/'records.json').write_text(json.dumps(record,indent=2)+'\n', encoding="utf-8")
        else:need(record==json.loads((HERE/'records.json').read_text(encoding="utf-8")),'replay records')
    print('PASS: bounded structural proof; no full FDE, byte identity or gate claim')
if __name__=='__main__':main()
