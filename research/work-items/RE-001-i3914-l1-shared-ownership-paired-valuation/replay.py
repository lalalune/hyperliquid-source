#!/usr/bin/env python3
"""MIT. Finite static instruction evaluation with symbolic external calls.
No executable target memory, target processes, network, or captured state.
"""
import hashlib, io, json, pathlib, random, re, subprocess, sys
import capstone as cs
from elftools.elf.elffile import ELFFile
P=pathlib.Path(__file__).resolve().parent
ROOT=P.parents[2]
DIGEST='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START,END=0x4215360,0x42155fb
MASK=(1<<64)-1
D=100_000_000_000_000
SLOTS={0x64dfaf8:0x63efec0,0x64e78d0:0x3bf61d0,0x64e71b8:0x434f790,0x64df830:0x1680c10}
def walk(ins,x):
    # Synthetic addresses are deliberately disjoint. No native pointers used.
    r={k:0xabad1dea for k in ['rax','rbx','rcx','rdx','rsi','rdi','rbp','rsp']+[f'r{n}' for n in range(8,16)]}
    r.update(rdi=0x10000,rsi=0x20000,rsp=0x90000)
    mem={}; seen=set(); events=[]; rates=0; scales=0; lane=0
    def put(a,v,n=8):
        for j in range(n):mem[a+j]=(v>>(8*j))&255
    def read(a,n):
        assert all(a+j in mem for j in range(n)),('unmapped',hex(a),n)
        return sum(mem[a+j]<<(8*j) for j in range(n))
    for off,ptr in enumerate([0x30000,0x40000,0x50000,0x60000,0x70000]):put(0x20000+8*off,ptr)
    for a,v in [(0x30008,x[0]),(0x40058,x[1]),(0x30018,x[2]),(0x40078,x[3]),(0x60000,x[4]),(0x50038,x[5]),(0x50030,0xa0000)]:put(a,v)
    # Metadata address arithmetic is modulo u64, just as in the instructions.
    row=(0xa0000+x[4]*0x158)&MASK
    put((row+0x40)&MASK,x[6]);put((row+0x38)&MASK,0xb0000);put(0xb0000,x[7],4);put(0x459f10,0x45505948,4)
    # Error payload/padding is unspecified. Initialize only for a deterministic
    # evaluator; it is never compared when its associated flag is nonzero.
    for a in range(0x8ff00,0x90040):mem[a]=0xa5
    def alias(name):
        fixed={'eax':('rax',32),'ebx':('rbx',32),'ecx':('rcx',32),'edx':('rdx',32),'esi':('rsi',32),'edi':('rdi',32),'ebp':('rbp',32),'esp':('rsp',32),'al':('rax',8),'bl':('rbx',8),'cl':('rcx',8),'dl':('rdx',8),'bpl':('rbp',8)}
        if name in fixed:return fixed[name]
        if re.fullmatch(r'r\d+[dbw]',name):return name[:-1],{'d':32,'b':8,'w':16}[name[-1]]
        return name,64
    def reg(name):
        k,b=alias(name);return r[k]&((1<<b)-1)
    def setreg(name,v):
        k,b=alias(name);v&=(1<<b)-1
        r[k]=v if b>=32 else (r[k]&~((1<<b)-1))|v
    z=c=False;pc=START
    for steps in range(250):
        i=ins[pc];seen.add(pc);m=i.mnemonic;ops=i.operands;nxt=pc+i.size
        def addr(o):
            b=i.reg_name(o.mem.base);ix=i.reg_name(o.mem.index)
            return ((nxt if b=='rip' else reg(b) if b else 0)+(reg(ix)*o.mem.scale if ix else 0)+o.mem.disp)&MASK
        def get(o):
            if o.type==cs.CS_OP_REG:return reg(i.reg_name(o.reg))
            if o.type==cs.CS_OP_IMM:return o.imm&((1<<(8*o.size))-1)
            return read(addr(o),o.size)
        def setv(o,v):
            if o.type==cs.CS_OP_REG:setreg(i.reg_name(o.reg),v)
            else:put(addr(o),v,o.size)
        if m=='push':r['rsp']-=8;put(r['rsp'],get(ops[0]))
        elif m=='pop':setv(ops[0],read(r['rsp'],8));r['rsp']+=8
        elif m in ('mov','movabs','movzx'):setv(ops[0],get(ops[1]))
        elif m=='lea':setv(ops[0],addr(ops[1]))
        elif m=='mul':
            v=r['rax']*get(ops[0]);r['rax']=v&MASK;r['rdx']=v>>64;c=r['rdx']!=0
        elif m=='imul':
            setv(ops[0],get(ops[0])*get(ops[1]) if len(ops)==2 else get(ops[1])*get(ops[2]))
        elif m in ('add','adc','sub','sbb','cmp','test','xor','or','shr'):
            a,b=get(ops[0]),get(ops[1]);bits=ops[0].size*8;mask=(1<<bits)-1
            if m in ('add','adc'):v=a+b+(int(c) if m=='adc' else 0);c=v>mask
            elif m in ('sub','sbb','cmp'):
                b+=int(c) if m=='sbb' else 0;v=a-b;c=a<b
            elif m=='test':v=a&b;c=False
            elif m=='xor':v=a^b;c=False
            elif m=='or':v=a|b;c=False
            else:v=a>>b;c=bool((a>>(b-1))&1) if b else c
            v&=mask;z=v==0
            if m not in ('cmp','test'):setv(ops[0],v)
        elif m in ('setne','sete'):setv(ops[0],int(not z if m=='setne' else z))
        elif m in ('cmove','cmovae'):
            if z if m=='cmove' else not c:setv(ops[0],get(ops[1]))
        elif m in ('je','jne','jae','ja','jb','jbe','jmp'):
            if {'je':z,'jne':not z,'jae':not c,'ja':not c and not z,'jb':c,'jbe':c or z,'jmp':True}[m]:nxt=ops[0].imm
        elif m=='call':
            slot=addr(ops[0]);assert slot in SLOTS
            if slot==0x64dfaf8:
                assert r['rdx']==D and r['rcx']==0
                v=((r['rsi']<<64)|r['rdi'])//D;r['rax']=v&MASK;r['rdx']=v>>64
            elif slot==0x64e78d0:
                lane=int(pc>0x42154be);assert (r['rdi'],r['rsi'],r['rdx'])==(0x50000,x[4],0x70000)
                events.append(f'r:{x[4]}');rates+=1;r['rax']=x[8+lane*3]
            elif slot==0x64e71b8:
                assert (r['rsi'],r['rdx'],r['rcx'],r['r8'])==(x[4],x[8+lane*3],0,0x50010)
                events.append(f's:{r["rdi"]}:{x[4]}:{r["rdx"]}:0');scales+=1
                r['rax']=x[9+lane*3];r['rdx']=x[10+lane*3]
            else:
                assert r['rdi']==0x64768d8
                return 'panic|'+','.join(events),seen
        elif m=='ret':
            out=[]
            for off in [0,16]:
                flag=read(0x10000+off,1)
                out.append(f'{flag}:{read(0x10000+off+(1 if flag else 8),1 if flag else 8)}')
            assert r['rax']==0x10000
            return ' '.join(out)+'|'+','.join(events),seen
        else:raise AssertionError((hex(pc),m))
        pc=nxt
    raise AssertionError('nontermination')

def main():
    raw=(ROOT/'artifacts/node/115/hl-node').read_bytes();assert hashlib.sha256(raw).hexdigest()==DIGEST
    elf=ELFFile(io.BytesIO(raw));sections=list(elf.iter_sections())
    def read(a,n):
        s=next(s for s in sections if s['sh_type']!='SHT_NOBITS' and s['sh_addr']<=a and a+n<=s['sh_addr']+s['sh_size'])
        off=a-s['sh_addr']+s['sh_offset'];return raw[off:off+n],off
    body,off=read(START,END-START)
    md=cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_64);md.detail=True
    ins={i.address:i for i in md.disasm(body,START)};assert sum(i.size for i in ins.values())==END-START
    frames=subprocess.check_output(['readelf','--debug-dump=frames',str(ROOT/'artifacts/node/115/hl-node')],text=True)
    fdes={(int(a,16),int(b,16)) for a,b in re.findall(r'FDE .*?pc=([0-9a-f]+)\.\.([0-9a-f]+)',frames)}
    assert (START,END) in fdes and (START+1,END) not in fdes and (START,END-1) not in fdes
    rel={r['r_offset']:r for r in elf.get_section_by_name('.rela.dyn').iter_relocations()}
    for slot,target in SLOTS.items():
        r=rel[slot];assert (r['r_info_type'],r['r_info_sym'],r['r_addend'])==(8,0,target)
    assert read(0x459f10,4)[0]==bytes.fromhex('48595045')
    caller,_=read(0x3693447,0x36934c4-0x3693447)
    ci={i.address:i for i in md.disasm(caller,0x3693447)}
    assert ci[0x3693489].mnemonic=='call' and ci[0x3693489].operands[0].imm==START
    assert (0x36931e0,0x3693566) in fdes
    for a,want in {0x3693447:('mov','qword ptr [rsp + 0xa0], rax'),0x369344f:('mov','qword ptr [rsp + 0xa8], rbp'),0x3693457:('mov','rax, qword ptr [rsp + 0x68]'),0x369345c:('mov','qword ptr [rsp + 0xb0], rax'),0x3693464:('mov','qword ptr [rsp + 0xb8], r12'),0x369346c:('mov','rax, qword ptr [rsp + 0x70]'),0x3693471:('mov','qword ptr [rsp + 0xc0], rax'),0x3693479:('lea','rdi, [rsp + 0x80]'),0x3693481:('lea','rsi, [rsp + 0xa0]')}.items():
        assert (ci[a].mnemonic,ci[a].op_str)==want
    assert ci[0x369348e].op_str=='byte ptr [rsp + 0x90], 0'
    assert ci[0x3693498].op_str=='byte ptr [rsp + 0x80], 0'
    rng=random.Random(3914395)
    base=[1,1,1,1,0,3,4,0x45505948,1,1,7,1,1,11]
    cases=[]
    products=[(0,MASK),(1,0),(1,D-1),(1,D),(1,D+1),(100,D),(101,D),(MASK,D-1),(MASK,D),(MASK,D+1),(MASK,MASK),(1<<63,2*D)]
    for a in [D-1,D,D+1,MASK//D,MASK//2,MASK-1,MASK]:
        q=MASK*D//a
        products += [(a,b) for b in [q-1,q,q+1] if 0<=b<=MASK]
    for a,b in products:
        for c,d in products:
            for index in [0,1,2,3,MASK]:
                x=base.copy();x[:5]=[a,b,c,d,index];cases.append(x)
    for index in [0,1,2,3,MASK]:
        for count in [0,2,3,MASK]:
            for length,word in [(4,0x45505948),(3,0x45505948),(4,0x45505949)]:
                for rate in [0,1,MASK]:
                    for flag in [0,1,2,3,255]:
                        for v in [0,1,10**16-1,10**16,10**16+1,(1<<63)-1,1<<63,MASK]:
                            x=base.copy();x[4:]=[index,count,length,word,rate,flag,v,rate,flag,v];cases.append(x)
    for _ in range(2000):
        x=base.copy();x[:4]=[rng.getrandbits(64) for _ in range(4)];x[4]=rng.choice([0,1,2,3]);cases.append(x)
    expected=[];seen=set()
    for x in cases:
        out,hit=walk(ins,x);expected.append(out);seen|=hit
    fixtures=''.join(' '.join(map(str,x))+'\n' for x in cases)
    build=ROOT/'work/worker39-paired-valuation';build.mkdir(parents=True,exist_ok=True)
    rustc=subprocess.check_output(['rustc','--version'],text=True).strip();assert '1.95.0' in rustc
    for opt in ['0','2']:
        exe=build/f'model-{opt}'
        subprocess.run(['rustc','--edition=2021','-C',f'opt-level={opt}',str(P/'model.rs'),'-o',str(exe)],check=True)
        actual=subprocess.run([str(exe)],input=fixtures,text=True,capture_output=True,check=True).stdout.splitlines()
        for n,(a,b) in enumerate(zip(actual,expected)):assert a==b,(opt,n,cases[n],a,b)
        assert len(actual)==len(expected)
    mutations={}
    for a in [0x42153cf,0x42153dd,0x421543c,0x421547b,0x42154df,0x4215542,0x4215582]:
        bb=bytearray(ins[a].bytes)
        if a in [0x421543c,0x4215542]:bb[-1]=2
        elif bb[0]==0x0f:bb[1]^=1
        else:bb[0]^=1
        ds=list(md.disasm(bytes(bb),a));assert len(ds)==1
        bad=ins.copy();bad[a]=ds[0];killed=0
        for x,want in zip(cases,expected):
            try:got,_=walk(bad,x)
            except (AssertionError,KeyError) as err:raise AssertionError(('mutation evaluator failure',hex(a),x)) from err
            killed+=got!=want
        assert killed,(hex(a),'survived');mutations[hex(a)]=killed
    excerpt=''.join(f'{i.address:#x} {i.bytes.hex():24} {i.mnemonic} {i.op_str}'.rstrip()+'\n' for i in list(ins.values())+list(ci.values()))
    result={'target_sha256':DIGEST,'fde':[hex(START),hex(END)],'file_offset':hex(off),'body_sha256':hashlib.sha256(body).hexdigest(),'body_bytes':len(body),'instructions':len(ins),'visited':len(seen),'unvisited':[hex(a) for a in ins if a not in seen],'caller_slice_sha256':hashlib.sha256(caller).hexdigest(),'slots':{hex(k):hex(v) for k,v in SLOTS.items()},'cases':len(cases),'fixture_sha256':hashlib.sha256(fixtures.encode()).hexdigest(),'result_sha256':hashlib.sha256(('\n'.join(expected)+'\n').encode()).hexdigest(),'behavioral_mutations':mutations,'fde_negative_controls':2,'observations_sha256':hashlib.sha256(excerpt.encode()).hexdigest()}
    if '--write' in sys.argv:
        (P/'records.json').write_text(json.dumps(result,indent=2)+'\n', encoding="utf-8");(P/'observations.asm').write_text(excerpt, encoding="utf-8")
    else:
        assert json.loads((P/'records.json').read_text(encoding="utf-8"))==result
        assert (P/'observations.asm').read_text(encoding="utf-8")==excerpt
    print(json.dumps(result|{'result':'PASS','rustc':rustc,'capstone':cs.__version__},sort_keys=True))
if __name__=='__main__':main()
