#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Static target reads; only independently compiled Rust is executed. No arguments required."""
import hashlib, io, itertools, json, struct, subprocess, tempfile
from pathlib import Path
import capstone
from capstone.x86 import X86_OP_REG, X86_OP_IMM, X86_OP_MEM, X86_REG_RIP
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = next(p for p in HERE.parents if (p/'artifacts/node/115/hl-node').is_file())
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
A, B = 0x391ac90, 0x44f9110
MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64); MD.detail = True

def digest(b): return hashlib.sha256(b).hexdigest()
def image():
    raw = (ROOT/'artifacts/node/115/hl-node').read_bytes()
    assert digest(raw) == SHA
    elf = ELFFile(io.BytesIO(raw))
    def read(a,n):
        for s in elf.iter_sections():
            if s['sh_type'] != 'SHT_NOBITS' and s['sh_addr'] <= a and a+n <= s['sh_addr']+s['sh_size']:
                return s.data()[a-s['sh_addr']:a-s['sh_addr']+n]
        raise AssertionError(('unmapped read',hex(a),n))
    return raw,elf,read

def frame(elf, read, a):
    s=elf.get_section_by_name('.eh_frame'); b=s.data(); base=s['sh_addr']; p=0
    while p<len(b):
        n=struct.unpack_from('<I',b,p)[0]
        if not n:break
        assert n!=0xffffffff and p+n+4<=len(b)
        delta=struct.unpack_from('<I',b,p+4)[0]
        if delta and base+p+8+struct.unpack_from('<i',b,p+8)[0]==a:
            c=p+4-delta; cn=struct.unpack_from('<I',b,c)[0]+4
            cie=b[c:c+cn]; fde=b[p:p+n+4]
            assert cie[8:12]==b'\x01zR\0' and cie[16]==0x1b
            assert struct.unpack_from('<I',fde,12)[0]==99 and fde[16]==0
            return {'fde_va':base+p,'cie_va':base+c,'fde_hex':fde.hex(),'cie_hex':cie.hex()}
        p+=n+4
    raise AssertionError('missing FDE')

def operands(code,a):
    out=[]; ins=list(MD.disasm(code,a)); assert sum(i.size for i in ins)==len(code)
    for i in ins:
        for o in i.operands:
            if o.type==X86_OP_MEM and o.mem.base==X86_REG_RIP:
                out.append([i.address-a+i.disp_offset,i.disp_size,'data',i.address+i.size+i.disp])
            elif o.type==X86_OP_IMM and i.mnemonic in ('call','je','jmp'):
                out.append([i.address-a+i.imm_offset,i.imm_size,'code',o.imm])
    return out

def snapshot():
    raw,e,read=image(); records=[]
    for a,key,n in [(A,0x7a0460,1),(B,0x7d07d4,17)]:
        code=read(a,99)
        records.append({'start':a,'end':a+99,'body_hex':code.hex(),'body_sha256':digest(code),
          'operands':operands(code,a),'key_va':key,'key_hex':read(key,n).hex(),'key_length':n,
          'frame':frame(e,read,a),
          'instructions':[[hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str] for i in MD.disasm(code,a)]})
    # Direct-xref candidates are additionally decoded from their complete known caller starts.
    callers=[]
    for s,end,call in [(0x39195a0,0x39199ed,0x3919866),(0x391a840,0x391ac8d,0x391ab06)]:
        ins=list(MD.disasm(read(s,end-s),s)); assert sum(i.size for i in ins)==end-s
        hit=next(i for i in ins if i.address==call)
        assert hit.mnemonic=='call' and hit.operands[0].imm==A
        callers.append({'start':s,'end':end,'body_sha256':digest(read(s,end-s)), 'call':call,
                        'before_hex':read(call-14,19).hex()})
    relocs=list(e.get_section_by_name('.rela.dyn').iter_relocations())
    overlap=[]; incoming=[]
    for rel in relocs:
        addr=rel['r_offset']
        if any(lo<=addr<hi for lo,hi in [(A,A+99),(B,B+99),(0x7a0460,0x7a0461),(0x7d07d4,0x7d07e5)]):overlap.append(dict(rel.entry))
        if rel['r_addend']==A:incoming.append(dict(rel.entry))
    assert not overlap and not incoming
    return {'target_sha256':SHA,'records':records,'callers':callers,'dynamic_relocation_overlaps':overlap,'dynamic_relocation_addends_naming_candidate':incoming}

def normalized_fde(r):
    b=bytearray.fromhex(r['frame']['fde_hex']); b[4:12]=bytes(8); return b

def validate(d):
    x,y=d['records']
    assert x['start']==A and y['start']==B
    for r,key in [(x,b'd'),(y,b'leader_commission')]:
        b=bytes.fromhex(r['body_hex']); assert len(b)==99
        assert digest(b)==r['body_sha256']
        assert operands(b,r['start'])==r['operands']
        assert bytes.fromhex(r['key_hex'])==key and r['key_length']==len(key)
        assert b[22:26]==struct.pack('<I',len(key))
        assert r['operands']==[[6,4,'code',0x4199450],[17,4,'data',r['key_va']],
                               [44,4,'code',0x41c6110],[73,4,'code',0x4199450]]
    assert x['frame']['cie_hex']==y['frame']['cie_hex']
    assert normalized_fde(x)==normalized_fde(y)
    bx,by=[bytearray.fromhex(r['body_hex']) for r in (x,y)]
    for off in (6,17,44,73):bx[off:off+4]=by[off:off+4]=bytes(4)
    assert [i for i,(p,q) in enumerate(zip(bx,by)) if p!=q]==[22]
    assert bx[22]==1 and by[22]==17
    # Equal shapes do not make unequal length-delimited data objects equivalent.
    assert x['key_hex']!=y['key_hex']

# Small fail-closed interpreter for every instruction of this specific wrapper.
# External helpers are call-boundary models, never implementations of target helpers.
def oracle(code, flag, tag, payload, bits):
    regs={'rdi':0x1000,'rsi':0x2000,'rsp':0x8000,'rax':0,'rbx':0x3333,'r14':0x4444,'rdx':0,'rcx':0,'xmm0':bits}
    mem={0x2000:0,0x200b:flag}; calls=[0,0]; zero=False; pc=A
    ins={i.address:i for i in MD.disasm(code,A)}
    def name(reg):
        n=MD.reg_name(reg); return {'edx':'rdx'}.get(n,n)
    def addr(o,i):
        assert not o.mem.index
        return (i.address+i.size if o.mem.base==X86_REG_RIP else regs.get(name(o.mem.base),0))+o.mem.disp
    def get(o,i):
        if o.type==X86_OP_IMM:return o.imm
        if o.type==X86_OP_REG:return regs[name(o.reg)]
        assert o.type==X86_OP_MEM; return mem.get(addr(o,i),0)
    def put(o,i,v):
        v &= (1 << 64) - 1
        if o.type==X86_OP_REG:regs[name(o.reg)]=v
        else:assert o.type==X86_OP_MEM; mem[addr(o,i)]=v
    for _ in range(60):
        if pc==0x4199450:
            assert regs['rdi']==0x1000 and regs['rsi']==0x2000 and regs['rsp']==0x8000
            mem.update({0x1000:0x1234,0x1008:regs['xmm0'],0x1010:mem[0x2000]});calls[1]+=1;break
        i=ins[pc]; o=i.operands; pc+=i.size
        if i.mnemonic=='cmp':zero=get(o[0],i)==get(o[1],i)
        elif i.mnemonic=='je':
            if zero:pc=get(o[0],i)
        elif i.mnemonic=='push':regs['rsp']-=8;mem[regs['rsp']]=get(o[0],i)
        elif i.mnemonic=='pop':put(o[0],i,mem[regs['rsp']]);regs['rsp']+=8
        elif i.mnemonic=='lea':put(o[0],i,addr(o[1],i))
        elif i.mnemonic in ('mov','movabs','movsd'):put(o[0],i,get(o[1],i))
        elif i.mnemonic=='call':
            assert get(o[0],i)==0x41c6110
            assert (regs['rdi'],regs['rsi'],regs['rdx'])==(0x2000,0x7a0460,1)
            calls[0]+=1; mem[0x2000]=0x5a
            for reg in ('rax','rdx','rcx','rsi','rdi','xmm0'):regs[reg]=0xbad
            regs['rax']=tag;regs['rdx']=payload
        elif i.mnemonic=='ret':break
        else:raise AssertionError(i.mnemonic)
    else:raise AssertionError('nontermination')
    assert regs['rsp']==0x8000 and regs['rbx']==0x3333 and regs['r14']==0x4444
    return [mem.get(0x1000+i*8,0) for i in range(3)]+calls

def check_snapshot(actual, expected):
    assert actual == expected
    validate(actual)

def main():
    expected=json.loads((HERE/'observations.json').read_text(encoding="utf-8")); actual=snapshot()
    check_snapshot(actual,expected)
    row=json.loads((HERE/"registry-subset.json").read_text(encoding="utf-8"))[0]
    assert row["start"]==B and row["end"]==B+99
    assert row["target_body_sha256"]==actual["records"][1]["body_sha256"]
    # Whole-body, exact data-object and unwind corruption controls.
    count=0
    for r in expected['records']:
        for field in ('body_hex','key_hex'):
            original=bytes.fromhex(r[field])
            for at in range(len(original)):
                bad=json.loads(json.dumps(expected)); rr=bad['records'][0 if r['start']==A else 1]
                bb=bytearray(original);bb[at]^=1;rr[field]=bb.hex()
                try:check_snapshot(bad,expected)
                except AssertionError:count+=1
                else:raise AssertionError(('accepted mutation',field,at))
    for field in ('cie_hex','fde_hex'):
        raw=bytes.fromhex(expected['records'][0]['frame'][field])
        for at in range(len(raw)):
            bad=bytearray(raw);bad[at]^=1
            # The exact captured record is pinned, including the coordinates masked only for pair comparison.
            changed=json.loads(json.dumps(expected));changed['records'][0]['frame'][field]=bad.hex()
            try:check_snapshot(changed,expected)
            except AssertionError:count+=1
            else:raise AssertionError(('accepted CFI mutation',field,at))
    truncated=json.loads(json.dumps(expected));truncated['records'][0]['body_hex']=truncated['records'][0]['body_hex'][:-2]
    try:check_snapshot(truncated,expected)
    except AssertionError:count+=1
    else:raise AssertionError('accepted truncation')
    code=bytes.fromhex(expected['records'][0]['body_hex'])
    floats=[0,1,0x8000000000000000,0x3ff0000000000000,0xbff0000000000000,0x7ff0000000000000,0xfff0000000000000,0x7ff8000000001234,0x7ff0000000000001,0xffffffffffffffff]
    tags=[0,1,2,3,0x8000000000000000,0xffffffffffffffff]
    cases=list(itertools.product(range(256),tags,[0,0xffffffffffffffff],floats))
    want=[oracle(code,*c) for c in cases]
    inp=''.join(' '.join(f'{v:x}' for v in c)+'\n' for c in cases)
    with tempfile.TemporaryDirectory(prefix='.replay-',dir=HERE) as tmp:
        td=Path(tmp); objects=[]
        for label in ('first','second'):
            out=td/label;out.mkdir()
            for f in ('wrapper.rs','driver.rs'):(out/f).write_bytes((HERE/f).read_bytes())
            cmd=['rustc','+1.95.0','--edition=2024','--crate-type','lib','--emit=obj','-C','opt-level=3','-C','panic=abort','-C','relocation-model=pic',str(out/'wrapper.rs'),'-o',str(out/'wrapper.o')]
            subprocess.run(cmd,check=True)
            ef=ELFFile(io.BytesIO((out/'wrapper.o').read_bytes())); body=ef.get_section_by_name('.text.scalar_key_d').data();objects.append(body)
            if label=='first':
                relsec=ef.get_section_by_name('.rela.text.scalar_key_d');symtab=ef.get_section(relsec['sh_link'])
                rels=[]
                for rel in relsec.iter_relocations():
                    sym=symtab.get_symbol(rel['r_info_sym']);name=sym.name
                    if sym['st_info']['type']=='STT_SECTION':name='literal:'+ef.get_section(sym['st_shndx']).data().hex()
                    rels.append({'offset':rel['r_offset'],'type':rel['r_info_type'],'addend':rel['r_addend'],'target':name})
                eh=ef.get_section_by_name('.eh_frame')
                print(json.dumps({'unplaced_rust_body_hex':body.hex(),'rust_relocations':rels,'rust_eh_frame_hex':eh.data().hex() if eh else None},sort_keys=True))
            subprocess.run(['rustc','+1.95.0','--edition=2024','-C','opt-level=3',str(out/'driver.rs'),'-o',str(out/'driver')],check=True)
            run=subprocess.run([str(out/'driver')],input=inp,text=True,capture_output=True,check=True)
            got=[[int(v,16) for v in line.split()] for line in run.stdout.splitlines()]
            assert len(got)==len(want)
            for c,g,w in zip(cases,got,want):
                assert g==w,(c,g,w)
        assert objects[0]==objects[1]
        mutant=td/'second'
        source=(mutant/'wrapper.rs').read_text(encoding="utf-8").replace('result.tag == 2','result.tag == 3')
        (mutant/'wrapper.rs').write_text(source, encoding="utf-8")
        subprocess.run(['rustc','+1.95.0','--edition=2024','-C','opt-level=3',str(mutant/'driver.rs'),'-o',str(mutant/'mutant')],check=True)
        run=subprocess.run([str(mutant/'mutant')],input=inp,text=True,capture_output=True,check=True)
        got=[[int(v,16) for v in line.split()] for line in run.stdout.splitlines()]
        mutant_mismatches=sum(g!=w for g,w in zip(got,want))
        assert len(got)==len(want) and mutant_mismatches>0
        print(json.dumps({'rust_body_bytes':len(objects[0]),'target_body_bytes':len(code),
          'rust_body_sha256':digest(objects[0]),'object_body_same_across_paths':True,
          'raw_equal':objects[0]==code,'rust_is_not_a_byte_match':objects[0]!=code,
          'mutant_tag_mismatches':mutant_mismatches,'cases_per_build':len(cases),'builds':2,'corruption_controls':count,'target_executed':False},sort_keys=True))
    print('PASS: pinned target operands/data/CFI; decisive non-copy; bounded Rust behavior with stubbed helpers')

if __name__=='__main__':main()
