#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Static target interpretation; executes only independently compiled candidate Rust."""
import ctypes as C
import hashlib
import io
import json
from pathlib import Path
import random
import struct
import subprocess
import tempfile
import capstone as cs
from capstone.x86 import X86_OP_REG, X86_OP_IMM, X86_OP_MEM
from elftools.elf.elffile import ELFFile
from elftools.dwarf.callframe import FDE
P=Path(__file__).resolve().parent
R=json.loads((P/'records.json').read_text())
MASK=(1<<64)-1

def require(ok):
    if not ok: raise AssertionError('evidence mismatch')

def validate_bytes(blob,record):
    require(blob==bytes.fromhex(record['hex']))

class CPU:
    def __init__(self,code,start,regions,state):
        dis=cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_64);dis.detail=True
        ins=list(dis.disasm(code,start));require(sum(x.size for x in ins)==len(code))
        self.ins={x.address:x for x in ins};self.pc=start;self.reg={};self.cf=0;self.zf=0;self.seen=set()
        self.regions=regions+[(0x70000000,bytearray(256))]
        self.reg['rdi']=state;self.reg['rsp']=0x70000080
        for i,k in enumerate(('rbx','rbp','r12','r13','r14','r15')): self.reg[k]=0x12340000+i
        self.saved={k:self.reg[k] for k in ('rbx','rbp','r12','r13','r14','r15','rsp')}
    def alias(self,n):
        for full,d,w,b in [('rax','eax','ax','al'),('rbx','ebx','bx','bl'),('rcx','ecx','cx','cl'),('rdx','edx','dx','dl'),('rsi','esi','si','sil'),('rdi','edi','di','dil'),('rsp','esp','sp','spl'),('rbp','ebp','bp','bpl')]:
            if n in (full,d,w,b):return full,(64,32,16,8)[(full,d,w,b).index(n)]
        if n.startswith('r') and n[1:].isdigit():return n,64
        if n.startswith('r') and n[-1] in 'dwb' and n[1:-1].isdigit():return n[:-1],{'d':32,'w':16,'b':8}[n[-1]]
        raise AssertionError(n)
    def getreg(self,n):
        k,w=self.alias(n);require(k in self.reg);return self.reg[k]&((1<<w)-1)
    def putreg(self,n,v):
        k,w=self.alias(n);v&=(1<<w)-1
        self.reg[k]=v if w>=32 else (self.reg.get(k,0)&~((1<<w)-1))|v
    def mem(self,a,n,v=None):
        for base,data in self.regions:
            if base<=a and a+n<=base+len(data):
                off=a-base
                if v is None:return int.from_bytes(data[off:off+n],'little')
                data[off:off+n]=(v&((1<<(8*n))-1)).to_bytes(n,'little');return
        raise AssertionError(('unmapped',hex(a),n))
    def addr(self,o,i):
        m=o.mem
        def reg(x):return self.getreg(i.reg_name(x)) if x else 0
        return (reg(m.base)+reg(m.index)*m.scale+m.disp)&MASK
    def get(self,o,i):
        if o.type==X86_OP_IMM:return o.imm
        if o.type==X86_OP_REG:return self.getreg(i.reg_name(o.reg))
        return self.mem(self.addr(o,i),o.size)
    def put(self,o,i,v):
        if o.type==X86_OP_REG:self.putreg(i.reg_name(o.reg),v)
        else:self.mem(self.addr(o,i),o.size,v)
    def cond(self,c):
        return {'b':self.cf,'be':self.cf or self.zf,'ae':not self.cf,'a':not(self.cf or self.zf),'e':self.zf,'ne':not self.zf}[c]
    def run(self):
        for _ in range(200):
            i=self.ins[self.pc];self.seen.add(i.address);self.pc+=i.size;m=i.mnemonic;o=i.operands
            if m=='ret':
                require(all(self.reg[k]==v for k,v in self.saved.items()));return self.getreg('al')
            if m=='jmp':self.pc=o[0].imm;continue
            if m.startswith('j'):
                if self.cond(m[1:]):self.pc=o[0].imm
                continue
            if m.startswith('set'):self.put(o[0],i,int(self.cond(m[3:])));continue
            if m.startswith('cmov'):
                if self.cond(m[4:]):self.put(o[0],i,self.get(o[1],i))
                continue
            if m=='push':
                self.reg['rsp']-=8;self.mem(self.reg['rsp'],8,self.get(o[0],i));continue
            if m=='pop':
                self.put(o[0],i,self.mem(self.reg['rsp'],8));self.reg['rsp']+=8;continue
            if m=='lea':self.put(o[0],i,self.addr(o[1],i));continue
            if m=='mov':self.put(o[0],i,self.get(o[1],i));continue
            a=self.get(o[0],i);width=o[0].size*8;mask=(1<<width)-1
            b=self.get(o[1],i) if len(o)>1 else 1
            if m in ('cmp','sub','dec'):
                v=(a-b)&mask
                if m!='dec':self.cf=int(a<(b&mask))
                self.zf=int(v==0)
            elif m in ('test','and','or','xor'):
                v={'test':lambda:a&b,'and':lambda:a&b,'or':lambda:a|b,'xor':lambda:a^b}[m]()&mask
                self.cf=0;self.zf=int(v==0)
            elif m in ('shl','shr','shld','shrd'):
                count=(self.get(o[2],i) if len(o)>2 else b)&(63 if width==64 else 31)
                if not count:continue
                if m=='shl':v=a<<count
                elif m=='shr':v=a>>count
                elif m=='shld':v=(a<<count)|(b>>(width-count))
                else:v=(a>>count)|(b<<(width-count))
                v&=mask;self.zf=int(v==0)
                self.cf=((a>>(width-count))&1) if m in ('shl','shld') else ((a>>(count-1))&1)
            else:raise AssertionError((m,i.op_str))
            if m not in ('cmp','test'):self.put(o[0],i,v)
        raise AssertionError('instruction budget')

def bindings(records):
    for op,r in zip((0x1b,0x1c),records['handlers']):
        require(any(x['slot']==records['table']+8*op and x['addend']==r['va'] for x in records['relocations']))

def main():
    # A packet-only isolated copy works without an ELF; root replay additionally authenticates it.
    target=Path('artifacts/node/115/hl-node')
    authenticated=target.exists()
    if authenticated:
        raw=target.read_bytes();require(hashlib.sha256(raw).hexdigest()==R['target_sha256'])
        e=ELFFile(io.BytesIO(raw));fdes={x['initial_location']:x['address_range'] for x in e.get_dwarf_info().EH_CFI_entries() if isinstance(x,FDE)}
        for r in R['handlers']:require(fdes[r['va']]==r['length'])
        for r in R.get('owner',[]):require(fdes[r['fde_start']]==r['fde_length'])
        for r in R['handlers']+R['relocations']+R.get('owner',[]):validate_bytes(raw[r['offset']:r['offset']+len(bytes.fromhex(r['hex']))],r)
    for r in R['relocations']:
        slot,info,addend=struct.unpack('<QQq',bytes.fromhex(r['hex']))
        require((slot,info,addend)==(r['slot'],8,r['addend']))
    for r in R.get('owner',[]):
        b=bytes.fromhex(r['hex'])
        require(b[:3]==bytes.fromhex('488d35'))
        require(r['va']+7+struct.unpack_from('<i',b,3)[0]==R['table'])
        require(b[12:17]==bytes.fromhex('ba00080000'))
    bindings(R)
    binding_controls=0
    import copy
    for mode in ('base','interior','swap','slot'):
        bad=copy.deepcopy(R)
        if mode=='base':bad['table']+=8
        elif mode=='interior':bad['handlers'][0]['va']+=1
        elif mode=='swap':bad['handlers'].reverse()
        else:bad['relocations'][0]['slot']+=1
        try:bindings(bad)
        except AssertionError:binding_controls+=1
        else:raise AssertionError('undetected binding corruption')
    integrity=0
    for r in R['handlers']+R['relocations']+R.get('owner',[]):
        b=bytes.fromhex(r['hex'])
        for k in range(len(b)):
            mutant=bytearray(b);mutant[k]^=1
            try:validate_bytes(mutant,r)
            except AssertionError:integrity+=1
            else:raise AssertionError('undetected integrity mutation')
    with tempfile.TemporaryDirectory(prefix='.shift-replay-',dir=P) as tmp:
        tmp=Path(tmp)
        flags=['rustc','--edition=2021','-C','opt-level=3','-C','panic=abort','-C','overflow-checks=off']
        subprocess.run(flags+['--crate-type=cdylib',str(P/'candidate.rs'),'-o',str(tmp/'candidate.so')],check=True)
        subprocess.run(flags+['--crate-type=lib','--emit=obj',str(P/'candidate.rs'),'-o',str(tmp/'candidate.o')],check=True)
        lib=C.CDLL(str(tmp/'candidate.so'));obj=ELFFile(io.BytesIO((tmp/'candidate.o').read_bytes()));sym=obj.get_section_by_name('.symtab')
        comparisons=[]
        for r in R['handlers']:
            s=sym.get_symbol_by_name(r['name'])[0];sec=obj.get_section(s['st_shndx']);b=sec.data()[s['st_value']:s['st_value']+s['st_size']];t=bytes.fromhex(r['hex'])
            require(not any(getattr(rel, 'header', {}).get('sh_info')==s['st_shndx'] and rel['sh_type'] in ('SHT_REL','SHT_RELA') and rel.num_relocations() for rel in obj.iter_sections()))
            comparisons.append({'name':r['name'],'target_length':len(t),'candidate_length':len(b),'candidate_sha256':hashlib.sha256(b).hexdigest(),'target_sha256':hashlib.sha256(t).hexdigest(),'raw_equal':b==t,'normalization':'none','candidate_hex':b.hex()})
        rng=random.Random(11517);seen={r['name']:set() for r in R['handlers']};cases=0
        shifts=list(range(258))+[1<<64,1<<128,1<<192,(1<<256)-1]
        values=[0,1,(1<<256)-1,1<<255]+[1<<k for k in (63,64,127,128,191,192)]+[rng.getrandbits(256) for _ in range(6)]
        specs=(4,5,255)
        for r in R['handlers']:
            fn=getattr(lib,r['name']);fn.argtypes=[C.c_void_p];fn.restype=C.c_ubyte
            plans=[(5,2,k,v) for k in shifts for v in values]
            plans += [(spec,n,k,values[(n+spec)%len(values)]) for spec in specs for n in (0,1,3,1024,1025) for k in (0,63,64,127,128,255,256,1<<192)]
            for spec,n,k,v in plans:
                state=C.create_string_buffer(bytes([0xa5])*432,432)
                stack=C.create_string_buffer(bytes([0x96])*((max(n,2)+2)*32),(max(n,2)+2)*32)
                sa=C.addressof(state);sp=C.addressof(stack)
                C.memmove(sa+40,struct.pack('<QQ',sp,n),16);C.memmove(sa+425,bytes([spec]),1)
                if n>=2:C.memmove(sp+(n-2)*32,v.to_bytes(32,'little')+k.to_bytes(32,'little'),64)
                sb=bytearray(state.raw);wb=bytearray(stack.raw);expect_s=bytearray(sb);expect_w=bytearray(wb)
                want=43 if spec<5 else 44 if n<2 else 0
                if not want:
                    struct.pack_into('<Q',expect_s,48,n-1)
                    result=0 if k>=256 else ((v<<k)&((1<<256)-1) if r['name']=='shift_left' else v>>k)
                    expect_w[(n-2)*32:(n-1)*32]=result.to_bytes(32,'little')
                cpu=CPU(bytes.fromhex(r['hex']),r['va'],[(sa,sb),(sp,wb)],sa)
                require(cpu.run()==want);require(sb==expect_s and wb==expect_w);seen[r['name']]|=cpu.seen
                require(fn(sa)==want);require(state.raw==expect_s and stack.raw==expect_w);cases+=1
            # Short-stack paths must not dereference the stack pointer.
            for spec,n in ((4,2),(5,0),(5,1),(0,0)):
                state=C.create_string_buffer(432);sa=C.addressof(state);C.memmove(sa+48,struct.pack('<Q',n),8);C.memmove(sa+425,bytes([spec]),1)
                sb=bytearray(state.raw);before=bytes(sb);cpu=CPU(bytes.fromhex(r['hex']),r['va'],[(sa,sb)],sa)
                want=43 if spec<5 else 44
                require(cpu.run()==want and bytes(sb)==before);require(fn(sa)==want and state.raw==before);cases+=1
        # Semantic controls change the spec gate and the 256 cutoff, not the digest checker.
        controls=0
        for r in R['handlers']:
            original=bytes.fromhex(r['hex'])
            for old,new,k,spec in [(bytes.fromhex('000005'),bytes.fromhex('000006'),0,5),(bytes.fromhex('483d00010000'),bytes.fromhex('483dff000000'),255,5)]:
                require(original.count(old)==1);mut=original.replace(old,new)
                state=C.create_string_buffer(432);stack=C.create_string_buffer(64);sa=C.addressof(state);sp=C.addressof(stack)
                C.memmove(sa+40,struct.pack('<QQ',sp,2),16);C.memmove(sa+425,bytes([spec]),1)
                v=1 if r['name']=='shift_left' else 1<<255
                C.memmove(sp,v.to_bytes(32,'little')+k.to_bytes(32,'little'),64)
                outcomes=[]
                for code in (original,mut):
                    sb=bytearray(state.raw);wb=bytearray(stack.raw);cpu=CPU(code,r['va'],[(sa,sb),(sp,wb)],sa);outcomes.append((cpu.run(),sb,wb))
                require(outcomes[0]!=outcomes[1]);controls+=1
        for r in R['handlers']:
            dis=cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_64);all_ins={x.address for x in dis.disasm(bytes.fromhex(r['hex']),r['va'])};require(seen[r['name']]==all_ins)
        print(json.dumps({'target_authenticated':authenticated,'cases':cases,'instruction_coverage':{k:len(v) for k,v in seen.items()},'integrity_controls':integrity,'semantic_controls':controls,'binding_controls':binding_controls,'comparisons':comparisons,'rustc':subprocess.check_output(['rustc','--version'],text=True).strip(),'capstone':cs.__version__},indent=2))
if __name__=='__main__':main()
