#!/usr/bin/env python3
"""Offline full-body relocation experiment; never execute the captured artifact."""
import bisect, hashlib, io, json, os, struct, subprocess, sys, tempfile
from pathlib import Path
from elftools.elf.elffile import ELFFile
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86 import X86_OP_MEM, X86_REG_RIP, X86_OP_IMM
HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[2]
sys.path.insert(0,str(ROOT/'tools'))
from fde_extents import eh_frame_records
SHA='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START,END=0x3beb700,0x3beb972
MD=Cs(CS_ARCH_X86,CS_MODE_64); MD.detail=True

def require(ok,msg):
    if not ok: raise ValueError(msg)
def digest(b): return hashlib.sha256(b).hexdigest()
def command(args,**kw): return subprocess.check_output(args,text=True,stderr=subprocess.STDOUT,**kw)
def instructions(b,va):
    ins=list(MD.disasm(b,va));require(sum(i.size for i in ins)==len(b),'complete decoding')
    starts={i.address for i in ins}
    for i in ins:
        if i.mnemonic.startswith('j') and i.operands[0].type==X86_OP_IMM:
            d=i.operands[0].imm
            require(not va<=d<va+len(b) or d in starts,'branch boundary')
    return ins

def destination(ins):
    for op in ins.operands:
        if op.type==X86_OP_MEM and op.mem.base==X86_REG_RIP:
            return ins.address+ins.size+op.mem.disp
        if op.type==X86_OP_IMM and ins.mnemonic=='call': return op.imm
    raise ValueError('no address operand')

class Image:
    def __init__(self):
        self.b=(ROOT/'artifacts/node/115/hl-node').read_bytes()
        require(digest(self.b)==SHA,'artifact digest')
        self.e=ELFFile(io.BytesIO(self.b))
        self.secs=[s for s in self.e.iter_sections() if s['sh_flags']&2 and s['sh_type']!='SHT_NOBITS']
        self.dyn={r['r_offset']:r['r_addend'] for r in self.e.get_section_by_name('.rela.dyn').iter_relocations() if r['r_info_type']==8}
        self.fdes={r['start']:r for r in eh_frame_records(self.b)[1]}
        self.scored=False
    def read(self,a,n):
        require(self.scored or a+n<=START or a>=END,'scored-body read during binding')
        s=next(s for s in self.secs if s['sh_addr']<=a and a+n<=s['sh_addr']+s['sh_size'])
        off=a-s['sh_addr']+s['sh_offset'];return self.b[off:off+n]
    def location(self,a):
        n,line,col=struct.unpack('<QII',self.read(a+8,16))
        return [self.read(self.dyn[a],n).decode(),line,col]
    def candidates(self,value):
        s=self.e.get_section_by_name('.rodata');b=s.data();out=[];at=0
        while (at:=b.find(value,at))>=0:out.append(s['sh_addr']+at);at+=1
        return out

def build(directory):
    env={**os.environ,'CARGO_BUILD_JOBS':'2','CARGO_NET_OFFLINE':'true','RUSTFLAGS':'-C save-temps'}
    log=command(['cargo','+1.95.0','build','--release','--offline','--locked','-j2','--manifest-path',str(HERE/'harness/Cargo.toml'),'--target-dir',str(directory)],cwd=ROOT,env=env)
    found=[]
    for path in sorted((directory/'release/deps').glob('folds-*.rcgu.o.rcgu.o')):
        e=ELFFile(io.BytesIO(path.read_bytes()));syms=e.get_section_by_name('.symtab')
        for sym in syms.iter_symbols():
            if sym['st_info']['type']!='STT_FUNC' or 'GT$9available17h' not in sym.name:continue
            idx=sym['st_shndx'];sec=e.get_section(idx);code=sec.data()
            require(sym['st_value']==0 and sym['st_size']==len(code),'source symbol extent')
            eh=e.get_section_by_name('.eh_frame').data();fs=[]
            for r in e.get_section_by_name('.rela.eh_frame').iter_relocations():
                s=syms.get_symbol(r['r_info_sym'])
                if s['st_shndx']==idx and r['r_addend']==0:
                    require(r['r_info_type']==2,'source FDE kind');fs.append(struct.unpack_from('<I',eh,r['r_offset']+4)[0])
            require(fs==[len(code)],'source FDE extent')
            rel=[]
            for r in e.get_section_by_name('.rela'+sec.name).iter_relocations():
                s=syms.get_symbol(r['r_info_sym']);data=None
                if isinstance(s['st_shndx'],int):
                    other=e.get_section(s['st_shndx'])
                    if other.name.startswith(('.rodata','.data.rel.ro')):data=other.data()[s['st_value']:].hex()
                rel.append(dict(offset=r['r_offset'],kind=r['r_info_type'],addend=r['r_addend'],symbol=s.name,data=data))
            found.append((code,rel))
    require(len(found)==1,'one available body');return found[0]

# Semantic role mapping, not a claim that local stand-in bodies equal these callees.
ROLES=['GT$6totals17h','location','4book5event17h','16binary_search_by17h','4book7summary17h','message','vtable','location','6result13unwrap_failed','unreachable','location','9panicking5panic','location','18panic_bounds_check']
SLOTS={0x64e6d20:0x3beb980,0x64e4ea8:0x4524e40,0x64e95d8:0x448b800,0x64df6a0:0x1680c30,0x64df730:0x1680e60,0x64df620:0x1680cbf}
LOCATIONS={0x64765a0:['l1/src/qtys/impl_ntl.rs',70,1],0x6476588:['l1/src/qtys/mod.rs',847,1],0x6476570:['l1/src/clearinghouse/user_state.rs',89,60],0x6476558:['l1/src/clearinghouse/oracle/oracle.rs',433,18]}

def place(code,rel,bindings,start=START):
    out=bytearray(code)
    for r,d in zip(rel,bindings,strict=True):
        o=r['offset'];require(code[o:o+4]==bytes(4),'zero compiler operand')
        require(r['kind'] in (2,4,9) and r['addend']==-4,'RELA type/addend')
        struct.pack_into('<i',out,o,d+r['addend']-(start+o))
    return bytes(out)

def main():
    for name,h in json.loads((HERE/'inputs.json').read_text(encoding="utf-8")).items():require(digest((ROOT/name).read_bytes())==h,'input '+name)
    for row in json.loads((HERE/'source-provenance.json').read_text(encoding="utf-8")):
        require(digest((HERE/row['file']).read_bytes())==row['current_sha256'],'snapshot '+row['file'])
    image=Image();prior=json.loads((HERE/'prior-record.json').read_text(encoding="utf-8"));r=prior['record']
    require(prior['target_sha256']==SHA and (r['start'],r['end'])==(START,END),'focused prior identity')
    require(image.fdes[START]['end']==END,'target FDE extent')
    bindings=[int(x,16) for x in r['linked_operands']]
    witnesses=json.loads((HERE/'witnesses.json').read_text(encoding="utf-8"));observations=[]
    for d,w in witnesses.items():
        lo,hi,at=[int(w[k],16) for k in ('fde','end','address')]
        require(hi<=START or lo>=END,'disjoint witness')
        require(image.fdes[lo]['end']==hi,'witness FDE')
        ins=instructions(image.read(lo,hi-lo),lo);i=next(i for i in ins if i.address==at)
        require(i.bytes.hex()==w['bytes'] and destination(i)==int(d,16),'witness binding')
        observations.append(dict(destination=d,**w))
    for a,expected in LOCATIONS.items():require(image.location(a)==expected,'target Location')
    # Unique Location contents bind the one role with no external text xref.
    wanted=LOCATIONS[0x6476570];tail=struct.pack('<QII',len(wanted[0]),*wanted[1:]);locations=[]
    for a,ptr in image.dyn.items():
        try:
            if image.read(a+8,16)==tail and image.read(ptr,len(wanted[0]))==wanted[0].encode():locations.append(a)
        except StopIteration:pass
    require(locations==[0x6476570],'unique user-state Location')
    for slot,body in SLOTS.items():require(image.dyn[slot]==body and body in image.fdes,'GOT and callee FDE')
    require(image.read(0x6478138,24)==struct.pack('<QQQ',0,0,1),'vtable layout')
    method=image.dyn[0x6478150];require(method in image.fdes,'vtable method FDE')
    message=b'called `Result::unwrap()` on an `Err` value';unreachable=b'internal error: entered unreachable code'
    require(image.read(0x7bc44d,len(message))==message,'message bytes')
    candidates=image.candidates(unreachable);require(0x7bad6b in candidates and len(candidates)>1,'duplicate unreachable literals')
    require(set(bindings)-{int(x,16) for x in witnesses}=={0x6476570,0x7bad6b},'binding provenance completeness')
    (ROOT/'work').mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='available-',dir=ROOT/'work') as td:
        code,rel=build(Path(td)/'first');again,rel2=build(Path(td)/'second')
        require(code==again and rel==rel2,'two clean builds')
        require(len(code)==626 and digest(code)==r['source_body_sha256'],'reproduce original compiler body')
        require([{k:z[k] for k in ('offset','kind','addend')} for z in rel]==[{k:z[k] for k in ('offset','kind','addend')} for z in r['relocations']],'compiler relocation inventory')
        for role,z in zip(ROLES,rel,strict=True):
            data=bytes.fromhex(z['data']) if z['data'] is not None else None
            if role=='location':require(data is not None and len(data)==24 and data[:8]==bytes(8),'source Location layout')
            elif role=='message':require(data==message,'source message')
            elif role=='unreachable':require(data==unreachable,'source unreachable')
            elif role=='vtable':require(data is not None and data[:24]==struct.pack('<QQQ',0,0,1),'source vtable layout')
            else:require(role in z['symbol'],'source callee role')
        placed=place(code,rel,bindings) # no scored bytes have been read
        image.scored=True;target=image.read(START,END-START)
        require(digest(target)==r['target_body_sha256'],'target body digest')
        instructions(target,START);instructions(placed,START)
        require(placed==target,'full placed body')
        # Independent callers must enter this exact FDE through its observed GOT slot.
        for caller in (0x3beb64c,):
            lo=image.fdes[0x3beb390];ins=instructions(image.read(lo['start'],lo['end']-lo['start']),lo['start'])
            edge=next(i for i in ins if i.address==caller)
            require(edge.mnemonic=='call' and image.dyn[destination(edge)]==START,'incoming call')
        # Byte controls include every formerly masked operand byte.
        controls=0
        def reject(candidate):
            nonlocal controls
            require(candidate!=target,'accepted corruption');controls+=1
        for k in range(len(placed)):
            v=bytearray(placed);v[k]^=1;reject(bytes(v))
        reject(placed[:-1]);reject(placed+b'\0');reject(place(code,rel,bindings,START+1))
        for j in range(len(rel)):
            ds=bindings.copy();ds[j]+=1;reject(place(code,rel,ds))
        j=bindings.index(0x7bad6b)
        for alt in candidates:
            if alt!=bindings[j]:
                ds=bindings.copy();ds[j]=alt;reject(place(code,rel,ds))
        restored=bytearray(placed)
        for z in rel:restored[z['offset']:z['offset']+4]=bytes(4)
        require(bytes(restored)==code,'inverse relocation')
        for key,value in [('kind',1),('addend',0)]:
            bad=[dict(z) for z in rel];bad[0][key]=value
            try:place(code,bad,bindings)
            except ValueError:controls+=1
            else:raise ValueError('accepted bad relocation '+key)
        try:place(code,rel[:-1],bindings)
        except ValueError:controls+=1
        else:raise ValueError('accepted omitted relocation')
        tests=command(['cargo','+1.95.0','test','--release','--offline','--locked','-j2','--manifest-path',str(HERE/'harness/Cargo.toml'),'--target-dir',str(Path(td)/'tests')],cwd=ROOT,env={**os.environ,'CARGO_BUILD_JOBS':'2','RUSTFLAGS':''})
        require('test result: ok.' in tests,'Rust tests')
    result=dict(target_sha256=SHA,extent=[START,END],target_fde=image.fdes[START],source_bytes=len(code),unplaced_raw_equal=sum(a==b for a,b in zip(code,target)),independently_bound_operands=13,total_operands=14,conservative_raw_equal=622,observed_literal_binding_raw_equal=626,unresolved_operand_offset=588,unreachable_candidates=candidates,unique_location=locations,vtable_method=method,relocations=rel,witnesses=observations,source_sha256=digest(code),placed_sha256=digest(placed),corruption_controls=controls,compiler=command(['rustc','+1.95.0','-Vv']).strip())
    # Saved records use stable role labels, not path-sensitive anonymous LLVM names.
    for role,z in zip(ROLES,result['relocations']):z['symbol']=role
    if '--record' in sys.argv:
        (HERE/'comparison.json').write_text(json.dumps(result,indent=2)+'\n', encoding="utf-8");(HERE/'compiler.hex').write_text(code.hex()+'\n', encoding="utf-8");(HERE/'placed.hex').write_text(placed.hex()+'\n', encoding="utf-8")
    else:
        require(result==json.loads((HERE/'comparison.json').read_text(encoding="utf-8")),'saved comparison drift')
        require(bytes.fromhex((HERE/'compiler.hex').read_text(encoding="utf-8"))==code and bytes.fromhex((HERE/'placed.hex').read_text(encoding="utf-8"))==placed,'saved compiler bytes')
    print(json.dumps({k:result[k] for k in ['source_bytes','unplaced_raw_equal','independently_bound_operands','total_operands','conservative_raw_equal','observed_literal_binding_raw_equal','corruption_controls']},sort_keys=True))
    print(tests[tests.find('running '):].strip())
if __name__=='__main__':main()
