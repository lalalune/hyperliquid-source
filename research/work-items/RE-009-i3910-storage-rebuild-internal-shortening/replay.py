#!/usr/bin/env python3
"""Static #115 verification and authored Rust tests only. No captured execution."""
import bisect, hashlib, io, json, struct, subprocess, sys
from pathlib import Path
from elftools.elf.elffile import ELFFile
from capstone import Cs, CS_ARCH_X86, CS_MODE_64, CS_GRP_CALL, CS_GRP_JUMP
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP
P=Path(__file__).resolve().parent
ROOT=P.parents[2]
W=ROOT/'work/w6-internal-shortening';W.mkdir(parents=True,exist_ok=True)
sys.path.insert(0,str(ROOT/'tools'))
from elf_index import unwind_index
from fde_extents import eh_frame_records
DIGEST='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
RANGES=[('internal_separator',0x6144fd0,0x6145200),('internal_successor',0x6145230,0x6145440),('separator_cold',0x6144fa6,0x6144fcb),('successor_cold',0x6145200,0x6145225)]
sha=lambda b:hashlib.sha256(b).hexdigest()
def run(args,cwd=P):
    return subprocess.check_output([str(x) for x in args],cwd=cwd,stderr=subprocess.STDOUT).decode()
def dump(md,raw,start):
    ins=list(md.disasm(raw,start));assert sum(i.size for i in ins)==len(raw)
    boundaries={i.address for i in ins};edges=[];data=[]
    for i in ins:
        if i.group(CS_GRP_CALL) or i.group(CS_GRP_JUMP):
            dest=i.operands[0].imm if i.operands[0].type==X86_OP_IMM else None
            internal=dest is not None and start<=dest<start+len(raw)
            if internal:assert dest in boundaries
            edges.append({'at':hex(i.address),'instruction':i.mnemonic+' '+i.op_str,'destination':hex(dest) if dest is not None else None,'internal':internal})
        for o in i.operands:
            if o.type==X86_OP_MEM and o.mem.base==X86_REG_RIP:data.append([hex(i.address),hex(i.address+i.size+o.mem.disp)])
    return ins,edges,data

def main():
    if '--record' not in sys.argv:
        for line in (P/'MANIFEST.sha256').read_text(encoding="utf-8").splitlines():
            digest,name=line.split('  ',1);assert sha((P/name).read_bytes())==digest,name
    for name,digest in json.loads((P/'dependencies.json').read_text(encoding="utf-8")).items():assert sha((ROOT/name).read_bytes())==digest,name
    raw=(ROOT/'artifacts/node/115/hl-node').read_bytes();assert sha(raw)==DIGEST
    sections,index=unwind_index(raw);_,fdes=eh_frame_records(raw,sections)
    indexed={(r['start'],r['fde']) for r in index}
    bounds={r['start']:r for r in fdes if (r['start'],r['fde']) in indexed}
    def read(va,n):
        s=next(s for s in sections if s['address']<=va and va+n<=s['address']+s['size'] and s['type']!=8)
        off=s['offset']+va-s['address'];return raw[off:off+n]
    elf=ELFFile(io.BytesIO(raw));relas=[]
    for s in elf.iter_sections():
        if s['sh_type']=='SHT_RELA':relas.extend(list(s.iter_relocations()))
    md=Cs(CS_ARCH_X86,CS_MODE_64);md.detail=True
    observations=[];assembly=[];plt={}
    for name,start,end in RANGES:
        assert bounds[start]['end']==end
        body=read(start,end-start);ins,edges,data=dump(md,body,start)
        reloc=[dict(r.entry) for r in relas if start<=r['r_offset']<end];assert not reloc
        for e in edges:
            dest=int(e['destination'],16) if e['destination'] else 0
            if 0x63f0000<=dest<0x6400000:
                j=next(i for i in md.disasm(read(dest,16),dest) if i.mnemonic=='jmp')
                got=j.address+j.size+j.operands[0].mem.disp
                sec=elf.get_section_by_name('.rela.plt');syms=elf.get_section(sec['sh_link'])
                r=next(r for r in sec.iter_relocations() if r['r_offset']==got)
                plt[hex(dest)]={'got':hex(got),'type':r['r_info_type'],'symbol':syms.get_symbol(r['r_info_sym']).name}
        observations.append(dict(name=name,start=hex(start),end=hex(end),fde_file_offset=hex(bounds[start]['fde']),body_hex=body.hex(),sha256=sha(body),edges=edges,rip_data=data,body_relocations=reloc))
        assembly += [f'{i.address:x}: {i.bytes.hex()} {i.mnemonic} {i.op_str}'.rstrip() for i in ins]
    assert read(0x9702ab,1)==b'\x16'
    # Validate focused catalogue records against target, not the mutable registry.
    records=json.loads((P/'focused-records.json').read_text(encoding="utf-8"));assert records['target_sha256']==DIGEST
    for r in records['records']:assert sha(read(r['start'],r['end']-r['start']))==r['target_body_sha256']
    # Candidate E8 scan is only credited after complete containing-FDE decode.
    text=elf.get_section_by_name('.text');tb=text.data();base=text['sh_addr'];starts=sorted(bounds);xrefs=[]
    pos=0
    while True:
        pos=tb.find(b'\xe8',pos)
        if pos<0:break
        if pos+5<=len(tb):
            at=base+pos;dest=at+5+struct.unpack_from('<i',tb,pos+1)[0]
            if dest in [0x6144fd0,0x6145230]:
                start=starts[bisect.bisect_right(starts,at)-1];end=bounds[start]['end'];assert at<end
                body=read(start,end-start);ii=list(md.disasm(body,start));assert sum(i.size for i in ii)==len(body)
                call=next(i for i in ii if i.address==at);assert call.mnemonic=='call' and call.operands[0].imm==dest
                xrefs.append(dict(at=hex(at),destination=hex(dest),caller_start=hex(start),caller_end=hex(end),caller_sha256=sha(body),bytes=call.bytes.hex()))
        pos+=1
    assert xrefs
    flags=['--edition','2024','--crate-type','lib','--crate-name','internal_shortening','-C','opt-level=3','-C','panic=abort','--emit=obj']
    for n in [1,2]:run(['rustc','candidate.rs',*flags,'-o',W/f'candidate{n}.o'])
    objbytes=(W/'candidate1.o').read_bytes();assert objbytes==(W/'candidate2.o').read_bytes()
    obj=ELFFile(io.BytesIO(objbytes));symbols=obj.get_section_by_name('.symtab');comparisons=[];candidate_asm=[]
    for name,start,end in RANGES[:2]:
        sym=next(s for s in symbols.iter_symbols() if s['st_info']['type']=='STT_FUNC' and f'{len(name)}{name}' in s.name)
        sec=obj.get_section(sym['st_shndx']);off=sym['st_value'];body=sec.data()[off:off+sym['st_size']]
        ins,edges,data=dump(md,body,off);rr=[]
        for s in obj.iter_sections():
            if s['sh_type']=='SHT_RELA' and s['sh_info']==sym['st_shndx']:
                st=obj.get_section(s['sh_link'])
                for r in s.iter_relocations():
                    if off<=r['r_offset']<off+len(body):
                        rsym=st.get_symbol(r['r_info_sym']);section_index=rsym['st_shndx']
                        local=obj.get_section(section_index) if isinstance(section_index,int) else None
                        rr.append(dict(offset=r['r_offset']-off,type=r['r_info_type'],addend=r['r_addend'],symbol=rsym.name,section=local.name if local else None,section_sha256=sha(local.data()) if local else None))
        target=read(start,end-start)
        comparisons.append(dict(name=name,symbol=sym.name,source_size=len(body),target_size=len(target),source_sha256=sha(body),source_body_hex=body.hex(),target_sha256=sha(target),raw_equal=body==target,mode='extent-mismatch' if len(body)!=len(target) else 'equal-extent',relocations=rr,edges=edges,rip_data=data))
        candidate_asm += [name]+[f'{i.address:x}: {i.bytes.hex()} {i.mnemonic} {i.op_str}'.rstrip() for i in ins]
    record=dict(target_sha256=DIGEST,rustc=run(['rustc','--version']).strip(),flags=flags,source_sha256=sha((P/'candidate.rs').read_bytes()),object_sha256=sha(objbytes),functions=observations,xrefs=xrefs,plt_helpers=plt,sentinel=dict(va='0x9702ab',hex='16'),comparisons=comparisons,normalization='none',captured_execution=False)
    outputs={'observations.json':json.dumps(record,indent=2)+'\n','target.asm':'\n'.join(assembly)+'\n','candidate.asm':'\n'.join(candidate_asm)+'\n'}
    for name,value in outputs.items():
        if '--record' in sys.argv:(P/name).write_text(value, encoding="utf-8")
        else:assert (P/name).read_text(encoding="utf-8")==value,name
    for opt in ['0','3']:
        exe=W/f'checks-{opt}'
        run(['rustc','--edition','2024','--test','checks.rs','-C',f'opt-level={opt}','-C','overflow-checks=yes','-o',exe])
        print(run([exe]).strip())
    source=(P/'candidate.rs').read_text(encoding="utf-8")
    mutants=[('strict-length','proposed.len() <= n','proposed.len() < n'),('allow-growth','proposed.len() <= n','true'),('equal-order','c.compare(original, &proposed) < 0','c.compare(original, &proposed) <= 0'),('reverse-order','c.compare(original, &proposed) < 0','c.compare(original, &proposed) > 0'),('trailer-byte','[0x16,','[0x17,'),('limit-trailer','&limit[..m]','&limit[..]'),('key-trailer','let original = &key[..n];','let original = &key[..];')]
    for name,old,new in mutants:
        assert old in source
        d=W/name;d.mkdir(exist_ok=True);(d/'candidate.rs').write_text(source.replace(old,new), encoding="utf-8");(d/'checks.rs').write_bytes((P/'checks.rs').read_bytes())
        run(['rustc','--edition','2024','--test','checks.rs','-o',d/'test'],cwd=d)
        result=subprocess.run([str(d/'test')],capture_output=True,text=True);(d/'output.log').write_text(result.stdout+result.stderr, encoding="utf-8")
        assert result.returncode!=0,name
        print('rejected compiled mutant:',name)
    print('PASS: four FDEs,',len(xrefs),'validated direct xrefs; 2 deterministic complete Rust symbols; no masks')
    print('comparisons:',[(c['name'],c['target_size'],c['source_size'],c['mode']) for c in comparisons])
if __name__=='__main__':main()
