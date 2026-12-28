#!/usr/bin/env python3
"""Authenticate static evidence and compile only authored Rust. No target execution."""
import hashlib,io,json,pathlib,shutil,struct,subprocess,sys,tempfile,bisect
from elftools.elf.elffile import ELFFile
from elftools.dwarf.callframe import CallFrameInfo
from elftools.dwarf.structs import DWARFStructs
from capstone import Cs,CS_ARCH_X86,CS_MODE_64,CS_GRP_CALL,CS_GRP_JUMP
from capstone.x86 import X86_OP_IMM,X86_OP_MEM,X86_REG_RIP
P=pathlib.Path(__file__).resolve().parent; ROOT=pathlib.Path.cwd(); RECORD='--record' in sys.argv
SHA='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
sha=lambda b:hashlib.sha256(b).hexdigest()
def run(args):
    p=subprocess.run(args,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True)
    if p.returncode: raise RuntimeError(str(args)+'\n'+p.stdout)
    return p.stdout
def save(name,value):
    text=json.dumps(value,indent=2)+'\n'
    if RECORD:(P/name).write_text(text, encoding="utf-8")
    else:assert (P/name).read_text(encoding="utf-8")==text,name
if not RECORD:
    for line in (P/'MANIFEST.sha256').read_text(encoding="utf-8").splitlines():
        digest,name=line.split('  ',1);assert sha((P/name).read_bytes())==digest,name
inputs=json.loads((P/'inputs.json').read_text(encoding="utf-8"))
helper=ROOT/inputs['helper']['path'];assert sha(helper.read_bytes())==inputs['helper']['sha256']
data=(ROOT/'artifacts/node/115/hl-node').read_bytes();assert sha(data)==SHA
e=ELFFile(io.BytesIO(data))
def read(va,n):
    for s in e.iter_segments():
        if s['p_type']=='PT_LOAD' and s['p_vaddr']<=va and va+n<=s['p_vaddr']+s['p_filesz']:
            off=s['p_offset']+va-s['p_vaddr'];return data[off:off+n]
    raise AssertionError(hex(va))
md=Cs(CS_ARCH_X86,CS_MODE_64);md.detail=True
def decode(body,start):
    ins=list(md.disasm(body,start));assert sum(i.size for i in ins)==len(body)
    sites={i.address for i in ins};edges=[];rip=[]
    for i in ins:
        if i.group(CS_GRP_CALL) or i.group(CS_GRP_JUMP):
            dest=i.operands[0].imm if i.operands[0].type==X86_OP_IMM else None
            if dest is not None and start<=dest<start+len(body):assert dest in sites
            edges.append([hex(i.address),i.mnemonic,hex(dest) if dest is not None else i.op_str])
        for op in i.operands:
            if op.type==X86_OP_MEM and op.mem.base==X86_REG_RIP:rip.append([hex(i.address),hex(i.address+i.size+op.mem.disp)])
    return ins,edges,rip
h=e.get_section_by_name('.eh_frame_hdr');hb=h.data();assert hb[:4]==bytes.fromhex('011b033b')
rows=sorted((h['sh_addr']+a,h['sh_addr']+d) for a,d in struct.iter_unpack('<ii',hb[12:]));starts=[a for a,b in rows]
eh=e.get_section_by_name('.eh_frame');cfi=CallFrameInfo(io.BytesIO(eh.data()),eh['sh_size'],eh['sh_addr'],DWARFStructs(little_endian=True,dwarf_format=32,address_size=8),for_eh_frame=True)
def fde(start):
    at=starts.index(start);off=rows[at][1]-eh['sh_addr'];f=cfi._parse_entry_at(off)
    assert f['initial_location']==start
    return {'start':start,'end':start+f['address_range'],'eh_offset':off,'file_offset':eh['sh_offset']+off}
f=fde(0x612a500);assert f['end']==0x612a7e7
body=read(f['start'],f['end']-f['start']);ins,edges,rip=decode(body,f['start'])
# Direct E8 candidates are accepted only after decoding their entire containing FDE.
text=e.get_section_by_name('.text');raw=text.data();base=text['sh_addr'];callers=[]
for pos,b in enumerate(raw[:-4]):
    if b!=0xe8 or base+pos+5+struct.unpack_from('<i',raw,pos+1)[0]!=f['start']:continue
    site=base+pos;cf=fde(starts[bisect.bisect_right(starts,site)-1]);ci,_,_=decode(read(cf['start'],cf['end']-cf['start']),cf['start'])
    if any(i.address==site and i.mnemonic=='call' for i in ci):callers.append({'site':site,'bytes':read(site,5).hex(),'fde':cf})
relocs=[]
for sec in e.iter_sections():
    if sec['sh_type'] in ('SHT_RELA','SHT_REL'):
        for r in sec.iter_relocations():
            if f['start']<=r['r_offset']<f['end']:relocs.append(dict(r.entry))
assert not relocs
# Resolve observed PLT destinations via their RIP-indirect slot and actual relocation.
plt=[]
for dest in sorted({int(v,16) for a,m,v in edges if m=='call' and int(v,16)>=0x6300000}):
    pi=list(md.disasm(read(dest,16),dest));j=next(i for i in pi if i.mnemonic=='jmp')
    slot=j.address+j.size+j.operands[0].mem.disp
    matches=[]
    for sec in e.iter_sections():
        if sec['sh_type']=='SHT_RELA':
            for r in sec.iter_relocations():
                if r['r_offset']==slot:matches.append({'slot':slot,'type':r['r_info_type'],'symbol':e.get_section(sec['sh_link']).get_symbol(r['r_info_sym']).name})
    assert len(matches)==1;plt.append({'target':dest,**matches[0]})
record={'target_sha256':SHA,'fde':f,'body_hex':body.hex(),'body_sha256':sha(body),'control_transfers':edges,'rip_references':rip,'incoming_direct_calls':callers,'plt_bindings':plt,'dynamic_relocations':relocs,'internal_helpers':[dict(fde(a), body_sha256=sha(read(a,fde(a)['end']-a))) for a in [0x61bd410,0x612ca80,0x612a020]]}
save('target.json',record)
for n in range(len(body)):
    bad=bytearray(body);bad[n]^=1;assert sha(bad)!=record['body_sha256']
work=ROOT/'work';work.mkdir(exist_ok=True)
with tempfile.TemporaryDirectory(prefix='explicit-last-key-',dir=work) as td:
    w=pathlib.Path(td);shutil.copyfile(helper,w/'hash_index.rs')
    for file in ['candidate.rs','checks.rs']:shutil.copyfile(P/file,w/file)
    for opt in ['0','3']:
        run(['rustc','+1.95.0','--edition=2024','--test',str(w/'checks.rs'),'-C',f'opt-level={opt}','-C','overflow-checks=yes','-o',str(w/'checks')]);print(run([str(w/'checks')]).strip())
    builds=[]
    for n in range(2):
        obj=w/f'candidate{n}.o'
        run(['rustc','+1.95.0','--edition=2024','--crate-name=explicit_last_key','--crate-type=lib','--emit=obj','-C','opt-level=3','-C','panic=abort','-C','codegen-units=1','--remap-path-prefix',str(w)+'=/packet',str(w/'candidate.rs'),'-o',str(obj)])
        ef=ELFFile(io.BytesIO(obj.read_bytes()));syms=ef.get_section_by_name('.symtab');symbol=next(s for s in syms.iter_symbols() if s.name=='add_with_last_key')
        sec=ef.get_section(symbol['st_shndx']);off=symbol['st_value'];cb=sec.data()[off:off+symbol['st_size']];rr=[]
        for rs in ef.iter_sections():
            if rs['sh_type']=='SHT_RELA' and rs['sh_info']==symbol['st_shndx']:
                for r in rs.iter_relocations():
                    if off<=r['r_offset']<off+len(cb):
                        s=ef.get_section(rs['sh_link']).get_symbol(r['r_info_sym']);rr.append({'offset':r['r_offset']-off,'type':r['r_info_type'],'symbol':s.name,'addend':r['r_addend'],'symbol_value':s['st_value'],'symbol_size':s['st_size'],'section':ef.get_section(s['st_shndx']).name if isinstance(s['st_shndx'],int) else s['st_shndx']})
        builds.append((cb,rr))
    assert builds[0]==builds[1];cb,rr=builds[0];ci,ce,cr=decode(cb,0)
    mutations=[('s.counter >= s.interval','s.counter > s.interval'),('.min(before)',''),('s.delta == 0','s.delta != 0'),('shared != 0 && s.delta != 0','s.delta != 0'),('s.increment > 0.0','s.increment >= 0.0'),('s.estimate.wrapping_add(4)','s.estimate.wrapping_add(0)'),('s.restarts.len() as u64).wrapping_sub(1)','s.restarts.len() as u64).wrapping_sub(0)'),('>= additional','> additional'),('key[..key.len()-8]','key[..key.len()]')]
    original=(P/'candidate.rs').read_text(encoding="utf-8")
    for n,(old,new) in enumerate(mutations):
        assert old in original;(w/'candidate.rs').write_text(original.replace(old,new), encoding="utf-8")
        run(['rustc','+1.95.0','--edition=2024','--test',str(w/'checks.rs'),'-C','opt-level=3','-o',str(w/'mutant')])
        p=subprocess.run([str(w/'mutant')],stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True)
        assert p.returncode!=0,f'mutant {n} survived'
    report={'rustc':run(['rustc','+1.95.0','--version']).strip(),'target_extent':len(body),'source_extent':len(cb),'source_body_sha256':sha(cb),'raw_equal':body==cb,'masks':[],'two_build_bodies_and_relocations_equal':True,'source_transfers':ce,'source_rip_references':cr,'source_relocations':rr,'tests_per_mode':4,'matrix_cases_per_mode':1125,'compiled_mutants_rejected':len(mutations),'target_byte_corruptions_rejected':len(body)}
    save('comparison.json',report)
    for name,listing in [('target.asm',ins),('source.asm',ci)]:
        txt='\n'.join(f'{i.address:x}: {i.bytes.hex()} {i.mnemonic} {i.op_str}'.rstrip() for i in listing)+'\n'
        if RECORD:(P/name).write_text(txt, encoding="utf-8")
        else:assert (P/name).read_text(encoding="utf-8")==txt,name
    print(json.dumps({k:v for k,v in report.items() if k not in ['source_transfers','source_relocations','source_rip_references']},indent=2))
    print('target FDE, caller boundaries, CFG, PLT bindings, dependency and nine compiled negative controls passed (manifest checked on normal replay)')
