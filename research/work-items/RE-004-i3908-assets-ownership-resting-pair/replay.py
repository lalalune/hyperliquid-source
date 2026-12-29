#!/usr/bin/env python3
"""Static #115 helper evidence and independent Rust contract tests. MIT."""
import hashlib,io,itertools,json,struct,subprocess,sys,tempfile
from pathlib import Path
import capstone
from capstone.x86_const import X86_OP_IMM,X86_OP_MEM,X86_REG_RIP
from elftools.elf.elffile import ELFFile
HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[2]
SHA='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START,END=0x4483860,0x448391d
MASK=(1<<64)-1

def digest(b):return hashlib.sha256(b).hexdigest()
def inspect(data):
    elf=ELFFile(io.BytesIO(data));sections=list(elf.iter_sections())
    def read(a,n):
        s=next(s for s in sections if s['sh_type']!='SHT_NOBITS' and s['sh_addr']<=a and a+n<=s['sh_addr']+s['sh_size'])
        off=s['sh_offset']+a-s['sh_addr'];return data[off:off+n]
    rel={r['r_offset']:r['r_addend'] for r in elf.get_section_by_name('.rela.dyn').iter_relocations() if r['r_info_type']==8}
    md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64);md.detail=True
    rows=list(md.disasm(read(START,END-START),START));assert sum(x.size for x in rows)==END-START
    starts={x.address for x in rows};calls=[];branches=[]
    for x in rows:
        if x.mnemonic.startswith('j'):
            assert x.operands[0].type==X86_OP_IMM and x.operands[0].imm in starts
            branches.append([hex(x.address),x.mnemonic,hex(x.operands[0].imm)])
        if x.mnemonic=='call':
            p=x.operands[0]
            if p.type==X86_OP_IMM:calls.append([hex(x.address),None,hex(p.imm)])
            else:
                assert p.type==X86_OP_MEM and p.mem.base==X86_REG_RIP
                slot=x.address+x.size+p.mem.disp;calls.append([hex(x.address),hex(slot),hex(rel[slot])])
    assert [c[2] for c in calls[:3]]==['0x47171f0','0x47172c0','0x3ed2d10']
    assert rel[0x64e8ba0]==START
    location=0x6493b30
    n,line,col=struct.unpack('<QII',read(location+8,16));path=read(rel[location],n).decode()
    assert path.endswith('/z_vendor/indexmap/src/map.rs') and (line,col)==(762,26)
    caller=list(md.disasm(read(0x2ef3f85,0x2ef4019-0x2ef3f85),0x2ef3f85))
    call=next(x for x in caller if x.address==0x2ef3faa)
    assert call.address+call.size+call.operands[0].mem.disp==0x64e8ba0
    assert next(x for x in caller if x.address==0x2ef3fed).op_str=='rax, rdx'
    raw=''.join(f'{x.address:#x} {x.bytes.hex()} {x.mnemonic} {x.op_str}'.rstrip()+'\n' for x in rows+caller)
    return {'target_sha256':SHA,'body_sha256':digest(read(START,END-START)), 'body_bytes':END-START,'instruction_count':len(rows),'calls':calls,'branches':branches,'caller_slot':['0x64e8ba0',hex(rel[0x64e8ba0])],'location':{'va':hex(location),'path_va':hex(rel[location]),'path':path,'line':line,'column':col,'bytes':read(location,24).hex()}},raw

def fixtures():
    values=[0,1,2**32-1,2**53+1,2**63-1,2**63,MASK-1,MASK]
    for kind,side,(asset,key),index,value in itertools.product(range(5),range(2),[(0,0),(0,1),(MASK,MASK),(MASK,0)],[MASK,0,1,2,3,4],values):
        yield kind,asset,key,side,index,value,value^0x55,value^0xaa,value^0xff
    state=0x115390825
    for _ in range(4096):
        words=[]
        for _ in range(9):state=(state*6364136223846793005+1442695040888963407)&MASK;words.append(state)
        words[0]%=5;words[3]%=2;words[4]=[MASK,0,1,2,3,MASK-1][words[4]%6]
        yield tuple(words)

def oracle(row):
    kind,asset,key,side,index,a,b,c,d=row
    if kind in (0,1):return (0,0,1,0),'missing' if kind==0 else 'empty'
    if kind==2:
        if asset!=key:return (0,0,1,0),'singleton_miss'
        index=0;trace=1;category='singleton_hit'
    else:
        trace=7
        if index==MASK:return (0,0,trace,0),'probe_miss'
        if index>=3:return (0,0,trace,1),'probe_bounds'
        if kind==4:return (0,0,trace,0),'null_entries'
        category='indexed_hit'
    return (((a,b)[side]+index*17)&MASK,((c,d)[side]+index*17)&MASK,trace,0),category

def object_info(path):
    with path.open('rb') as f:
        e=ELFFile(f);sym=next(s for s in e.get_section_by_name('.symtab').iter_symbols() if s.name=='resting_pair')
        section=e.get_section(sym['st_shndx']);body=section.data()[sym['st_value']:sym['st_value']+sym['st_size']]
        rel=[]
        for sec in e.iter_sections():
            if sec['sh_type']=='SHT_RELA' and sec['sh_info']==sym['st_shndx']:
                tab=e.get_section(sec['sh_link'])
                for r in sec.iter_relocations():rel.append({'offset':r['r_offset'],'type':r['r_info_type'],'addend':r['r_addend'],'symbol':tab.get_symbol(r['r_info_sym']).name})
    md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
    asm=''.join(f'{x.address:#x} {x.bytes.hex()} {x.mnemonic} {x.op_str}'.rstrip()+'\n' for x in md.disasm(body,0))
    return body,rel,asm

def main():
    record=sys.argv[1:]==['--record'];assert record or not sys.argv[1:]
    data=(ROOT/'artifacts/node/115/hl-node').read_bytes();assert digest(data)==SHA
    obs,raw=inspect(data)
    sys.path.insert(0,str(ROOT/'tools'));from fde_extents import fde_extents
    _,fs,_=fde_extents(data)
    f=next(f for f in fs if f['start']==START);assert f['end']==END
    caller=next(f for f in fs if f['start']==0x2ef3f00);assert caller['end']==0x2ef404d
    obs['fde']={k:hex(f[k]) if f[k] is not None else None for k in ('start','end','fde','cie','lsda')}
    obs['caller_fde']=[hex(caller['start']),hex(caller['end'])]
    if not record:assert raw==(HERE/'target.asm').read_text(encoding="utf-8")
    controls=[]
    for label,va in [('singleton_key',0x4483898),('singleton_branch',0x4483899),('hash_seed',0x44838a8),('probe_presence',0x44838ce),('probe_bound',0x44838d7),('row_stride',0x44838e6),('first_offset',0x44838f2),('second_offset',0x44838f7),('caller_subtract',0x2ef3fef),('caller_slot',0x64e8ba0),('location_line',0x6493b40)]:
        b=bytearray(data)
        # GOT/Location are in data.rel.ro with the same VA-file delta as .text.
        e=ELFFile(io.BytesIO(b));s=next(s for s in e.iter_sections() if s['sh_addr']<=va<s['sh_addr']+s['sh_size'] and s['sh_type']!='SHT_NOBITS')
        off=s['sh_offset']+va-s['sh_addr']
        if label=='caller_slot':
            # Alter the relocation addend, not the zero-in-file relocated pointer.
            sec=e.get_section_by_name('.rela.dyn')
            i=next(i for i,r in enumerate(sec.iter_relocations()) if r['r_offset']==va)
            off=sec['sh_offset']+i*sec['sh_entsize']+16
        b[off]^=1
        try:
            other,listing=inspect(b);assert other=={k:v for k,v in obs.items() if k not in ('fde','caller_fde')}
            assert listing==raw
        except (AssertionError,KeyError,StopIteration,UnicodeDecodeError):controls.append(label)
        else:raise AssertionError('survived '+label)
    obs['controls_rejected']=controls
    rows=list(fixtures());expected=bytearray();categories={}
    for row in rows:
        result,cat=oracle(row);expected+=struct.pack('<4Q',*result);categories[cat]=categories.get(cat,0)+1
    assert len(categories)==8
    inp=b''.join(struct.pack('<9Q',*row) for row in rows)
    (ROOT/'work').mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='w25-pair-',dir=ROOT/'work') as tmp:
        tmp=Path(tmp);built=[]
        for i in range(2):
            obj=tmp/f'pair-{i}.o'
            subprocess.run(['rustc','--edition=2024','--crate-type=lib','--emit=obj','-C','opt-level=3','-C','panic=unwind',str(HERE.relative_to(ROOT)/'pair.rs'),'-o',str(obj)],cwd=ROOT,check=True)
            built.append(object_info(obj))
        assert built[0]==built[1];body,rel,asm=built[0]
        for opt in ('0','3'):
            exe=tmp/f'driver-{opt}'
            subprocess.run(['rustc','--edition=2024','-C','opt-level='+opt,str(HERE/'driver.rs'),'-o',str(exe)],check=True)
            out=subprocess.check_output([str(exe)],input=inp);assert out==expected
        rejected=[]
        source=(HERE/'pair.rs').read_text(encoding="utf-8")
        for name,old,new in [('wrong_second_word','*entry.second.get_unchecked','*entry.first.get_unchecked'),('wrong_row_stride','rows.entries.add(index)','rows.entries.add(0)')]:
            assert old in source
            (tmp/'pair.rs').write_text(source.replace(old,new), encoding="utf-8")
            (tmp/'driver.rs').write_text((HERE/'driver.rs').read_text(encoding="utf-8"), encoding="utf-8")
            exe=tmp/name
            subprocess.run(['rustc','--edition=2024','-A','unused-variables','-C','opt-level=3',str(tmp/'driver.rs'),'-o',str(exe)],check=True)
            assert subprocess.check_output([str(exe)],input=inp)!=expected
            rejected.append(name)
    obs['source_variants_rejected']=rejected
    obs['source_comparison']={'symbol':'resting_pair','target_extent':END-START,'source_extent':len(body),'source_sha256':digest(body),'same_extent':len(body)==END-START,'raw_equal':body==data[START-0x1000:END-0x1000],'normalization':'none; no identity credit','relocations':rel,'identical_fresh_object_builds':2}
    obs['tests']={'fixtures':len(rows),'categories':categories,'input_sha256':digest(inp),'output_sha256':digest(expected),'optimization_levels':[0,3]}
    files={'observations.json':json.dumps(obs,indent=2)+'\n','target.asm':raw,'source.asm':asm,'source.hex':body.hex()+'\n'}
    for name,value in files.items():
        if record:(HERE/name).write_text(value, encoding="utf-8")
        else:assert (HERE/name).read_text(encoding="utf-8")==value,name
    print('PASS complete 189-byte FDE/CFG, calls, caller second-word use, relocated indexmap Location, 11 corruption controls')
    print(json.dumps(obs['tests'],sort_keys=True))
    print(json.dumps({k:v for k,v in obs['source_comparison'].items() if k!='relocations'},sort_keys=True))
if __name__=='__main__':main()
