#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Static target comparison; runs only newly compiled independent tests."""
import hashlib, io, json, pathlib, struct, subprocess, tempfile
import capstone, elftools
from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationSection
P=pathlib.Path(__file__).resolve().parent
ROOT=pathlib.Path.cwd()
obs=json.loads((P/'observations.json').read_text(encoding="utf-8"))
raw=(ROOT/'artifacts/node/115/hl-node').read_bytes()
assert hashlib.sha256(raw).hexdigest()==obs['target_sha256']
e=ELFFile(io.BytesIO(raw))
regions={r['name']:r for r in obs['regions']}
for r in regions.values():
    sec=e.get_section_by_name(r['section']);a=r['va']-sec['sh_addr']
    assert 0<=a and a+r['size']<=sec['sh_size']
    assert sec['sh_offset']+a==r['file_offset']
    b=sec.data()[a:a+r['size']]
    assert b.hex()==r['hex'] and hashlib.sha256(b).hexdigest()==r['sha256']
fde=regions['fde'];fb=bytes.fromhex(fde['hex'])
assert struct.unpack_from('<I',fb)[0]+4==len(fb)
assert fde['va']+8+struct.unpack_from('<i',fb,8)[0]==0x1838680
assert struct.unpack_from('<I',fb,12)[0]==162
assert fde['va']+4-struct.unpack_from('<I',fb,4)[0]==int(json.loads((P/'fde-record.json').read_text(encoding="utf-8"))['cie_va'],16)
placements={'.text.short_field':0x1838680,'.rodata.short_field':0x4abdb4}
expected={k:bytes.fromhex(regions[k]['hex']) for k in ['dispatch','table']}
cmd=['rustc','+1.95.0','--crate-type','lib','--edition','2021','-C','opt-level=3','-C','panic=abort','--emit=obj']
def compile_source(src,out):subprocess.run(cmd+[str(src),'-o',str(out)],check=True)
def placed(obj):
    elf=ELFFile(io.BytesIO(obj.read_bytes()));syms=elf.get_section_by_name('.symtab')
    code=elf.get_section_by_name('.text.short_field');table=elf.get_section_by_name('.rodata.short_field')
    assert code['sh_size']==162 and table['sh_size']==200
    sym=syms.get_symbol_by_name('short_field')[0];assert sym['st_size']==162 and sym['st_value']==0
    result={code.name:bytearray(code.data()),table.name:bytearray(table.data())};relocs=[]
    for rs in elf.iter_sections():
        if not isinstance(rs,RelocationSection):continue
        dst=elf.get_section(rs['sh_info']).name
        if dst not in result:continue
        for r in rs.iter_relocations():
            assert r['r_info_type']==2
            s=syms.get_symbol(r['r_info_sym']);name=s.name or elf.get_section(s['st_shndx']).name
            assert name in placements and s['st_value']==0
            off=r['r_offset'];val=placements[name]+r['r_addend']-(placements[dst]+off)
            assert 0<=off<=len(result[dst])-4
            struct.pack_into('<i',result[dst],off,val)
            relocs.append(dict(section=dst,offset=off,symbol=name,addend=r['r_addend'],value=val))
    assert len(relocs)==51
    return {'dispatch':bytes(result[code.name]),'table':bytes(result[table.name])},relocs

def equal(got):return got==expected
(ROOT/'work').mkdir(exist_ok=True)
with tempfile.TemporaryDirectory(prefix='w45-short-replay-',dir=ROOT/'work') as td:
    d=pathlib.Path(td);o=d/'dispatch.o';compile_source(P/'dispatch.rs',o)
    got,relocs=placed(o);assert equal(got),'complete placed comparison failed'
    tests=d/'tests';subprocess.run(['rustc','+1.95.0','--edition','2021','-C','opt-level=3','--test',str(P/'dispatch.rs'),'-o',str(tests)],check=True)
    subprocess.run([str(tests)],check=True)
    flips=0
    for k,b in got.items():
        for i in range(len(b)):
            m=dict(got);x=bytearray(b);x[i]^=1;m[k]=bytes(x);assert not equal(m);flips+=1
    extents=0
    for k,b in got.items():
        for x in [b[:-1],b+b'\0']:
            m=dict(got);m[k]=x;assert not equal(m);extents+=1
    for r in relocs:
        k='dispatch' if r['section']=='.text.short_field' else 'table'
        m=dict(got);x=bytearray(m[k]);struct.pack_into('<i',x,r['offset'],r['value']+1);m[k]=bytes(x);assert not equal(m)
    negatives={}
    for name,src in [('wrong_result',(P/'dispatch.rs').read_text(encoding="utf-8").replace('b"ln" => { out[1]=0','b"ln" => { out[1]=1')),
                     ('unrestricted_slice',(P/'dispatch.rs').read_text(encoding="utf-8").replace('unsafe { std::hint::assert_unchecked(key.len() <= u32::MAX as usize); }',''))]:
        path=d/(name+'.rs');path.write_text(src, encoding="utf-8");out=d/(name+'.o');compile_source(path,out)
        ef=ELFFile(io.BytesIO(out.read_bytes()));size=ef.get_section_by_name('.text.short_field')['sh_size']
        try:bad,_=placed(out);rejected=not equal(bad)
        except AssertionError:rejected=True
        assert rejected
        negatives[name]={'complete_size':size,'rejected':rejected}
    ins=list(capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64).disasm(got['dispatch'],0x1838680))
    assert sum(i.size for i in ins)==162
    boundaries={i.address for i in ins};entries=[]
    outputs={0x18386c2:2,0x18386ec:3,0x1838707:1,0x1838710:8,0x1838719:6,0x18386e3:7,0x18386f5:9,0x18386fe:4,0x18386da:10}
    for i in range(50):
        disp=struct.unpack_from('<i',got['table'],i*4)[0];dest=0x4abdb4+disp
        assert dest in boundaries and dest in outputs
        entries.append(dict(input_byte=i+0x43,entry_va=0x4abdb4+i*4,signed_offset=disp,destination=dest,field=outputs[dest]))
    assert not any(i.mnemonic=='call' for i in ins)
    for i in ins:
        if i.mnemonic.startswith('j') and i.op_str.startswith('0x'):
            assert int(i.op_str,16) in boundaries
    print(json.dumps(dict(target_sha256=obs['target_sha256'],compiler=subprocess.check_output(['rustc','+1.95.0','-Vv'],text=True),compiler_flags=cmd,python=subprocess.check_output(['python3','--version'],text=True).strip(),binutils=subprocess.check_output(['objdump','--version'],text=True).splitlines()[0],capstone=capstone.__version__,pyelftools=elftools.__version__,exact_regions={k:len(v) for k,v in got.items()},normalization_masks=[],byte_corruptions_rejected=flips,extent_controls=extents,relocation_controls=len(relocs),negative_candidates=negatives,relocations=relocs,entries=entries),indent=2))
