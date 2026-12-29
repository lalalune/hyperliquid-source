#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
import hashlib, io, json, pathlib, struct, subprocess, tempfile
import capstone, elftools
from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationSection
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
P=pathlib.Path(__file__).resolve().parent
ROOT=pathlib.Path.cwd()
OBS=json.loads((P/'observations.json').read_text(encoding="utf-8"))
TARGET=ROOT/'artifacts/node/115/hl-node'
raw=TARGET.read_bytes()
assert hashlib.sha256(raw).hexdigest()==OBS['target_sha256']
e=ELFFile(io.BytesIO(raw))
def at(a,n):
    for s in e.iter_sections():
        if s['sh_type']!='SHT_NOBITS' and s['sh_addr']<=a and a+n<=s['sh_addr']+s['sh_size']:
            return s.data()[a-s['sh_addr']:a-s['sh_addr']+n]
    raise AssertionError('unmapped range')
regions={r['name']:r for r in OBS['regions']}
for r in regions.values():
    b=at(r['va'],r['size'])
    assert b.hex()==r['hex'] and hashlib.sha256(b).hexdigest()==r['sha256']
fde=regions['fde']; fb=bytes.fromhex(fde['hex'])
assert fde['va']+8+struct.unpack_from('<i',fb,8)[0]==regions['dispatch']['va']
assert struct.unpack_from('<I',fb,12)[0]==231
assert fde['va']+4-struct.unpack_from('<I',fb,4)[0]==int(json.loads((P/'fde-record.json').read_text(encoding="utf-8"))['cie_va'],16)
textva=regions['dispatch']['va']; tableva=regions['table']['va']
placements={'.text.settle_field':textva,'.rodata.settle_field':tableva,'.LCPI0_0':0x452d00,'.LCPI0_1':0x4515c0}
cmd=['rustc','+1.95.0','--crate-type','lib','--edition','2021','-C','opt-level=3','-C','panic=abort','--emit=obj']
def compile_source(src,out):
    subprocess.run(cmd+[str(src),'-o',str(out)],check=True)
def placed(obj):
    elf=ELFFile(io.BytesIO(obj.read_bytes())); syms=elf.get_section_by_name('.symtab')
    code=elf.get_section_by_name('.text.settle_field');table=elf.get_section_by_name('.rodata.settle_field')
    assert code['sh_size']==231 and table['sh_size']==48
    sym=syms.get_symbol_by_name('settle_field')[0];assert sym['st_size']==231 and sym['st_value']==0
    result={code.name:bytearray(code.data()),table.name:bytearray(table.data())};relocs=[]
    for rs in elf.iter_sections():
        if not isinstance(rs,RelocationSection):continue
        dst=elf.get_section(rs['sh_info']).name
        if dst not in result:continue # unwind metadata is explicitly outside compared scope
        for r in rs.iter_relocations():
            assert r['r_info_type']==2
            s=syms.get_symbol(r['r_info_sym']);name=s.name or elf.get_section(s['st_shndx']).name
            assert name in placements
            off=r['r_offset']; val=placements[name]+r['r_addend']-(placements[dst]+off)
            struct.pack_into('<i',result[dst],off,val)
            relocs.append({'section':dst,'offset':off,'symbol':name,'addend':r['r_addend'],'value':val})
    assert len(relocs)==15
    result={'dispatch':bytes(result[code.name]),'table':bytes(result[table.name])}
    for i in range(2):
        s=syms.get_symbol_by_name(f'.LCPI0_{i}')[0]
        result[f'constant{i}']=elf.get_section(s['st_shndx']).data()[s['st_value']:s['st_value']+16]
    return result,relocs
expected={k:bytes.fromhex(regions[k]['hex']) for k in ['dispatch','table','constant0','constant1']}
def equal(b):return b==expected
(ROOT/'work').mkdir(exist_ok=True)
with tempfile.TemporaryDirectory(prefix='w45-settle-',dir=ROOT/'work') as td:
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
        k='dispatch' if r['section']=='.text.settle_field' else 'table'
        m=dict(got);x=bytearray(m[k]);struct.pack_into('<i',x,r['offset'],r['value']+1);m[k]=bytes(x);assert not equal(m)
    wrong=d/'wrong.rs';wrong.write_text((P/'dispatch.rs').read_text(encoding="utf-8").replace('"details" => {out[1]=2','"details" => {out[1]=1'), encoding="utf-8")
    compile_source(wrong,d/'wrong.o')
    try: bad,_=placed(d/'wrong.o'); rejected=not equal(bad)
    except AssertionError: rejected=True
    assert rejected
    ins=list(Cs(CS_ARCH_X86,CS_MODE_64).disasm(got['dispatch'],textva));boundaries={i.address for i in ins}
    entries=[]
    for i in range(12):
        disp=struct.unpack_from('<i',got['table'],i*4)[0];dest=tableva+disp
        assert dest in boundaries and textva<=dest<textva+231
        entries.append({'length':i+7,'entry_va':tableva+i*4,'signed_offset':disp,'destination':dest})
    assert not any(i.mnemonic=='call' for i in ins)
    print(json.dumps({'target_sha256':OBS['target_sha256'],'compiler':subprocess.check_output(['rustc','+1.95.0','-Vv'],text=True),'python':subprocess.check_output(['python3','--version'],text=True).strip(),'binutils':subprocess.check_output(['objdump','--version'],text=True).splitlines()[0],'capstone':capstone.__version__,'pyelftools':elftools.__version__,'exact_regions':{k:len(v) for k,v in got.items()},'normalization_masks':[],'byte_corruptions_rejected':flips,'extent_controls':extents,'relocation_controls':len(relocs),'wrong_source_rejected':rejected,'relocations':relocs,'entries':entries},indent=2))
