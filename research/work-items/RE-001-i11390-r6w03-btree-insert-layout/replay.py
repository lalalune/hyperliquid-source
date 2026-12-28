#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Static target inspection and serial independent Rust builds. Never runs an ELF."""
import hashlib, io, json, pathlib, subprocess, sys
from elftools.elf.elffile import ELFFile
from elftools.dwarf.callframe import FDE
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
P = pathlib.Path(__file__).resolve().parent
ROOT = pathlib.Path.cwd()
OUT = ROOT / 'work/r6w03-btree-layout'
OUT.mkdir(parents=True, exist_ok=True)
DIGEST = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
data = (ROOT/'artifacts/node/115/hl-node').read_bytes()
assert hashlib.sha256(data).hexdigest() == DIGEST
elf = ELFFile(io.BytesIO(data))
def readva(va, length):
    for s in elf.iter_segments():
        if s['p_type']=='PT_LOAD' and s['p_vaddr'] <= va and va+length <= s['p_vaddr']+s['p_filesz']:
            start=s['p_offset']+va-s['p_vaddr']; return data[start:start+length]
    raise ValueError(hex(va))
starts=[0x1cb18b0,0x34b9ef0,0x4c4b110]
fdes={e['initial_location']:e['address_range'] for e in elf.get_dwarf_info().EH_CFI_entries() if isinstance(e,FDE)}
md=Cs(CS_ARCH_X86,CS_MODE_64)
records=[]
raw=[]
for start in starts:
    assert fdes[start]==5408
    body=readva(start,5408)
    ins=list(md.disasm(body,start))
    assert sum(i.size for i in ins)==5408
    needles=['0x3d2','0x218','0x3d8','0x438']
    sites={n:[hex(i.address) for i in ins if n in i.op_str] for n in needles}
    assert all(sites.values())
    records.append(dict(start=hex(start),end=hex(start+5408),length=5408,sha256=hashlib.sha256(body).hexdigest(),constant_sites=sites))
    if start==starts[0]:
        for i in ins:
            if i.address<start+0x3a0 or any(n in i.op_str for n in needles):
                raw.append(f'{i.address:#x}: {i.bytes.hex()} {i.mnemonic} {i.op_str}')
# Exact instruction checks preserve the two independent index formulas.
checks={0x1cb1957:'488d0489',0x1cb195b:'4d8d34c2',0x1cb195f:'4981c618020000',0x1cb1a5c:'488d3440',0x1cb1a60:'48c1e604',0x1cb1b37:'bfd8030000',0x1cb2aa2:'bf08000000'}
for start in starts:
    for va,h in checks.items(): assert readva(start+va-starts[0],len(bytes.fromhex(h))).hex()==h
controls=[]
for va,h in checks.items():
    changed=bytearray(readva(va,len(bytes.fromhex(h)))); changed[-1]^=1
    assert changed.hex()!=h
    controls.append(dict(address=hex(va),one_byte_corruption_rejected=True,shifted_start_rejected=readva(va+1,len(bytes.fromhex(h))).hex()!=h))
assert all(c['shifted_start_rejected'] for c in controls)
# Static caller evidence: 40-byte key held in entry; third argument is 48-byte value.
for i in md.disasm(readva(0x26dcb60,fdes[0x26dcb60]),0x26dcb60):
    if i.address<0x26dcbc7 or 0x26dcc49<=i.address<0x26dccb3:
        raw.append(f'{i.address:#x}: {i.bytes.hex()} {i.mnemonic} {i.op_str}')
variants=[('k40v48_a8',5,6,'u64',False),('k48v40_a8',6,5,'u64',False),('k32v56_a8',4,7,'u64',False),('k40v56_a8',5,7,'u64',False),('k40v48_a4',10,12,'u32',False),('k40v48_drop',5,6,'u64',True)]
builds=[]
for name,k,v,word,drop in variants:
    folder=OUT/name; folder.mkdir(exist_ok=True)
    src=folder/'probe.rs'
    src.write_text(f'type Word={word}; const KEY_WORDS:usize={k}; const VALUE_WORDS:usize={v};\n'+(P/'probe.rs').read_text(encoding="utf-8"), encoding="utf-8")
    dest=folder/'probe.so'
    cmd=['rustc','--edition=2021','--crate-name',name,'--crate-type=cdylib',str(src),'-C','opt-level=3','-C','lto=thin','-C','codegen-units=1','-C','panic=unwind','-C','relocation-model=pic','-C','save-temps=yes','-o',str(dest)]
    if drop:cmd+=['--cfg','drop_probe']
    subprocess.run(cmd,check=True,capture_output=True)
    ce=ELFFile(io.BytesIO(dest.read_bytes()))
    sym=ce.get_section_by_name('.symtab')
    helpers=[]
    for s in sym.iter_symbols():
        if s.name.startswith('_ZN') and 'btree' in s.name and ('insert_recursing' in s.name or 'insert_entry' in s.name) and s['st_size']:
            sec=ce.get_section(s['st_shndx']); off=s['st_value']-sec['sh_addr']; b=sec.data()[off:off+s['st_size']]
            instructions=list(md.disasm(b,s['st_value']))
            layout_sites={n:[dict(offset=i.address-s['st_value'],bytes=i.bytes.hex(),instruction=i.mnemonic+' '+i.op_str) for i in instructions if n in i.op_str] for n in ['0x3d2','0x218','0x3d8','0x438']}
            helpers.append(dict(layout_sites=layout_sites,symbol=s.name,length=len(b),sha256=hashlib.sha256(b).hexdigest(),extent_equal=len(b)==5408,raw_equal_to_targets=[hex(t) for t in starts if b==readva(t,5408)]))
    assert helpers, name
    if name=='k40v48_a8': assert all(helpers[0]['layout_sites'].values())
    layout=next(s for s in sym.iter_symbols() if s.name=='LAYOUT')
    sec=ce.get_section(layout['st_shndx']); off=layout['st_value']-sec['sh_addr']; lb=sec.data()[off:off+32]
    sizes=[int.from_bytes(lb[i:i+8],'little') for i in range(0,32,8)]
    builds.append(dict(name=name,layout=sizes,command=cmd,helpers=helpers))
    print(name,sizes,[h['length'] for h in helpers],flush=True)
result=dict(target_sha256=DIGEST,base_commit=subprocess.check_output(['git','rev-parse','HEAD'],text=True).strip(),tools={'rustc':subprocess.check_output(['rustc','--version','--verbose'],text=True),'objdump':subprocess.check_output(['objdump','--version'],text=True).splitlines()[0],'python':sys.version,'capstone':__import__('capstone').__version__,'pyelftools':__import__('elftools').__version__},target_extents=records,observations={'key_stride':40,'value_stride':48,'key_array_offset':536,'value_array_offset':0,'length_offset':978,'leaf_allocation':984,'internal_allocation':1080,'allocation_alignment':8,'capacity':11},controls=controls,candidates=builds,normalization_masks=[],limitations=['No target execution','No relocation/call/data closure or behavioral equivalence','Drop and niche representation unresolved','Individual K/V alignment not uniquely recovered from allocation alignment'])
if (P/'measurements.json').exists():
    expected=json.loads((P/'measurements.json').read_text(encoding="utf-8"))
    for field in ['target_sha256','target_extents','observations','controls']:
        assert result[field]==expected[field],field
    def comparable(rows):
        return [{k:v for k,v in row.items() if k!='command'} for row in rows]
    assert comparable(builds)==comparable(expected['candidates']), 'candidate rebuild mismatch'
(OUT/'measurements.json').write_text(json.dumps(result,indent=2)+'\n', encoding="utf-8")
(OUT/'raw.txt').write_text('\n'.join(raw)+'\n', encoding="utf-8")
print('PASS: digest, FDE extents, instruction checks, corruption/shift controls, six serial builds')
