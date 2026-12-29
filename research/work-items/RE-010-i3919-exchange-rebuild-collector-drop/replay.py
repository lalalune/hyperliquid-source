#!/usr/bin/env python3
"""Static target comparison plus execution of independently compiled Rust only."""
import hashlib, io, json, pathlib, subprocess
from elftools.elf.elffile import ELFFile
from elftools.dwarf.callframe import FDE
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
ROOT=pathlib.Path(__file__).resolve().parents[3]
P=pathlib.Path(__file__).resolve().parent
W=ROOT/'work/worker20-collector-drop'; W.mkdir(parents=True,exist_ok=True)
sha=lambda b:hashlib.sha256(b).hexdigest()
raw=(ROOT/'artifacts/node/115/hl-node').read_bytes()
assert sha(raw)=='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
elf=ELFFile(io.BytesIO(raw)); md=Cs(CS_ARCH_X86,CS_MODE_64); md.detail=True

def read(va,n):
    for s in elf.iter_segments():
        if s['p_type']=='PT_LOAD' and s['p_vaddr']<=va and va+n<=s['p_vaddr']+s['p_filesz']:
            off=s['p_offset']+va-s['p_vaddr'];return raw[off:off+n]
    raise AssertionError(hex(va))

def build(source,out):
    subprocess.run(['rustc','--edition=2021','-O','--crate-type=lib','--emit=obj',str(source),'-o',str(out)],check=True,cwd=ROOT)
    e=ELFFile(io.BytesIO(out.read_bytes()));sec=e.get_section_by_name('.text.funding_drop')
    rel=e.get_section_by_name('.rela.text.funding_drop');syms=e.get_section(rel['sh_link'])
    reloc=[{'offset':r['r_offset'],'type':r['r_info_type'],'addend':r['r_addend'],
            'symbol':syms.get_symbol(r['r_info_sym']).name} for r in rel.iter_relocations()]
    return sec.data(),reloc

b,rel=build(P/'recovery.rs',W/'first.o');b2,r2=build(P/'recovery.rs',W/'second.o')
assert (b,rel)==(b2,r2)
assert len(b)==128
assert rel==[{'offset':o,'type':9,'addend':-4,'symbol':'funding_release'} for o in [32,114]]
masks=set(range(32,36))|set(range(114,118))
def equivalent(a,c):
    return len(a)==len(c)==128 and all(a[i]==c[i] for i in range(128) if i not in masks)
fdes={e['initial_location']:e['address_range'] for e in elf.get_dwarf_info().EH_CFI_entries() if isinstance(e,FDE)}
report={'target_sha256':sha(raw),'compiler_sha256':sha(b),'relocations':rel,'functions':[],
        'allocation_boundary':'funding_release -> target GOT 0x64df4a0; allocator implementation excluded'}
lines=[]
for va in [0x36da130,0x38f4f10]:
    a=read(va,128);assert fdes[va]==128 and equivalent(a,b)
    assert sha(a) in ['bbcd018e4fcb7cc17a40c9e5419acd9ad2c5bd09c68d09f3ebcaa52ef8eb85f5',
                     'a1643089d818192b9dbd99f4fff240c7e19a8a991b0a86eb4f6f6079ee80b44d']
    def binding(body):
        return [va+o+4+int.from_bytes(body[o:o+4],'little',signed=True) for o in [32,114]]
    assert binding(a)==[0x64df4a0]*2
    mutated=bytearray(a);mutated[32]^=1
    assert equivalent(mutated,b) and binding(mutated)!=[0x64df4a0]*2
    for i in set(range(128))-masks:
        mutated=bytearray(a);mutated[i]^=1;assert not equivalent(mutated,b)
    assert not equivalent(a[:-1],b) and not equivalent(a+b'\0',b)
    ins=list(md.disasm(a,va));assert sum(i.size for i in ins)==128
    edges=[]
    for i in ins:
        lines.append(f'{i.address:08x}\t{i.bytes.hex()}\t{i.mnemonic} {i.op_str}'.rstrip())
        if i.mnemonic.startswith('j') and i.operands[0].type==2: edges.append([hex(i.address),hex(i.operands[0].imm)])
    report['functions'].append({'start':hex(va),'end':hex(va+128),'fde_length':128,
        'target_sha256':sha(a),'raw_equal_bytes':sum(x==y for x,y in zip(a,b)),
        'nonrelocation_equal_bytes':120,'raw_difference_offsets':[i for i in range(128) if a[i]!=b[i]],'cfg_edges':edges})
# Both callers are cleanup paths in the real serial mapper, not guessed xrefs.
assert fdes[0x3914040]==0x3d4
for site,target in [(0x39143e9,0x36da130),(0x3914407,0x38f4f10)]:
    ins=next(md.disasm(read(site,5),site));assert ins.mnemonic=='call' and ins.operands[0].imm==target
    lines.append(f'{site:08x}\t{ins.bytes.hex()}\t{ins.mnemonic} {ins.op_str}')
for start,end in [(0x39143c6,0x39143f6),(0x39143fc,0x3914414)]:
    for i in md.disasm(read(start,end-start),start):
        lines.append(f'{i.address:08x}\t{i.bytes.hex()}\t{i.mnemonic} {i.op_str}'.rstrip())
# Resolve the allocator slot through actual ELF relocation, not operand masking alone.
rels=[r for r in elf.get_section_by_name('.rela.dyn').iter_relocations() if r['r_offset']==0x64df4a0]
assert len(rels)==1 and rels[0]['r_info_type']==8 and rels[0]['r_addend']==0x635de30
report['allocator_slot_file_bytes']=read(0x64df4a0,8).hex()
for section in elf.iter_sections():
    if section['sh_type'] in ('SHT_RELA','SHT_REL'):
        assert not any(any(start <= r['r_offset'] < start+128 for start in (0x36da130,0x38f4f10)) for r in section.iter_relocations())
report['allocator_relocation']={'slot':'0x64df4a0','type':'R_X86_64_RELATIVE','addend':'0x635de30'}
report['controls']={'nonrelocation_byte_mutations_rejected':240,'extent_mutations_rejected':4,'wrong_call_slot_rejected':2}
# Compiler mutations are semantic negative controls, not byte editing.
s=(P/'recovery.rs').read_text(encoding="utf-8")
for name,old,new in [('stride','pub time: [u32; 3]','pub time: [u32; 5]'),
                     ('offset','pub user: [u8; 20],\n    pub records','pub user: [u8; 28],\n    pub records'),
                     ('flags','layout.size(), 0','layout.size(), 8')]:
    assert old in s
    path=W/(name+'.rs');path.write_text(s.replace(old,new), encoding="utf-8")
    candidate,_=build(path,W/(name+'.o'))
    assert not equivalent(read(0x36da130,128),candidate)
report['controls']['source_mutations_rejected']=3
for opt in ['0','3']:
    out=W/('check'+opt)
    subprocess.run(['rustc','--edition=2021','-C','opt-level='+opt,str(P/'check.rs'),'-o',str(out)],check=True,cwd=ROOT)
    subprocess.run([str(out)],check=True,cwd=ROOT)
report['rust_checks']='126 allocation shapes + 2 ownership-move drops, at opt-level 0 and 3'
# Retained outputs are compared, never rewritten; work/ remains transient.
outputs={'observations.tsv':'\n'.join(lines)+'\n','compiler.hex':b.hex()+'\n',
         'report.json':json.dumps(report,indent=2)+'\n'}
for name,data in outputs.items():
    (W/name).write_text(data, encoding="utf-8")
    if (P/name).exists(): assert (P/name).read_text(encoding="utf-8")==data,name
print('PASS two 128-byte complete FDEs: 240/240 nonrelocation bytes; 4 GOT relocations; all controls')
