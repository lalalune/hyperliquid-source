#!/usr/bin/env python3
"""MIT. Offline static binding + independently compiled Rust model, no target execution."""
import hashlib, json, os, subprocess, sys, tempfile
from pathlib import Path
import capstone as cs
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP
from elftools.elf.elffile import ELFFile
sys.dont_write_bytecode = True
HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[2]
TARGET=ROOT/'artifacts/node/115/hl-node'
DIGEST='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START,END=0x3ee1680,0x3ee1cb6
sha=lambda x:hashlib.sha256(x).hexdigest()
blob=TARGET.read_bytes(); assert sha(blob)==DIGEST
with TARGET.open('rb') as f:
    elf=ELFFile(f)
    sections=[(s['sh_addr'],s['sh_offset'],s['sh_size']) for s in elf.iter_sections() if s['sh_type']!='SHT_NOBITS']
    reloc={}
    for r in elf.get_section_by_name('.rela.dyn').iter_relocations():
        if r['r_info_type']==8:reloc[r['r_offset']]=hex(r['r_addend'])
        elif r['r_info_sym']:
            sym=elf.get_section(elf.get_section_by_name('.rela.dyn')['sh_link']).get_symbol(r['r_info_sym'])
            reloc[r['r_offset']]=sym.name

def read(a,n):
    offsets=[o+a-v for v,o,s in sections if v<=a and a+n<=v+s]
    assert len(offsets)==1
    return blob[offsets[0]:offsets[0]+n]
md=cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_64);md.detail=True
ins=list(md.disasm(read(START,END-START),START)); by={i.address:i for i in ins}
assert sum(i.size for i in ins)==END-START
facts={
0x3ee1904:'pcmpgtb xmm1, xmmword ptr [r15 + rcx]',
0x3ee190a:'por xmm1, xmm0',
0x3ee193c:'pcmpgtb xmm0, xmmword ptr [r15 + rcx]',
0x3ee1950:'cmp rdx, 0x10',
0x3ee1954:'jb 0x3ee1cac',
0x3ee195d:'mov edx, 0x10',
0x3ee1cac:'mov edi, 0x10',
0x3ee1974:'xor esi, esi',
0x3ee19c9:'pmovmskb ebp, xmm0',
0x3ee19d8:'tzcnt r12d, ebp',
0x3ee19e8:'jns 0x3ee1b39',
0x3ee19fa:'xor rbp, r13',
0x3ee19fd:'and rbp, rax',
0x3ee1a00:'cmp rbp, 0x10',
0x3ee1a04:'jb 0x3ee1b50',
0x3ee1a28:'mov byte ptr [r15 + r12], dl',
0x3ee1a34:'cmp bpl, 0xff',
0x3ee1a38:'je 0x3ee1b96',
0x3ee1b0d:'jmp 0x3ee1990',
0x3ee1b2b:'add r12, 0x10',
0x3ee1b5b:'mov byte ptr [r15 + rdi], dl',
0x3ee1b67:'cmp rdi, r14',
0x3ee1b6a:'lea rdi, [rdi + 1]',
0x3ee1b74:'cmp sil, byte ptr [r15 + rdi]',
0x3ee1b78:'jno 0x3ee1b67',
0x3ee1b9e:'mov byte ptr [r15 + rdi], 0xff',
0x3ee1ba3:'mov byte ptr [r15 + rax + 0x10], 0xff',
0x3ee1bef:'jmp 0x3ee1b67',
0x3ee1c16:'sub rcx, r13',
0x3ee1c23:'mov qword ptr [rbx + 0x10], rcx',
}
for a,t in facts.items():assert by[a].mnemonic+' '+by[a].op_str==t,(hex(a),by[a].mnemonic,by[a].op_str)
assert read(0x454f80,16)==bytes([128])*16
# Signed pcmpgtb (0 > ctrl) then OR 0x80, all byte values.
converted=[(255 if (x if x<128 else x-256)<0 else 0)|128 for x in range(256)]
assert converted==[128]*128+[255]*128
# OF for byte subtraction 0 - ctrl is set only for 0x80.
of=[x for x in range(256) if ((0^x)&(0^((-x)&255))&128)!=0]
assert of==[128]
# Replacing OF selection with a sign-bit selector falsely includes EMPTY.
assert [x for x in range(256) if x&128]!=of
edges=[];calls=[]
for i in ins:
    if i.group(cs.CS_GRP_JUMP):
        assert i.operands[0].type==X86_OP_IMM and i.operands[0].imm in by
        edges.append([hex(i.address),hex(i.operands[0].imm)])
    if i.mnemonic=='call':
        o=i.operands[0]
        if o.type==X86_OP_IMM:calls.append([hex(i.address),hex(o.imm)])
        else:
            assert o.type==X86_OP_MEM and o.mem.base==X86_REG_RIP
            slot=i.address+i.size+o.mem.disp;calls.append([hex(i.address),hex(slot),reloc[slot]])
assert reloc[0x64df568]=='memmove'
assert reloc[0x64e7028]==hex(START)
sys.path.insert(0,str(ROOT/'tools'))
from fde_extents import fde_extents
_,fdes,_=fde_extents(blob)
fde=[r for r in fdes if r.get('start')==START]
assert len(fde)==1 and fde[0]['end']==END
# The only in-place call is mirror initialization; reseating has no calls.
assert not any(i.mnemonic=='call' for i in ins if 0x3ee196e<=i.address<0x3ee1c27)
ranges=[(0x3ee18ef,0x3ee196e),(0x3ee19c3,0x3ee1a3e),(0x3ee1b0d,0x3ee1ba9),(0x3ee1bf4,0x3ee1c27),(0x3ee1cac,END)]
raw='\n'.join(f'{i.address:08x} {i.bytes.hex():32s} {i.mnemonic} {i.op_str}' for a,b in ranges for i in ins if a<=i.address<b)+'\n'
obs={'target_sha256':DIGEST,'body_sha256':sha(read(START,END-START)),'fde':fde[0],
     'instruction_count':len(ins),'direct_edges':edges,'calls':calls,
     'caller_slot':{'0x64e7028':reloc[0x64e7028]},'control_constant_va':'0x454f80',
     'control_constant_hex':read(0x454f80,16).hex(),
     'pinned_facts':{hex(a):t for a,t in facts.items()},
     'byte_truth_table_cases':256,'overflow_selector':of}
encoded=json.dumps(obs,sort_keys=True,indent=2)+'\n'
record='--record' in sys.argv
for name,content in [('observations.json',encoded),('selected-disassembly.txt',raw)]:
    if record:(HERE/name).write_text(content, encoding="utf-8")
    else:assert (HERE/name).read_text(encoding="utf-8")==content,name+' drift'
print('PASS static: complete reserve FDE, 30 pinned facts, 256 control conversion/selector cases, memmove relocation')
# Replay dependency proofs as static scripts, with output retained in the log.
env=dict(os.environ,PYTHONDONTWRITEBYTECODE='1')
for packet in ['slot-reserve','rehash-key-probe']:
    subprocess.run([sys.executable,str(HERE.parent/('RE-011-i3918-evm-ownership-'+packet)/'check.py')],cwd=ROOT,env=env,check=True)
version=subprocess.check_output(['rustc','--version'],text=True).strip();assert version.startswith('rustc 1.95.0 '),version
(ROOT/'work').mkdir(exist_ok=True)
with tempfile.TemporaryDirectory(prefix='compact-invariant-',dir=ROOT/'work') as td:
    exe=Path(td)/'model'
    subprocess.run(['rustc','--edition=2024','-O',str(HERE/'model.rs'),'-o',str(exe)],check=True,cwd=ROOT)
    result=subprocess.check_output([str(exe)],text=True,cwd=ROOT)
if record:(HERE/'model-results.txt').write_text(result, encoding="utf-8")
else:assert (HERE/'model-results.txt').read_text(encoding="utf-8")==result,'model drift'
print(result,end='')
print(version,'Capstone',cs.__version__)
