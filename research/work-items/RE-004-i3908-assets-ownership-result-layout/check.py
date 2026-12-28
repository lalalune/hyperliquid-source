#!/usr/bin/env python3
"""Static output ABI evidence; never executes captured code. MIT."""
import argparse, hashlib, io, json, struct, subprocess, sys
from pathlib import Path
import capstone
from capstone.x86_const import X86_OP_MEM, X86_REG_RIP, X86_REG_R15
from elftools.elf.elffile import ELFFile
HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[2]
SHA='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START,END=0x2f0f3b0,0x2f0f93a

def sha(b): return hashlib.sha256(b).hexdigest()
def inspect(data):
    elf=ELFFile(io.BytesIO(data)); sections=list(elf.iter_sections())
    def read(va,n):
        s=next(s for s in sections if s['sh_type']!='SHT_NOBITS' and s['sh_addr']<=va and va+n<=s['sh_addr']+s['sh_size'])
        off=s['sh_offset']+va-s['sh_addr']; return data[off:off+n]
    md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64);md.detail=True
    rows=list(md.disasm(read(START,END-START),START));assert sum(i.size for i in rows)==END-START
    ins={i.address:i for i in rows}
    anchors=[
      (0x2f0f3c1,'mov','r12, rcx'),(0x2f0f3ca,'mov','r15, rdi'),
      (0x2f0f414,'mov','qword ptr [rsp], r14'),(0x2f0f44e,'mov','qword ptr [rsp], r14'),
      (0x2f0f4c2,'cmp','rbx, r14'),(0x2f0f4c5,'ja','0x2f0f524'),
      (0x2f0f51a,'mov','eax, 1'),(0x2f0f5c2,'mov','eax, 1'),
      (0x2f0f571,'jb','0x2f0f5cc'),
      (0x2f0f49c,'mov','qword ptr [rsp + 0x28], 0'),
      (0x2f0f514,'movapd','xmmword ptr [rsp + 0x70], xmm1'),
      (0x2f0f51f,'mov','qword ptr [rsp + 0x28], rax'),
      (0x2f0f532,'mov','qword ptr [rsp + 0x20], 0'),
      (0x2f0f5bc,'movapd','xmmword ptr [rsp + 0x60], xmm1'),
      (0x2f0f5c7,'mov','qword ptr [rsp + 0x20], rax'),
      (0x2f0f6bf,'mov','qword ptr [rsp + 0x40], r12'),
      (0x2f0f6c4,'mov','qword ptr [rsp + 0x10], r15'),
      (0x2f0f6e3,'movsd','qword ptr [rsp + 0x38], xmm0'),
      (0x2f0f77b,'mov','r15, qword ptr [rsp + 0x10]'),
      (0x2f0f7a4,'mov','qword ptr [r15], 2'),
      (0x2f0f7ab,'mov','rax, r15'),
      (0x2f0f7c0,'xorpd','xmm0, xmm0'),(0x2f0f7c4,'jmp','0x2f0f7d5'),
      (0x2f0f7c6,'cmp','rax, r14'),(0x2f0f7c9,'cmovb','r14, rax'),
      (0x2f0f7d0,'cvtsi2sd','xmm0, r14'),
      (0x2f0f7d5,'mov','rax, qword ptr [rsp + 0x40]'),
      (0x2f0f7da,'mov','rcx, qword ptr [rsp]'),
      (0x2f0f7de,'cmp','rcx, qword ptr [rax + 0x28]'),
      (0x2f0f7e2,'movaps','xmm5, xmmword ptr [rsp + 0x70]'),
      (0x2f0f7e7,'mov','rsi, qword ptr [rsp + 8]'),
      (0x2f0f7ec,'movaps','xmm6, xmmword ptr [rsp + 0x50]'),
      (0x2f0f7f1,'movsd','xmm7, qword ptr [rsp + 0x38]'),
      (0x2f0f7f7,'jae','0x2f0f913'),(0x2f0f805,'divsd','xmm0, xmm1'),
      (0x2f0f809,'mov','rdx, qword ptr [rsp + 0x18]'),
      (0x2f0f80e,'movsd','xmm2, qword ptr [rdx + 0x78]'),
      (0x2f0f82e,'divsd','xmm3, xmm1'),
      (0x2f0f83a,'movsd','xmm4, qword ptr [r13 + 0x18]'),
      (0x2f0f84f,'subsd','xmm1, xmm3'),(0x2f0f85f,'movapd','xmm3, xmm7'),
      (0x2f0f863,'mulsd','xmm3, xmm0'),
      (0x2f0f867,'mov','rax, qword ptr [rax + 0x20]'),
      (0x2f0f86b,'imul','rcx, rcx, 0x158'),
      (0x2f0f872,'movzx','eax, byte ptr [rax + rcx + 0x49]'),
      (0x2f0f87e,'divsd','xmm2, qword ptr [rcx + rax*8]'),
      (0x2f0f883,'mulsd','xmm1, xmm3'),
      (0x2f0f887,'xorpd','xmm3, xmm3'),
      (0x2f0f88b,'cmp','dword ptr [r13], 1'),(0x2f0f890,'jne','0x2f0f8b3'),
      (0x2f0f892,'movsd','xmm4, qword ptr [r13 + 8]'),
      (0x2f0f8bb,'mov','qword ptr [r15], 1'),
      (0x2f0f8c8,'mov','qword ptr [r15 + 0x10], rsi'),
      (0x2f0f8d2,'mov','rax, qword ptr [rsp + 0x20]'),
      (0x2f0f8d7,'mov','qword ptr [r15 + 0x20], rax'),
      (0x2f0f8db,'movapd','xmm0, xmmword ptr [rsp + 0x60]'),
      (0x2f0f8e7,'mov','rax, qword ptr [rsp + 0x28]'),
      (0x2f0f8ec,'mov','qword ptr [r15 + 0x30], rax'),
      (0x2f0f90e,'jmp','0x2f0f7ab')]
    for a,m,o in anchors: assert (ins[a].mnemonic,ins[a].op_str)==(m,o),hex(a)
    stores=[]
    for x in rows:
        if x.operands and x.operands[0].type==X86_OP_MEM and x.operands[0].mem.base==X86_REG_R15:
            assert x.mnemonic in ('mov','movsd') and x.operands[0].size==8
            stores.append((hex(x.address),x.operands[0].mem.disp,x.op_str.split(', ')[1]))
    expected=[(0,'2'),(0,'1'),(8,'xmm0'),(16,'rsi'),(24,'xmm6'),(32,'rax'),(40,'xmm0'),(48,'rax'),(56,'xmm5'),(64,'xmm7'),(72,'xmm1'),(80,'xmm2'),(88,'xmm3')]
    assert [(d,s) for _,d,s in stores]==expected
    table=read(0x7cab68,2048); assert table==read(0x643528,2048)
    power=1.0
    for v in struct.unpack('<256d',table): assert v==power;power*=10.0
    assert read(0x459378,8)==struct.pack('<d',1e14)
    assert read(0x4592b0,8)==struct.pack('<d',1.0)
    assert read(0x450170,16)==struct.pack('<dd',2.0**52,2.0**84)
    assert read(0x451210,16)==struct.pack('<4I',0x43300000,0x45300000,0,0)
    refs=[];calls=[]
    relocs={r['r_offset']:r['r_addend'] for r in elf.get_section_by_name('.rela.dyn').iter_relocations() if r['r_info_type']==8}
    for x in rows:
        for op in x.operands:
            if op.type==X86_OP_MEM and op.mem.base==X86_REG_RIP:
                va=x.address+x.size+op.mem.disp
                if va==0x7cab68:refs.append(hex(x.address))
                if x.mnemonic=='call':calls.append([hex(x.address),hex(va),hex(relocs[va])])
    assert refs==['0x2f0f508','0x2f0f5b0','0x2f0f877']
    assert next(c for c in calls if c[0]=='0x2f0f6cc')[2]=='0x36a0d80'
    assert not any(x.mnemonic=='call' for x in rows if 0x2f0f7c0<=x.address<0x2f0f913)
    raw='\n'.join(f'{x.address:#x} {x.bytes.hex()} {x.mnemonic} {x.op_str}'.rstrip() for x in rows if 0x2f0f7a4<=x.address<0x2f0f913 or x.address in {a for a,_,_ in anchors})+'\n'
    return {'body_sha256':sha(read(START,END-START)),'instruction_count':len(rows),'output_stores':stores,'local_table_refs':refs,'table_sha256':sha(table),'indirect_calls':calls,'anchors_checked':len(anchors)},raw

def main():
    ap=argparse.ArgumentParser();ap.add_argument('--record',action='store_true');args=ap.parse_args()
    data=(ROOT/'artifacts/node/115/hl-node').read_bytes();assert sha(data)==SHA
    result,raw=inspect(data)
    sys.path.insert(0,str(ROOT/'tools'));from fde_extents import fde_extents
    _,fdes,_=fde_extents(data)
    f=[f for f in fdes if f['start']==START];assert len(f)==1 and f[0]['end']==END
    result['fde']={k:hex(f[0][k]) if f[0][k] is not None else None for k in ('start','end','fde','cie','lsda')}
    result['target_sha256']=SHA
    controls=[]
    for name,va in [('outer_tag',0x2f0f8be),('option_destination',0x2f0f8cb),('tag_condition',0x2f0f88f),('decimal_field',0x2f0f876),('decimal_table',0x7cab68+200*8),('bounds_branch',0x2f0f7f8)]:
        altered=bytearray(data);off=va if va<0x2000000 else va-0x1000;altered[off]^=1
        try:inspect(bytes(altered))
        except (AssertionError,KeyError,StopIteration):controls.append(name)
        else:raise AssertionError('unrejected '+name)
    result['controls_rejected']=controls
    expected=bytearray();scale=10**14;power=1.0
    for d in range(256):
        for n in [0,1,2**53-1,2**53,2**53+1,2**63,2**64-1]:
            for tag in [0,1,2,2**32-1]:
                for bounded in [0,1,scale-1,scale]:
                    ratio=float(bounded)/float(scale);rate=0.125
                    expected+=struct.pack('<5d',ratio,rate,(1.0-float(n)/float(scale))*(rate*ratio),float(n)/power,(float(n) if tag==1 else 0.0)/float(scale))
        power*=10.0
    work=ROOT/'work/w25-result-layout';work.mkdir(exist_ok=True)
    for opt in ['0','3']:
        exe=work/('tail-'+opt)
        subprocess.run(['rustc','--edition=2024','-C','opt-level='+opt,str(HERE/'tail.rs'),'-o',str(exe)],check=True)
        assert subprocess.check_output([str(exe)])==expected
    result['numerical_projection']={'cases':256*7*4*4,'words_per_case':5,'sha256':sha(expected),'opt_levels':[0,3]}
    result=json.loads(json.dumps(result))
    if args.record:
        (HERE/'observations.json').write_text(json.dumps(result,indent=2)+'\n', encoding="utf-8");(HERE/'selected.asm').write_text(raw, encoding="utf-8")
    else:
        assert json.loads((HERE/'observations.json').read_text(encoding="utf-8"))==result
        assert (HERE/'selected.asm').read_text(encoding="utf-8")==raw
    print('PASS: FDE, complete decode, 13 stores, 3 local table references, 6 corruption controls')
    print(json.dumps(result['numerical_projection'],sort_keys=True))
if __name__=='__main__':main()
