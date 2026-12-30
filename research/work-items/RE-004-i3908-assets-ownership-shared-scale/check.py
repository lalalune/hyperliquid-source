#!/usr/bin/env python3
"""Static ELF evidence and independent logical-domain comparison; MIT."""
import argparse, hashlib, io, json, re, struct, subprocess, sys
from pathlib import Path
import capstone
from capstone.x86_const import X86_OP_MEM, X86_REG_RIP
from elftools.elf.elffile import ELFFile
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
TARGET = ROOT / 'artifacts/node/115/hl-node'
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
TABLE = 0x643528
RANGES = [(0x2ed5b30,0x2ed62d8),(0x2f0f3b0,0x2f0f93a)]
# Full selected straight-line/branch regions, decoded from enclosing FDE starts.
SLICES = [(0x2ed610d,0x2ed6179),(0x2ed61cf,0x2ed61d4),
          (0x2ed628d,0x2ed62aa),(0x2f0f5cc,0x2f0f6bf),
          (0x2f0f913,0x2f0f93a)]

def digest(b): return hashlib.sha256(b).hexdigest()
def collect(data):
    elf = ELFFile(io.BytesIO(data))
    sections = {s.name:s for s in elf.iter_sections()}
    def read(va,n):
        for s in sections.values():
            if s['sh_type'] != 'SHT_NOBITS' and s['sh_addr'] <= va and va+n <= s['sh_addr']+s['sh_size']:
                return data[s['sh_offset']+va-s['sh_addr']:s['sh_offset']+va-s['sh_addr']+n]
        raise AssertionError(hex(va))
    md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64);md.detail=True
    ins={}; bodies=[]
    for a,b in RANGES:
        decoded=list(md.disasm(read(a,b-a),a))
        assert sum(x.size for x in decoded)==b-a
        ins.update((x.address,x) for x in decoded)
        bodies.append({'start':hex(a),'end':hex(b),'sha256':digest(read(a,b-a)),
                       'instructions':len(decoded),'file_offset':hex(sections['.text']['sh_offset']+a-sections['.text']['sh_addr'])})
    def expect(a,mnemonic,operand):
        x=ins[a];assert (x.mnemonic,x.op_str)==(mnemonic,operand),(hex(a),x.mnemonic,x.op_str)
    for a,m,o in [
        (0x2ed6133,'movzx','eax, byte ptr [rax + rcx + 0x1d]'),
        (0x2ed6138,'cmp','rax, 7'),(0x2ed613c,'jae','0x2ed629d'),
        (0x2ed6142,'mov','ecx, 6'),(0x2ed615c,'sub','ecx, eax'),
        (0x2ed616a,'shl','ecx, 3'),(0x2ed6174,'divsd','xmm3, qword ptr [rcx + rax]'),
        (0x2ed61cf,'movsd','qword ptr [rbx + 0x48], xmm3'),
        (0x2f0f5cc,'test','rsi, rsi'),(0x2f0f5cf,'je','0x2f0f69c'),
        (0x2f0f610,'cmp','r9, r10'),(0x2f0f613,'je','0x2f0f6b6'),
        (0x2f0f61d,'cmp','rdi, rsi'),(0x2f0f620,'jae','0x2f0f920'),
        (0x2f0f62e,'cmp','qword ptr [rdx + rdi + 8], 0'),(0x2f0f634,'jne','0x2f0f610'),
        (0x2f0f645,'movzx','ecx, byte ptr [rax + 0x49]'),
        (0x2f0f650,'sub','cl, byte ptr [rax + rdx + 0x48]'),
        (0x2f0f654,'jb','0x2f0f92d'),(0x2f0f664,'movsd','xmm0, qword ptr [r13 + 0x10]'),
        (0x2f0f685,'movzx','eax, cl'),(0x2f0f68f,'divsd','xmm1, qword ptr [rcx + rax*8]'),
        (0x2f0f694,'movapd','xmmword ptr [rsp + 0x50], xmm1'),
        (0x2f0f6b6,'mov','qword ptr [rsp + 8], 0')]:expect(a,m,o)
    refs=[]
    for x in ins.values():
        for o in x.operands:
            if o.type==X86_OP_MEM and o.mem.base==X86_REG_RIP:
                va=x.address+x.size+o.mem.disp
                if va==TABLE:refs.append(hex(x.address))
    assert refs==['0x2ed616d','0x2f0f688']
    assert read(0x4592b0,8)==struct.pack('<d',1.0)
    values=read(TABLE,2048);power=1.0;expected=b''
    for _ in range(256):expected+=struct.pack('<d',power);power*=10.0
    assert values==expected
    ro=sections['.rodata'];rb=ro.data();copies=[];start=0
    while (pos:=rb.find(values,start))>=0:copies.append(hex(ro['sh_addr']+pos));start=pos+1
    assert len(copies)==10
    relocs={r['r_offset']:r['r_addend'] for r in sections['.rela.dyn'].iter_relocations() if r['r_info_type']==8}
    locations=[]
    for va in [0x64768a8,0x6478258,0x6460f10,0x64768d8,0x6476678,0x6476a30]:
        length,line,column=struct.unpack('<QII',read(va+8,16));ptr=relocs[va]
        locations.append({'va':hex(va),'path':read(ptr,length).decode(),'line':line,'column':column})
    raw='\n'.join(f'{x.address:#x} {x.bytes.hex()} {x.mnemonic} {x.op_str}' for x in ins.values() if any(a<=x.address<b for a,b in SLICES))+'\n'
    return {'target_sha256':digest(data),'bodies':bodies,'table':{'va':hex(TABLE),'bytes':2048,'sha256':digest(values),'copies':copies},'selected_xrefs':refs,'locations':locations},raw,values

def main():
    ap=argparse.ArgumentParser();ap.add_argument('--record',action='store_true');ap.add_argument('--scan',action='store_true');args=ap.parse_args()
    data=TARGET.read_bytes();assert digest(data)==SHA
    result,raw,table=collect(data)
    # Actual .eh_frame parser, not the start-only index. Imported repository tool.
    sys.path.insert(0,str(ROOT/'tools'))
    from fde_extents import fde_extents
    _,fdes,_=fde_extents(data)
    result['fdes']=[{k:hex(r[k]) if isinstance(r[k],int) else r[k] for k in ['fde','cie','start','end','lsda']} for a,b in RANGES for r in fdes if (r['start'],r['end'])==(a,b)]
    assert len(result['fdes'])==2
    if args.scan:
        hits=[]
        proc=subprocess.Popen(['objdump','-d','-M','intel',str(TARGET)],stdout=subprocess.PIPE,text=True)
        for line in proc.stdout:
            if re.search(r'# 643528\b',line):hits.append(line.strip())
        assert proc.wait()==0
        assert [int(s.split(':')[0],16) for s in hits]==[0x2ed616d,0x2f0f688]
        if args.record:(HERE/'xref-scan.txt').write_text('\n'.join(hits)+'\n', encoding="utf-8")
        else:assert (HERE/'xref-scan.txt').read_text(encoding="utf-8")=='\n'.join(hits)+'\n'
        print('Whole objdump direct base-reference scan: 2/2 confirmed')
    # Controls deliberately bypass the outer digest so the semantic checks must fail.
    rejected=[]
    for name,va in [('perp_guard',0x2ed613b),('spot_underflow_branch',0x2f0f655),('table_data',TABLE+25*8),('table_xref',0x2f0f68b)]:
        altered=bytearray(data);off=va-0x1000 if va>0x2000000 else va;altered[off]^=1
        try:collect(bytes(altered))
        except AssertionError:rejected.append(name)
        else:raise AssertionError('missed mutation '+name)
    result['corruption_rejected']=rejected
    # Independent Rust executes; captured instructions are never executed/emulated.
    work=ROOT/'work/worker25-shared-scale';work.mkdir(exist_ok=True)
    expected=bytearray(table)
    for d in range(256):expected.extend((1,6-d) if d<7 else (0,0))
    for q in range(256):
        for b in range(256):expected.extend((1,q-b) if q>=b else (0,0))
    for rawnum in [0,1,(1<<53)-1,1<<53,(1<<53)+1,1<<63,(1<<64)-1]:
        for d in struct.unpack('<256d',table):expected.extend(struct.pack('<d',float(rawnum)/d))
    for opt in ['0','3']:
        exe=work/('domains-'+opt)
        subprocess.run(['rustc','--edition=2024','-C','opt-level='+opt,str(HERE/'domains.rs'),'-o',str(exe)],check=True)
        actual=subprocess.check_output([str(exe)]);assert actual==expected
    result['logical_comparison']={'perp_byte_cases':256,'spot_byte_pairs':65536,'unsigned_float_cases':1792,'rust_opt_levels':[0,3],'output_sha256':digest(expected)}
    if args.record:
        (HERE/'observations.json').write_text(json.dumps(result,indent=2)+'\n', encoding="utf-8");(HERE/'selected.asm').write_text(raw, encoding="utf-8")
    else:
        assert json.loads((HERE/'observations.json').read_text(encoding="utf-8"))==result
        assert (HERE/'selected.asm').read_text(encoding="utf-8")==raw
    print(json.dumps(result['logical_comparison'],sort_keys=True))
    print('Static anchors, 2 complete FDE decodes, 10 table copies, 4 corruption controls: PASS')
if __name__=='__main__':main()
