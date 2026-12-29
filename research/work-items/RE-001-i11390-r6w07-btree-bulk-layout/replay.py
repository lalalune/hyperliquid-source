#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Offline ELF/object inspection. Never executes compiled code or the target."""
import argparse, hashlib, io, json, pathlib, subprocess, sys, tempfile
ROOT = pathlib.Path(__file__).resolve().parents[3]
P = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / 'tools'))
from elf_index import sections
from fde_extents import eh_frame_records
import capstone, elftools
from capstone import Cs, CS_ARCH_X86, CS_MODE_64, CS_GRP_CALL, CS_GRP_JUMP
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP
from elftools.elf.elffile import ELFFile
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
BASE = 0x1cf6810
MEMBERS = [BASE, 0x1d33ec0, 0x4ccc300, 0x4cf8060]
CS = Cs(CS_ARCH_X86, CS_MODE_64); CS.detail = True
FLAGS = ['--edition=2024','--crate-name','w7_layout','--crate-type=lib','-C','opt-level=3','-C','codegen-units=1','-C','panic=unwind','-C','relocation-model=pic','-C','llvm-args=-inline-threshold=50','--emit=obj']
def sha(x): return hashlib.sha256(x).hexdigest()
def run(args): return subprocess.check_output(args, cwd=ROOT, text=True).strip()
def decode(b, va):
    ins = list(CS.disasm(b, va))
    assert sum(i.size for i in ins) == len(b), 'incomplete decoding'
    return ins

def normalized(b, va):
    d=bytearray(b); masks=[]; refs=[]
    for i in decode(b,va):
        if (i.group(CS_GRP_CALL) or i.group(CS_GRP_JUMP)) and i.operands[0].type == X86_OP_IMM and not va <= i.operands[0].imm < va+len(b):
            off=i.address-va+i.imm_offset
            masks.append((off,i.imm_size));refs.append({'offset':i.address-va,'kind':'direct','target':hex(i.operands[0].imm)})
        for o in i.operands:
            if o.type == X86_OP_MEM and o.mem.base == X86_REG_RIP:
                off=i.address-va+i.disp_offset
                masks.append((off,i.disp_size));refs.append({'offset':i.address-va,'kind':'rip-relative','target':hex(i.address+i.size+o.mem.disp)})
    for off,n in masks:d[off:off+n]=bytes(n)
    return bytes(d),masks,refs

def evidence(b,va):
    chosen=[]
    for i in decode(b,va):
        operands=i.operands
        mem=[o.mem.disp for o in operands if o.type==X86_OP_MEM]
        imm=[o.imm for o in operands if o.type==X86_OP_IMM]
        if i.address-va in (0x135,0x16b,0x265,0x270,0x27e,0x28f,0x334,0x340,0x87f) or any(x in mem for x in (0x580,0x588,0x5e0,0x5e2,0x5e8,0x5f0)) or any(x in imm for x in (0x5e8,0x648,0x88)) or (i.mnemonic in ('shl','cmp') and any(x in imm for x in (7,11,5,2,3))):
            chosen.append({'offset':i.address-va,'bytes':i.bytes.hex(),'instruction':i.mnemonic+' '+i.op_str})
    return chosen

def measure():
    data=(ROOT/'artifacts/node/115/hl-node').read_bytes()
    assert sha(data)==SHA, 'target digest mismatch'
    secs=sections(data); text=next(s for s in secs if s['name']=='.text')
    fdes=eh_frame_records(data,secs)[1]
    def body(a,n):
        assert text['address'] <= a and a+n <= text['address']+text['size']
        off=text['offset']+a-text['address'];return data[off:off+n]
    ranges={f['start']:f for f in fdes}
    n=ranges[BASE]['end']-BASE;assert n==2677
    ref=body(BASE,n);nr,mr,rr=normalized(ref,BASE)
    family=[]
    for a in MEMBERS:
        f=ranges[a];assert f['end']-a==n
        b=body(a,n);nb,m,r=normalized(b,a)
        assert m==mr and nb==nr, 'cluster normalized bodies differ'
        family.append({'start':hex(a),'end':hex(a+n),'file_offset':hex(text['offset']+a-text['address']), 'fde':hex(f['fde']),'lsda':hex(f['lsda']) if f['lsda'] else None,'length':n,'sha256':sha(b),'raw_equal_to_representative':sum(x==y for x,y in zip(ref,b)),'normalized_sha256':sha(nb),'references':r})
    equal_length=[f for f in fdes if f['end']-f['start']==n]
    matches=[hex(f['start']) for f in equal_length if normalized(body(f['start'],n),f['start'])[0]==nr]
    assert set(matches)==set(map(hex,MEMBERS))
    assert ref[0x498] == 7, 'stride immediate changed'
    checks={}
    for off,label in [(0,'opcode'),(0x498,'value_stride')]:
        b=bytearray(ref);b[off]^=1
        try: checks[label]=normalized(bytes(b),BASE)[0]!=nr
        except AssertionError: checks[label]=True
    checks['shifted_start']=sha(body(BASE+1,n))!=sha(ref)
    checks['truncated_extent']=sha(ref[:-1])!=sha(ref)
    assert all(checks.values())
    object_rows=[]
    exports=[]
    with tempfile.TemporaryDirectory(prefix='.replay-',dir=P) as td:
        out=pathlib.Path(td)/'probe.o'
        subprocess.run(['rustc',*FLAGS,'-o',str(out),str(P/'probe.rs')],cwd=ROOT,check=True)
        raw=out.read_bytes(); elf=ELFFile(io.BytesIO(raw))
        syms=elf.get_section_by_name('.symtab')
        for sym in syms.iter_symbols():
            if sym.name.startswith('collect_') and sym['st_info']['type']=='STT_FUNC':
                for rs in elf.iter_sections():
                    if rs['sh_type']=='SHT_RELA' and rs['sh_info']==sym['st_shndx']:
                        st=elf.get_section(rs['sh_link'])
                        for r in rs.iter_relocations():
                            name=st.get_symbol(r['r_info_sym']).name
                            if 'bulk_build_from_sorted_iter' in name: exports.append({'caller':sym.name,'callee':name,'offset':r['r_offset']})
            if sym['st_info']['type']!='STT_FUNC' or not any(x in sym.name for x in ('bulk_push','bulk_build_from_sorted_iter')):continue
            sec=elf.get_section(sym['st_shndx']); b=sec.data()[sym['st_value']:sym['st_value']+sym['st_size']]
            rel=[]
            for s in elf.iter_sections():
                if s['sh_type']=='SHT_RELA' and s['sh_info']==sym['st_shndx']:
                    st=elf.get_section(s['sh_link'])
                    for r in s.iter_relocations():rel.append({'offset':r['r_offset'],'type':r['r_info_type'],'symbol':st.get_symbol(r['r_info_sym']).name,'addend':r['r_addend']})
            object_rows.append({'symbol':sym.name,'length':len(b),'sha256':sha(b),'extent_equal_to_target':len(b)==n,'evidence':evidence(b,0),'relocations':rel})
    assert object_rows,'no outlined object helpers'
    return {'target_sha256':SHA,'coordinate_system':'ELF virtual addresses; object evidence is section-relative','tools':{'rustc':run(['rustc','-Vv']),'objdump':run(['objdump','--version']).splitlines()[0],'python':sys.version.split()[0],'capstone':capstone.__version__,'pyelftools':elftools.__version__},'compiler_flags':FLAGS,'probe_sha256':sha((P/'probe.rs').read_bytes()),'same_length_fde_count':len(equal_length),'cluster':family,'normalization':{'purpose':'target-to-target clustering only; not reconstruction equivalence','masked_fields':mr,'mask_bytes':sum(x[1] for x in mr),'rule':'external direct branch/call immediates and RIP-relative memory displacements; no other fields'},'representative_evidence':evidence(ref,BASE),'controls':checks,'object_helpers':object_rows,'export_bindings':exports}

def main():
    parser=argparse.ArgumentParser();parser.add_argument('--record',action='store_true');args=parser.parse_args()
    result=measure();dest=P/'measurements.json'
    if args.record:dest.write_text(json.dumps(result,indent=2,sort_keys=True)+'\n', encoding="utf-8")
    else:assert json.loads(json.dumps(result))==json.loads(dest.read_text(encoding="utf-8")), 'replay differs from recorded measurements'
    print(json.dumps({'cluster_members':len(result['cluster']),'fde_length':2677,'object_helpers':[(x['symbol'],x['length']) for x in result['object_helpers']],'controls':result['controls'],'replay':'PASS'},indent=2))
if __name__=='__main__':main()
