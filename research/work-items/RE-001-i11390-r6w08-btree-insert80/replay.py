#!/usr/bin/env python3
"""MIT. Offline FDE/layout and native compiler-object comparison; never run binaries."""
import argparse, bisect, hashlib, io, json, os, struct, subprocess, sys
from pathlib import Path
import capstone, elftools
from capstone import Cs, CS_ARCH_X86, CS_MODE_64, CS_GRP_CALL, CS_GRP_JUMP
from capstone.x86 import X86_OP_MEM, X86_OP_IMM, X86_REG_RIP
from elftools.elf.elffile import ELFFile
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
from elf_index import sections
from fde_extents import eh_frame_records
DIGEST = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
STARTS = (0x350e7e0, 0x351a320)
MD = Cs(CS_ARCH_X86, CS_MODE_64); MD.detail = True
sha = lambda b: hashlib.sha256(b).hexdigest()

def decode(b, a):
    ins = list(MD.disasm(b, a))
    assert sum(i.size for i in ins) == len(b), 'incomplete decode'
    return ins

def fields(ins):
    out = []
    for i in ins:
        if any(o.type == X86_OP_MEM and o.mem.base == X86_REG_RIP for o in i.operands):
            out.append((i.address + i.disp_offset, i.disp_size, 'rip-relative'))
        elif (i.group(CS_GRP_CALL) or i.group(CS_GRP_JUMP)) and i.operands[0].type == X86_OP_IMM:
            if not (0 <= i.operands[0].imm < sum(j.size for j in ins)):
                out.append((i.address + i.imm_offset, i.imm_size, 'external-control'))
    return out

def normalize(b, fs):
    b = bytearray(b)
    for o,w,*_ in fs:
        assert 0 <= o <= len(b)-w
        b[o:o+w] = bytes(w)
    return bytes(b)

def main():
    ap=argparse.ArgumentParser()
    ap.add_argument('--record',action='store_true')
    ap.add_argument('--rebuild',action='store_true',help='recompile with the recorded cached allocator rlibs')
    ap.add_argument('--objects',type=Path)
    ap.add_argument('--out',type=Path,default=Path('work/w8-insert80-replay'))
    ap.add_argument('--deps',type=Path,default=Path('work/regdeps/release/deps'))
    args=ap.parse_args(); os.chdir(ROOT)
    args.out.mkdir(parents=True,exist_ok=True)
    source=HERE/'probe.rs'; deps=sorted(args.deps.glob('libtikv_jemallocator-*.rlib'))
    if args.rebuild: assert len(deps)==1, 'provide --deps with one Rust 1.95 jemallocator 0.6.0 build'
    allocator=deps[0] if deps else Path('missing-allocator')
    command=['rustc','--edition=2021','-C','opt-level=3','-C','overflow-checks=yes','-C','lto=thin','-C','codegen-units=2','-C','save-temps','-C','relocation-model=pic','-L',f'dependency={args.deps}','--extern',f'tikv_jemallocator={allocator}',str(source.relative_to(ROOT)),'--out-dir',str(args.out)]
    if args.rebuild:
        with (args.out/'build.log').open('w') as f:
            subprocess.run(command,check=True,stdout=f,stderr=subprocess.STDOUT,env={**os.environ,'CARGO_BUILD_JOBS':'2'})
    objects=args.objects or (args.out if args.rebuild else HERE/'native-objects')
    b=Path('artifacts/node/115/hl-node').read_bytes(); assert sha(b)==DIGEST
    elf=ELFFile(io.BytesIO(b)); secs=sections(b); _,fdes=eh_frame_records(b,secs)
    by_start={f['start']:f for f in fdes}; ordered=sorted(by_start)
    def read(a,n):
        s=next(s for s in secs if s['type']!=8 and s['address']<=a and a+n<=s['address']+s['size'])
        off=s['offset']+a-s['address'];return b[off:off+n]
    rela={}
    for s in elf.iter_sections():
        if s['sh_type']=='SHT_RELA':
            st=elf.get_section(s['sh_link'])
            for r in s.iter_relocations():
                rela[r['r_offset']]={'type':r['r_info_type'],'addend':hex(r['r_addend']), 'symbol':st.get_symbol(r['r_info_sym']).name}
    bodies={a:read(a,by_start[a]['end']-a) for a in STARTS}
    target=[]; evidence=[]
    offsets=(8,0x370,0x378,0x454,0x456,0x458,0x4b8)
    for a,body in bodies.items():
        assert len(body)==5125
        ins=decode(body,a); entries={i.address for i in ins}; refs=[]; branches=[]; layout_sites=[]
        for i in ins:
            if i.group(CS_GRP_JUMP) and i.operands[0].type==X86_OP_IMM:
                dest=i.operands[0].imm
                if a<=dest<a+len(body): assert dest in entries
                branches.append({'site':hex(i.address),'destination':hex(dest),'internal':dest in entries})
            if i.group(CS_GRP_CALL):
                r={'site':hex(i.address),'instruction':i.mnemonic+' '+i.op_str}
                if i.operands[0].type==X86_OP_IMM:r['destination']=hex(i.operands[0].imm)
                elif i.operands[0].type==X86_OP_MEM and i.operands[0].mem.base==X86_REG_RIP:
                    slot=i.address+i.size+i.operands[0].mem.disp
                    r.update(slot=hex(slot),slot_bytes=read(slot,8).hex(),relocation=rela.get(slot))
                refs.append(r)
            if any((o.type==X86_OP_MEM and o.mem.disp in offsets) or (o.type==X86_OP_IMM and o.imm in offsets) for o in i.operands):
                row={'site':hex(i.address),'bytes':i.bytes.hex(),'instruction':i.mnemonic+' '+i.op_str};layout_sites.append(row)
        assert any('0x456' in i.op_str and i.mnemonic=='movzx' for i in ins)
        target.append({'start':hex(a),'end':hex(a+len(body)),'fde':hex(by_start[a]['fde']),'cie':hex(by_start[a]['cie']),'lsda':hex(by_start[a]['lsda']),'length':len(body),'sha256':sha(body),'instructions':len(ins),'return_sites':[hex(i.address) for i in ins if i.mnemonic=='ret'],'branches':branches,'calls':refs,'layout_sites':layout_sites})
        evidence.append(f'Full decoded FDE {a:#x}: {len(body)} bytes, {len(ins)} instructions')
        evidence.extend(f"{r['site']} {r['bytes']} {r['instruction']}" for r in layout_sites)
    cleanup=[]
    for a in (0x34ae5d0,0x34ac670):
        f=by_start[a]; body=read(a,f['end']-a); ins=decode(body,a)
        cleanup.append({'start':hex(a),'end':hex(f['end']),'fde':hex(f['fde']),'sha256':sha(body),'bytes':body.hex(),'instructions':[{'site':hex(i.address),'instruction':i.mnemonic+' '+i.op_str} for i in ins]})
    # Direct E8 xrefs are searched as bytes, then validated on instruction boundaries
    # of the containing decoded FDE. No whole-node disassembly/ownership inference.
    text=elf.get_section_by_name('.text'); raw=text.data(); base=text['sh_addr']; p=-1; callers=[]
    while True:
        p=raw.find(b'\xe8',p+1)
        if p<0 or p+5>len(raw):break
        dest=base+p+5+struct.unpack_from('<i',raw,p+1)[0]
        if dest not in STARTS:continue
        ix=bisect.bisect_right(ordered,base+p)-1
        if ix<0:continue
        start=ordered[ix]; f=by_start[start]
        if base+p>=f['end']:continue
        ins=decode(read(start,f['end']-start),start)
        if any(i.address==base+p and i.mnemonic=='call' and i.size==5 for i in ins):
            callers.append({'caller':hex(start),'end':hex(f['end']),'site':hex(base+p),'destination':hex(dest),'caller_sha256':sha(read(start,f['end']-start))})
    af=fields(decode(bodies[STARTS[0]],0)); bf=fields(decode(bodies[STARTS[1]],0)); assert af==bf
    ma=normalize(bodies[STARTS[0]],af); mb=normalize(bodies[STARTS[1]],bf)
    twin={'raw_equal_bytes':sum(x==y for x,y in zip(*bodies.values())),'total_bytes':5125,'mask_bytes':sum(x[1] for x in af),'normalized_equal':ma==mb,'fields':[{'offset':o,'width':w,'kind':k} for o,w,k in af]}
    assert ma==mb
    control=bytearray(bodies[STARTS[0]]);control[0]^=1
    assert normalize(control,af)!=mb
    assert normalize(bodies[STARTS[0]][1:]+b'\0',af)!=mb
    # Reject a changed native length field at its actual decoded operand.
    first=next(i for i in decode(bodies[STARTS[0]],0) if i.mnemonic=='movzx' and '0x456' in i.op_str)
    control=bytearray(bodies[STARTS[0]]);control[first.address+first.disp_offset]^=2
    assert normalize(control,af)!=mb
    candidates=[]; archived=bytearray(); seen=set(); object_inputs={}
    for path in sorted(objects.glob('*.o')):
        if '.probe.' not in path.name:continue
        obj=ELFFile(io.BytesIO(path.read_bytes()));symtab=obj.get_section_by_name('.symtab')
        for sym in symtab.iter_symbols():
            if 'insert_recursing' not in sym.name or not sym['st_size']:continue
            sec=obj.get_section(sym['st_shndx']); code=sec.data()
            assert sym['st_value']==0 and sym['st_size']==len(code)
            if sym.name in seen:continue
            seen.add(sym.name); object_inputs[path.name]=sha(path.read_bytes()); rels=[]
            for rsec in obj.iter_sections():
                if rsec['sh_type']=='SHT_RELA' and rsec['sh_info']==sym['st_shndx']:
                    st=obj.get_section(rsec['sh_link'])
                    for r in rsec.iter_relocations():
                        assert r['r_info_type'] in (2,4,9,41,42)
                        rels.append({'offset':r['r_offset'],'width':4,'type':r['r_info_type'],'addend':r['r_addend'],'symbol':st.get_symbol(r['r_info_sym']).name})
            row={'symbol':sym.name,'object':path.name,'length':len(code),'sha256':sha(code),'archive_offset':len(archived),'relocations':rels,'comparisons':[]}
            archived.extend(code)
            for a,t in bodies.items():
                c={'target':hex(a),'source_length':len(code),'target_length':len(t)}
                if len(code)!=len(t):c['verdict']='extent-mismatch'
                else:
                    fs=[(r['offset'],4) for r in rels]
                    c.update(verdict='equal-extent',raw_equal_bytes=sum(x==y for x,y in zip(code,t)),relocation_mask_bytes=4*len(rels),normalized_equal=normalize(code,fs)==normalize(t,fs))
                row['comparisons'].append(c)
            candidates.append(row)
    assert len(candidates)>=14
    # Type sizes/alignment have compile-time assertions in probe.rs.
    layout={'values':{'offset':0,'stride':80,'count':11},'parent':{'offset':880,'width':8},'keys':{'offset':888,'stride':20,'count':11},'parent_index':{'offset':1108,'width':2},'length':{'offset':1110,'width':2},'leaf_size':1112,'edges':{'offset':1112,'stride':8,'count':12},'internal_size':1208,'allocation_alignment':8,'type_identity':'unresolved; nominal types and key alignment not identified'}
    dep_hashes={p.name:sha(p.read_bytes()) for p in sorted(args.deps.glob('*.rlib')) if any(k in p.name for k in ('tikv_jemalloc','liblibc-'))} if args.rebuild or args.record else json.loads((HERE/'measurements.json').read_bytes())['dependencies']
    result={'task':'RE-001 #11390 under #3929','target_sha256':DIGEST,'source_sha256':sha(source.read_bytes()),'layout':layout,'targets':target,'direct_callers':callers,'cleanup_helpers':cleanup,'twin_comparison':twin,'candidate_count':len(candidates),'candidates':candidates,'object_inputs':object_inputs,'source_archive_sha256':sha(archived),'dependencies':dep_hashes,'controls':{'opcode_mutation_rejected':True,'shifted_entry_rejected':True,'length_displacement_mutation_rejected':True},'scope':'full two-FDE native layout inspection and full compiler extents; no byte placement, no helper/data/unwind equivalence credit'}
    outputs={'measurements.json':(json.dumps(result,indent=2, sort_keys=True)+'\n').encode(),'raw-layout.txt':('\n'.join(evidence)+'\n').encode(),'compiler-bodies.bin':bytes(archived)}
    for name,data in outputs.items():
        (args.out/name).write_bytes(data)
        if args.record:(HERE/name).write_bytes(data)
        else:assert (HERE/name).read_bytes()==data, f'replay differs: {name}'
    print(json.dumps({'targets':len(target),'bytes':10250,'candidates':len(candidates),'lengths':sorted(set(r['length'] for r in candidates)),'twins':{k:v for k,v in twin.items() if k!='fields'},'direct_callers':len(callers),'controls':'passed','replay':'recorded' if args.record else 'identical'},indent=2, sort_keys=True))
if __name__=='__main__':main()
