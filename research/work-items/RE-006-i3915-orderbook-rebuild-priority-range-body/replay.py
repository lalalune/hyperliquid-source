#!/usr/bin/env python3
"""MIT. Static comparison plus independently compiled Rust tests. No target execution."""
import hashlib, io, json, os, shutil, struct, subprocess, sys
from pathlib import Path
import capstone
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP
from elftools.elf.elffile import ELFFile
P=Path(__file__).resolve().parent
ROOT=P.parents[2]
os.chdir(ROOT)
sys.path.insert(0,str(ROOT/'tools'))
from elf_index import sections
from fde_extents import eh_frame_records
W=ROOT/'work/w22-priority-range-body';W.mkdir(parents=True,exist_ok=True)
PIN='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64);md.detail=True
sha=lambda b:hashlib.sha256(b).hexdigest()
def run(args):
    p=subprocess.run([str(x) for x in args],stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True)
    assert p.returncode==0,(args,p.stdout)
    return p.stdout

def funcs(path):
    ef=ELFFile(io.BytesIO(path.read_bytes()));sym=ef.get_section_by_name('.symtab')
    return ef,[s for s in sym.iter_symbols() if s['st_info']['type']=='STT_FUNC' and s['st_size'] and isinstance(s['st_shndx'],int)]
def body(ef,s):
    sec=ef.get_section(s['st_shndx']);off=s['st_value']-sec['sh_addr']
    return sec.data()[off:off+s['st_size']]
def decoded(b,a):
    ins=list(md.disasm(b,a));assert sum(i.size for i in ins)==len(b)
    starts={i.address for i in ins}
    for i in ins:
        if i.group(capstone.CS_GRP_JUMP) and i.operands[0].type==X86_OP_IMM:
            assert i.operands[0].imm in starts
    return ins

def build(d):
    d.mkdir(exist_ok=True)
    flags=['--edition','2024','-C','opt-level=3','-C','overflow-checks=yes','-C','relocation-model=pie','-C','codegen-units=16']
    run(['rustc','+1.95.0','--crate-name','range','--crate-type','rlib',*flags,'-C','embed-bitcode=yes','-o',d/'librange.rlib',P/'range.rs'])
    run(['rustc','+1.95.0',*flags,'-C','lto=thin','-C','save-temps','--extern',f'range={d}/librange.rlib','-o',d/'probe',P/'main.rs'])
    ef,fs=funcs(d/'probe');s=next(s for s in fs if s.name=='priority_range')
    raw=body(ef,s)
    # Preserve actual post-ThinLTO relocation records, not inferred masks.
    objects=[]
    helper_objects={}
    for f in sorted(d.glob('*.rcgu.o')):
        e,syms=funcs(f)
        for osym in syms:
            if osym.name!='priority_range' and 'find_leaf_edges_spanning_range' not in osym.name:continue
            rels=[]
            for sec in e.iter_sections():
                if sec['sh_type']!='SHT_RELA' or sec['sh_info']!=osym['st_shndx']:continue
                table=e.get_section(sec['sh_link'])
                for r in sec.iter_relocations():
                    rsym=table.get_symbol(r['r_info_sym'])
                    rsec=e.get_section(rsym['st_shndx']) if isinstance(rsym['st_shndx'],int) else None
                    rels.append({'offset':r['r_offset'],'type':r['r_info_type'],'addend':r['r_addend'],'symbol':rsym.name,'symbol_section':rsec.name if rsec else None})
            record={'sha256':sha(body(e,osym)),'size':osym['st_size'],'relocations':rels}
            if osym.name=='priority_range':objects.append(record)
            else:helper_objects[osym.name]=(record,body(e,osym))
    assert len(objects)==1
    calls=[]
    for i in decoded(raw,s['st_value']):
        if i.mnemonic!='call':continue
        if i.operands[0].type==X86_OP_IMM:
            addr=i.operands[0].imm
            target=next(x for x in fs if x['st_value']==addr)
            calls.append({'offset':i.address-s['st_value'],'symbol':target.name,'size':target['st_size'],'sha256':sha(body(ef,target))})
        else:
            calls.append({'offset':i.address-s['st_value'],'indirect':i.op_str})
    return raw,s['st_value'],objects[0],calls,helper_objects

def main():
    data=(ROOT/'artifacts/node/115/hl-node').read_bytes();assert sha(data)==PIN
    secs=sections(data)
    def read(a,n):
        s=next(s for s in secs if s['type']!=8 and s['address']<=a and a+n<=s['address']+s['size'])
        o=s['offset']+a-s['address'];return data[o:o+n]
    _,fde=eh_frame_records(data,secs);ends={f['start']:f['end'] for f in fde}
    a=0x4dce580;z=0x4dce7aa;assert ends[a]==z
    target=read(a,z-a);ins=decoded(target,a)
    # Original instruction witnesses supplement complete raw digest comparison.
    expected={0x4dce66d:0x4d3a440,0x4dce692:0x57f2e20,0x4dce6cc:0x57f30a0,0x4dce6ea:0x57f30a0,0x4dce700:0x57f2e20}
    def call_contract(b):
        by={i.address:i for i in decoded(b,a)}
        for va,dst in expected.items():
            i=by[va];assert i.mnemonic=='call' and i.operands[0].type==X86_OP_IMM and i.operands[0].imm==dst
    call_contract(target)
    controls=0
    for va in expected:
        b=bytearray(target);b[va-a+1]^=1
        try:call_contract(bytes(b))
        except (AssertionError,KeyError):controls+=1
        else:raise AssertionError('call corruption accepted')
    # FDE-wide caller decoding, with no claim to all indirect xrefs.
    ca=0x5911890;ci=decoded(read(ca,ends[ca]-ca),ca)
    xrefs=[hex(i.address) for i in ci if i.mnemonic=='call' and i.operands[0].type==X86_OP_IMM and i.operands[0].imm==a]
    assert xrefs
    relocation={}
    for s in secs:
        if s['name']!='.rela.dyn':continue
        for slot,info,addend in struct.iter_unpack('<QQq',data[s['offset']:s['offset']+s['size']]):
            if slot==0x64df570:relocation={'slot':hex(slot),'type':info&0xffffffff,'addend':hex(addend)}
    assert relocation
    builds=[build(W/f'build{i}') for i in (1,2)]
    b,base,obj,calls,helper_objects=builds[0]
    assert obj==builds[1][2] and b==builds[1][0]
    assert len(b)==551 and b!=target
    native_calls=[]
    for va,dst in expected.items():
        native_calls.append({'call':hex(va),'target':hex(dst),'fde_end':hex(ends[dst]),'sha256':sha(read(dst,ends[dst]-dst))})
    # Resolve direct helper roles using their complete raw bytes, not names alone.
    helper_matches=[]
    for c in calls:
        if 'sha256' not in c:continue
        helper_matches.append({'source_call_offset':c['offset'],'target_matches':sorted({r['target'] for r in native_calls if r['sha256']==c['sha256']})})
    helper,helper_bytes=next(iter(helper_objects.values()))
    native_helper=read(0x4d3a440,ends[0x4d3a440]-0x4d3a440)
    mask=set()
    for r in helper['relocations']:
        assert r['type'] in (2,4,9)
        mask.update(range(r['offset'],r['offset']+4))
    helper['target_range']=['0x4d3a440',hex(ends[0x4d3a440])]
    helper['non_relocation_mismatch_offsets']=[i for i,(x,y) in enumerate(zip(helper_bytes,native_helper)) if x!=y and i not in mask]
    helper['equal_extent']=len(helper_bytes)==len(native_helper)
    helper['relocation_field_bytes']=len(mask)
    for profile,flags in [('debug',[]),('release',['-O'])]:
        exe=W/f'cases-{profile}'
        run(['rustc','+1.95.0','--edition','2024','--test',*flags,P/'cases.rs','-o',exe])
        (W/f'{profile}.log').write_text(run([exe,'--nocapture']), encoding="utf-8")
    changes=[
        ('excluded_equal','=> s >= e,','=> s > e,'),
        ('included_equal','(Bound::Included(s), Bound::Included(e)) => s > e,','(Bound::Included(s), Bound::Included(e)) => s >= e,'),
        ('lower_included','Bound::Included(k) => rows.partition_point(|(r, _)| r < k),','Bound::Included(k) => rows.partition_point(|(r, _)| r <= k),'),
        ('lower_excluded','Bound::Excluded(k) => rows.partition_point(|(r, _)| r <= k),','Bound::Excluded(k) => rows.partition_point(|(r, _)| r < k),'),
        ('upper_included','Bound::Included(k) => rows.partition_point(|(r, _)| r <= k),','Bound::Included(k) => rows.partition_point(|(r, _)| r < k),'),
        ('upper_excluded','Bound::Excluded(k) => rows.partition_point(|(r, _)| r < k),','Bound::Excluded(k) => rows.partition_point(|(r, _)| r <= k),'),
        ('unbounded_end','Bound::Unbounded => rows.len(),','Bound::Unbounded => 0,'),
        ('valid_empty_variant','if end < start','if end <= start'),
    ]
    rejected=[]
    for name,old,new in changes:
        d=W/name;d.mkdir(exist_ok=True);source=(P/'range.rs').read_text(encoding="utf-8");assert source.count(old)==1
        (d/'range.rs').write_text(source.replace(old,new), encoding="utf-8");shutil.copyfile(P/'cases.rs',d/'cases.rs')
        run(['rustc','+1.95.0','--edition','2024','--test',d/'cases.rs','-o',d/'test'])
        p=subprocess.run([d/'test'],stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True)
        (d/'result.log').write_text(p.stdout, encoding="utf-8");assert p.returncode==101,(name,p.returncode)
        rejected.append(name)
    # Include the full small root transcripts; no surrounding node dump.
    transcript=lambda bb,aa:[[hex(i.address-aa),i.bytes.hex(),i.mnemonic,i.op_str] for i in decoded(bb,aa)]
    result={'target_sha256':PIN,'target_range':[hex(a),hex(z)],'target_body_sha256':sha(target),'target_size':len(target),'target_instructions':len(ins),'source_size':len(b),'source_linked_sha256':sha(b),'two_builds_equal':True,'raw_equal':False,'normalized_equal':None,'normalization_masks':[],'classification':'extent-mismatch','object':obj,'source_calls':calls,'target_calls':native_calls,'helper_raw_matches':helper_matches,'tree_helper_comparison':helper,'panic_relocation':relocation,'caller_fde':[hex(ca),hex(ends[ca])],'caller_edges':xrefs,'call_corruptions_rejected':controls,'source_mutants_rejected':rejected,'rust_cases_per_profile':116640,'rust_profiles':['debug','release'],'rustc':run(['rustc','+1.95.0','--version']).strip(),'capstone':capstone.__version__,'target_transcript':transcript(target,a),'source_transcript':transcript(b,base)}
    out=json.dumps(result,indent=2)+'\n';(W/'results.json').write_text(out, encoding="utf-8")
    if (P/'results.json').exists():assert json.loads((P/'results.json').read_text(encoding="utf-8"))==result,'results changed'
    if (P/'MANIFEST.sha256').exists():run(['sha256sum','-c',str(P/'MANIFEST.sha256')])
    print(json.dumps({k:result[k] for k in ['classification','target_size','source_size','two_builds_equal','call_corruptions_rejected','source_mutants_rejected','rust_cases_per_profile']}))
if __name__=='__main__':main()
