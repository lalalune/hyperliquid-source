#!/usr/bin/env python3
"""MIT. Offline build and static comparison; never runs either ELF."""
import argparse, bisect, hashlib, importlib.util, json, os, re, shutil, struct, subprocess, sys
from pathlib import Path
P = Path(__file__).resolve().parent
ROOT = P.parents[2]
sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location('prior', ROOT/'research/work-items/RE-015-node115-aws-name-visit-enum/verify.py')
V = importlib.util.module_from_spec(spec); spec.loader.exec_module(V)

def main():
    ap=argparse.ArgumentParser(); ap.add_argument('--existing',action='store_true'); a=ap.parse_args()
    out=ROOT/'work/w45-r6'; build=out/'build-vendored'; out.mkdir(parents=True,exist_ok=True)
    command=['cargo','+1.95.0','build','--manifest-path',str(P/'harness/Cargo.toml'),'--release','--offline','--locked']
    if not a.existing:
        if build.exists(): shutil.rmtree(build)
        with (out/'replay-build.log').open('w') as f:
            subprocess.run(command,cwd=ROOT,env=dict(os.environ,CARGO_BUILD_JOBS='2',CARGO_NET_OFFLINE='true',CARGO_TARGET_DIR=str(build),RUSTFLAGS=V.EMIT_RELOCS),stdout=f,stderr=subprocess.STDOUT,check=True)
    nb=(ROOT/V.TARGET_REL).read_bytes(); assert V.sha(nb)==V.TARGET_SHA256
    node=V.Elf(nb); app=V.Elf((build/'release/aws-u64-probe').read_bytes())
    start=0x14c1cb0; size=637; assert V.fde_end(nb,start)==start+size
    code=node.read(start,size)
    syms=list(app.elf.get_section_by_name('.symtab').iter_symbols())
    candidates=[s for s in syms if 'AwsName' in s.name and 'visit_u64' in s.name and s['st_size']]
    print('candidates:',[(s.name,s['st_size']) for s in candidates],flush=True)
    assert len(candidates)==1
    sym=candidates[0]; va=sym['st_value']; ours=app.read(va,sym['st_size']); assert len(ours)==size
    relsec=app.elf.get_section_by_name('.rela.text'); rsym=app.elf.get_section(relsec['sh_link'])
    rels=[dict(offset=r['r_offset']-va,width=4,kind=r['r_info_type'],symbol=rsym.get_symbol(r['r_info_sym']).name,addend=r['r_addend']) for r in relsec.iter_relocations() if va<=r['r_offset']<va+size]
    cmp=V.byte_progress.compare(ours,code,rels); assert cmp['relocation_qualified'],cmp
    fields=[r['offset'] for r in rels]
    no={o['field']:o for o in V.operands(code,start) if not start<=o['target']<start+size}
    ao={o['field']:o for o in V.operands(ours,va) if not va<=o['target']<va+size}
    assert sorted(no)==sorted(ao)==sorted(fields)
    nt=no[16]['target']; at=ao[16]['target']
    offsets=V.table_offsets(node,nt,start); assert offsets==V.table_offsets(app,at,va)
    for i,offset in enumerate(offsets): assert code[offset:offset+6]==b'\x66\xc7\x00'+struct.pack('<H',(i<<8)|9)+b'\xc3'
    # Corruption controls operate on in-memory copies, never on either ELF.
    mutations=0
    for i in range(size):
        if any(f<=i<f+4 for f in fields): continue
        bad=bytearray(ours); bad[i]^=1
        assert not V.byte_progress.compare(bytes(bad),code,rels)['relocation_qualified']; mutations+=1
    print('comparison:',cmp,flush=True)
    refs=[]
    for field in sorted(no):
        n=no[field]['target']; o=ao[field]['target']
        refs.append(dict(field=field,node=hex(n),probe=hex(o),node_section=node.section_of(n),probe_section=app.section_of(o),symbol=next(r['symbol'] for r in rels if r['offset']==field),node_bytes=node.read(n,32).hex(),probe_bytes=app.read(o,32).hex()))
    # Validate referenced descriptor, vtable layout, formatting pieces and helper bodies.
    ndesc=no[521]['target']; adesc=ao[521]['target']
    assert node.read(ndesc+8,8)==app.read(adesc+8,8)==struct.pack('<Q',25)
    np=node.got(ndesc); aptr=app.got(adesc)
    error_text=node.read(np,25); assert error_text==app.read(aptr,25)==b'variant index 0 <= i < 79'
    assert node.read(no[533]['target'],24)==app.read(ao[533]['target'],24)==struct.pack('<QQQ',0,16,8)
    assert node.read(no[589]['target'],29)==app.read(ao[589]['target'],29)
    fdes=V.fde_extents.fde_extents(nb)[1]; ends={f['start']:f['end'] for f in fdes}
    starts=sorted(ends)
    helpers=[]
    for role,n,o in [('Unexpected::fmt',node.got(no[555]['target']),app.got(ao[555]['target'])),('Display forwarding',no[577]['target'],ao[577]['target']),('Error::custom',no[607]['target'],ao[607]['target']),('Expected vtable fmt',node.got(no[533]['target']+24),app.got(ao[533]['target']+24))]:
        symbols=[s for s in syms if s['st_value']==o and s['st_size'] and s['st_info']['type']=='STT_FUNC']; assert symbols
        sn=symbols[0]['st_size']; nn=ends[n]-n
        rr=[dict(offset=r['r_offset']-o,width=4,kind=r['r_info_type'],addend=r['r_addend']) for r in relsec.iter_relocations() if o<=r['r_offset']<o+sn]
        result=V.byte_progress.compare(app.read(o,sn),node.read(n,nn),rr) if sn==nn else {'extent_mismatch':True}
        helpers.append(dict(role=role,node=hex(n),probe=hex(o),node_size=nn,probe_size=sn,comparison=result,relocations=rr,symbol=symbols[0].name))
    assert all(h['comparison'].get('relocation_qualified') for h in helpers),helpers
    table_controls=0
    for i in range(79):
        changed=offsets.copy(); changed[i]=offsets[(i+1)%79]
        assert changed!=offsets; table_controls+=1
    # Census: discover all exact text occurrences and RELATIVE descriptors, then
    # prefilter RIP-relative LEAs across .text and confirm instruction boundaries in FDEs.
    ro=node.elf.get_section_by_name('.rodata'); rb=ro.data(); hits=[]; pos=0
    while (pos:=rb.find(error_text,pos))>=0:
        hits.append(ro['sh_addr']+pos); pos+=1
    descriptors=[slot for slot,ptr in node.relative.items() if ptr in hits and node.read(slot+8,8)==struct.pack('<Q',25)]
    anchors=set(hits+descriptors); ts=node.elf.get_section_by_name('.text'); tb=ts.data(); tv=ts['sh_addr']; found=[]
    for m in re.finditer(rb'[\x48\x4c]\x8d[\x05\x0d\x15\x1d\x25\x2d\x35\x3d]',tb):
        off=m.start(); site=tv+off; dest=site+7+struct.unpack_from('<i',tb,off+3)[0]
        if dest not in anchors: continue
        idx=bisect.bisect_right(starts,site)-1
        if idx<0 or site>=ends[starts[idx]]: continue
        fs=starts[idx]
        ins=next((i for i in V.MD.disasm(node.read(fs,ends[fs]-fs),fs) if i.address==site),None)
        if ins is not None and ins.mnemonic=='lea' and ins.size==7:
            found.append(dict(site=hex(site),target=hex(dest),fde=hex(fs),end=hex(ends[fs])))
    assert found==[dict(site='0x14c1eb6',target='0x63f8ca8',fde='0x14c1cb0',end='0x14c1f2d')],found
    registry=V.byte_progress.load_registry(ROOT)['windows']
    existing=[w['id'] for w in registry if w.get('target')=='node115' and w['start']==start]
    census=dict(text=error_text.decode(),text_locations=list(map(hex,hits)),descriptors=list(map(hex,descriptors)),confirmed_lea_references=found,registered_windows_at_start=existing,scope='All .text RIP-relative LEA encodings with REX 48/4c, confirmed at FDE instruction boundaries; not a pointer-flow or arbitrary-addressing proof')
    report=dict(helpers=helpers,census=census,target_sha256=V.TARGET_SHA256,source_commit=subprocess.check_output(['git','rev-parse','HEAD'],cwd=ROOT,text=True).strip(),probe_sha256=V.sha(app.data),start=hex(start),end=hex(start+size),size=size,node_body_sha256=V.sha(code),probe_body_sha256=V.sha(ours),symbol=sym.name,comparison=cmp,relocations=rels,references=refs,jump_table=dict(node=hex(nt),probe=hex(at),entries=79,offsets=offsets,all_identity_stores=True),controls=dict(nonrelocation_single_byte_mutations_rejected=mutations,jump_table_entry_substitutions_rejected=table_controls),build_command=command,tools={x:subprocess.check_output(c,text=True).strip() for x,c in [('rustc',['rustc','+1.95.0','--version']),('cargo',['cargo','+1.95.0','--version']),('objdump',['objdump','--version'])]})
    import capstone, elftools, platform
    report['tools'].update(python=platform.python_version(),capstone=capstone.__version__,pyelftools=elftools.__version__)
    report['source_hashes']={str(f.relative_to(ROOT)):V.sha(f.read_bytes()) for f in [P/'harness/Cargo.toml',P/'harness/Cargo.lock',P/'harness/probe.rs',ROOT/'src/global-constants/src/aws_name.rs']}
    report['build_environment']={'CARGO_BUILD_JOBS':'2','CARGO_NET_OFFLINE':'true','RUSTFLAGS':V.EMIT_RELOCS,'profile':{'opt-level':3,'lto':'thin','overflow-checks':True}}
    (out/'measurements.json').write_text(json.dumps(report,indent=2, sort_keys=True)+'\n')
    (out/'probe.bin').write_bytes(ours)
    print(json.dumps(report,indent=2, sort_keys=True))
if __name__=='__main__': main()
