#!/usr/bin/env python3
"""Rebuild authored Rust; inspect target ELF only. No captured execution."""
import hashlib, importlib.util, json, os, subprocess, sys, tempfile
import capstone
from capstone.x86 import X86_OP_IMM, X86_OP_MEM
from pathlib import Path
HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[2]
sys.dont_write_bytecode=True
spec=importlib.util.spec_from_file_location('prior',ROOT/'research/work-items/RE-012-node115-runtime-high-writer-cleanup/verify.py')
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
work_root=ROOT/'work/re012-nine';work_root.mkdir(exist_ok=True,parents=True)
WORK=Path(tempfile.mkdtemp(prefix='replay-',dir=work_root))
print('Fresh source outputs:',WORK.relative_to(ROOT),flush=True)
env=dict(os.environ,CARGO_BUILD_JOBS='2',CARGO_TARGET_DIR=str(WORK/'cargo'),RUSTFLAGS=f'--remap-path-prefix={ROOT}=/node115')
def run(args):return subprocess.check_output(args,cwd=ROOT,env=env,stderr=subprocess.STDOUT)
def sha(b):return hashlib.sha256(b).hexdigest()
node=m.Image(m.TARGET.read_bytes());assert sha(node.data)==m.SHA
base=0x5a55220; frame=node.frame(base,254);target=node.read('.text',base,254)
sys.path.insert(0,str(HERE))
from native_links import history, replay_link, compare_reports, render, PENDING
cs=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64);cs.detail=True
archive,old_body,operands,old_image,old_roles=history(HERE,cs,m,base,target)
records=[];proofs=[]
for build in range(2):
    log=run(['cargo','rustc','--offline','--locked','--release','--manifest-path',str(HERE/'model/Cargo.toml'),'--','-C','link-arg=-Wl,--emit-relocs','-C',f'metadata=writer_native_{build}'])
    (WORK/f'build-{build}.log').write_bytes(log)
    data=(WORK/'cargo/release/writer-cleanup').read_bytes();image=m.Image(data)
    syms=image.elf.get_section_by_name('.symtab');symbols=list(syms.iter_symbols())
    sym,=[s for s in symbols if s.name=='pending_native'];va=sym['st_value'];size=sym['st_size']
    body=image.read('.text',va,size)
    addresses={'Pending':va}
    for role in ['Branch','Entry']:
        s,=[s for s in symbols if 'drop_in_place$LT$writer_cleanup..'+role+'$GT$' in s.name]
        addresses[role]=s['st_value']
    for role in [m.FREE,m.PANIC]:
        s,=[s for s in symbols if (role==m.FREE and s.name==role) or (role==m.PANIC and s.name.endswith('4core9panicking16panic_in_cleanup'))]
        addresses[role]=s['st_value']
    rows=[]
    rel=image.elf.get_section_by_name('.rela.text')
    for r in rel.iter_relocations():
        if not va<=r['r_offset']<va+size:continue
        off=r['r_offset']-va;s=syms.get_symbol(r['r_info_sym'])
        role=next((k for k,v in addresses.items() if v==s['st_value']),None)
        if s.name=='_Unwind_Resume':role=m.RESUME
        assert role is not None,(s.name,hex(s['st_value']))
        rows.append(dict(offset=off,kind=r['r_info_type'],addend=r['r_addend'],width=4,role=role,symbol=s.name))
    record=dict(size=size,sha256=sha(body),body_hex=body.hex(),relocations=rows,frame=image.frame(va,size),addresses=addresses)
    records.append(record)
    proof=replay_link(m,image,record,archive,old_body,operands,node)
    proofs.append(proof)
    (WORK/f'link-{build}.json').write_text(json.dumps(proof,indent=2)+'\n', encoding="utf-8")

from re010_tagged_content_visitor_115 import Image as Static
from interpreter import interpret, cases
assert [proofs[0][name]['live_sha256'] for name in proofs[0]]==[proofs[1][name]['live_sha256'] for name in proofs[1]]
assert records[0]['body_hex']==records[1]['body_hex']
assert size==238 and size!=len(target)
roles_target={0x5b1e430:'B',0x5b1f0d0:'E',0x635de30:'F',0x1680cab:'!',0x63f0a50:'R'}
source_static=Static(data,check=False);target_static=Static(node.data)
role_codes={'Branch':'B','Entry':'E',m.FREE:'F',m.PANIC:'!',m.RESUME:'R'}
roles_source={addresses[k]:v for k,v in role_codes.items() if k in addresses}
for row in rows:
    assert row['kind']==(9 if row['role'] in (m.FREE,m.PANIC) else 4)
    assert row['addend']==-4
    if row['role']==m.FREE and body[row['offset']-2:row['offset']] not in (b'\xff\x15',b'\xff\x25'):
        destination=m.dest(body,va,row['offset'])
        assert image.got[destination]==addresses[m.FREE]
        ins,=[i for i in cs.disasm(body,va) if i.address<=va+row['offset']<i.address+i.size]
        assert ins.mnemonic=='mov' and ins.operands[-1].type==X86_OP_MEM and ins.reg_name(ins.operands[-1].mem.base)=='rip'
    else:destination=image.operand(body,va,row['offset'],row['role'],addresses)
    if row['role']==m.RESUME:roles_source[destination]='R'
    row['source_operand']=destination
    row['resolved_destination']=addresses.get(row['role'],destination)
# Bind actual target relocation/data operands independently of source offsets.
target_edges=[]
for ins in cs.disasm(target,base):
    if ins.mnemonic not in ('call','jmp','mov'):continue
    for op in ins.operands:
        if op.type==X86_OP_MEM and ins.reg_name(op.mem.base)=='rip':
            slot=ins.address+ins.size+op.mem.disp
            dest=target_static.relative[slot]
            assert dest in roles_target
            target_edges.append(dict(site=ins.address,slot=slot,destination=dest,role=roles_target[dest]))
        if op.type==X86_OP_IMM and ins.mnemonic in ('call','jmp') and not base<=op.imm<base+254:
            assert op.imm in roles_target
            target_edges.append(dict(site=ins.address,destination=op.imm,role=roles_target[op.imm]))
assert [role_codes[r['role']] for r in rows]==[r['role'] for r in target_edges]
assert target_static.plt_symbol(0x63f0a50)=='_Unwind_Resume'
# Parent xref is validated independently; target ownership comes from this call.
caller=node.frame(0x5a3b560,313)
xref=target_static.read(0x5a3b636,5)
assert xref[0]==0xe8 and 0x5a3b63b+int.from_bytes(xref[1:],'little',signed=True)==base
all_cases=list(cases());outputs=[];body_records=[]
for name,blob,start,img,roles in [('target',target,base,target_static,roles_target),('source',body,va,source_static,roles_source)]:
    instructions={i.address:i for i in cs.disasm(blob,start)}
    assert sum(i.size for i in instructions.values())==len(blob)
    f=frame if name=='target' else records[-1]['frame']
    sites=img.call_sites(f['lsda'],start);coverage=set();edges=set()
    def execute(c,ops=instructions,lsda=sites):return interpret(c,ops,lsda,img,roles,start,start+len(blob),coverage,edges)
    out=[execute(c) for c in all_cases];outputs.append(out)
    missing=[hex(a) for a,i in instructions.items() if a not in coverage and i.mnemonic!='nop'];assert not missing,missing
    branches=[i for i in instructions.values() if i.mnemonic in ('je','jne','js','jo','jae')]
    for i in branches:assert (i.address,i.address+i.size) in edges and (i.address,i.operands[0].imm) in edges,hex(i.address)
    mutations=[]
    for ins in branches:
        altered=bytearray(ins.bytes);altered[1 if altered[0]==15 else 0]^=1
        decoded=list(cs.disasm(altered,ins.address));assert len(decoded)==1
        mutated={**instructions,ins.address:decoded[0]}
        for c,want in zip(all_cases,out):
            try:got=execute(c,mutated)
            except (KeyError,AssertionError):got='rejected'
            if got!=want:
                mutations.append(dict(offset=ins.address-start,input=list(c),expected=want,actual=got));break
        else:raise AssertionError('undetected branch mutation')
    for row in sites:
        if not row[2]:continue
        damaged=[(a,b,0 if (a,b,p,k)==tuple(row) else p,k) for a,b,p,k in sites]
        for c,want in zip(all_cases,out):
            if execute(c,lsda=damaged)!=want:
                mutations.append(dict(lsda_start=row[0]-start,input=list(c)));break
        else:raise AssertionError('undetected LSDA mutation')
    body_records.append(dict(name=name,instructions=len(instructions),visited=len(coverage),conditional_edges=len(edges),lsda=sites,mutations=mutations,trace_sha256=sha(('\n'.join(out)+'\n').encode())))
assert outputs[0]==outputs[1]
# Replay the archived instruction bytes against their recorded slots and
# landing pads, independently from the fresh ELF's .rela.dyn and LSDA.
archived_ops={i.address:i for i in cs.disasm(old_body,PENDING)}
archived_sites=archive['bodies'][1]['lsda']
archived_roles={address:role_codes[role] for address,role in old_roles.items()}
old_trace=[interpret(c,archived_ops,archived_sites,old_image,archived_roles,
                     PENDING,PENDING+len(old_body),set(),set()) for c in all_cases]
assert old_trace==outputs[0]
# Independently revalidate the two owned drop callees against their target FDEs.
helper_records=[]
for name in ('Branch','Entry'):
    h=addresses[name];symbol,=[s for s in symbols if s['st_value']==h and s['st_size']>0]
    assert symbol['st_size']==m.LENGTH[name]
    hb=image.read('.text',h,symbol['st_size']);tb=node.read('.text',m.CALLEES[name],symbol['st_size'])
    fields={r['r_offset']-h:(r['r_info_type'],r['r_addend'],syms.get_symbol(r['r_info_sym']).name) for r in image.elf.get_section_by_name('.rela.text').iter_relocations() if h<=r['r_offset']<h+len(hb)}
    hr,comparison=m.compare_body(name,hb,tb,image,node,h,addresses,fields)
    helper_records.append(dict(name=name,source_sha256=sha(hb),target_sha256=sha(tb),comparison=comparison,source_frame=image.frame(h,len(hb)),target_frame=node.frame(m.CALLEES[name],len(tb))))
call_controls=0
for row in rows[1:]:
    damaged=bytearray(body);damaged[row['offset']]^=1
    try:image.operand(damaged,va,row['offset'],row['role'],addresses)
    except (ValueError,KeyError):call_controls+=1
    else:raise AssertionError('changed external displacement accepted')
standalone=[]
for opt,want in [(2,238),(3,222)]:
    obj=WORK/f'standalone-{opt}.o'
    run(['rustc','--edition=2024','--crate-type=lib','--emit=obj','-A','dead_code','-C',f'opt-level={opt}','-C','overflow-checks=yes','-C','codegen-units=1',str(HERE/'native.rs'),'-o',str(obj)])
    import io
    from elftools.elf.elffile import ELFFile
    e=ELFFile(io.BytesIO(obj.read_bytes()));sym,=[s for s in e.get_section_by_name('.symtab').iter_symbols() if s.name=='pending_native']
    assert sym['st_size']==want
    standalone.append(dict(opt=opt,size=want))
# Digest/truncation controls and native-layout tests.
try:Static(node.data[:-1])
except ValueError:pass
else:raise AssertionError('digest control')
assert sum(i.size for i in cs.disasm(target[:-1],base))!=254
log=run(['cargo','test','--offline','--locked','--release','--manifest-path',str(HERE/'model/Cargo.toml')]);(WORK/'test.log').write_bytes(log)
result=dict(call_displacement_controls=call_controls,standalone_negative_candidates=standalone,helper_comparisons=helper_records,target_digest=m.SHA,target_frame=frame,target_body_sha256=sha(target),source_body_sha256=sha(body),source_size=size,target_size=254,raw_identity=False,normalized_identity=False,comparison='unequal complete extents; no aligned mask or byte credit',cases=len(all_cases),two_build_body_equal=True,source_relocations=rows,target_references=target_edges,caller_fde=caller,caller_xref=xref.hex(),bodies=body_records,compiler=run(['rustc','--version']).decode().strip(),capstone=capstone.__version__)
# Stable report omits incidental linked symbol spellings; addresses/bytes are retained.
for row in result['source_relocations']:row.pop('symbol')
serialized=json.dumps(result,indent=2)+'\n'
assert sys.argv[1:] in ([],['--record'])
(WORK/'results.json').write_text(serialized, encoding="utf-8")
(WORK/'instructions.txt').write_text(render(cs,base,target,va,body), encoding="utf-8")
compare_reports(result,archive,proofs[-1])
print('PASS: archive trace, two live links, 22 displaced field and 507 unmasked mutations rejected per link')
print(f'PASS: {len(all_cases)} source/target static cases; full local instruction/branch coverage; two deterministic builds; native layout tests; negative controls. Native body remains 238 != 254 bytes.')
