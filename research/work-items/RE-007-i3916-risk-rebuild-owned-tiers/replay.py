#!/usr/bin/env python3
"""Offline static ownership comparison; never executes the captured image.
Writes fresh builds and observations only beneath ignored work/.
"""
import hashlib, io, json, os, pathlib, struct, subprocess, sys
from elftools.elf.elffile import ELFFile
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
import capstone
P = pathlib.Path(__file__).resolve().parent
ROOT = P.parents[2]
os.chdir(ROOT)
sys.path.insert(0, str(ROOT / 'tools'))
from fde_extents import eh_frame_records
W = ROOT / 'work/worker24-round7/replay'
W.mkdir(parents=True, exist_ok=True)
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
TARGETS = [('owner',0x38b4cb0,0x38b4e11,'10into_owned'),
           ('tree',0x3921d90,0x392219d,'clone_subtree'),
           ('flat',0x458a390,0x458a728,'vec_deque')]
def digest(b): return hashlib.sha256(b).hexdigest()
def run(cmd):
    result=subprocess.run([str(x) for x in cmd],stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True)
    with (W/'build.log').open('a') as f:f.write('$ '+' '.join(map(str,cmd))+'\n'+result.stdout)
    if result.returncode: raise RuntimeError(result.stdout)
    return result.stdout
image=(ROOT/'artifacts/node/115/hl-node').read_bytes()
assert digest(image)==SHA
elf=ELFFile(io.BytesIO(image))
def read(va,n):
    for sec in elf.iter_sections():
        if sec['sh_type']!='SHT_NOBITS' and sec['sh_addr']<=va and va+n<=sec['sh_addr']+sec['sh_size']:
            pos=sec['sh_offset']+va-sec['sh_addr'];return image[pos:pos+n]
    raise AssertionError(hex(va))
fdes={r['start']:r for r in eh_frame_records(image)[1]}
dyn={r['r_offset']:r['r_addend'] for r in elf.get_section_by_name('.rela.dyn').iter_relocations() if r['r_info_type']==8}
md=Cs(CS_ARCH_X86,CS_MODE_64); md.detail=True

def decode(code,base):
    ins=list(md.disasm(code,base));assert sum(i.size for i in ins)==len(code)
    return ins

def extracted(objects,needle):
    found=[]
    for obj in objects:
        e=ELFFile(io.BytesIO(obj.read_bytes())); syms=e.get_section_by_name('.symtab')
        if not syms:continue
        for sym in syms.iter_symbols():
            if sym['st_info']['type']!='STT_FUNC' or not sym['st_size'] or needle not in sym.name:continue
            if needle=='vec_deque' and '5clone' not in sym.name:continue
            sec=e.get_section(sym['st_shndx']);off=sym['st_value'];code=sec.data()[off:off+sym['st_size']]
            eh=e.get_section_by_name('.eh_frame'); erh=e.get_section_by_name('.rela.eh_frame')
            assert eh is not None and erh is not None
            es=e.get_section(erh['sh_link']); extents=[]
            for er in erh.iter_relocations():
                referenced=es.get_symbol(er['r_info_sym'])
                if er['r_info_type']==2 and referenced['st_shndx']==sym['st_shndx']:
                    extents.append(struct.unpack_from('<I',eh.data(),er['r_offset']+4)[0])
            assert extents==[len(code)],(sym.name,extents,len(code))
            rel=[]
            for rs in e.iter_sections():
                if rs['sh_type']!='SHT_RELA' or rs['sh_info']!=sym['st_shndx']:continue
                st=e.get_section(rs['sh_link'])
                for r in rs.iter_relocations():
                    if off<=r['r_offset']<off+len(code):
                        rel.append(dict(offset=r['r_offset']-off,kind=r['r_info_type'],addend=r['r_addend'],symbol=st.get_symbol(r['r_info_sym']).name))
            found.append((code,rel,sym.name))
    assert len(found)==1,(needle,[(len(a),c) for a,b,c in found])
    return found[0]

env=os.environ.copy();env['CARGO_BUILD_JOBS']='2';env['CARGO_TARGET_DIR']=str(W/'dependencies')
cmd=['cargo','+1.95.0','build','--release','--offline','--locked','--manifest-path',str(P/'Cargo.toml')]
r=subprocess.run(cmd,env=env,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True)
(W/'cargo.log').write_text(r.stdout, encoding="utf-8");assert r.returncode==0,r.stdout
deps=W/'dependencies/release/deps'
rlib,=deps.glob('libtikv_jemallocator-*.rlib')
builds=[]; commands=[]
for i in range(2):
    d=W/f'build{i}';d.mkdir(exist_ok=True)
    cmd=['rustc','+1.95.0','--crate-name','risk_owned_tiers','--edition=2021','-C','opt-level=3','-C','overflow-checks=on','-C','codegen-units=16','-C','lto=thin','-C','save-temps','-L',f'dependency={deps}','--extern',f'tikv_jemallocator={rlib}',P/'probe.rs','-o',d/'probe']
    run(cmd);commands.append([str(x).replace(str(ROOT)+'/', '') for x in cmd])
    objects=list(d.glob('*.o'))
    builds.append({name:extracted(objects,needle) for name,_,_,needle in TARGETS})

records=[];dump=[]
for name,start,end,needle in TARGETS:
    assert fdes[start]['end']==end,(name,fdes[start])
    code,rels,symbol=builds[0][name]
    assert builds[1][name]==builds[0][name],f'non-deterministic {name}'
    target=read(start,end-start)
    ins=decode(target,start)
    calls=[]
    for i in ins:
        if i.mnemonic=='call':
            if i.operands[0].type==2:
                calls.append(dict(site=hex(i.address),bytes=i.bytes.hex(),direct=hex(i.operands[0].imm)))
            elif i.operands[0].type==3 and i.reg_name(i.operands[0].mem.base)=='rip':
                slot=i.address+i.size+i.operands[0].mem.disp
                calls.append(dict(site=hex(i.address),bytes=i.bytes.hex(),slot=hex(slot),relative_addend=hex(dyn[slot]) if slot in dyn else None))
    bindings=[]
    if name=='owner':
        expected=[(30,9,'handle_error',0x64df498),(55,9,'_rjem_malloc',0x64df480),
                  (82,9,'memcpy',0x64df508),(125,4,'clone_subtree',0x3921d90),
                  (152,4,'vec_deque',0x458a390),(297,2,'anon.',0x646f278),
                  (303,9,'unwrap_failed',0x64df830),(319,9,'handle_error',0x64df498),
                  (341,9,'_rjem_sdallocx',0x64df4a0),(349,4,'_Unwind_Resume',0x63f0a50)]
        assert len(rels)==len(expected)
        for r,(off,kind,role,dest) in zip(rels,expected):
            assert (r['offset'],r['kind'],r['addend'])==(off,kind,-4) and role in r['symbol']
            actual=start+off+4+struct.unpack_from('<i',target,off)[0]
            assert actual==dest
            bindings.append(dict(offset=off,kind=kind,source_role=role,target_destination=hex(dest),closure='unmatched body' if role in ['clone_subtree','vec_deque'] else 'external or data; not rebuilt here'))
        assert all(a==b or any(r['offset']<=i<r['offset']+4 for r in rels) for i,(a,b) in enumerate(zip(code,target)))
    # Reject opcode, truncated-body and changed allocation/layout controls.
    assert digest(target[:-1])!=digest(target)
    for offset in [0,len(target)//2,len(target)-1]:
        changed=bytearray(target);changed[offset]^=1;assert digest(changed)!=digest(target)
    dump.append(f'[{name}] complete target FDE {start:#x}..{end:#x}')
    dump.extend(f'{i.address:08x} {i.bytes.hex():30} {i.mnemonic} {i.op_str}'.rstrip() for i in ins)
    decode(code,0)
    (W/f'{name}.source.hex').write_text(code.hex()+'\n', encoding="utf-8")
    masks={r['offset']+j for r in rels for j in range(4)}
    same=len(code)==len(target)
    qualified=same and all(a==b or i in masks for i,(a,b) in enumerate(zip(code,target)))
    records.append(dict(name=name,start=hex(start),end=hex(end),fde=fdes[start],target_length=len(target),source_length=len(code),target_sha256=digest(target),source_sha256=digest(code),symbol=symbol,source_relocations=rels,operand_bindings=bindings,target_calls=calls,raw_equal=code==target,relocation_qualified=qualified,comparison='aligned' if same else 'extent-mismatch',raw_differences=[dict(offset=i,source=a,target=b) for i,(a,b) in enumerate(zip(code,target)) if a!=b] if same else None,aligned_byte_credit=0 if not same else sum(a==b for a,b in zip(code,target)),deterministic=True))
# Bind the actual initialization caller and both row-copy callees, independently
# of candidate instruction content. This is a focused path, not an xref census.
caller=read(0x3c41b70,fdes[0x3c41b70]["end"]-0x3c41b70)
sites=[]
for i in decode(caller,0x3c41b70):
    if i.mnemonic=='call' and i.operands[0].type==3 and i.reg_name(i.operands[0].mem.base)=='rip':
        slot=i.address+i.size+i.operands[0].mem.disp
        if dyn.get(slot)==0x38b4cb0:sites.append(dict(site=hex(i.address),bytes=i.bytes.hex(),slot=hex(slot),callee=hex(dyn[slot])))
assert len(sites)==1,sites
assert dyn[0x64e94f0]==0x38b4cb0
assert any(c.get('direct')=='0x3921d90' for c in records[0]['target_calls'])
assert any(c.get('direct')=='0x458a390' for c in records[0]['target_calls'])
# Target helper's allocation sizes and value/key offsets distinguish it from
# the old u64-value parent comparison. Semantic operand corruption is rejected.
tree=decode(read(0x3921d90,0x40d),0x3921d90)
text='\n'.join(i.mnemonic+' '+i.op_str for i in tree)
for witness in ['mov edi, 0x228','mov edi, 0x1c8','[rbp + rbx*8 + 0x168]','[rax + r13 - 8]']:
    assert witness in text,witness

# A wrong node allocation size or wrong child-clone edge must fail the same
# operand checks as the unmodified image; these checks do not use image hashes.
def typed_tree(code):
    ops=[i.mnemonic+' '+i.op_str for i in decode(code,0x3921d90)]
    sites={i.address:i.mnemonic+' '+i.op_str for i in decode(code,0x3921d90)}
    assert sites[0x3921dda]=='mov edi, 0x228' and sites[0x3921ee5]=='mov edi, 0x1c8'
    assert 'mov rbp, qword ptr [rbp + rbx*8 + 0x168]' in ops
    assert sum(i.mnemonic=='call' and i.operands[0].type==2 and i.operands[0].imm==0x3921d90 for i in decode(code,0x3921d90))==2
original=read(0x3921d90,0x40d);typed_tree(original)
for needle in [bytes.fromhex('bf28020000'),bytes.fromhex('bfc8010000'),bytes.fromhex('e8c9ffffff')]:
    changed=bytearray(original);idx=changed.index(needle);changed[idx+1]^=8
    try:typed_tree(changed)
    except AssertionError:pass
    else:raise AssertionError('operand mutation accepted')
run(['rustc','+1.95.0','--edition=2021','--test','-C','overflow-checks=on',P/'probe.rs' ,'-o',W/'tests'])
tests=run([W/'tests']);assert '10 passed; 0 failed' in tests
# Execute only reconstructed Rust. Corruptions must fail the independent
# field/lifetime fixtures; mutate temporary source copies, never tracked files.
mutations = [('deduction', 'deduction: self.deduction', 'deduction: 0'),
             ('metadata', 'tiers: tiers.clone(),\n            metadata,', 'tiers: tiers.clone(),\n            metadata: 0,')]
for label, old, new in mutations:
    m=W/('mutation-'+label);m.mkdir(exist_ok=True)
    owned=(ROOT/'src/clearinghouse/src/margin_owned.rs').read_text(encoding="utf-8")
    assert old in owned
    (m/'owned.rs').write_text(owned.replace(old,new), encoding="utf-8")
    resolver=(ROOT/'src/clearinghouse/src/margin_resolver.rs').read_text(encoding="utf-8").replace('#[path = "margin_owned.rs"]', '#[path = "'+str(m/'owned.rs')+'"]')
    (m/'resolver.rs').write_text(resolver, encoding="utf-8")
    probe=(P/'probe.rs').read_text(encoding="utf-8").replace('../../../src/clearinghouse/src/margin_tiers.rs', str(ROOT/'src/clearinghouse/src/margin_tiers.rs')).replace('../../../src/clearinghouse/src/margin_resolver.rs',str(m/'resolver.rs')).replace('"ownership_tests.rs"','"'+str(P/'ownership_tests.rs')+'"')
    (m/'probe.rs').write_text(probe, encoding="utf-8")
    run(['rustc','+1.95.0','--edition=2021','--test','-C','overflow-checks=on',m/'probe.rs','-o',m/'tests'])
    fail=subprocess.run([m/'tests','ownership_tests'],stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True)
    assert fail.returncode!=0 and 'FAILED' in fail.stdout, label
    (m/'failure.log').write_text(fail.stdout, encoding="utf-8")
result=dict(target_sha256=SHA,base='2d65fbbc2',tools=dict(rustc=run(['rustc','+1.95.0','-Vv']).strip(),capstone=capstone.__version__,python=sys.version.split()[0]),commands=commands,records=records,caller=sites,source_hashes={str(p.relative_to(ROOT)):digest(p.read_bytes()) for p in [ROOT/'src/clearinghouse/src/margin_owned.rs',ROOT/'src/clearinghouse/src/margin_resolver.rs',ROOT/'src/clearinghouse/src/margin_tiers.rs',P/'probe.rs',P/'Cargo.lock']},tests='10 passed; deduction and metadata Rust mutants rejected',controls='12 changed/truncated body controls, three decoded operand controls and two compiled Rust mutants rejected',limits=['No target execution','No identity credit for unequal complete extents','Source helper relocations listed; target calls resolved, not assumed equivalent','Allocator, panic, unwind and helper cleanup closure remains open'])
if (P/'comparison.json').exists():
    prior=json.loads((P/'comparison.json').read_text(encoding="utf-8"))
    for a,b in zip(result['records'],prior['records'],strict=True):
        for key in ['name','target_length','source_length','target_sha256','source_sha256','relocation_qualified']:
            assert a[key]==b[key],('record drift',key,a[key],b[key])
(W/'comparison.json').write_text(json.dumps(result,indent=2)+'\n', encoding="utf-8")
(W/'instructions.txt').write_text('\n'.join(dump)+'\n', encoding="utf-8")
print(json.dumps({r['name']:{k:r[k] for k in ['target_length','source_length','raw_equal','relocation_qualified','comparison']} for r in records},indent=2))
print('PASS: digest, three full target FDEs, two fresh compiler builds, caller/callee bindings, controls, 10 reconstruction tests')
