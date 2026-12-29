#!/usr/bin/env python3
"""No target execution: compile authored Rust, interpret pinned x86/LSDA."""
import hashlib, io, json, resource, subprocess, sys, tempfile
from pathlib import Path
from types import SimpleNamespace
import capstone
from elftools.elf.elffile import ELFFile
sys.dont_write_bytecode=True
import oracle
HERE=Path(__file__).resolve().parent
DIGEST='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
record=json.loads((HERE/'target.json').read_text(encoding="utf-8"))
raw=bytes.fromhex((HERE/'target.hex').read_text(encoding="utf-8"))
assert record['artifact_sha256']==DIGEST
assert hashlib.sha256(raw).hexdigest()==record['body_sha256']
START,END=record['fde']['start'],record['fde']['end']
assert (START,END)==(0x2caaf60,0x2cab071) and len(raw)==END-START
# A packet-only isolated replay uses the bounded authenticated extraction.
# At repository root the full target is independently authenticated and read.
artifact=Path.cwd()/'artifacts/node/115/hl-node'
if artifact.exists():
    data=artifact.read_bytes();assert hashlib.sha256(data).hexdigest()==DIGEST
    elf=ELFFile(io.BytesIO(data))
    def read(va,n):
        for seg in elf.iter_segments():
            if seg['p_type']=='PT_LOAD' and seg['p_vaddr']<=va and va+n<=seg['p_vaddr']+seg['p_filesz']:
                off=seg['p_offset']+va-seg['p_vaddr'];return data[off:off+n]
        raise AssertionError(hex(va))
    assert read(START,len(raw))==raw
    for h in record['helpers']:
        assert hashlib.sha256(read(h['start'],h['end']-h['start'])).hexdigest()==h['sha256']
    for key in ['caller','parent_adjustment','lsda_bytes']:
        r=record[key];assert read(r['address'],len(bytes.fromhex(r['hex']))).hex()==r['hex']
    matches=[e for e in elf.get_dwarf_info().EH_CFI_entries() if hasattr(e,'header') and e.header.get('initial_location')==START]
    assert len(matches)==1 and matches[0]['address_range']==len(raw)
lsda=bytes.fromhex(record['lsda_bytes']['hex'])
def uleb(pos):
    value=shift=0
    while True:
        byte=lsda[pos];pos+=1;value|=(byte&127)<<shift;shift+=7
        if byte<128:return value,pos
assert lsda[:2]==bytes.fromhex('ff9b')
offset,pos=uleb(2);assert pos+offset==len(lsda)
assert lsda[pos]==1
length,pos=uleb(pos+1);stop=pos+length;sites=[]
while pos<stop:
    a,pos=uleb(pos);n,pos=uleb(pos);pad,pos=uleb(pos);action,pos=uleb(pos)
    sites.append([START+a,START+a+n,START+pad if pad else 0,action])
assert sites==record['sites'] and pos==stop
cs=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64);cs.detail=True
ops={i.address:i for i in cs.disasm(raw,START)}
assert sum(i.size for i in ops.values())==len(raw)
oracle.START,oracle.END=START,END
oracle.ops,oracle.sites=ops,record['sites']
oracle.image=SimpleNamespace(relative={int(k):v for k,v in record['relative'].items()})
oracle.ROLES={0x2c96c90:'E',0x26ead80:'D',0x2c9f690:'R',oracle.image.relative[0x64df4c0]:'!',0x63f0a50:'U',0x64dfe78:'C'}
cases=list(oracle.cases())
expected=[oracle.interpret(c) for c in cases]
assert len(oracle.coverage)==len(ops)
# Include all case rows, but launch native double-unwind aborts separately.
normal=[(c,e) for c,e in zip(cases,expected) if not e.endswith(' 999')]
abort={}
for c,e in zip(cases,expected):
    if e.endswith(' 999'):abort.setdefault(e,c)
inputs=''.join(' '.join(map(str,c))+'\n' for c,e in normal)
expected_normal=[e for c,e in normal]
resource.setrlimit(resource.RLIMIT_CORE,(0,0))
results={'target_sha256':DIGEST,'target_length':len(raw),'instructions':len(ops),'edges':len(oracle.edges),'cases':len(cases),'native_cases':len(normal),'abort_traces':len(abort),'builds':[]}
scratch=Path.cwd()/'work';scratch.mkdir(exist_ok=True)
with tempfile.TemporaryDirectory(prefix='connect-native-',dir=scratch) as td:
    work=Path(td)
    for opt in ['0','3']:
        lib=work/('libconnect_native'+opt+'.rlib')
        obj=work/('native'+opt+'.o')
        subprocess.run(['rustc','--edition=2021','--crate-name','connect_native','--crate-type=rlib','-C','opt-level='+opt,'-C','panic=unwind',str(HERE/'native.rs'),'--emit',f'obj={obj},link={lib}'],check=True)
        exe=work/('probe'+opt)
        subprocess.run(['rustc','--edition=2021','-C','opt-level='+opt,str(HERE/'probe.rs'),'--extern',f'connect_native={lib}','-o',str(exe)],check=True)
        output=subprocess.check_output([str(exe)],input=inputs,text=True).splitlines()
        assert len(output)==len(expected_normal)
        for (c,e),got in zip(normal,output):assert got==e,(c,got,e)
        # Distinct reached double-unwind traces all terminate via real Rust ABI.
        for c in abort.values():
            run=subprocess.run([str(exe)],input=' '.join(map(str,c))+'\n',text=True,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
            assert run.returncode==-6,(c,run.returncode,run.stdout,run.stderr)
        entry={'opt':opt,'trace_sha256':hashlib.sha256(('\n'.join(output)+'\n').encode()).hexdigest()}
        if opt=='3':
            elf=ELFFile(io.BytesIO(obj.read_bytes()));symtab=elf.get_section_by_name('.symtab')
            symbol=next(s for s in symtab.iter_symbols() if s.name=='cancel_connect_native')
            sec=elf.get_section(symbol['st_shndx']);body=sec.data()[symbol['st_value']:symbol['st_value']+symbol['st_size']]
            rels=[]
            for rs in elf.iter_sections():
                if rs['sh_type']=='SHT_RELA' and rs['sh_info']==symbol['st_shndx']:
                    st=elf.get_section(rs['sh_link'])
                    for r in rs.iter_relocations():
                        s=st.get_symbol(r['r_info_sym'])
                        name=s.name or elf.get_section(s['st_shndx']).name
                        role=next((role for token,role in [('deregister','D'),('release','R'),('error','E'),('close_effect','C'),('panic_in_cleanup','!'),('_Unwind_Resume','U')] if token in name),None)
                        assert role is not None,name
                        target={'D':0x26ead80,'R':0x2c9f690,'E':0x2c96c90,'C':0x64dfe78,'!':0x64df4c0,'U':0x63f0a50}[role]
                        rels.append({'offset':r['r_offset'],'type':r['r_info_type'],'symbol':name,'addend':r['r_addend'],'role':role,'target_binding':hex(target)})
            entry.update(length=len(body),body_sha256=hashlib.sha256(body).hexdigest(),relocations=rels,comparison='extent-mismatch' if len(body)!=len(raw) else 'equal-extent-not-placed')
            candidate='\n'.join(f'{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}'.rstrip() for i in cs.disasm(body,0))+'\n'
            if '--record' in sys.argv:(HERE/'candidate.txt').write_text(candidate, encoding="utf-8");(HERE/'candidate.hex').write_text(body.hex()+'\n', encoding="utf-8")
            else:assert (HERE/'candidate.hex').read_text(encoding="utf-8")==body.hex()+'\n';assert (HERE/'candidate.txt').read_text(encoding="utf-8")==candidate
        results['builds'].append(entry)
    native_controls=[]
    source=(HERE/'native.rs').read_text(encoding="utf-8")
    for label,old,new,case in [
        ('saved-tag-width','cast::<u16>()','cast::<u64>()',(3,3,3,3,65539,17,23,0,1<<32)),
        ('stale-descriptor','Close(p.add(0xa8))','Close(p.add(0xb8))',(3,4,3,3,1,17,23,0,42)),
        ('connect-flag','Flag(p.add(0x62))','Flag(p.add(0x61))',(3,3,3,3,0,17,23,0,1<<32)),
    ]:
        assert old in source
        path=work/(label+'.rs');path.write_text(source.replace(old,new), encoding="utf-8")
        lib=work/('lib'+label+'.rlib');exe=work/label
        subprocess.run(['rustc','--edition=2021','--crate-name','connect_native','-C','opt-level=3',str(path),'-o',str(lib)],check=True)
        subprocess.run(['rustc','--edition=2021','-C','opt-level=3',str(HERE/'probe.rs'),'--extern',f'connect_native={lib}','-o',str(exe)],check=True)
        got=subprocess.run([str(exe)],input=' '.join(map(str,case))+'\n',text=True,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
        want=oracle.interpret(case)
        assert got.returncode!=0 or got.stdout.strip()!=want,label
        native_controls.append({'mutation':label,'case':case,'expected':want,'observed':got.stdout.strip(),'returncode':got.returncode})
    results['native_controls']=native_controls
# Instruction and exception-table corruption must have distinguishing cases.
controls=[]
witnesses=json.loads((HERE/'control_cases.json').read_text(encoding="utf-8"))
for address in [0x2caaf65,0x2caaf79,0x2caaf7e,0x2caaf83,0x2caaf95,0x2caafa5,0x2caafd1,0x2caafe4,0x2caaff4,0x2caaff8,0x2cab033,0x2cab037]:
    b=bytearray(ops[address].bytes);b[-1]^=1
    mutant={**ops,address:next(cs.disasm(b,address))}
    witness=next(r['case'] for r in witnesses if r.get('address')==hex(address))
    assert oracle.interpret(witness,mutant)!=oracle.interpret(witness)
    controls.append({'address':hex(address),'case':witness})
for pad in sorted({p for a,b,p,k in record['sites'] if p}):
    sites=[(a,b,0 if p==pad else p,k) for a,b,p,k in record['sites']]
    witness=next(r['case'] for r in witnesses if r.get('landing_pad')==hex(pad))
    assert oracle.interpret(witness,table_sites=sites)!=oracle.interpret(witness)
    controls.append({'landing_pad':hex(pad),'case':witness})
assert hashlib.sha256(bytes([raw[0]^1])+raw[1:]).hexdigest()!=record['body_sha256']
assert sum(i.size for i in cs.disasm(raw[:-1],START))!=len(raw)
results['controls']=controls
results['rustc']=subprocess.check_output(['rustc','-V'],text=True).strip()
results['capstone']=capstone.__version__
content=json.dumps(results,indent=2)+'\n'
if '--record' in sys.argv:(HERE/'results.json').write_text(content, encoding="utf-8")
else:assert (HERE/'results.json').read_text(encoding="utf-8")==content
print(json.dumps({k:v for k,v in results.items() if k not in ['controls','builds']},indent=2))
print('compiled body:',results['builds'][1]['length'],'target:',len(raw),results['builds'][1]['comparison'])
