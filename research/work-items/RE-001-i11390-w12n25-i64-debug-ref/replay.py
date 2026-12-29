#!/usr/bin/env python3
"""MIT. Static target comparison; executes only independently compiled Rust tests."""
from pathlib import Path
import copy, hashlib, io, json, os, struct, subprocess, tempfile
import capstone, elftools
from elftools.elf.elffile import ELFFile
from elftools.dwarf.callframe import CallFrameInfo, FDE
from elftools.dwarf.structs import DWARFStructs
HERE = Path(__file__).resolve().parent
DIGEST = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START, END = 0x25ead20, 0x25eadd4
sha = lambda b: hashlib.sha256(b).hexdigest()
def require(ok, message):
    if not ok: raise AssertionError(message)
def reject(fn):
    try: fn()
    except (AssertionError, ValueError): return
    raise AssertionError('negative control accepted')
def rows(f):
    return [dict(pc=r['pc']-f['initial_location'], cfa=[r['cfa'].reg,r['cfa'].offset], rules={str(k):[v.type,v.arg] for k,v in r.items() if isinstance(k,int)}) for r in f.get_decoded().table]
def read_elf(e, address, length):
    for s in e.iter_sections():
        if s['sh_type']!='SHT_NOBITS' and s['sh_addr']<=address and address+length<=s['sh_addr']+s['sh_size']:
            return s.data()[address-s['sh_addr']:address-s['sh_addr']+length]
    raise ValueError('unmapped address')
def patch(body, relocs, bindings, start):
    result=bytearray(body)
    require(len(relocs)==len(bindings)==5, 'relocation cardinality')
    for r,b in zip(relocs,bindings):
        require(r['offset']==b['offset'] and r['kind']==b['kind'] and r['addend']==-4, 'relocation geometry')
        if b['kind']==9: require(r['name']==b['name'], 'external symbol')
        else: require(r['data']==b['data'], 'compiler-owned constant bytes')
        struct.pack_into('<i',result,b['offset'],b['address']-(start+b['offset']+4))
    return bytes(result)
inputs=json.loads((HERE/'inputs.json').read_text(encoding="utf-8"))
require(inputs['target_sha256']==DIGEST,'input target identity')
paths=[Path(os.environ['NODE115_PATH'])] if 'NODE115_PATH' in os.environ else [p/'artifacts/node/115/hl-node' for p in [Path.cwd(),*HERE.parents]]
target=next((p for p in paths if p.is_file()),None)
require(target is not None,'run from repository root or set NODE115_PATH')
blob=target.read_bytes();require(sha(blob)==DIGEST,'whole target digest')
e=ELFFile(io.BytesIO(blob));read=lambda a,n:read_elf(e,a,n)
body=read(START,END-START)
section=e.get_section_by_name('.eh_frame')
cfi=CallFrameInfo(io.BytesIO(section.data()),section['sh_size'],section['sh_addr'],DWARFStructs(little_endian=True,dwarf_format=32,address_size=8),for_eh_frame=True)
require(read(inputs['cie_va'],len(bytes.fromhex(inputs['cie_hex']))).hex()==inputs['cie_hex'],'CIE bytes')
for record in inputs['functions']:
    a,z=record['start'],record['end']
    require(sha(read(a,z-a))==record['body_sha256'],'full function hash')
    f=cfi._parse_entry_at(record['fde_va']-section['sh_addr'])
    require((f['initial_location'],f['address_range'])==(a,z-a),'full FDE extent')
    require(rows(f)==record['cfi'],'target CFI rules')
    require(read(record['fde_va'],len(bytes.fromhex(record['fde_hex']))).hex()==record['fde_hex'],'FDE bytes')
relative={r['r_offset']:r['r_addend'] for r in e.get_section_by_name('.rela.dyn').iter_relocations() if r['r_info_type']==8}
for b in inputs['bindings']:
    if b['kind']==9: require(relative[b['address']]==b['addend'],'ELF helper binding')
    else: require(read(b['address'],len(b['data'])).decode()==b['data'],'target constant')
for helper in inputs['helpers']:
    r=helper['record'];candidate=bytes.fromhex(helper['candidate_hex'])
    require(sha(candidate)==r['source']['body_sha256']==r['target_body_sha256'],'focused helper source digest')
    require(candidate==read(r['start'],r['end']-r['start']),'complete helper comparison')
cs=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
edges=[]
for r in inputs['functions'][1:]:
    for ins in cs.disasm(read(r['start'],r['end']-r['start']),r['start']):
        if ins.mnemonic in ('call','jmp'):
            edges.append(dict(owner=hex(r['start']),address=hex(ins.address),bytes=ins.bytes.hex(),mnemonic=ins.mnemonic,operands=ins.op_str))
require(edges==inputs['helper_control_transfers'],'helper control transfers')
version=subprocess.check_output(['rustc','--version'],text=True).strip()
require(version=='rustc 1.95.0 (59807616e 2026-04-14)','pinned compiler')
with tempfile.TemporaryDirectory(prefix='.replay-',dir=HERE) as temp:
    temp=Path(temp); objects=[]
    for i in range(2):
        path=temp/f'probe{i}.o'
        subprocess.run(['rustc','--edition=2021','-O','--emit=obj','probe.rs','-o',str(path)],cwd=HERE,check=True)
        objects.append(path.read_bytes())
    require(objects[0]==objects[1],'two deterministic builds')
    obj=ELFFile(io.BytesIO(objects[0]));source=obj.get_section_by_name('.text.recovered').data()
    require(len(source)==len(body)==180,'whole source extent')
    relsection=obj.get_section_by_name('.rela.text.recovered');symtab=obj.get_section(relsection['sh_link']);relocs=[]
    for r in relsection.iter_relocations():
        sym=symtab.get_symbol(r['r_info_sym']);data=None
        if r['r_info_type']==2:
            data=obj.get_section(sym['st_shndx']).data()[sym['st_value']:sym['st_value']+sym['st_size'] or None].decode()
        relocs.append(dict(offset=r['r_offset'],kind=r['r_info_type'],addend=r['r_addend'],name=sym.name,data=data))
    bound=patch(source,relocs,inputs['bindings'],START)
    require(bound==body,'all bytes after explicit relocation binding')
    source_fdes=[f for f in obj.get_dwarf_info().EH_CFI_entries() if isinstance(f,FDE)]
    require(len(source_fdes)==1,'single source FDE')
    require(source_fdes[0]['address_range']==180 and rows(source_fdes[0])==inputs['functions'][0]['cfi'],'source/target CFI equivalence')
    # No masked bytes: every one-byte mutation must fail the complete bound comparison.
    for i in range(len(source)):
        mutant=bytearray(bound);mutant[i]^=1
        reject(lambda:require(mutant==body,'byte corruption'))
    for i in range(5):
        wrong=copy.deepcopy(inputs['bindings']);wrong[i]['address']+=1
        reject(lambda:require(patch(source,relocs,wrong,START)==body,'binding corruption'))
    wrong=copy.deepcopy(inputs['functions'][0]['cfi']);wrong[1]['cfa'][1]+=8
    reject(lambda:require(rows(source_fdes[0])==wrong,'CFI corruption'))
    reject(lambda:require(len(source[:-1])==END-START,'truncated extent'))
    tests=temp/'tests'
    subprocess.run(['rustc','--edition=2021','-O','--test','probe.rs','-o',str(tests)],cwd=HERE,check=True)
    testlog=subprocess.check_output([str(tests),'--nocapture'],text=True)
    mutants=[('lower-flag','flags & 0x2000000','flags & 0x1000000'),('upper-table','b"0123456789ABCDEF"','b"0123456789abcdef"'),('shift','n >>= 4','n >>= 5'),('prefix','pad(f, true, "0x"','pad(f, true, "0X"')]
    rejected=[]; mutant_logs={}
    for name,old,new in mutants:
        text=(HERE/'probe.rs').read_text(encoding="utf-8");require(old in text,'mutant site')
        m=temp/'mutant.rs';m.write_text(text.replace(old,new,1), encoding="utf-8")
        subprocess.run(['rustc','--edition=2021','-O','--test',str(m),'-o',str(tests)],check=True)
        run=subprocess.run([str(tests)],stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True)
        require(run.returncode!=0,'semantic mutant survived: '+name);rejected.append(name); mutant_logs[name]=run.stdout.replace(str(temp),'<temporary-build>')
    report=dict(target_sha256=DIGEST,start=hex(START),end=hex(END),compiler=version,capstone=capstone.__version__,pyelftools=elftools.__version__,source_length=len(source),raw_equal_bytes=sum(a==b for a,b in zip(source,body)),bound_equal_bytes=len(body),masks=[],relocations=relocs,source_sha256=sha(source),bound_sha256=sha(bound),two_builds_identical=True,cfi_equal=True,byte_corruptions_rejected=180,binding_corruptions_rejected=5,cfi_corruptions_rejected=1,truncation_rejected=True,semantic_mutants_rejected=rejected,semantic_mutant_logs=mutant_logs,rust_tests=testlog,helpers=[dict(start=hex(h['record']['start']),length=h['record']['end']-h['record']['start'],status='retained licensed candidate revalidated; transitive closure not claimed') for h in inputs['helpers']],captured_binary_executed=False)
    print(json.dumps(report,indent=2))
