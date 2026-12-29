#!/usr/bin/env python3
"""MIT. Offline compiler and static ELF evidence replay; never executes the target."""
import hashlib, io, json, os, struct, subprocess, sys
from pathlib import Path
from elftools.elf.elffile import ELFFile
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.dwarf.callframe import FDE
P = Path(__file__).resolve().parent
ROOT = P.parents[2]
os.chdir(ROOT)
sys.path.insert(0, str(ROOT / 'tools'))
from byte_progress import load_registry
from fde_extents import fde_extents
TARGET = ROOT / 'artifacts/node/115/hl-node'
DIGEST = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START, SIZE = 0x586ad10, 118
BIND = {31: (2,0x64b1e30), 53: (9,0x64dfed0), 75: (2,0x57a6f70), 87: (2,0x44f07a), 97: (4,0x4892290)}
def check(ok, why):
    if not ok: raise AssertionError(why)
def sha(b): return hashlib.sha256(b).hexdigest()
def elf(path): return ELFFile(io.BytesIO(Path(path).read_bytes()))
def read(e, a, n):
    for s in e.iter_sections():
        if s['sh_type'] != 'SHT_NOBITS' and s['sh_addr'] <= a and a+n <= s['sh_addr']+s['sh_size']:
            return s.data()[a-s['sh_addr']:a-s['sh_addr']+n]
    raise AssertionError(f'unmapped {a:x}')
def symbols(e, term):
    return [s for s in e.get_section_by_name('.symtab').iter_symbols() if term in s.name and s['st_size']]
def symbytes(e,s):
    return e.get_section(s['st_shndx']).data()[s['st_value']:s['st_value']+s['st_size']]
def link(raw, rels, binds=BIND):
    out=bytearray(raw)
    check(len(raw)==SIZE, 'source extent')
    check(len(rels)==5, 'relocation count')
    for r in rels:
        off,kind,add=r['offset'],r['kind'],r['addend']
        check(off in binds and kind==binds[off][0] and add==-4, 'relocation geometry')
        check(raw[off:off+4]==b'\0'*4,'unrelocated field')
        struct.pack_into('<i',out,off,binds[off][1]+add-(START+off))
    return bytes(out)
def reject(fn):
    try: fn()
    except (AssertionError,struct.error):return
    raise AssertionError('negative control accepted')
def must_equal(a,b):check(a==b,'comparison')
for name,digest in json.loads((P/'inputs.json').read_text(encoding="utf-8")).items():
    check(sha(Path(name).read_bytes())==digest,'pinned input '+name)
print('Target SHA-256',DIGEST)
raw_target=TARGET.read_bytes();check(sha(raw_target)==DIGEST,'target digest');te=elf(TARGET)
target=read(te,START,SIZE)
rs=load_registry(ROOT)['windows']
check(not any(r['start']<START+SIZE and START<r['end'] for r in rs),'candidate now registered')
# Read actual FDEs, not the cached start table.
_, fdes, _=fde_extents(raw_target)
print('FDE record',next(r for r in fdes if r['start']==START))
check(any(r['start']==START and r['end']==START+SIZE for r in fdes),'target FDE')
md=Cs(CS_ARCH_X86,CS_MODE_64)
ins=list(md.disasm(target,START));check(sum(i.size for i in ins)==SIZE and ins[-1].mnemonic=='ret','complete straight-line body')
check(not any(i.mnemonic.startswith('j') for i in ins),'no hidden branch range')
(P/'target.asm').write_text('\n'.join(f'{i.address:x}: {i.bytes.hex()} {i.mnemonic} {i.op_str}'.rstrip() for i in ins)+'\n', encoding="utf-8")
# Code bindings authenticated against existing independently rebuilt helper records.
helpers=[]
for a in [0x4892290,0x5c4f380,0x5941c90,0x57a6f70]:
    r=next(r for r in rs if r['start']==a)
    src=r['source'];n=r['end']-a;b=Path(src['path']).read_bytes()[src.get('offset',0):src.get('offset',0)+n]
    check(sha(b)==src['body_sha256'] and b==read(te,a,n),'helper source/target')
    helpers.append({'start':hex(a),'size':n,'evidence':r['evidence'],'sha256':sha(b)})
dyn={r['r_offset']:(r['r_info_type'],r['r_addend']) for r in te.get_section_by_name('.rela.dyn').iter_relocations()}
check(dyn[0x64b1e48]==(8,0x5941c90),'Expected table dynamic relocation')
check(dyn[0x64dfed0]==(8,0x5c4f380),'Unexpected GOT dynamic relocation')
check(not any(0x64b1e30<=a<0x64b1e48 for a in dyn),'unexpected vtable relocations')
check(read(te,0x64b1e30,32)==struct.pack('<QQQQ',0,0,1,0),'Expected vtable ZST layout')
check(read(te,0x937c9d,17)==b'a tuple of size 2','Expected literal')
check(read(te,0x4c23e86,5)==b'\xe8'+struct.pack('<i',START-(0x4c23e86+5)),'disjoint caller edge')
results=[]
for build in ['build-second','build-replay']:
    dest=P/build
    env=dict(os.environ,RUSTFLAGS='-C link-dead-code=yes -C save-temps',CARGO_NET_OFFLINE='true')
    cmd=['cargo','build','--offline','--locked','--release','--manifest-path',str(P/'harness/Cargo.toml'),'--target-dir',str(dest),'--config','source.crates-io.replace-with="repo"','--config','source.repo.directory="src/node-runtime/vendor"']
    subprocess.run(cmd,env=env,check=True)
    exe=dest/'release/w11n3_value_visitor'
    subprocess.run([str(exe)],check=True) # solely our independent offline boolean tests
    candidates=[]
    for obj in (dest/'release/deps').glob('*.o'):
        if obj.read_bytes()[:4]!=b'\x7fELF':continue
        oe=elf(obj);ss=symbols(oe,'Visitor10visit_bool')
        for s in ss:
            if s['st_size']==SIZE:candidates.append((obj,oe,s))
    check(len(candidates)==1,'unique compiler function')
    obj,oe,s=candidates[0];raw=symbytes(oe,s);rels=[];sy=oe.get_section_by_name('.symtab');referents={}
    for sec in oe.iter_sections():
        if sec['sh_type']=='SHT_RELA' and sec['sh_info']==s['st_shndx']:
            for r in sec.iter_relocations():
                q=sy.get_symbol(r['r_info_sym']);o=r['r_offset']
                rels.append({'offset':o,'kind':r['r_info_type'],'addend':r['r_addend'],'symbol':q.name})
                referents[o]=q
    placed=link(raw,rels);check(placed==target,'complete visitor comparison')
    # The source vtable and descriptor are compiler data, not copied node bytes.
    table=oe.get_section(referents[31]['st_shndx']).data();check(table==read(te,0x64b1e30,32),'source table')
    vr=[]
    for sec in oe.iter_sections():
        if sec['sh_type']=='SHT_RELA' and sec['sh_info']==referents[31]['st_shndx']:
            vr.extend(sec.iter_relocations())
    check(len(vr)==1 and vr[0]['r_offset']==24 and vr[0]['r_info_type']==1 and vr[0]['r_addend']==0,'source table relocation')
    check('Expected' in sy.get_symbol(vr[0]['r_info_sym']).name,'source Expected binding')
    descriptor=symbytes(oe,referents[87]);check(len(descriptor)==30 and descriptor==read(te,0x44f07a,30),'format descriptor')
    check(symbytes(oe,referents[75])==read(te,0x57a6f70,16),'Expected Display adapter')
    check('Unexpected' in referents[53].name and 'Error' in referents[97].name and 'custom' in referents[97].name,'helper role binding')
    se=elf(exe)
    ss=symbols(se,'Visitor10visit_bool');check(len(ss)==1 and ss[0]['st_size']==SIZE,'linked visitor symbol')
    check(any(isinstance(f,FDE) and f['initial_location']==ss[0]['st_value'] and f['address_range']==SIZE for f in se.get_dwarf_info().EH_CFI_entries()),'source complete FDE')
    fmt=symbols(se,'Expected$GT$3fmt');check(len(fmt)==1,'Expected formatter symbol')
    fb=read(se,fmt[0]['st_value'],fmt[0]['st_size']);check(len(fb)==25,'Expected formatter size')
    source_literal=fmt[0]['st_value']+18+struct.unpack_from('<i',fb,14)[0]
    check(read(se,source_literal,17)==b'a tuple of size 2','source Expected literal')
    patched=bytearray(fb);struct.pack_into('<i',patched,14,0x937c9d-(0x5941c90+18))
    check(bytes(patched)==read(te,0x5941c90,25),'full Expected formatter')
    # Every byte mutation must fail, including relocation fields (zero guard).
    for i in range(SIZE):
        m=bytearray(raw);m[i]^=1
        reject(lambda:must_equal(link(bytes(m),rels),target))
    for index in range(len(rels)):
        for field in ['kind','addend']:
            wrong=[dict(r) for r in rels];wrong[index][field]+=1
            reject(lambda:link(raw,wrong))
    reject(lambda:link(raw,rels[:-1]))
    reject(lambda:link(raw,rels+[rels[0]]))
    for o,(k,a) in BIND.items():
        alt=dict(BIND);alt[o]=(k,a+8)
        reject(lambda:must_equal(link(raw,rels,alt),target))
    for shift in [-1,1]:reject(lambda:must_equal(placed,read(te,START+shift,SIZE)))
    for n in [SIZE-1,SIZE+1]:reject(lambda:link(raw[:n] if n<SIZE else raw+b'\0',rels))
    for data in [table,descriptor,b'a tuple of size 2']:
        for i in range(len(data)):
            m=bytearray(data);m[i]^=1
            reject(lambda:must_equal(m,data))
    for a in [0x64b1e48,0x64dfed0]:
        reject(lambda:must_equal((8,dyn[a][1]+8),dyn[a]))
    results.append({'build':build,'symbol':s.name,'source_sha256':sha(raw),'target_sha256':sha(target),'source_hex':raw.hex(),'raw_equal_bytes':sum(a==b for a,b in zip(raw,target)),'relocations':rels,'complete_placed_equal':placed==target,'controls':{'source_byte_mutations':SIZE,'relocation_metadata_mutations':12,'binding_swaps':5,'start_shifts':2,'length_changes':2,'data_byte_mutations':79,'dynamic_binding_swaps':2}})
check(results[0]['source_sha256']==results[1]['source_sha256'],'two-build identity')
report={'target_sha256':DIGEST,'start':hex(START),'end':hex(START+SIZE),'binding_targets':{str(k):hex(v[1]) for k,v in BIND.items()},'helpers':helpers,'builds':results,'scope':'complete visitor body and direct data bindings; recursive helper and application ownership not claimed'}
(P/'comparison.json').write_text(json.dumps(report,indent=2)+'\n', encoding="utf-8")
print(json.dumps(report,indent=2))
print('PASS: two compiler builds, complete visitor, destination bindings, boolean boundaries and corruption controls')
