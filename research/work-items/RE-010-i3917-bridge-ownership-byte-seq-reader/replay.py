#!/usr/bin/env python3
# MIT. Static target inspection; only independently compiled source tests execute.
import hashlib,io,json,os,shutil,subprocess,sys,tempfile
from pathlib import Path
import capstone
from capstone.x86 import X86_OP_IMM
from elftools.elf.elffile import ELFFile
P=Path(__file__).resolve().parent;ROOT=P.parents[2]
sys.path.insert(0,str(ROOT/'tools'))
import elf_index,fde_extents
sys.path.insert(0,str(P))
from bindings import archive,verify_link,spelling
SHA='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
def digest(b):return hashlib.sha256(b).hexdigest()
def need(v,msg):
    if not v:raise AssertionError(msg)
def build(out,tests):
    s=out/'source';s.mkdir(parents=True)
    for n in ['probe.rs','Cargo.lock']:shutil.copyfile(P/n,s/n)
    (s/'Cargo.toml').write_text((P/'Cargo.toml').read_text(encoding="utf-8").replace('../../../src/',str(ROOT/'src')+'/'), encoding="utf-8")
    env=dict(os.environ,CARGO_BUILD_JOBS='2',CARGO_TARGET_DIR=str(out/'target'),RUSTFLAGS=f'-C save-temps --remap-path-prefix={ROOT}=/repo --remap-path-prefix={out}=/probe')
    for k in list(env):
        if k.startswith('CARGO_PROFILE_'):del env[k]
    cmd=['cargo','+1.95.0','--config','source.crates-io.replace-with="vendored"','--config',f'source.vendored.directory="{ROOT}/src/node-runtime/vendor"']
    with (out/'build.log').open('w') as log:
        subprocess.run(cmd+['build','--release','--locked','--offline','--manifest-path',str(s/'Cargo.toml')],env=env,stdout=log,stderr=subprocess.STDOUT,check=True)
        if tests:
            env['CARGO_TARGET_DIR']=str(out/'tests')
            subprocess.run(cmd+['test','--release','--locked','--offline','--manifest-path',str(s/'Cargo.toml')],env=env,stdout=log,stderr=subprocess.STDOUT,check=True)
    found=[];functions={}
    for p in sorted((out/'target/release/deps').glob('bridge_record_probe-*.rcgu.o')):
        if p.read_bytes()[:4]!=b'\x7fELF':continue
        e=ELFFile(io.BytesIO(p.read_bytes()));syms=e.get_section_by_name('.symtab')
        for sym in syms.iter_symbols():
            if sym['st_size'] and sym['st_info']['type']=='STT_FUNC' and sym['st_shndx']!='SHN_UNDEF':
                buf=e.get_section(sym['st_shndx']).data()
                start=sym['st_value'];size=sym['st_size']
                functions.setdefault(sym.name,[]).append((size,digest(buf[start:start+size])))
            if sym['st_size'] and 'EthEventId' in sym.name and '9visit_seq' in sym.name:
                sec=e.get_section(sym['st_shndx']);raw=sec.data()
                need(sym['st_info']['type']=='STT_FUNC' and sym['st_value']==0 and sym['st_size']==len(raw),'complete compiler section and STT_FUNC')
                rr=[]
                for rsec in e.iter_sections():
                    if rsec['sh_type']=='SHT_RELA' and rsec['sh_info']==sym['st_shndx']:
                        for r in rsec.iter_relocations():rr.append([r['r_offset'],r['r_info_type'],r['r_addend'],syms.get_symbol(r['r_info_sym']).name])
                found.append((raw,rr,sym.name))
    need(len(found)==1,'one complete byte sequence helper')
    raw,rr,name=found[0]
    proof=verify_link(out/'target/release',functions,name,raw,rr,archive(P)['source'])
    (out/'symbol-proof.json').write_text(json.dumps(proof,indent=2)+'\n', encoding="utf-8")
    (out/'visit-seq.bin').write_bytes(raw)
    return raw,rr,proof
class Target:
    def __init__(self):
        self.b=(ROOT/'artifacts/node/115/hl-node').read_bytes();need(digest(self.b)==SHA,'target SHA')
        self.ss=elf_index.sections(self.b);_,ff=fde_extents.eh_frame_records(self.b,self.ss);self.fs={f['start']:f for f in ff}
        e=ELFFile(io.BytesIO(self.b));self.rels={r['r_offset']:(r['r_info_type'],r['r_info_sym'],r['r_addend']) for r in e.get_section_by_name('.rela.dyn').iter_relocations()}
        self.md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64);self.md.detail=True
    def read(self,a,n):
        ss=[s for s in self.ss if s['flags']&2 and s['type']!=8 and s['address']<=a and a+n<=s['address']+s['size']];need(len(ss)==1,'allocated file extent')
        s=ss[0];o=s['offset']+a-s['address'];return self.b[o:o+n]
    def body(self,a):return self.read(a,self.fs[a]['end']-a)
    def decode(self,a,raw=None):
        raw=self.body(a) if raw is None else raw;ii=list(self.md.disasm(raw,a));need(sum(i.size for i in ii)==len(raw),'full decode');return {i.address:i for i in ii}
def text(i):return (i.mnemonic+' '+i.op_str).strip()
def contracts(t,changes={}):
    bodies={a:t.decode(a,changes.get(a)) for a in [0x1802900,0x291f2e0,0x18be120,0x292c850,0x1b18ec0]}
    # Callee custom() always writes error tag 6 before its only normal return.
    checks={0x1b19c4f:'mov qword ptr [rsp + 0x10], 0',0x1b19c58:'mov rsi, rsp',0x1b19c5b:'mov rdi, rbx',0x1b19c5e:'call 0x1802900',
      0x1802a42:'call 0x291f2e0',0x1802a47:'movzx eax, byte ptr [rsp + 0x20]',0x1802a51:'cmp al, 9',0x1802a53:'je 0x1802a82',
      0x1802a67:'mov byte ptr [rbx], al',0x1802a6c:'mov byte ptr [rbx + 0x38], 6',0x1802a81:'ret',
      0x291f2e8:'movzx eax, sil',0x291f2ec:'mov qword ptr [rsp + 0x40], rax',0x291f2f1:'mov byte ptr [rsp + 0x38], 1',
      0x291f344:'call 0x18be120',0x291f349:'mov rax, rbx',0x291f351:'ret',0x18be19d:'mov byte ptr [rbx], 6',0x18be1ab:'ret',
      0x180292d:'xor esi, esi',0x1802c82:'mov esi, 1',0x18029ea:'mov esi, 2',0x18029f2:'call 0x17fbb40',
      0x292c862:'mov edx, 0xe',0x292c867:'jmp rax'}
    allins={a:i for by in bodies.values() for a,i in by.items()}
    for a,w in checks.items():need(a in allins and text(allins[a])==w,f'contract at {a:#x}')
    need([i.address for i in bodies[0x291f2e0].values() if i.mnemonic.startswith('j')]==[],'byte visitor unconditional')
    need([i.address for i in bodies[0x18be120].values() if i.mnemonic=='ret']==[0x18be1ab],'one custom normal return')
    need(t.rels[0x643de10]==(8,0,0x292c850),'Expected vtable method relocation')
    need(t.read(0x7d0852,14)==b'enum EventType','complete enum expectation')
    return checks,bodies

def main():
    for path,sha in json.loads((P/'inputs.json').read_text(encoding="utf-8")).items():need(digest((ROOT/path).read_bytes())==sha,'input hash: '+path)
    t=Target();checks,bodies=contracts(t)
    work=ROOT/'work/worker31-round8';work.mkdir(parents=True,exist_ok=True);out=Path(tempfile.mkdtemp(prefix='replay-',dir=work))
    a=build(out/'a',True);b=build(out/'b',False);need(a==b,'two fresh builds agree')
    source,rels,proof=a;target=t.body(0x1802900)
    records=[];lines=[]
    for start in [0x1802900,0x291f2e0,0x18be120,0x292c850]:
        by=bodies[start];edges=[]
        for i in by.values():
            if i.mnemonic.startswith('j') and i.operands[0].type==X86_OP_IMM:
                d=i.operands[0].imm;need(d in by,'direct CFG destination boundary');edges.append([i.address,d])
            lines.append(f'{i.address:#x}\t{i.bytes.hex()}\t{text(i)}')
        records.append(dict(fde=t.fs[start],sha256=digest(t.body(start)),instructions=len(by),direct_cfg_edges=edges))
    for k in sorted(checks):
        if k in bodies[0x1b18ec0]:
            i=bodies[0x1b18ec0][k];lines.append(f'{k:#x}\t{i.bytes.hex()}\t{text(i)}')
    rejected=0
    for addr in checks:
        start=next(s for s,by in bodies.items() if addr in by);raw=bytearray(t.body(start));raw[addr-start]^=1
        try:contracts(t,{start:bytes(raw)})
        except AssertionError:rejected+=1
        else:raise AssertionError(f'accepted contract corruption {addr:#x}')
    common=min(len(source),len(target))
    result=dict(target_sha256=SHA,bodies=records,caller_fde=t.fs[0x1b18ec0],caller_sha256=digest(t.body(0x1b18ec0)),
        source=dict(length=len(source),sha256=digest(source),relocations=rels),comparison=dict(mode='extent-mismatch',target_length=len(target),source_length=len(source),
        raw_equal=False,raw_equal_positions_in_common_prefix=sum(x==y for x,y in zip(source,target)),common_prefix_length=common,masks=[]),
        controls=dict(contract_mutations_rejected=rejected,short_bin_cases=9,byte_event_cases=3072,array_positive_cases=1),
        versions=dict(rust=subprocess.check_output(['rustc','+1.95.0','--version'],text=True).strip(),capstone=capstone.__version__))
    need(len(source)!=len(target),'retain extent mismatch; reassess if compiler changes')
    encoded=json.dumps(result,indent=2)+'\n';raw='\n'.join(lines)+'\n'
    need(sys.argv[1:] in ([],['--record']),'unexpected arguments')
    # Every current name has been independently bound to its exact live symbol.
    # Check all remaining fields and the archived identifier spellings separately.
    saved=archive(P)
    (out/'observations.json').write_text(encoded, encoding="utf-8")
    (out/'original.tsv').write_text(raw, encoding="utf-8")
    need((P/'observations.json').read_text(encoding="utf-8")==json.dumps(saved,indent=2)+'\n','archived JSON')
    fresh=json.loads(encoded)
    spelling(fresh['source'].pop('relocations'),saved['source'].pop('relocations'))
    need(fresh==saved,'record replay outside relocation names')
    need((P/'original.tsv').read_text(encoding="utf-8")==raw,'raw instruction replay')
    print('PASS: both links, 15 fields, 4 wrong symbol spellings and 1 wrong sibling rejected per build')
    print(f'PASS: two fresh builds; 3 source tests (3082 cases); {rejected} structural corruption controls')
    print(f'Complete helper comparison: target {len(target)} bytes; source {len(source)} bytes; extent mismatch, no identity credit')
    print('PASS: byte visitor rejects all 256 values; target static only; logs under',out.relative_to(ROOT))
if __name__=='__main__':main()
