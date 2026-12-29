#!/usr/bin/env python3
"""Static target inspection and independent Rust tests only. MIT. No required args."""
import hashlib,io,json,shutil,struct,subprocess,tempfile
from pathlib import Path
import capstone
from elftools.elf.elffile import ELFFile
HERE=Path(__file__).resolve().parent
ROOT=next(p for p in HERE.parents if (p/'artifacts/node/115/hl-node').is_file())
OBS=json.loads((HERE/'observations.json').read_text(encoding="utf-8"))
MD=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64);MD.detail=True

def require(ok,message):
    if not ok: raise RuntimeError(message)
def sha(b):return hashlib.sha256(b).hexdigest()
def run(args,cwd=None,success=True):
    r=subprocess.run(args,cwd=cwd,text=True,stdout=subprocess.PIPE,stderr=subprocess.STDOUT)
    require((r.returncode==0)==success,f'command exit {r.returncode}: {args}\n{r.stdout}')
    return r.stdout

def elf(b):return ELFFile(io.BytesIO(b))
def read(e,a,n):
    for s in e.iter_segments():
        if s['p_type']=='PT_LOAD' and s['p_vaddr']<=a and a+n<=s['p_vaddr']+s['p_filesz']:
            o=a-s['p_vaddr'];return s.data()[o:o+n]
    raise RuntimeError(f'unmapped {a:#x}+{n}')
def semantic(b):
    start=OBS['functions'][0]['start'];end=OBS['functions'][0]['end']
    ins=list(MD.disasm(b,start));by={i.address:i for i in ins}
    require(sum(i.size for i in ins)==end-start,'complete decode')
    for a,(mn,op) in OBS['anchors'].items():
        i=by.get(int(a));require(i is not None and (i.mnemonic,i.op_str)==(mn,op),f'semantic anchor {a}')
    edges=[]
    for i in ins:
        if i.group(capstone.CS_GRP_JUMP) and i.operands[0].type==capstone.x86.X86_OP_IMM:
            dest=i.operands[0].imm
            require(dest in by,'branch outside decoded reader');edges.append([i.address,dest])
    return edges

def object_record(path):
    e=elf(path.read_bytes());tab=e.get_section_by_name('.symtab');sym=tab.get_symbol_by_name('vote_reader')[0]
    sec=e.get_section(sym['st_shndx']);start=sym['st_value'];body=sec.data()[start:start+sym['st_size']]
    rel=[]
    for s in e.iter_sections():
        if s['sh_type']=='SHT_RELA' and s['sh_info']==sym['st_shndx']:
            symbols=e.get_section(s['sh_link'])
            for r in s.iter_relocations():
                if start<=r['r_offset']<start+len(body):
                    rel.append({'offset':r['r_offset']-start,'type':r['r_info_type'],'symbol':symbols.get_symbol(r['r_info_sym']).name,'addend':r['r_addend']})
    return {'length':len(body),'sha256':sha(body),'relocations':rel,'hex':body.hex()}

def main():
    data=(ROOT/'artifacts/node/115/hl-node').read_bytes();require(sha(data)==OBS['artifact_sha256'],'artifact identity');e=elf(data)
    for f in OBS['functions']:
        require(sha(read(e,f['start'],f['end']-f['start']))==f['body_sha256'],'function digest')
        for k in ['fde','cie']:
            expected=bytes.fromhex(f[k+'_bytes']);require(read(e,f[k],len(expected))==expected,k+' record')
        raw=bytes.fromhex(f['fde_bytes']);require(f['fde']+8+struct.unpack_from('<i',raw,8)[0]==f['start'],'FDE PC-relative start')
        require(struct.unpack_from('<i',raw,12)[0]==f['end']-f['start'],'FDE length')
        require(f['fde']+4-struct.unpack_from('<I',raw,4)[0]==f['cie'],'FDE CIE link')
    for x in OBS['xrefs']:
        raw=read(e,x['va'],5);require(raw.hex()==x['bytes'],'caller bytes')
        require(x['va']+5+struct.unpack_from('<i',raw,1)[0]==0x2666fe0,'caller destination')
    got=[]
    for s in e.iter_sections():
        if s['sh_type']=='SHT_RELA':
            for r in s.iter_relocations():
                if r['r_offset'] in [0x64e5fc0,0x64df4c0]:got.append(dict(r.entry))
    require(got==OBS['dynamic_relocations'],'dynamic call bindings')
    body=read(e,0x2666fe0,341);edges=semantic(body)
    # These change semantic operands, not only a whole-body hash.
    mutations={0x2666fe8:6,0x2666ff5:0,0x266703c:2,0x266704f:0,0x2667068:3,0x2667086:1,0x26670c7:1,0x26670e0:3,0x2667100:3,0x2667122:1}
    for va,offset in mutations.items():
        bad=bytearray(body);bad[va-0x2666fe0+offset]^=1
        try:semantic(bad)
        except RuntimeError:pass
        else:raise RuntimeError(f'accepted target mutation {va:#x}')
    for bad in [body[1:],body[:-1],b'\x90'+body,body+b'\x90']:
        try:semantic(bad)
        except RuntimeError:pass
        else:raise RuntimeError('accepted shifted/truncated extent')
    work=ROOT/'work';work.mkdir(exist_ok=True)
    scratch=Path(tempfile.mkdtemp(prefix='vote-reader-',dir=work))
    objects=[]
    flags=['rustc','+1.95.0','--edition=2024','-C','opt-level=3','-C','debuginfo=0','--remap-path-prefix',f'{scratch}=/replay']
    for name in ['first','different-absolute-path']:
        p=scratch/name;p.mkdir();shutil.copyfile(HERE/'candidate.rs',p/'candidate.rs');shutil.copyfile(HERE/'tests.rs',p/'tests.rs')
        run(flags+['--crate-type=lib','--crate-name','vote_reader','--emit=obj','candidate.rs','-o','candidate.o'],p)
        objects.append(object_record(p/'candidate.o'))
        run(flags+['--test','tests.rs','-o','tests'],p)
        print(run([str(p/'tests'),'--test-threads=1']).strip())
    require(objects[0]==objects[1],'object body or relocation path drift')
    source=(HERE/'candidate.rs').read_text(encoding="utf-8")
    mutations=[('1usize << 63','usize::MAX'),('if pointer != 0 { state[3] }','if pointer != 0 { 0 }'),('0x130','0x128'),('head >= capacity','head > capacity'),('length > available','length >= available + 1_000'),('rows.length >= 2','rows.length > 2'),('rows.length < 21','rows.length < 20'),('rows.length < 21','rows.length < 22'),('release(self)','{}'),('Cursor([2,','Cursor([3,')]
    for n,(old,new) in enumerate(mutations):
        require(old in source,'mutation missing')
        p=scratch/f'mutant-{n}';p.mkdir();(p/'candidate.rs').write_text(source.replace(old,new), encoding="utf-8");shutil.copyfile(HERE/'tests.rs',p/'tests.rs')
        run(flags+['--test','tests.rs','-o','tests'],p)
        run([str(p/'tests'),'--test-threads=1'],success=False)
    result={'target_length':341,'target_sha256':sha(body),'candidate':objects[0],'mode':'extent-mismatch' if objects[0]['length']!=341 else 'unmatched','target_cfg_edges':edges,'target_semantic_mutations_rejected':10,'boundary_controls_rejected':4,'rust_mutants_rejected':len(mutations),'tests_per_build':3,'two_builds_equal':True,'compiler':run(['rustc','+1.95.0','--version']).strip()}
    expected=json.loads((HERE/'comparison.json').read_text(encoding="utf-8"))
    require(result==expected,'comparison drift')
    print(json.dumps({k:v for k,v in result.items() if k not in ['candidate','target_cfg_edges']},indent=2))
    print('PASS: complete reader contract; compiler mismatch retained; no target execution')
if __name__=='__main__':main()
