#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
import hashlib, importlib.util, json, subprocess, sys, tempfile
from pathlib import Path
sys.dont_write_bytecode=True
HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[2]
from elftools.elf.elffile import ELFFile

def sha(b): return hashlib.sha256(b).hexdigest()
def run(args):
    p=subprocess.run(args,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True)
    if p.returncode: raise RuntimeError(p.stdout)
    return p.stdout
def save_or_check(name,value):
    path=HERE/name
    if '--record' in sys.argv: path.write_text(value, encoding="utf-8")
    else: assert path.read_text(encoding="utf-8")==value,name

def main():
    assert sys.argv[1:] in ([],['--record'])
    prior=ROOT/'research/work-items/RE-009-i3910-storage-ownership-nested352'
    spec=importlib.util.spec_from_file_location('prior',prior/'verify.py')
    mod=importlib.util.module_from_spec(spec);spec.loader.exec_module(mod)
    data=(ROOT/'artifacts/node/115/hl-node').read_bytes()
    records,raw,targets=mod.collect(data)
    assert records==json.loads((prior/'records.json').read_text(encoding="utf-8"))
    assert raw==(prior/'instructions.tsv').read_text(encoding="utf-8")
    print('prior static controls:',json.dumps(mod.controls(records,targets),sort_keys=True))
    target=mod.read(data,mod.sections(data),0x230d060,379)
    save_or_check('target.tsv','\n'.join(raw.splitlines()[:next(i for i,s in enumerate(raw.splitlines()) if s.startswith('0x2311590'))])+'\n')
    version=run(['rustc','--version','--verbose']);assert 'rustc 1.95.0' in version
    print(version.strip());print(run(['objdump','--version']).splitlines()[0])
    print('capstone',mod.capstone.__version__)
    with tempfile.TemporaryDirectory(dir=ROOT/'work',prefix='parent352-') as temp:
        temp=Path(temp);objects=[]
        for label in ('a','b'):
            d=temp/label;d.mkdir()
            for name in ('helper.rs','tests.rs'): (d/name).write_bytes((HERE/name).read_bytes())
            obj=d/'helper.o'
            run(['rustc','--edition=2021','--crate-type=lib','--emit=obj','-C','opt-level=3','-C','panic=unwind',str(d/'helper.rs'),'-o',str(obj)])
            objects.append(obj.read_bytes())
            for opt in ('0','3'):
                exe=d/f'test{opt}'
                run(['rustc','--edition=2021','--test','-C',f'opt-level={opt}','-C','panic=unwind',str(d/'tests.rs'),'-o',str(exe)])
                print(label,opt,run([str(exe),'--test-threads=1']).strip())
        assert objects[0]==objects[1]
        obj=temp/'a/helper.o'
        with obj.open('rb') as stream:
            elf=ELFFile(stream)
            bodies=[(s.name,s.data()) for s in elf.iter_sections() if s.name.startswith('.text.') and s.data()]
            mainbody=next(b for n,b in bodies if n=='.text.parent_cleanup')
            rel=[]
            for s in elf.iter_sections():
                if s['sh_type']=='SHT_RELA':
                    syms=elf.get_section(s['sh_link'])
                    for r in s.iter_relocations():
                        sym=syms.get_symbol(r['r_info_sym'])
                        name=sym.name or (elf.get_section(sym['st_shndx']).name if isinstance(sym['st_shndx'],int) else str(sym['st_shndx']))
                        rel.append([s.name,r['r_offset'],r['r_info_type'],name,r['r_addend']])
        comparison=dict(target_va='0x230d060',target_length=379,target_sha256=sha(target),
          object_sha256=sha(objects[0]),raw_equal=target==mainbody,normalization='none',
          source_bodies=[dict(section=n,length=len(b),sha256=sha(b)) for n,b in bodies],relocations=rel)
        save_or_check('comparison.json',json.dumps(comparison,indent=2)+'\n')
        out=run(['objdump','-dr','-Mintel',str(obj)]).replace(str(obj),'helper.o')
        save_or_check('source-disassembly.txt','\n'.join(s.rstrip() for s in out.splitlines())+'\n')
        print('comparison:',json.dumps(comparison,sort_keys=True))
        source=(HERE/'helper.rs').read_text(encoding="utf-8")
        mutations={
          'wrong-tag-width':('match *(p as *const u8)', 'match *p', 'all_byte_tags'),
          'unsigned-first':('(first_size as isize) > 0','first_size != 0','buffers_and_dual_order'),
          'wrong-second-niche':('selector != 0 && selector != 2','selector != 0','buffers_and_dual_order'),
          'wrong-helper-offset':('15 => nested_cleanup(p.add(2))','15 => nested_cleanup(p.add(1))','all_byte_tags'),
          'missing-49':('q < 38 || q == 49','q < 38','niche_boundaries_and_nested_unwind'),
          'wrong-flags':('align <= size && align <= 16','align <= size || align <= 16','dynamic_paths'),
          'missing-unwind-release':('let size = (*self.metadata).size;','if std::thread::panicking() {return;} let size = (*self.metadata).size;','dynamic_paths'),
        }
        for name,(old,new,test) in mutations.items():
            d=temp/name;d.mkdir();assert source.count(old)==1
            (d/'helper.rs').write_text(source.replace(old,new), encoding="utf-8");(d/'tests.rs').write_bytes((HERE/'tests.rs').read_bytes())
            exe=d/'tests';run(['rustc','--edition=2021','--test','-C','opt-level=3',str(d/'tests.rs'),'-o',str(exe)])
            p=subprocess.run([str(exe),'--test-threads=1',test],stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True)
            assert p.returncode==101,(name,p.returncode,p.stdout)
            print('rejected compiled mutation:',name,'exit 101')
    print('PASS: two identical objects; four five-test runs; seven compiled mutations rejected')
    print('LIMIT: unequal extents, external child/allocator unresolved; no target execution or identity credit')
if __name__=='__main__':main()
