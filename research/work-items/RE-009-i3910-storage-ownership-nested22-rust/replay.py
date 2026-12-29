#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Static authenticated target + independent Rust tests; no captured execution."""
import hashlib, importlib.util, json, subprocess, sys, tempfile
from pathlib import Path
sys.dont_write_bytecode=True
HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[2]
sys.path.insert(0,str(ROOT/'tools'))
from elftools.elf.elffile import ELFFile

def sha(data):return hashlib.sha256(data).hexdigest()
def run(args):return subprocess.check_output(args,stderr=subprocess.STDOUT,text=True)
def saved(name,text):
    if sys.argv[1:]==['--record']:(HERE/name).write_text(text, encoding="utf-8")
    else:assert (HERE/name).read_text(encoding="utf-8")==text,name

def main():
    assert sys.argv[1:] in ([],['--record'])
    prior=ROOT/'research/work-items/RE-009-i3910-storage-ownership-nested352'
    spec=importlib.util.spec_from_file_location('contract',prior/'verify.py')
    m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
    data=(ROOT/'artifacts/node/115/hl-node').read_bytes()
    records,raw,targets=m.collect(data)
    assert records==json.loads((prior/'records.json').read_text(encoding="utf-8"))
    assert raw==(prior/'instructions.tsv').read_text(encoding="utf-8")
    print('target:',m.DIGEST,'static controls:',json.dumps(m.controls(records,targets),sort_keys=True))
    target=m.read(data,m.sections(data),0x2311590,224)
    saved('target.tsv','\n'.join(line for line in raw.splitlines() if 0x2311590<=int(line.split('\t')[0],16)<0x2311670)+'\n')
    version=run(['rustc','--version','--verbose']);assert 'rustc 1.95.0 ' in version
    print(version.strip())
    work=ROOT/'work';work.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='storage-nested22-',dir=work) as td:
        td=Path(td);objects=[]
        for name in ['first','second']:
            d=td/name;d.mkdir()
            for f in ['helper.rs','tests.rs']:(d/f).write_bytes((HERE/f).read_bytes())
            obj=d/'helper.o'
            run(['rustc','--edition=2021','--crate-type=lib','--emit=obj','-C','opt-level=3','-C','panic=unwind',str(d/'helper.rs'),'-o',str(obj)])
            objects.append(obj.read_bytes())
            for opt in ['0','3']:
                exe=d/('test'+opt)
                run(['rustc','--edition=2021','--test','-C','opt-level='+opt,'-C','panic=unwind',str(d/'tests.rs'),'-o',str(exe)])
                print(name,'opt='+opt,run([str(exe),'--test-threads=1']).strip())
        assert objects[0]==objects[1]
        with (td/'first/helper.o').open('rb') as stream:
            elf=ELFFile(stream)
            bodies=[(s.name,s.data()) for s in elf.iter_sections() if s.name.startswith('.text.') and s.data()]
            mainbody=next(b for n,b in bodies if n=='.text.nested_drop')
            rel=[]
            for s in elf.iter_sections():
                if s['sh_type']=='SHT_RELA' and s.name.startswith('.rela.text.'):
                    syms=elf.get_section(s['sh_link'])
                    for r in s.iter_relocations():
                        sym=syms.get_symbol(r['r_info_sym'])
                        rel.append([s.name,r['r_offset'],r['r_info_type'],sym.name or elf.get_section(sym['st_shndx']).name,r['r_addend']])
        asm=run(['objdump','-dr','-Mintel',str(td/'first/helper.o')])
        asm='\n'.join(x.rstrip() for x in asm.replace(str(td/'first/helper.o'),'helper.o').splitlines())+'\n'
        saved('source-disassembly.txt',asm)
        result=dict(target_length=len(target),target_sha256=sha(target),object_sha256=sha(objects[0]),
            source_bodies=[dict(section=n,length=len(b),sha256=sha(b)) for n,b in bodies],
            raw_equal=target==mainbody,normalization='none',relocations=rel)
        saved('comparison.json',json.dumps(result,indent=2)+'\n');print(json.dumps(result,sort_keys=True))
        source=(HERE/'helper.rs').read_text(encoding="utf-8")
        mutations={
            'signed-size':('(size as isize) > 0','size != 0','signed_buffer'),
            'callback-arguments':('*input.add(2), *input.add(3)','*input.add(3), *input.add(2)','tag22_callback_abi'),
            'flags':('align <= size && align <= 16','align <= size || align <= 16','dynamic'),
            'unwind-release':('let size = (*self.metadata).size;','if std::thread::panicking() { return; }\n        let size = (*self.metadata).size;','dynamic'),
            'dynamic-boundary':('24..=36','24..=37','dynamic'),
        }
        for name,(old,new,test) in mutations.items():
            d=td/name;d.mkdir();assert source.count(old)==1
            (d/'helper.rs').write_text(source.replace(old,new), encoding="utf-8");(d/'tests.rs').write_bytes((HERE/'tests.rs').read_bytes())
            exe=d/'tests';run(['rustc','--edition=2021','--test','-C','opt-level=3',str(d/'tests.rs'),'-o',str(exe)])
            p=subprocess.run([str(exe),'--test-threads=1','--exact',test],stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True)
            assert p.returncode==101,(name,p.returncode,p.stdout)
            print('rejected compiled mutant:',name,'exit',p.returncode)
        print('PASS: 2 identical object builds, 4 runs of 6 tests; 6336 dynamic fixtures/run; 5 compiled mutants rejected')
        print('LIMIT: no target execution, no identity credit; callbacks, allocator and production constructors unresolved')
if __name__=='__main__':main()
