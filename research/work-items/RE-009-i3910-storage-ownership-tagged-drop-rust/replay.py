#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Authenticate/static-compare #115; execute only independently compiled tests."""
import hashlib, importlib.util, json, os, subprocess, sys, tempfile
from pathlib import Path
sys.dont_write_bytecode=True
HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[2]
sys.path.insert(0,str(ROOT/'tools'))
from elf_index import sections
from fde_extents import eh_frame_records
from elftools.elf.elffile import ELFFile
import capstone
SHA='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
def digest(b):return hashlib.sha256(b).hexdigest()
def run(args):return subprocess.check_output(args,stderr=subprocess.STDOUT,text=True)
def main():
    assert not sys.argv[1:]
    data=(ROOT/'artifacts/node/115/hl-node').read_bytes();assert digest(data)==SHA
    secs=sections(data);_,fdes=eh_frame_records(data,secs)
    f=next(f for f in fdes if f['start']==0x2308f50);assert f['end']==0x2309021
    def read(a,n):
        s=next(s for s in secs if s['type']!=8 and s['address']<=a and a+n<=s['address']+s['size'])
        o=s['offset']+a-s['address'];return data[o:o+n]
    target=read(f['start'],209)
    # Immutable predecessor supplies exact independently reviewed callback,
    # LSDA, allocator slot and direct-parent edge contracts, re-read from ELF.
    prior=ROOT/'research/work-items/RE-009-i3910-storage-ownership-box194-unwind/replay.py'
    spec=importlib.util.spec_from_file_location('prior_contract',prior)
    mod=importlib.util.module_from_spec(spec);spec.loader.exec_module(mod)
    rec,_=mod.collect();mod.controls(rec)
    md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
    ins=list(md.disasm(target,f['start']));assert sum(i.size for i in ins)==209
    raw='\n'.join(f'{i.address:#x}\t{i.bytes.hex()}\t{i.mnemonic} {i.op_str}'.rstrip() for i in ins)+'\n'
    assert raw==(HERE/'target.tsv').read_text(encoding="utf-8")
    print('target sha256:',SHA,'helper:',digest(target),'extent:',209)
    print(run(['rustc','--version','--verbose']).strip())
    work=ROOT/'work';work.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='storage-tagged-',dir=work) as temp:
        temp=Path(temp);objects=[]
        for build in ('first','second'):
            d=temp/build;d.mkdir()
            # Identical basename, different absolute paths; no source embedding.
            (d/'helper.rs').write_bytes((HERE/'helper.rs').read_bytes())
            (d/'tests.rs').write_bytes((HERE/'tests.rs').read_bytes())
            obj=d/'helper.o'
            run(['rustc','--edition=2021','--crate-type=lib','--emit=obj','-C','opt-level=3','-C','panic=unwind',str(d/'helper.rs'),'-o',str(obj)])
            objects.append(obj.read_bytes())
            for opt in ('0','3'):
                exe=d/f'test{opt}'
                run(['rustc','--edition=2021','--test','-C',f'opt-level={opt}','-C','panic=unwind',str(d/'tests.rs'),'-o',str(exe)])
                print(build,'opt'+opt,run([str(exe),'--test-threads=1']).strip())
        assert objects[0]==objects[1]
        with (temp/'first/helper.o').open('rb') as stream:
            elf=ELFFile(stream)
            bodies=[(s.name,s.data()) for s in elf.iter_sections() if s.name.startswith('.text.') and s.data()]
            mainbody=next(b for n,b in bodies if n=='.text.tagged_drop')
            rel=[]
            for s in elf.iter_sections():
                if s['sh_type']=='SHT_RELA' and s.name.startswith('.rela.text.'):
                    syms=elf.get_section(s['sh_link'])
                    for r in s.iter_relocations():
                        sym=syms.get_symbol(r['r_info_sym']);rel.append([s.name,r['r_offset'],r['r_info_type'],sym.name or elf.get_section(sym['st_shndx']).name,r['r_addend']])
        output=run(['objdump','-dr','-Mintel',str(temp/'first/helper.o')])
        output='\n'.join(x.rstrip() for x in output.replace(str(temp/'first/helper.o'),'helper.o').splitlines())+'\n'
        assert output==(HERE/'source-disassembly.txt').read_text(encoding="utf-8")
        measured={'target_length':209,'target_sha256':digest(target),'object_sha256':digest(objects[0]),
          'source_bodies':[{'section':n,'length':len(b),'sha256':digest(b)} for n,b in bodies],
          'raw_equal':target==mainbody,'normalization':'none','relocations':rel}
        expected=json.loads((HERE/'comparison.json').read_text(encoding="utf-8"));assert measured==expected,(measured,expected)
        print(json.dumps(measured,sort_keys=True))
        # Compile genuine source mutations; each must fail the same tests.
        source=(HERE/'helper.rs').read_text(encoding="utf-8")
        mutants={
          'wrong-tag':('match word & 3 {','match (word ^ 2) & 3 {'),
          'wrong-flags':('align <= size && align <= 16','align <= size || align <= 16'),
          'missing-unwind-release':('let size = (*self.metadata).size;','if std::thread::panicking() { return; }\n            let size = (*self.metadata).size;'),
          'wrong-wrapper-size':('self.wrapper.cast(), 24, 0','self.wrapper.cast(), 16, 0'),
        }
        # Wrong tag is checked only on valid tag-1 fixtures: no arbitrary
        # integer is dereferenced by the deliberately corrupted candidate.
        for name,(old,new) in mutants.items():
            d=temp/name;d.mkdir();assert source.count(old)==1
            (d/'helper.rs').write_text(source.replace(old,new), encoding="utf-8")
            (d/'tests.rs').write_bytes((HERE/'tests.rs').read_bytes())
            exe=d/'tests';run(['rustc','--edition=2021','--test','-C','opt-level=3',str(d/'tests.rs'),'-o',str(exe)])
            p=subprocess.run([str(exe),'--test-threads=1','all_cleanup_paths_and_boundaries'],stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True)
            assert p.returncode==101,(name,p.returncode,p.stdout)
            print('rejected compiled mutant:',name,'exit',p.returncode)
        print('PASS: two path-independent builds; 4 test runs; 2112 cleanup cases/run; 4 compiled mutation controls')
        print('LIMIT: complete source helper, unequal machine-code extents; no target execution or identity credit')
if __name__=='__main__':main()
