#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Offline replay. Runs authored Rust only; never executes the captured target."""
import hashlib,json,os,subprocess,sys,tempfile
from pathlib import Path
sys.dont_write_bytecode=True
from static_compare import compare,digest
HERE=Path(__file__).resolve().parent;ROOT=HERE.parents[2]
MASK=(1<<64)-1

def reference_hash(key,seed,global_seed):
    def folded(a,b):
        low=a*b & MASK; high=a*b >> 64
        return low^high
    return folded(folded(key[1]^global_seed,key[0]^seed)^key[2],key[3]^global_seed)

def fixtures():
    cases=[]
    def add(b,seed,g,growth,key,controls,keys,kind):
        # Scalar oracle scans logical circular groups, independently of SIMD,
        # physical reverse pointers and the Rust bitmask candidate walk.
        h=reference_hash(key,seed,g);expected=None;groups=0
        for n in range(max(1,b//16)):
            pos=(h+8*n*(n+1))&(b-1);groups+=1
            indices=[(pos+lane)&(b-1) for lane in range(min(b,16))]
            matches=[i for i in indices if controls[i]==h>>57 and keys[i]==key]
            if matches:
                expected=f'hit {matches[0]:x} 0';break
            if any(controls[i]==255 for i in indices):
                expected=f'miss {h:x} {int(growth==0):x}';break
        assert expected is not None
        values=[b,seed,g,growth,*key]
        for c,k in zip(controls,keys):values.extend([c,*k])
        cases.append((' '.join(f'{v:x}' for v in values),expected,kind,groups))
    # Every key byte differs alone, every possible slot, small-table mirrors,
    # seed endpoints, tombstones and zero growth on both hits and misses.
    for b in [4,8,16,32,64,128]:
        for seed,g in [(0,0),(MASK,MASK),(0x1020304050607080,0xfedcba9876543210)]:
            key=[0x0123456789abcdef,0xfedcba9876543210,MASK,0x8000000000000001]
            h=reference_hash(key,seed,g);start=h&(b-1)
            for lane in range(min(b,16)):
                index=(start+lane)&(b-1)
                for changed_byte in range(-1,32):
                    row=key.copy()
                    if changed_byte>=0:row[changed_byte//8]^=1<<((changed_byte%8)*8)
                    for growth in (0,1):
                        controls=[255]*b;keys=[[0,0,0,0] for _ in range(b)]
                        controls[index]=h>>57;keys[index]=row
                        # Other controls may be DELETED; they never match EMPTY.
                        controls[(index+1)&(b-1)]=128
                        add(b,seed,g,growth,key,controls,keys,'key-byte/hit')
            for c in [128,255]:
                controls=[c]*b;controls[(start-1)&(b-1)]=255
                add(b,seed,g,0,key,controls,[[0]*4 for _ in range(b)],'empty/deleted')
    # Dense full earlier groups force 0,16,48,96 triangular offsets and wrap.
    # Candidate rows share h2 but differ in the last byte, except the hit.
    for b in [32,64,128,256]:
        for start_key in range(128):
            seed=0x123456789abcdef0;g=MASK
            key=[start_key,17,31,43];h=reference_hash(key,seed,g)
            for depth in range(b//16):
                for hit in (False,True):
                    controls=[255]*b;keys=[[0]*4 for _ in range(b)]
                    for n in range(depth+1):
                        pos=(h+8*n*(n+1))&(b-1)
                        for lane in range(16):
                            index=(pos+lane)&(b-1)
                            controls[index]=h>>57;keys[index]=[key[0],key[1],key[2],key[3]^(1<<63)]
                    final=(h+8*depth*(depth+1)+15)&(b-1)
                    controls[final]=255
                    if hit:
                        index=(final-1)&(b-1);keys[index]=key.copy()
                    add(b,seed,g,0,key,controls,keys,'deep-hit' if hit else 'deep-miss')
    for b in [4,8,16,32,64,128]:
        for key in [[0,0,0,0],[0,0,MASK,1]]:
            h=reference_hash(key,0,0);assert h>>57 in (0,127)
            for growth in (0,1):
                for hit in (False,True):
                    controls=[255]*b;keys=[[0]*4 for _ in range(b)]
                    if hit:
                        index=h&(b-1);controls[index]=h>>57;keys[index]=key.copy()
                    add(b,0,0,growth,key,controls,keys,'h2-boundary')
    # Mask-zero empty singleton: no row candidate may be dereferenced before
    # infallible reserve. The driver supplies a readable EMPTY group.
    for seed,g in [(0,0),(MASK,MASK),(1,MASK),(MASK,1)]:
        add(1,seed,g,0,[0,1,MASK,1<<63],[255],[[0]*4],'empty-singleton')
    return cases

def run(cmd,**kw):
    p=subprocess.run(cmd,cwd=ROOT,text=True,capture_output=True,**kw)
    if p.returncode:
        sys.stderr.write(p.stderr)
        p.check_returncode()
    return p
def build(folder,source):
    (folder/'entry.rs').write_text(source, encoding="utf-8");(folder/'driver.rs').write_text((HERE/'driver.rs').read_text(encoding="utf-8"), encoding="utf-8")
    flags=['rustc','--edition=2024','-O','-C','codegen-units=1','--remap-path-prefix',str(folder)+'=entry-packet']
    run(flags+['--crate-type=lib','--emit=obj',str(folder/'entry.rs'),'-o',str(folder/'entry.o')])
    run(flags+[str(folder/'driver.rs'),'-o',str(folder/'driver')])
    return folder/'entry.o',folder/'driver'

def main():
    import resource
    resource.setrlimit(resource.RLIMIT_CORE,(0,0))
    version=run(['rustc','--version']).stdout.strip();assert version.startswith('rustc 1.95.0 ')
    cases=fixtures();input_data='\n'.join(c[0] for c in cases)+'\n';expected='\n'.join(c[1] for c in cases)+'\n'
    source=(HERE/'entry.rs').read_text(encoding="utf-8");(ROOT/'work').mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='entry33-',dir=ROOT/'work') as temp:
        temp=Path(temp);first=temp/'first';second=temp/'different';first.mkdir();second.mkdir()
        obj,exe=build(first,source);obj2,exe2=build(second,source)
        assert obj.read_bytes()==obj2.read_bytes();assert exe.read_bytes()==exe2.read_bytes()
        static,raw=compare(ROOT,obj)
        # Alter authored object bytes in memory-sized copies only. Relocations,
        # symbol size, decoded extent and instruction count remain unchanged.
        # This tests structural checks beyond the unequal-extent guard.
        from elftools.elf.elffile import ELFFile
        with obj.open('rb') as f:
            code_offset=ELFFile(f).get_section_by_name('.text.storage_entry')['sh_offset']
        structural_controls=[]
        for name,offset,old,new in [('h2',0x40,57,56),('seed-offset',0x1f,32,24),
                ('candidate-branch',0x7c,0x74,0x75),('row-stride',0x8e,0x98,0xa0),
                ('probe-step',0xe5,16,8),('reserve-amount',0x139,1,2)]:
            mutated=bytearray(obj.read_bytes());assert mutated[code_offset+offset]==old
            mutated[code_offset+offset]=new
            path=temp/(name+'.o');path.write_bytes(mutated)
            try:compare(ROOT,path)
            except (AssertionError,KeyError):structural_controls.append(name)
            else:raise AssertionError('same-extent structural mutation survived: '+name)
        result=run([str(exe)],input=input_data,timeout=60).stdout
        assert result==expected
        controls=[]
        for name,old,new in [
            ('h2-bit','hash >> 57','hash >> 56'),
            ('stride','index * 104','index * 96'),
            ('empty-is-deleted','_mm_set1_epi8(-1)','_mm_set1_epi8(-128)'),
            ('reserve-on-hit','out.write(0);','out.write(0); storage_reserve(table, 1, &raw const (*table).seed, 1);'),
            ('missing-reserve','if (*table).growth == 0','if (*table).growth == usize::MAX'),
            ('key-last-word','if *row_key == *key','if (&*row_key)[0..3] == (&*key)[0..3]'),
            ('output-tail','out.write(0);','out.write(0); out.add(3).write(0);'),
            ('probe-stride','step += 16','step += 8'),
        ]:
            assert old in source
            folder=temp/name;folder.mkdir();_,mutant=build(folder,source.replace(old,new))
            # Static comparison must reject every changed compiled body first.
            try:compare(ROOT,folder/'entry.o')
            except (AssertionError,KeyError,StopIteration): pass
            else:raise AssertionError('structural control survived: '+name)
            # Run the authored mutant on the fixture stream; retain the first
            # different result, abort, or nontermination witness.
            try:
                p=subprocess.run([str(mutant)],input=input_data,text=True,capture_output=True,cwd=ROOT,timeout=5)
                output=p.stdout;code=p.returncode
                outcome='nonzero-exit' if code else 'output-mismatch'
            except subprocess.TimeoutExpired as failure:
                output=failure.stdout or b''
                if isinstance(output,bytes):output=output.decode()
                code=None;outcome='timeout'
            lines=output.splitlines()
            witness_index=next((n for n,line in enumerate(lines) if line!=cases[n][1]),len(lines))
            assert code!=0 or output!=expected,name
            assert witness_index<len(cases),name
            witness={'control':name,'case':witness_index,'kind':cases[witness_index][2],'outcome':outcome}
            controls.append(witness)
        report={'rustc':version,'static':static,'two_builds_equal':True,
         'object_sha256':digest(obj.read_bytes()),'executable_sha256':digest(exe.read_bytes()),
         'same_extent_structural_controls':structural_controls,'cases':len(cases),'maximum_probe_groups':max(c[3] for c in cases),
         'hits':sum(c[1].startswith('hit') for c in cases),'reserves':sum(c[1].endswith(' 1') for c in cases),
         'input_sha256':digest(input_data.encode()),'output_sha256':digest(result.encode()),'negative_controls':controls}
        text=json.dumps(report,indent=2,sort_keys=True)+'\n'
        if '--record' in sys.argv:
            (HERE/'results.json').write_text(text, encoding="utf-8");(HERE/'disassembly.txt').write_text(raw, encoding="utf-8")
        else:
            assert (HERE/'results.json').read_text(encoding="utf-8")==text
            assert (HERE/'disassembly.txt').read_text(encoding="utf-8")==raw
        print(f'PASS: {len(cases)} Rust cases; {len(controls)} rejected controls; all {static["target_instructions"]}/{static["source_instructions"]} target/source instructions accounted for; two fresh builds equal')
if __name__=='__main__':main()
