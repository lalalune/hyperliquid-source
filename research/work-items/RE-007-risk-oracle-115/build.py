"""Offline Rust rebuild. Each crate is a separate code-generation experiment."""
from pathlib import Path
import os
import subprocess
import sys

HERE=Path(__file__).resolve().parent
MANIFEST=Path("src/node115-risk-spot-keyed-refresh/Cargo.toml")
BASE=Path("src/node115-base/src/l1_map.rs")
FLAGS=["--edition=2024","-Copt-level=3","-Coverflow-checks=yes"]
OBJECT=["-Csave-temps","-Clinker=true","-Ccodegen-units=256","-Clto=thin","-Cllvm-args=-threads=1"]

def need(ok,what):
    if not ok:
        raise ValueError(what)

def change(s,old,new):
    need(s.count(old)==1,old)
    return s.replace(old,new)

def place(src,token,line,col):
    """Line and column anchors for observable Rust panic::Location operands."""
    lines=src.splitlines(keepends=True)
    idx,=[i for i,row in enumerate(lines) if token in row]
    left=col-1-lines[idx].lstrip().index(token)
    need(idx<line and left>=0,token)
    lines[idx]='\n'*(line-1-idx)+' '*left+lines[idx].lstrip()
    return ''.join(lines)

def split(src,directory,name):
    start=src.index('impl Meta {')
    end=src.index('\n}',start)+2
    impl=src[start:end]+'\n'
    if name=='pdi':
        impl=place(impl,'self.dex *',32,14)
    else:
        impl=place(impl,'unwrap()',163,38)
        if 'SCALE[' in impl:
            impl=place(impl,'(6 - self.',287,28)
    (directory/(name+'.rs')).write_text(impl, encoding="utf-8")
    return src[:start]+'include!("'+name+'.rs");'+src[end:]

def stage(root,name):
    directory=root/name
    directory.mkdir(parents=True)
    text=(HERE/(name+'.rs')).read_text(encoding="utf-8")
    if name=='clamp':
        # The early vacant binding is the source variant documented in
        # RE-001-node115-l1map-oracle-entries/census.py.
        base=change(BASE.read_text(encoding="utf-8"),
            "pub fn entry(&mut self, key: K) -> Entry<'_, K, V> {",
            "pub fn entry(&mut self, key: K) -> Entry<'_, K, V> {\n        let vacant;")
        base=change(base,'Err(idx) => Entry::Vacant(VacantEntry::Small { map: rows, idx, key }),',
            'Err(idx) => { vacant = VacantEntry::Small { map: rows, idx, key }; Entry::Vacant(vacant) },')
        (directory/'l1_map.rs').write_text(base, encoding="utf-8")
        text=split(text,directory,'perp_meta')
        text=place(text,'alert(8)',272,55)
        tests=['replay.rs','vectors.tsv']
    else:
        state=split((HERE/'state.rs').read_text(encoding="utf-8"),directory,'perp_meta')
        (directory/'state.rs').write_text(state, encoding="utf-8")
        (directory/'width.rs').write_bytes((HERE/'width.rs').read_bytes())
        if name=='producer':
            text=split(text,directory,'pdi')
            text=place(text,'[key % 10000]',433,18)
        tests=['producer_replay.rs','producer.tsv']
    for f in tests:
        (directory/f).write_bytes((HERE/f).read_bytes())
    src=directory/(name+'.rs')
    src.write_text(text, encoding="utf-8")
    return src

def rustc(src,flags):
    d=src.parent
    cmd=['rustc','+1.95.0',*FLAGS,*flags,'--out-dir',str(d),
         f'--remap-path-prefix={d}=l1/src',f'--remap-path-prefix={d}/pdi.rs=l1/src/asset/pdi.rs',
         f'--remap-path-prefix={src}=l1/src/clearinghouse/oracle/oracle.rs',str(src)]
    subprocess.run(cmd,check=True)

def replay(src):
    name=src.stem
    rustc(src,['--test'])
    tests=[str(src.parent/name),'--test-threads=1']
    result=subprocess.run(tests,capture_output=True,text=True)
    print(result.stdout.split('finished in')[0].strip())
    need(result.returncode==0,name+' replay')
    # The negative runs mutate a private staged Rust source and require an
    # assertion failure in the named target-derived test, not a build failure.
    if name=='clamp':
        old,new,case='x > 10_000_000_000_000','x >= 10_000_000_000_000','amount-10000000000000'
        test='replay::replay_target_rows'
    else:
        old,new,case='self.amounts.get(&key).copied().unwrap_or(0)','self.amounts.get(&key).copied().unwrap_or(1)','product-0-1'
        test='producer_replay::replay_collector'
    original=src.read_text(encoding="utf-8")
    try:
        src.write_text(change(original,old,new), encoding="utf-8")
        rustc(src,['--test'])
        r=subprocess.run(tests+['--exact',test],capture_output=True,text=True)
        need(r.returncode==101 and case in r.stdout and 'assertion' in r.stdout,'Rust mutation '+case)
        print('rejected Rust mutation',name,case,old,'=>',new)
    finally:
        src.write_text(original, encoding="utf-8")

def main(root):
    version=subprocess.check_output(['rustc','+1.95.0','-vV'],text=True)
    need('host: x86_64-unknown-linux-gnu' in version and 'release: 1.95.0' in version,'toolchain')
    print(version.strip())
    cache=Path(os.environ.get('ORACLE_CACHE','work/RE-007-risk-oracle-cache')).resolve()
    subprocess.run(['cargo','+1.95.0','build','--quiet','--locked','--offline','--release',
                    '-j1','--manifest-path',str(MANIFEST),'--target-dir',str(cache)],check=True)
    deps=cache/'release/deps'
    jem,=deps.glob('libtikv_jemallocator-*.rlib')
    print('Cargo dependency',MANIFEST,jem.name)
    print('common',*FLAGS,*OBJECT)
    previous=stage(root/'before','margin')
    (previous.parent/'width.rs').write_bytes((HERE/'before/width.rs').read_bytes())
    rustc(previous,OBJECT)
    for name in ('margin','producer','clamp'):
        flags=list(OBJECT)
        if name=='producer':
            flags.append('-Cllvm-args=-import-instr-limit=75')
        if name!='margin':
            flags.extend(['-Ldependency='+str(deps),'--extern','tikv_jemallocator='+str(jem)])
        print('build twice',name,'import limit 75' if name=='producer' else 'default import limit')
        for run in ('a','b'):
            src=stage(root/run,name)
            rustc(src,flags)
        if name!='margin':
            replay(stage(root/'tests',name))

if __name__=='__main__':
    main(Path(sys.argv[1]).resolve())
