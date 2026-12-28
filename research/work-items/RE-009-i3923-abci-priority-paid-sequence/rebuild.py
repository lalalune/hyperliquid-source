"""Build the pgp sequence on top of the locked priority tracker probe."""
import os
from pathlib import Path
import shutil
import subprocess
import sys

HERE = Path(__file__).resolve().parent
BASE = Path('research/work-items/RE-009-i3923-abci-priority-tracker-field')
sys.path.insert(0,str(BASE))
sys.path.insert(0,str(BASE.parent/"RE-009-i3923-abci-option-f64-field"))
import build


def prepare(root):
    build.build(root,'option')
    (root/'context.rs').write_bytes((root/'probe/app/src/main.rs').read_bytes())
    with (root/'probe/fu/src/lib.rs').open('a') as f:
        f.write("""
#[derive(Serialize)]
#[serde(transparent)]
pub struct Duration(f64);
#[derive(Serialize)]
#[serde(transparent)]
pub struct Wei(u64);
""")
    enc = root/'rmps/src/encode.rs'
    tag = '    fn serialize_newtype_struct<T: ?Sized + serde::Serialize>'
    build.edit(enc,tag,'    #[inline(never)]\n'+tag)
    for tag in ('    fn from(se: &Serializer<W, C>) -> Self {',
                '    fn serialize_element<T: ?Sized + Serialize>(&mut self, value: &T) -> Result<(), Self::Error> {\n        match self.compound.as_mut()'):
        build.edit(enc,tag,'    #[inline(always)]\n'+tag)
    vendor = Path('src/node115-risk-outcome-rmp/vendor/impl-serde-0.4.0').resolve()
    build.edit(root/'probe/app/Cargo.toml','[dependencies]',f'[dependencies]\nimpl-serde={{path="{vendor}"}}')
    subprocess.run(['cargo','+1.95.0','metadata','--offline','--manifest-path',root/'probe/Cargo.toml',
                    '--format-version','1'],stdout=subprocess.DEVNULL,check=True)
    (root/'baseline').mkdir()
    for p in (root/'target/release/deps').glob('app-*.rcgu.o'):
        p.rename(root/'baseline'/p.name)


def compile_paid(root,variant):
    src = (HERE/'paid.rs').read_text(encoding="utf-8")
    if variant=='stride':
        src = src.replace('PriorityGasPaid, u64, User','PriorityGasPaid, [u64; 2], User')
    elif variant=='propagate':
        lo = src.index('match s.serialize_tuple')
        hi = src.index('};',lo)+1
        src = src[:lo]+'s.serialize_tuple(2)?'+src[hi:]
    parent = (BASE/'priority.rs').read_text(encoding="utf-8")
    parent = parent[:parent.index('pub struct Paid(')]+src+parent[parent.index('#[derive(Serialize)]\npub struct Exchange'):]
    parent = parent.replace('other0: u64','other0: Extra0').replace('other1: u64','other1: Extra1')
    text = (root/'context.rs').read_text(encoding="utf-8").replace('fn main() {', parent+'\nfn main() {\n    keep_priority_writers();')
    (root/'probe/app/src/main.rs').write_text(text, encoding="utf-8")
    subprocess.run(['cargo','+1.95.0','build','--release','--offline','--locked','-j4',
                    '--manifest-path',root/'probe/Cargo.toml','--target-dir',root/'target'],
                   check=True,env=dict(os.environ,RUSTFLAGS='-Csave-temps'))


def rebuild(out):
    for side in ('a','b'):
        root = out/side
        prepare(root)
        for variant in (('stride','propagate','base') if side=='a' else ('base',)):
            compile_paid(root,variant)
            if variant!='base':
                (out/variant).mkdir()
                for obj in (root/'target/release/deps').glob('app-*.rcgu.o'):
                    shutil.copyfile(obj,out/variant/obj.name)


if __name__=='__main__':
    rebuild(Path(sys.argv[1]))
