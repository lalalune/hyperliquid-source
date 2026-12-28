"""Build on the same locked writer probe as the optional field."""
from pathlib import Path
import os
import shutil
import subprocess
import sys

HERE = Path(__file__).resolve().parent
BASE = Path('research/work-items/RE-009-i3923-abci-option-f64-field')
sys.path.insert(0,str(BASE))
import build


def compile_projection(out, variant):
    app = out/'probe/app/src/main.rs'
    text = (out/'context.rs').read_text(encoding="utf-8")
    extra = (HERE/'priority.rs').read_text(encoding="utf-8")
    if variant == 'name':
        extra = extra.replace('    mdb: Wei,', '    #[serde(rename = "bad")]\n    mdb: Wei,')
    elif variant == 'required':
        extra = extra.replace('    amount: Option<f64>', '    amount: f64')
    app.write_text(text.replace('fn main() {', extra+'\nfn main() {\n    keep_priority_writers();'), encoding="utf-8")
    subprocess.run(['cargo','+1.95.0','build','--release','--locked','--offline','-j4',
                    '--manifest-path',out/'probe/Cargo.toml','--target-dir',out/'target'],
                   env=dict(os.environ,RUSTFLAGS='-Csave-temps'), check=True)


def rebuild(out):
    for part in ('a','b'):
        root = out/part
        build.build(root,'option')
        (root/'context.rs').write_bytes((root/'probe/app/src/main.rs').read_bytes())
        path = root/'probe/fu/src/lib.rs'
        path.write_text(path.read_text(encoding="utf-8")+'''
#[derive(Serialize)]
#[serde(transparent)]
pub struct Duration(f64);
#[derive(Serialize)]
#[serde(transparent)]
pub struct Wei(u64);
''', encoding="utf-8")
        tag = '    fn serialize_newtype_struct<T: ?Sized + serde::Serialize>'
        build.edit(root/'rmps/src/encode.rs',tag,'    #[inline(never)]\n'+tag)
        for variant in (('name','required','base') if part=='a' else ('base',)):
            compile_projection(root,variant)
            if variant!='base':
                dest = out/variant
                dest.mkdir()
                for obj in (root/'target/release/deps').glob('app-*.rcgu.o'):
                    shutil.copyfile(obj,dest/obj.name)


if __name__ == '__main__':
    rebuild(Path(sys.argv[1]))
