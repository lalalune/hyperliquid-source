"""Specialize the existing locked JSON reader probe. No probe execution."""
import os
from pathlib import Path
import shutil
import subprocess
import sys

HERE = Path(__file__).resolve().parent
BASE = Path('research/work-items/RE-001-node115-vendored-p05-json-access/harness').resolve()
out = Path(sys.argv[1])
probe = out/'probe'
shutil.copytree(BASE,probe,ignore=shutil.ignore_patterns('target'))
manifest = probe/'Cargo.toml'
manifest.write_text(manifest.read_text(encoding="utf-8").replace('path = "../../',f'path = "{BASE}/../../'), encoding="utf-8")
lib = probe/'l/src/lib.rs'
key = 'pub fn exercise_all(b: &[u8]) {'
source = lib.read_text(encoding="utf-8")
assert source.count(key)==1
source = source.replace(key,key+'\n    use_it::<AbciStateDe>(b);')
model = (HERE/'state.rs').read_text(encoding="utf-8")
for mode in ('plain','base'):
    fields = model.replace('BTreeMap<u64, String>', 'Vec<u64>') if mode=='plain' else model
    lib.write_text(source+'\n'+fields, encoding="utf-8")
    subprocess.run(['cargo','+1.95.0','build','--release','--offline','--locked',
                    '--features','second','-j4','--manifest-path',manifest,'--target-dir',out/'target'],
                   env=dict(os.environ,RUSTFLAGS='-C save-temps'),check=True)
    dest = out/mode
    dest.mkdir()
    shutil.copyfile(lib,dest/'lib.rs')
    for obj in (out/'target/release/deps').glob('p05_json_bin-*.p05_json-*.rcgu.o'):
        shutil.copyfile(obj,dest/obj.name)
