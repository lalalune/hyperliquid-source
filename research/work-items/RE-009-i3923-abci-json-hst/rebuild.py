"""Build two representations of the height map in the existing P05 JSON probe."""
import os
from pathlib import Path
import shutil
import subprocess
import sys

HERE = Path(__file__).resolve().parent
BASE = Path('research/work-items/RE-001-node115-vendored-p05-json-access/harness').resolve()
out = Path(sys.argv[1])
probe = out/'probe'
shutil.copytree(BASE, probe, ignore=shutil.ignore_patterns('target'))
manifest = probe/'Cargo.toml'
manifest.write_text(manifest.read_text(encoding="utf-8").replace('path = "../../', f'path = "{BASE}/../../'), encoding="utf-8")
lib = probe/'l/src/lib.rs'
src = lib.read_text(encoding="utf-8")
src = src[:src.index('pub mod small;')] + src[src.index('#[derive(De, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)] pub struct Token'):]
src = src[:src.index('    let mut de =', src.index('pub fn exercise_all'))] + '''    use_it::<HashSignatureTracker<L1Hash>>(b);
    use_it::<HashSignatureTracker<AbciDigest>>(b);
    contexts::<HashSignatureTracker<AbciDigest>>(b);
}

'''
src = src.replace('pub qrs: Vec<(u64, HashHardQuorum<H>)>', '#[serde(alias = "quorum_l1_hashes")] pub qrs: Vec<(u64, HashHardQuorum<H>)>')
src = src.replace('pub htm: L1Map', 'pub htm: HeightMap') + (HERE/'height.rs').read_text(encoding="utf-8")
for mode in ('forced', 'base'):
    lib.write_text(src.replace('    fn drop(&mut self)', '    #[inline(never)]\n    fn drop(&mut self)') if mode=='forced' else src, encoding="utf-8")
    subprocess.run(['cargo','+1.95.0','build','--release','--offline','--locked','--features','second',
                    '-j4','--manifest-path',manifest,'--target-dir',out/'target'],
                   env=dict(os.environ,RUSTFLAGS='-C save-temps'),check=True)
    dest = out/mode
    dest.mkdir()
    shutil.copyfile(lib,dest/'lib.rs')
    for obj in (out/'target/release/deps').glob('p05_json_bin-*.p05_json-*.rcgu.o.rcgu.o'):
        shutil.copyfile(obj,dest/obj.name)
