"""Build two clean array probes and the tuple control in private copies."""
from pathlib import Path
import runpy
import shutil
import subprocess
import sys

base = Path(sys.argv[1])
s = runpy.run_path('research/work-items/RE-005-i3912-spot-deploy-rmp/check.py')
package, harness = s['PKG'], s['HARNESS']
patch = s['HERE']/'candidate.patch'
# The current crate already wraps RegisterToken2.spec. Only move Token.
part = patch.read_bytes()
part = part[part.index(b'--- a/src/node115-alt-trading-action-serialize/src/payloads.rs'):]
tree = base/'tree'
shutil.copytree(package, tree/package, ignore=shutil.ignore_patterns('target'))
shutil.copytree(harness, tree/harness, ignore=shutil.ignore_patterns('target'))
for src in Path('src').iterdir():
    if src.is_dir() and src != package:
        (tree/src).symlink_to(src.resolve())
itoa = Path('research/work-items/RE-012-node115-tuple-line-writers')
(tree/itoa).symlink_to(itoa.resolve())
subprocess.run(['patch', '--fuzz=0', '-p1'], input=part, cwd=tree, check=True)
f = tree/package/'src/outcome.rs'
original = f.read_text(encoding="utf-8")
assert original.count('pub (T, T)') == 1
f.write_text(original.replace('pub (T, T)', 'pub [T; 2]'), encoding="utf-8")
for mode in ['first', 'repeat', 'tuple']:
    if mode == 'tuple':
        f.write_text(original, encoding="utf-8")
    s['compile_objects'](tree, base/mode)
