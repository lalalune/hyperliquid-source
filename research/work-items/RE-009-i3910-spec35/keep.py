"""Save the actual link inputs from one profile before the next cargo invocation."""
from pathlib import Path
import re
import shutil
import sys

folder, deps = map(Path, sys.argv[1:])
members = {Path(m[1]) for line in (folder / 'link.map').read_text(encoding="utf-8").splitlines()
           if (m := re.search(r'\s(/\S+\.rcgu\.o):\(', line))}
if not members or {p.parent for p in members} != {deps}:
    raise ValueError('unexpected link members')
for i, src in enumerate(sorted(members)):
    shutil.copyfile(src, folder/f'group.{i:04d}.o')
print('Link members', len(members))
crate, = re.findall(r' extra-filename=(-[a-f0-9]+) ', (folder/'archive.cmd').read_text(encoding="utf-8"))
for i in (10, 27):
    for name in ('no-opt.bc', 'bc', 'o.rcgu.thin-lto-after-import.bc', 'o.rcgu.thin-lto-after-pm.bc'):
        source, = deps.glob(f'*node115_archive_block{crate}.*cgu.{i:02d}.rcgu.{name}')
        shutil.copyfile(source, folder/f'cgu{i}.{name}')
# The rustc linker filename includes a changing map path hash under -Csave-temps.
# Keep this profile's evidence above and remove only stale bitcode in this scratch target.
for saved in deps.glob('*.thin-lto-*.bc'):
    saved.unlink()
# These are temp copies of already linked libraries, within the fresh target only.
for item in deps.glob('rustc??????'):
    if item.is_dir() and not item.is_symlink():
        shutil.rmtree(item)
