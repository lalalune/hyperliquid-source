"""Audit and retain real post-LTO input files for one linked Cargo binary."""
from pathlib import Path
import re
import sys

out, binary, map_file = map(Path, sys.argv[1:])
out.mkdir(parents=True)
deps = binary.parent/'deps'
tag, = (p.name for p in sorted(deps.glob(binary.name.replace('-', '_')+'-*')) if p.samefile(binary))
paths = set(deps.glob(tag+'.*.rcgu.o'))
for line in map_file.read_text().splitlines():
    m = re.search(r'\s(/\S+\.rcgu\.o):\(', line)
    if m:
        paths.add(Path(m[1]))
if not paths or not all(p.is_file() for p in paths):
    raise ValueError('missing post-LTO input')
for i, path in enumerate(sorted(paths)):
    (out/f'linked.{i:04}.o').hardlink_to(path)
(out/'probe').hardlink_to(binary)
print('Rust object files',len(paths))
