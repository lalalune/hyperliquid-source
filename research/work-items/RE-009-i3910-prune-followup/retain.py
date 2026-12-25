"""Retain two extra path collectors in separate Rust modules, leaving prune intact."""
from pathlib import Path
import sys

path = Path(sys.argv[1])
source = path.read_text()
entry = 'fn main() {'
if source.count(entry) != 1:
    raise ValueError('scan fixture entry')
extra = []
keep = []
for i in (0, 1):
    extra.append(f'''mod iter{i} {{
    #[inline(never)]
    pub fn paths(v: Vec<(String, [u8; {i+1}])>, k: usize) -> Vec<String> {{
        v.into_iter().skip(k).map(|x| x.0).collect()
    }}
}}''')
    keep.append(f'    black_box(iter{i}::paths as fn(_,_) -> _);')
path.write_text(source.replace(entry, entry + '\n' + '\n'.join(keep) + '\n') +
                '\n' + '\n'.join(extra) + '\n')
