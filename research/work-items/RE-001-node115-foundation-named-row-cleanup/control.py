"""RE-001. Check the two lower inlining settings against the full target sizes."""
import sys
from pathlib import Path
from compare import CASES, census, digest, functions

t = census.Target()
print('node115', census.SHA)
for mode, directory in zip(('default', 'cost only'), sys.argv[1:], strict=True):
    defs = functions(Path(directory))
    for a in CASES:
        typ = '<([u8; 20: usize], row_cleanup::Named' if a == 0x3da69e0 else '<(u64, row_cleanup::Named'
        matches = [(name, f) for name, copies in defs.items() if 'Named' in name and 'Vec' in name
                   and census.demangle([name])[0].startswith('<alloc::vec::Vec' + typ) for _, f in copies]
        if not (len(matches) == 1):
            raise AssertionError()
        print(mode, hex(a), 'target', t.fde[a]-a)
        name, f = matches[0]
        body = f[1]
        print(census.demangle([name])[0], len(body), digest(body))
        expected = {0x3da69e0: 950, 0x3da6b50: 998}[a] if mode == 'default' else 116
        if not (len(body) == expected != t.fde[a]-a):
            raise AssertionError()
