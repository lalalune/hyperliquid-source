"""Reproduce the argument-copy regression without modifying committed sources."""
from pathlib import Path
import shutil
import tempfile

import verify as v


def main():
    with tempfile.TemporaryDirectory() as td:
        harness = Path(td) / 'harness'
        shutil.copytree(v.HERE / 'harness', harness)
        path = harness / 'mylib/src/lib.rs'
        text = path.read_text(encoding="utf-8")
        v.check(text.count('    drop(h);') == 2, 'expected two converters')
        path.write_text(text.replace('    drop(h);', ''), encoding="utf-8")
        target = Path(td) / 'target'
        negative = v.build(harness, target)
        for name, start, end, *_ in v.POLLS:
            code = negative[name][0]
            print(f'implicit drop {name}: {len(code)} B vs {end-start} B')
            v.check(len(code) != end-start, 'unexpected match')
        for path in (target / 'release/deps').glob('mybin-*.ll'):
            for line in path.read_text(encoding="utf-8").splitlines():
                if line.startswith('declare void @_ZN5mylib') and 'dereferenceable(888)' in line:
                    print(line)


if __name__ == '__main__':
    main()
