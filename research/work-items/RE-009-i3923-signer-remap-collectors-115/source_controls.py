"""RE-009 #3923. Build changed copies of the harness and report which compared bodies still equal node #115. MIT.

Each row names the set of functions that must stay equal; anything else is a failure. Nothing compiled here is run.
Usage: python3 -B source_controls.py [scratch directory, default work/signer-remap-controls]
"""
import re, shutil, sys
from pathlib import Path

import verify as v

HERE = Path(__file__).resolve().parent
BOTH = {0x2357040, 0x5b7a830}
CASES = [
    ('unchanged', [], None, BOTH),
    ('row taken apart in the closure pattern', [('src/main.rs', '|row| registry.address(row.0, *epoch).map(|address| (address, row.1))',
                                                '|(key, vote)| registry.address(key, *epoch).map(|address| (address, vote))')], None, BOTH),
    ('error dropped in the closure, not in the registry', [('src/main.rs', 'registry.address(row.0, *epoch).map', 'registry.lookup(row.0, *epoch).ok().map')], None, {0x5b7a830}),
    ('next epoch', [('src/main.rs', '*epoch)', '*epoch + 1)')], None, set()),
    ('unknown key keeps the row', [('src/main.rs', '.map(|address| (address, row.1))', '.or(Some([0; 20])).map(|address| (address, row.1))')], None, set()),
    ('error of 120 bytes', [('registry/src/lib.rs', 'Pair([u64; 10], String)', 'Pair([u64; 11], String)'), ('registry/src/lib.rs', '== 112', '== 120')], None, set()),
    ('tag of Ok 0x1a1', [('registry/src/lib.rs', 'String) = 0x1a1', 'String) = 0x1a0')], None, set()),
    ('one codegen unit', [], 1, set()),
]


def main():
    failed = 0
    root = Path(sys.argv[1] if len(sys.argv) > 1 else v.ROOT / 'work/signer-remap-controls').resolve()
    node = v.Node()
    for name, edits, units, want in CASES:
        copy = root / 'packet'
        shutil.rmtree(copy, ignore_errors=True)
        shutil.copytree(HERE / 'harness', copy / 'harness', ignore=shutil.ignore_patterns('target'))
        for path, old, new in edits:
            text = (copy / 'harness' / path).read_text()
            v.need(text.count(old) == 1, name, path, old)
            (copy / 'harness' / path).write_text(text.replace(old, new))
        v.HERE, got, sizes = copy, set(), []
        for b in v.DOC['builds'].values():
            b['units'] = units or 3
        for case in v.DOC['cases']:
            built = v.rebuild(case['build'], root / 'target')
            for f in {f['body']: f for symbol, l in built.items() if re.search(case['symbol'], symbol) for f in l}.values():
                sizes.append(len(f['body']))
                try:
                    v.compare(node, case, f)
                    got.add(int(case['address'], 16))
                except SystemExit:
                    pass
        failed += got != want
        print(f'{name}: built {sizes} bytes; equal to the node: {", ".join(map(hex, sorted(got))) or "none"}{"" if got == want else " UNEXPECTED"}')
    shutil.rmtree(root)
    v.need(not failed, failed, 'unexpected results')


if __name__ == '__main__':
    main()
