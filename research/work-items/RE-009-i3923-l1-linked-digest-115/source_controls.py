"""RE-009 #3923. Build changed copies of the harness and report whether the function still equals node #115 0x457cf60. MIT.

Nothing compiled here is run. Usage: python3 -B source_controls.py [scratch directory, default work/linked-digest-controls]
"""
import re, shutil, sys
from pathlib import Path

import verify as v

HERE = Path(__file__).resolve().parent
M, D = 'src/main.rs', 'digest/src/lib.rs'
ALL = 'update_all(&mut hasher, &parts);'
COPY = '        let part = *part;\n'
CASES = [
    ('unchanged', [], 16, True),
    ('list hashed in the function itself', [(M, ALL, 'for part in &parts {\n let part = *part;\n hasher.update(&part.0);\n }')], 16, True),
    ('app hash first', [(M, '[blake3(state), *app_hash]', '[*app_hash, blake3(state)]')], 16, False),
    ('state bytes not hashed on their own', [(M, ALL, 'hasher.update(state);\n hasher.update(&parts[1].0);')], 16, False),
    ('clock stopped after the log line', [(M, 'let elapsed = base::elapsed(start);\n', ''), (M, '([height, elapsed]', '([height, height]'),
                                          (M, '        hash\n', '        black_box(base::elapsed(start));\n        hash\n')], 16, False),
    ('digest not copied before the update', [(D, COPY, '')], 16, False),
    ('BLAKE3 keyed derivation', [(M, '::blake3::Hasher::new()', '::blake3::Hasher::new_derive_key("l1")')], 16, False),
    ('height without the length limit', [('base/src/lib.rs', '$($crate::LimitedDisplay(&$n)),*', '$(&$n),*')], 16, False),
    ('one codegen unit', [], 1, False),
]


def main():
    root = Path(sys.argv[1] if len(sys.argv) > 1 else v.ROOT / 'work/linked-digest-controls').resolve()
    node, case, failed = v.Node(), v.DOC['cases'][0], 0
    for name, edits, units, want in CASES:
        copy = root / 'packet'
        shutil.rmtree(copy, ignore_errors=True)
        shutil.copytree(HERE / 'harness', copy / 'harness', ignore=shutil.ignore_patterns('target'))
        for path, old, new in edits:
            text = (copy / 'harness' / path).read_text()
            v.need(text.count(old) == 1, name, path, old)
            (copy / 'harness' / path).write_text(text.replace(old, new))
        v.HERE = copy
        v.DOC['builds']['node']['units'] = units
        built = v.rebuild('node', root / 'target')
        bodies = {f['body']: f for symbol, l in built.items() if re.search(case['symbol'], symbol) for f in l}
        got = False
        for f in bodies.values():
            try:
                v.compare(node, case, f)
                got = True
            except SystemExit:
                pass
        failed += got != want
        print(f'{name}: {[len(b) for b in bodies]} bytes, {"equal" if got else "not equal"}{"" if got == want else " UNEXPECTED"}')
    shutil.rmtree(root)
    v.need(not failed, failed, 'unexpected results')


if __name__ == '__main__':
    main()
