"""Recompile the sampling change and exercise evidence-only corruptions."""
from pathlib import Path
import shutil
import tempfile

import verify as v


def reject(source, reason):
    try:
        v.validate(source)
    except ValueError as exc:
        v.check(str(exc) == reason, str(exc))
        print('Rejected:', reason)
    else:
        raise AssertionError('unexpected qualification')


def main():
    with tempfile.TemporaryDirectory() as td:
        target = Path(td) / 'target'
        harness = Path(td) / 'harness'
        shutil.copytree(v.HERE / 'harness', harness, ignore=shutil.ignore_patterns('target'))
        code, fields, names, constants, lsda = v.build(harness, target)
        v.check(code == (v.HERE / 'bodies.bin').read_bytes(), 'control drift')
        bad = constants.copy()
        bad[next(iter(bad))] = ''
        reject((code, fields, names, bad, lsda), 'constant')
        reject((code, fields, names, constants, lsda[:-2]), 'LSDA')
        split = names.copy()
        split[1] = 'other_' + names[0]
        reject((code, fields, split, constants, lsda), 'bijection')

        path = harness / 'src/profiled_mutex.rs'
        path.write_text(path.read_text().replace('new(50)', 'new(51)'))
        changed = v.build(harness, target)
        v.check(len(changed[0]) == len(code) and fields == changed[1], 'variant fields')
        print('Divisor 51, changed offsets', [i for i, b in enumerate(code) if changed[0][i] != b])
        reject(changed, 'difference outside relocations')


if __name__ == '__main__':
    main()
