"""Rebuild semantic and code-generation controls in a disposable copy."""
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
        path = harness / 'evm_rpc/src/evm_store.rs'
        original = path.read_text()
        body = (v.HERE / 'bodies.bin').read_bytes()

        # Hold the compiler text constant and challenge only the comparison metadata.
        clean = v.build(harness, target)
        v.check(clean[0] == body, 'control build drift')
        offsets = list(clean[3])
        offsets[7], offsets[8] = offsets[8], offsets[7]
        print('Earliest/Pending swapped in table evidence, object text unchanged')
        reject((*clean[:3], offsets, clean[4]), 'jump tables')
        reject((*clean[:4], [v.FILE, 488, 41]), 'source location')

        i = original.index('    let output: Result<Option<Block>')
        path.write_text(original[:i] + '    result.map(Some).map_err(StoreErr::E39)\n}\n')
        plain = v.build(harness, target)
        v.check(len(plain[0]) == len(body) and plain[1] == clean[1], 'control extent or fields')
        differences = [i for i, (a, b) in enumerate(zip(plain[0], body)) if a != b]
        print('Direct map, length', len(body), 'object differences', len(differences), differences)
        reject(plain, 'difference outside relocations')

        names = list(clean[2])
        names[names.index('memcpy')] = '_rjem_malloc'
        reject((body, clean[1], names, clean[3], clean[4]), 'not one-to-one')


if __name__ == '__main__':
    main()
