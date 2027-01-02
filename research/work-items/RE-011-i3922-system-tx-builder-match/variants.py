"""Reject wrong builder sources and corrupted compiler evidence without touching the inputs. MIT."""
from copy import deepcopy
import json
from pathlib import Path
import shutil
import tempfile

import verify as v

ROWS = 'rows/src/lib.rs'
SOURCES = [
    ('empty input gives the zero address', 'Address::repeat_byte(0x22);', 'Address::ZERO;'),
    ('index starts at one', 'Some(index as u64)', 'Some(index as u64 + 1)'),
    ('base fee supplied', 'base_fee: None', 'base_fee: Some(0)'),
    ('explicit sender ignored for calls', '(Some(to), None) =>', '(Some(to), _) =>'),
    ('lock scope cannot unwind', 'if black_box(false) {\n            panic!()\n        }', ''),
    ('row kept whole', '(index, SystemTx { tx, from, .. }) in txs.into_iter().enumerate() {',
     '(index, row) in txs.into_iter().enumerate() {\n        let SystemTx { tx, from, .. } = row;'),
    ('envelope converted in the same crate', 'envelope(signed)', 'signed.convert()'),
]


def rejected(source, image):
    try:
        v.validate(source, image)
    except ValueError as exc:
        return str(exc)
    return None


def main():
    image = v.target()
    with tempfile.TemporaryDirectory() as td:
        for label, old, new in SOURCES:
            harness = Path(td) / 'harness'
            shutil.rmtree(harness, ignore_errors=True)
            # shutil.copy gives fresh timestamps, so Cargo rebuilds a file restored from an earlier edit.
            shutil.copytree(v.HERE / 'harness', harness, copy_function=shutil.copy)
            text = (harness / ROWS).read_text()
            v.check(text.count(old) == 1, f'one edit for {label}')
            (harness / ROWS).write_text(text.replace(old, new))
            for stale in sorted(Path(td, 'target').glob('release/deps/sysrows-*')):
                stale.unlink()
            built = v.build(harness, Path(td) / 'target')
            reason = rejected(built, image)
            v.check(reason, f'accepted: {label}')
            print(f'{label}: {len(built[0])} B vs {v.END - v.START}, rejected ({reason})', flush=True)
    body = (v.HERE / 'body.bin').read_bytes()
    meta = json.loads((v.HERE / 'records.json').read_text())['windows'][0]['compiler']
    v.check(rejected((body, meta), image) is None, 'committed evidence')
    for label in ('opcode', 'field', 'binding', 'constant', 'label', 'switch arm', 'LSDA', 'call frame'):
        data, test = deepcopy(meta), body
        objects = data['objects'].values()
        if label == 'opcode':
            test = bytes([body[0] ^ 1]) + body[1:]
        elif label == 'field':
            data['fields'].pop(0)
        elif label == 'binding':
            data['fields'][2]['symbol'] = 'other'
        elif label == 'constant':
            next(o for o in objects if 'pool' in o)['pool'] = '00' * 16
        elif label == 'label':
            next(o for o in objects if 'text' in o)['text'] = 'system_txs_by_blocK'
        elif label == 'switch arm':
            arms = next(o for o in objects if 'arms' in o)['arms']
            arms[5], arms[6] = arms[6], arms[5]
        elif label == 'LSDA':
            data['lsda'] = '00' + data['lsda'][2:]
        else:
            data['frame']['program'] = '00' + data['frame']['program'][2:]
        reason = rejected((test, data), image)
        v.check(reason, f'accepted corrupt {label}')
        print(f'corrupt {label}: rejected ({reason})')


if __name__ == '__main__':
    main()
