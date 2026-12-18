"""Reject plausible wrong readers and corrupt compiler evidence without touching inputs."""
from copy import deepcopy
from pathlib import Path
import shutil
import tempfile

import verify as v


def main():
    image = v.target()
    with tempfile.TemporaryDirectory() as td:
        harness = Path(td) / 'harness'
        shutil.copytree(v.HERE / 'harness', harness)
        path = harness / 'src/main.rs'
        text = path.read_text().replace('a.map_or(0, |a| a.nonce)', 'a.map_or(1, |a| a.nonce)')
        path.write_text(text)
        variants = v.build(harness, Path(td) / 'variant')
        records = v.json.loads((v.HERE / 'records.json').read_text())
        blob = (v.HERE / 'bodies.bin').read_bytes()
        offset = 0
        for row in records['windows']:
            name = row['name']
            size = row['end'] - row['start']
            body = blob[offset:offset+size]
            offset += size
            meta = row['compiler']
            v.validate(name, (body, meta), image)
            code, candidate = variants[name]
            print(name, 'wrong absent default', len(code), 'vs', size)
            for reason in ('source variant', 'opcode', 'field', 'bijection', 'pool', 'once.rs', 'LSDA'):
                data = deepcopy(meta)
                test = body
                if reason == 'source variant':
                    test, data = code, candidate
                elif reason == 'opcode':
                    test = bytes([body[0] ^ 1]) + body[1:]
                elif reason == 'field':
                    data['fields'].pop(0)
                elif reason == 'bijection':
                    data['fields'][2]['symbol'] = 'split_clock'
                elif reason == 'pool':
                    next(o for o in data['objects'].values() if 'pool' in o)['pool'] = '00'
                elif reason == 'once.rs':
                    next(o for o in data['objects'].values() if 'path' in o)['path'] += 'x'
                elif reason == 'LSDA':
                    data['lsda'] = '00' + data['lsda'][2:]
                try:
                    v.validate(name, (test, data), image)
                except ValueError as exc:
                    print(name, 'rejected', reason, str(exc))
                else:
                    raise ValueError(f'accepted {name} {reason}')


if __name__ == '__main__':
    main()
