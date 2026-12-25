"""Negative controls for the optional fresh object export. No image needed."""
import json
from pathlib import Path
from tempfile import TemporaryDirectory

from verify_options import HERE, load_compiler


def damage(c, kind):
    fields = c['options']['fields']
    if kind == 'code':
        c['options']['raw'] = 'ff' + c['options']['raw'][2:]
    elif kind == 'offset':
        fields[0][0] += 1
    elif kind == 'addend':
        fields[0][2] += 1
    elif kind == 'padding':
        c['inner']['fde'] += '00000000'
    elif kind == 'truncated LSDA':
        c['arc']['lsda'] = c['arc']['lsda'][:-2]
    elif kind == 'role':
        c['inner']['symbol'] = c['arc']['symbol']
    elif kind == 'alias split':
        fields[1][3] = fields[1][3][:-17] + '0000000000000000E'
    elif kind == 'alias merge':
        fields[1][3] = fields[0][3]


if __name__ == '__main__':
    with TemporaryDirectory() as d:
        path = Path(d) / 'export.json'
        for kind in ('code', 'offset', 'addend', 'padding', 'truncated LSDA', 'role',
                     'alias split', 'alias merge'):
            export = json.loads((HERE / 'compiler.json').read_bytes())
            damage(export, kind)
            path.write_text(json.dumps(export))
            try:
                load_compiler(path)
            except ValueError as e:
                print(kind, 'rejected', str(e))
            else:
                raise ValueError('accepted ' + kind)
        print('PASS eight export mutation controls')
