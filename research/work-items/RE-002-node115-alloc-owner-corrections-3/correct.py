#!/usr/bin/env python3
'''Check, and with --apply set, the library owner of node 115 windows whose own evidence names an alloc or core function.'''
import json, re, sys
from pathlib import Path

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
TARGET_SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'


def check_proof(row):
    text = (ROOT / row['proof']['file']).read_text()
    if row['proof']['quote'] not in text:
        raise ValueError(row['start'] + ': quote missing from ' + row['proof']['file'])
    start = int(row['start'], 16)
    spelled = {format(start, 'x'), str(start)}
    if not any(re.search(r'(?<![0-9a-z])(0x)?0*' + s + r'(?![0-9a-z])', text.lower()) for s in spelled):
        raise ValueError(row['start'] + ': address missing from ' + row['proof']['file'])


def main(argv):
    rows = json.loads((PACKET / 'owners.json').read_text())['corrections']
    wanted = {int(r['start'], 16): r for r in rows}
    if len(wanted) != len(rows):
        raise ValueError('duplicate address')
    seen, changed, size = set(), 0, 0
    for path in sorted((ROOT / 'research/byte-windows').glob('*.json')):
        text = path.read_text()
        doc = json.loads(text)
        dirty = False
        tail = text[len(text.rstrip()):]
        style = next((s for s in ({'separators': (',', ':')}, {'indent': 1}, {'indent': 2}, {'separators': (',', ':'), 'ensure_ascii': False},
                                  {'indent': 1, 'ensure_ascii': False}, {'indent': 2, 'ensure_ascii': False})
                      if json.dumps(doc, **s) + tail == text), None)
        for window in doc['windows']:
            row = wanted.get(window['start'])
            if not row or window['target'] != 'node115':
                continue
            if window['end'] != int(row['end'], 16):
                raise ValueError(row['start'] + ': extent differs')
            seen.add(window['start'])
            size += window['end'] - window['start']
            if window.get('dependency') != row['dependency']:
                if '--apply' not in argv:
                    raise ValueError(row['start'] + ': registered owner is ' + str(window.get('dependency')))
                if window.get('dependency'):
                    raise ValueError(row['start'] + ': another library owner is registered')
                if style is None:
                    raise ValueError(path.name + ': unknown formatting')
                window['dependency'] = row['dependency']
                dirty = True
                changed += 1
        if dirty:
            path.write_text(json.dumps(doc, **style) + tail)
    if seen != set(wanted):
        raise ValueError('not registered: ' + ', '.join(hex(v) for v in sorted(set(wanted) - seen)))
    for row in rows:
        check_proof(row)
    by = {}
    for row in rows:
        by.setdefault(row['dependency'], []).append(row)
    print('target', TARGET_SHA)
    for name, group in sorted(by.items()):
        print(name, len(group), 'windows', sum(int(r['end'], 16) - int(r['start'], 16) for r in group), 'bytes')
    print('total', len(rows), 'windows', size, 'bytes;', changed, 'changed in this run; every quote found in its packet')


if __name__ == '__main__':
    main(sys.argv[1:])
