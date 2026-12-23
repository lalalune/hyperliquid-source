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
    owners = json.loads((PACKET / 'owners.json').read_text())
    rows = owners['corrections']
    withdrawn = {int(r['start'], 16): r for r in owners['withdrawn']}
    wanted = {int(r['start'], 16): r for r in rows}
    if len(wanted) != len(rows) or set(wanted) & set(withdrawn):
        raise ValueError('duplicate address')
    seen, kept, changed, size = set(), set(), 0, 0
    for path in sorted((ROOT / 'research/byte-windows').glob('*.json')):
        text = path.read_text()
        doc = json.loads(text)
        dirty = False
        tail = text[len(text.rstrip()):]
        style = next((s for s in ({'separators': (',', ':')}, {'indent': 1}, {'indent': 2}, {'separators': (',', ':'), 'ensure_ascii': False},
                                  {'indent': 1, 'ensure_ascii': False}, {'indent': 2, 'ensure_ascii': False})
                      if json.dumps(doc, **s) + tail == text), None)
        for window in doc['windows']:
            if window['target'] == 'node115' and window['start'] in withdrawn:
                # A later packet decided this owner; the row must stay exactly as that packet left it.
                row = withdrawn[window['start']]
                if (window['id'], window['end'], window['component'], window.get('dependency')) != (
                        row['id'], int(row['end'], 16), row['component'], row['dependency']):
                    raise ValueError(row['start'] + ': withdrawn row differs')
                kept.add(window['start'])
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
    if kept != set(withdrawn):
        raise ValueError('withdrawn row not registered: ' + ', '.join(hex(v) for v in sorted(set(withdrawn) - kept)))
    for row in rows + owners['withdrawn']:
        check_proof(row)
    by = {}
    for row in rows:
        by.setdefault(row['dependency'], []).append(row)
    print('target', TARGET_SHA)
    for name, group in sorted(by.items()):
        print(name, len(group), 'windows', sum(int(r['end'], 16) - int(r['start'], 16) for r in group), 'bytes')
    for row in owners['withdrawn']:
        print('withdrawn', row['start'], int(row['end'], 16) - int(row['start'], 16), 'bytes, registered as', row['component'])
    print('total', len(rows), 'windows', size, 'bytes;', changed, 'changed in this run; every quote found in its packet')


if __name__ == '__main__':
    main(sys.argv[1:])
