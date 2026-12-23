'''Check, and with --apply set, rust-core as the library owner of node 115 windows whose recorded symbol is a core item.'''
import json, re, sys
from pathlib import Path

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
TARGET_SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
CORE_ITEM = re.compile(r'_ZN4core3ptr\d+drop_in_place|_ZN\d+_\$LT\$core\.\.')
STYLES = ({'separators': (',', ':')}, {'indent': 1}, {'indent': 2}, {'separators': (',', ':'), 'ensure_ascii': False},
          {'indent': 1, 'ensure_ascii': False}, {'indent': 2, 'ensure_ascii': False})


def registries():
    yield ROOT / 'research/byte-windows.json'
    yield from sorted((ROOT / 'research/byte-windows').glob('*.json'))


def main(argv):
    rows = json.loads((PACKET / 'owners.json').read_text())['corrections']
    wanted = {r['id']: r for r in rows}
    if len(wanted) != len(rows):
        raise ValueError('duplicate id')
    seen, replaced, changed, size = set(), [], 0, 0
    for path in registries():
        text = path.read_text()
        doc = json.loads(text)
        tail = text[len(text.rstrip()):]
        style = next((s for s in STYLES if json.dumps(doc, **s) + tail == text), None)
        dirty = False
        for window in doc.get('windows', []):
            successor = None
            prior = window.get('prior_candidate') or {}
            if window.get('id') not in wanted and prior.get('id') in wanted:
                # A later packet owns the window and keeps the corrected row. It must cover the same function.
                successor, window = window, prior
                if any(successor[k] != prior[k] for k in ('target', 'start', 'end', 'target_body_sha256')):
                    raise ValueError(prior['id'] + ': successor covers another function')
                if not successor.get('dependency'):
                    raise ValueError(prior['id'] + ': successor has no library owner')
                replaced.append((prior['id'], successor['id'], successor['dependency']))
            row = wanted.get(window.get('id'))
            if not row:
                continue
            if window['target'] != 'node115' or window['start'] != int(row['start'], 16) or window['end'] != int(row['end'], 16):
                raise ValueError(row['id'] + ': extent differs')
            m = CORE_ITEM.search(window['label'])
            if not m or row['symbol_prefix'] not in window['label']:
                raise ValueError(row['id'] + ': label does not name the core item')
            if row['id'] in seen:
                raise ValueError(row['id'] + ': registered twice')
            seen.add(row['id'])
            size += window['end'] - window['start']
            if window.get('dependency') != row['to']:
                if '--apply' not in argv or successor:
                    raise ValueError(row['id'] + ': registered owner is ' + str(window.get('dependency')))
                if window.get('dependency') != row['from']:
                    raise ValueError(row['id'] + ': unexpected owner ' + str(window.get('dependency')))
                if style is None:
                    raise ValueError(path.name + ': unknown formatting')
                window['dependency'] = row['to']
                dirty = True
                changed += 1
        if dirty:
            path.write_text(json.dumps(doc, **style) + tail)
    if seen != set(wanted):
        raise ValueError('not registered: ' + ', '.join(sorted(set(wanted) - seen)))
    kinds = {}
    for r in rows:
        kinds[r['kind']] = kinds.get(r['kind'], 0) + 1
    print('target', TARGET_SHA)
    print('kinds', json.dumps(kinds, sort_keys=True))
    for old, new, owner in replaced:
        print('replaced', old, 'by', new + ', owner', owner + '; corrected row kept as prior_candidate')
    print('total', len(rows), 'windows', size, 'bytes now', rows[0]['to'] + ';', changed, 'changed in this run; every label names a core item')


if __name__ == '__main__':
    main(sys.argv[1:])
