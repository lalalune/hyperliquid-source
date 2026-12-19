'''Check, and with --apply set, the owner tag of the node 115 windows listed in owners.json.

Each row names the window id and extent, the owner before (from) and after (to), and a symbol prefix that the
recorded label must contain. The prefix is what decides the owner: the crate that defines the item.
--scan lists rust-alloc windows whose v0 impl path is located in std, and rust-core/rust-std windows whose legacy
symbol is an alloc impl on an alloc type for a core trait, so a later wave can see new cases.'''
import json, re, sys
from pathlib import Path

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
TARGET_SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
STYLES = ({'separators': (',', ':')}, {'indent': 1}, {'indent': 2}, {'separators': (',', ':'), 'ensure_ascii': False},
          {'indent': 1, 'ensure_ascii': False}, {'indent': 2, 'ensure_ascii': False})
STD_IMPL = re.compile(r'_RNvXs?[0-9A-Za-z]*_NtNtCs[0-9A-Za-z]+_3std')
ALLOC_LEGACY_DROP = re.compile(r'_ZN\d+_\$LT\$alloc\.\.[0-9A-Za-z_.\$]*\$u20\$as\$u20\$core\.\.')


def registries():
    yield ROOT / 'research/byte-windows.json'
    yield from sorted((ROOT / 'research/byte-windows').glob('*.json'))


def scan():
    for path in registries():
        for w in json.loads(path.read_text()).get('windows', []):
            if w.get('target') != 'node115':
                continue
            lab, dep = w['label'], w.get('dependency')
            hit = (dep == 'rust-alloc' and STD_IMPL.search(lab)) or                   (dep in ('rust-core', 'rust-std') and 'drop_in_place' not in lab and ALLOC_LEGACY_DROP.search(lab))
            if hit:
                print('%s\t%s\t%#x\t%#x\t%d\t%s\t%s' % (path.relative_to(ROOT), w['id'], w['start'], w['end'],
                      w['end'] - w['start'], dep, lab[:100]))


def main(argv):
    if '--scan' in argv:
        return scan()
    rows = json.loads((PACKET / 'owners.json').read_text())['corrections']
    wanted = {r['id']: r for r in rows}
    if len(wanted) != len(rows):
        raise ValueError('duplicate id')
    seen, changed, size = set(), 0, 0
    for path in registries():
        text = path.read_text()
        doc = json.loads(text)
        tail = text[len(text.rstrip()):]
        style = next((s for s in STYLES if json.dumps(doc, **s) + tail == text), None)
        dirty = False
        for window in doc.get('windows', []):
            row = wanted.get(window.get('id'))
            if not row:
                continue
            if window['target'] != 'node115' or window['start'] != int(row['start'], 16) or window['end'] != int(row['end'], 16):
                raise ValueError(row['id'] + ': extent differs')
            if window['end'] - window['start'] != row['bytes']:
                raise ValueError(row['id'] + ': size differs')
            if row['symbol'] not in window['label']:
                raise ValueError(row['id'] + ': label does not carry the recorded symbol')
            if row['id'] in seen:
                raise ValueError(row['id'] + ': registered twice')
            seen.add(row['id'])
            size += row['bytes']
            if window.get('dependency') != row['to']:
                if '--apply' not in argv:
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
    moves = {}
    for r in rows:
        key = r['from'] + '->' + r['to']
        moves[key] = moves.get(key, 0) + r['bytes']
    print('target', TARGET_SHA)
    print('moves', json.dumps(moves, sort_keys=True))
    print('total', len(rows), 'windows', size, 'bytes retagged;', changed, 'changed in this run; every label carries its symbol')


if __name__ == '__main__':
    main(sys.argv[1:])
