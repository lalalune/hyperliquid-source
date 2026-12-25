'''Scan, check, and with --apply set, rust-alloc as the library owner of node 115 windows whose v0 symbol defines an alloc item.'''
import json, re, sys
from pathlib import Path

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
TARGET_SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
SYSROOT_TAGS = ('rust-core', 'rust-std', 'vendored-crates')
V0 = re.compile(r'_R[A-Z][0-9A-Za-z_]+')
ROOT_CRATE = re.compile(r'C(?:s[0-9A-Za-z]+_)?(\d+)_?([A-Za-z_][0-9A-Za-z_]*)')
STYLES = ({'separators': (',', ':')}, {'indent': 1}, {'indent': 2}, {'separators': (',', ':'), 'ensure_ascii': False},
          {'indent': 1, 'ensure_ascii': False}, {'indent': 2, 'ensure_ascii': False})


def defining_crate(label):
    '''Crate of the first path root of the v0 symbol: the crate that defines the item or holds the impl. A Y path
    (<T as Trait>::item with no impl path) is a provided trait method, defined with the trait, so it is skipped.'''
    m = V0.search(label)
    if not m or 'drop_in_place' in m[0]:
        return None, None
    if re.sub(r'^_RI?(?:N[vt])*', '', m[0]).startswith('Y'):
        return None, m[0]
    r = ROOT_CRATE.search(m[0])
    return (r[2][:int(r[1])], m[0]) if r else (None, m[0])


def registries():
    yield ROOT / 'research/byte-windows.json'
    yield from sorted((ROOT / 'research/byte-windows').glob('*.json'))


def scan():
    for path in registries():
        for w in json.loads(path.read_text()).get('windows', []):
            if w.get('target') != 'node115':
                continue
            crate, sym = defining_crate(w['label'])
            if crate == 'alloc' and w.get('dependency') in SYSROOT_TAGS:
                print('%s\t%s\t%#x\t%#x\t%d\t%s\t%s' % (path.relative_to(ROOT), w['id'], w['start'], w['end'],
                      w['end'] - w['start'], w.get('dependency'), sym[:72]))


def main(argv):
    if '--scan' in argv:
        return scan()
    rows = json.loads((PACKET / 'owners.json').read_text())['corrections']
    wanted = {r['id']: r for r in rows}
    if len(wanted) != len(rows):
        raise ValueError('duplicate id')
    seen, changed, size, before = set(), 0, 0, {}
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
            named = window
            crate, sym = defining_crate(named['label'])
            while not (crate == 'alloc' and sym.startswith(row['symbol_prefix'])) and 'prior_candidate' in named:
                # a later packet that equals every byte may relabel the row and keep the named one
                if named['source']['body_sha256'] != named['target_body_sha256'] or named.get('relocations'):
                    break
                named = named['prior_candidate']
                crate, sym = defining_crate(named['label'])
            if crate != 'alloc' or not sym.startswith(row['symbol_prefix']):
                raise ValueError(row['id'] + ': label does not name the alloc item')
            if row['id'] in seen:
                raise ValueError(row['id'] + ': registered twice')
            seen.add(row['id'])
            size += window['end'] - window['start']
            before[row['from']] = before.get(row['from'], 0) + 1
            if window.get('dependency') != 'rust-alloc':
                if '--apply' not in argv:
                    raise ValueError(row['id'] + ': registered owner is ' + str(window.get('dependency')))
                if window.get('dependency') != row['from']:
                    raise ValueError(row['id'] + ': unexpected owner ' + str(window.get('dependency')))
                if style is None:
                    raise ValueError(path.name + ': unknown formatting')
                window['dependency'] = 'rust-alloc'
                dirty = True
                changed += 1
        if dirty:
            path.write_text(json.dumps(doc, **style) + tail)
    if seen != set(wanted):
        raise ValueError('not registered: ' + ', '.join(sorted(set(wanted) - seen)))
    print('target', TARGET_SHA)
    print('previous tags', json.dumps(before, sort_keys=True))
    print('total', len(rows), 'windows', size, 'bytes now rust-alloc;', changed, 'changed in this run; every label names an alloc item')


if __name__ == '__main__':
    main(sys.argv[1:])
