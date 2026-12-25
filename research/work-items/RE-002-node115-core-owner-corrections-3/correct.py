'''Check, and with --apply set, rust-core as the library owner of node 115 drop_in_place glue windows.

Each window listed in owners.json must be registered once with its extent, and its compiled source body (the
record of the same id in the writing packet's windows.json, resolved through its bodies.json) must be compiled under a
core::ptr::drop_in_place symbol. Rule: RE-002-node115-alloc-owner-corrections-2 / -4 (drop glue is rust-core).
'''
import json, sys
from pathlib import Path

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
TARGET_SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
DROP = '_ZN4core3ptr'
STYLES = ({'separators': (',', ':')}, {'indent': 1}, {'indent': 2}, {'separators': (',', ':'), 'ensure_ascii': False},
          {'indent': 1, 'ensure_ascii': False}, {'indent': 2, 'ensure_ascii': False})


def record_symbols(shard):
    """Compiled symbol of each record of the packet that writes this shard (records -> bodies.json)."""
    packet = ROOT / 'research/work-items' / ('RE-001-node115-' + shard[:-len('.json')])
    bodies = json.loads((packet / 'bodies.json').read_text())['bodies']
    by_body = {(int(b['offset']), int(b['length'])): b['symbol'] for b in bodies}
    out = {}
    for r in json.loads((packet / 'windows.json').read_text())['records']:
        start, end = int(r['start']), int(r['end'])
        out[r['id']] = (start, end, by_body.get((int(r['source_offset']), end - start)))
    return out


def main(argv):
    spec = json.loads((PACKET / 'owners.json').read_text())
    rows = spec['corrections']
    wanted = {r['id']: r for r in rows}
    if len(wanted) != len(rows):
        raise ValueError('duplicate id')
    syms = {}
    seen, changed, priors, size, kinds = set(), 0, 0, 0, {}
    for name in spec['shards']:
        path = ROOT / 'research/byte-windows' / name
        text = path.read_text()
        doc = json.loads(text)
        tail = text[len(text.rstrip()):]
        style = next((s for s in STYLES if json.dumps(doc, **s) + tail == text), None)
        dirty = False
        for window in doc['windows']:
            row = wanted.get(window['id'])
            if not row:
                continue
            if window['target'] != 'node115' or int(window['start']) != int(row['start'], 16) or int(window['end']) != int(row['end'], 16):
                raise ValueError(row['id'] + ': extent differs')
            if name not in syms:
                syms[name] = record_symbols(name)
            start, end, sym = syms[name].get(row['id'], (None, None, None))
            if (start, end) != (int(window['start']), int(window['end'])):
                raise ValueError(row['id'] + ': packet record extent differs')
            if not sym or not sym.startswith(DROP) or 'drop_in_place' not in sym[:40]:
                raise ValueError(row['id'] + ': source body is not core::ptr::drop_in_place glue: ' + str(sym))
            if row['id'] in seen:
                raise ValueError(row['id'] + ': registered twice')
            seen.add(row['id'])
            size += int(window['end']) - int(window['start'])
            kinds[row['from']] = kinds.get(row['from'], 0) + 1
            prior = window.get('prior_candidate')
            if prior is not None and prior.get('dependency') != 'rust-core':
                if '--apply' not in argv or prior.get('dependency') != row['from'] or style is None:
                    raise ValueError(row['id'] + ': prior_candidate owner is ' + str(prior.get('dependency')))
                prior['dependency'] = 'rust-core'
                dirty = True
                priors += 1
            if window.get('dependency') != 'rust-core':
                if '--apply' not in argv:
                    raise ValueError(row['id'] + ': registered owner is ' + str(window.get('dependency')))
                if window.get('dependency') != row['from']:
                    raise ValueError(row['id'] + ': unexpected owner ' + str(window.get('dependency')))
                if style is None:
                    raise ValueError(path.name + ': unknown formatting')
                window['dependency'] = 'rust-core'
                dirty = True
                changed += 1
        if dirty:
            path.write_text(json.dumps(doc, **style) + tail)
    if seen != set(wanted):
        raise ValueError('not registered: ' + ', '.join(sorted(set(wanted) - seen)))
    print('target', TARGET_SHA)
    print('previous owners', json.dumps(kinds, sort_keys=True))
    print(f'total {len(rows)} windows {size} bytes now rust-core; {changed} windows and {priors} prior_candidate copies '
          'changed in this run; every source body is core::ptr::drop_in_place glue')


if __name__ == '__main__':
    main(sys.argv[1:])
