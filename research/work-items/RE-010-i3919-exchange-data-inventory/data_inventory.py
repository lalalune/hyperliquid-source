#!/usr/bin/env python3
"""Exchange data inventory for node #115 (issue 3919).

Which .rodata, .data.rel.ro and .data objects does exchange code reach
directly, and which of them equal a build?

Inputs: the object partition of RE-002-node115-data-objects (objects.tsv.xz,
committed), the reference cache of its scan.py (work/RE-002-node115-data-objects/
refs.pickle, rebuilt by running scan.py with 4 jobs in that packet), the live
window registry and the exchange owned inventory (inventory.tsv). Static only.

  python3 data_inventory.py            write data-inventory.tsv and summary.json
  python3 data_inventory.py --check    recompute and compare with the committed files
  python3 data_inventory.py --arms     only the field-links jump-table check (no cache needed)
"""
import bisect
import collections
import json
import lzma
import pickle
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
NODE = ROOT / 'artifacts/node/115/hl-node'
OBJECTS = ROOT / 'research/work-items/RE-002-node115-data-objects/objects.tsv.xz'
CACHE = ROOT / 'work/RE-002-node115-data-objects/refs.pickle'
INVENTORY = ROOT / 'research/work-items/RE-010-i3919-exchange-owned-inventory/inventory.tsv'
FIELD_LINKS = ROOT / 'research/work-items/RE-010-i3919-exchange-field-links/comparison.json'
LINK_DATA = HERE / 'link-data.json'
sys.path.insert(0, str(ROOT / 'tools'))
from byte_progress import load_registry  # noqa: E402


def section_of(address):
    if address < 0xb9ea40:
        return '.rodata'
    if address < 0x64efa20:
        return '.data.rel.ro'
    return '.data'


def field_links_arms(data):
    """Jump tables whose cells the field-links build gives as arm offsets.

    Each placed table row holds the table VA (found in #115) and the arm
    offsets of the rebuilt function (from the compiled object). A cell equals
    the build when table VA + cell = window start + arm offset."""
    doc = json.loads(FIELD_LINKS.read_text(encoding="utf-8"))
    tables = {}
    for record in doc['records']:
        for row in record['placed']:
            if row['rule'] != 'table':
                continue
            va, arms = row['va'], row['arms']
            cells = struct.unpack_from('<%di' % len(arms), data, va)
            equal = sum(va + c - record['start'] == a for c, a in zip(cells, arms))
            prev = tables.get(va)
            assert prev is None or prev == (len(arms), equal), hex(va)
            tables[va] = (len(arms), equal)
    return tables


def link_checks():
    """Node address -> [(covered length, equal?)] from link-data.json (link_data.py)."""
    out = collections.defaultdict(list)
    for r in json.loads(LINK_DATA.read_text(encoding="utf-8"))['fields']:
        if r['kind'] == 'literal':
            n = int(r['note'].split()[0])
            out[r['address']].append((n, True))
            if n < r['length']:
                out[r['address']].append((r['length'], False))
        else:
            out[r['address']].append((r['length'], r['verdict'] == 'equal'))
    return out


def link_status(checks, a, size):
    """'equal' when a link check covers the whole object and none at its start disagrees."""
    rows = checks.get(a, [])
    covering = [ok for n, ok in rows if n >= size]
    if not covering:
        return None
    if all(covering):
        return 'equal'
    return 'differs' if not any(covering) else 'conflict'


def load_objects():
    rows = []
    with lzma.open(OBJECTS, 'rt') as handle:
        for line in handle:
            a, size, kind, equal, owners = line.rstrip('\n').split('\t')
            rows.append((int(a, 16), int(size), kind, int(equal), owners))
    return rows


def owners_of_functions(funcs):
    registry = load_registry(ROOT)['windows']
    wins = sorted((w['start'], w['end'], w['component'], w.get('dependency') or '')
                  for w in registry if w.get('target') == 'node115')
    starts = [w[0] for w in wins]
    owned = {}
    for line in INVENTORY.read_text(encoding="utf-8").splitlines()[1:]:
        cols = line.split('\t')
        if cols[3].startswith('owned'):
            owned[int(cols[0], 16)] = cols[3]
    out = []
    for start, _end, _fde in funcs:
        i = bisect.bisect_right(starts, start) - 1
        if i >= 0 and wins[i][0] <= start < wins[i][1]:
            comp, dep = wins[i][2], wins[i][3]
            out.append(('exchange' if comp == 'exchange' else comp + ('/' + dep if dep else ''), True))
        elif start in owned:
            out.append(('exchange', False))
        else:
            out.append(('(uncompared)', False))
    return out


def build():
    data = NODE.read_bytes()
    arms = field_links_arms(data)
    checks = link_checks()
    cache = pickle.loads(CACHE.read_bytes())
    funcs, refs, tables = cache['funcs'], cache['refs'], cache['tables']
    owner = owners_of_functions(funcs)
    objects = load_objects()
    ostart = [o[0] for o in objects]

    def obj(target):
        i = bisect.bisect_right(ostart, target) - 1
        if i >= 0 and objects[i][0] <= target < objects[i][0] + objects[i][1]:
            return i
        return None
    users = collections.defaultdict(set)
    for k in range(0, len(refs), 5):
        index, target = refs[k], refs[k + 2]
        i = obj(target)
        if i is not None:
            users[i].add(index)
    for index, t, _count in tables:
        i = obj(t)
        if i is not None:
            users[i].add(index)
    rows = []
    for i, fn in sorted(users.items()):
        who = [owner[f] for f in fn]
        if not any(o == 'exchange' for o, _ in who):
            continue
        a, size, kind, equal, _old = objects[i]
        ex_cmp = sum(1 for o, c in who if o == 'exchange' and c)
        ex_open = sum(1 for o, c in who if o == 'exchange' and not c)
        others = sorted({o for o, _ in who if o != 'exchange'})
        other_n = sum(1 for o, _ in who if o != 'exchange')
        scope = 'exclusive' if not other_n else 'shared'
        if equal == size:
            status, basis = 'equal', 'RE-002 build'
        elif a in arms and size % 4 == 0 and arms[a] == (size // 4, size // 4):
            status, basis, equal = 'equal', 'field-links arms', size
        elif link_status(checks, a, size) == 'equal':
            status, basis, equal = 'equal', 'link packets build', size
        elif link_status(checks, a, size):
            status, basis = 'differs', 'link packets build: ' + link_status(checks, a, size)
        elif equal:
            status, basis = 'partly equal', 'RE-002 build'
        else:
            status, basis = 'open', ''
        closed = 'yes' if ex_open == 0 and '(uncompared)' not in others else 'no'
        rows.append((a, size, section_of(a), kind, equal, status, basis, scope, ex_cmp, ex_open,
                     other_n, ','.join(others), closed))
    return rows, arms


def summarize(rows, arms):
    s = {'field_links_tables': len(arms), 'field_links_cells': sum(n for n, _ in arms.values()),
         'field_links_cells_equal': sum(e for _, e in arms.values()),
         'field_links_bytes': 4 * sum(n for n, _ in arms.values())}
    for scope in ('exclusive', 'shared'):
        part = [r for r in rows if r[7] == scope]
        kinds = collections.Counter()
        for r in part:
            if r[1] > r[4]:
                kinds[r[3]] += r[1] - r[4]
        s[scope] = {'objects': len(part), 'bytes': sum(r[1] for r in part),
                    'equal_bytes': sum(r[4] for r in part),
                    'equal_objects': sum(r[5] == 'equal' for r in part),
                    'equal_by_field_links_bytes': sum(r[1] for r in part if r[6] == 'field-links arms'),
                    'equal_by_link_packets_bytes': sum(r[1] for r in part if r[6] == 'link packets build'),
                    'differs_by_link_packets_bytes': sum(r[1] for r in part if r[6].startswith('link packets build:')),
                    'open_bytes': sum(r[1] - r[4] for r in part),
                    'open_by_kind': dict(sorted(kinds.items(), key=lambda kv: (-kv[1], kv[0]))),
                    'open_bytes_all_users_compared': sum(r[1] - r[4] for r in part if r[12] == 'yes'),
                    'open_bytes_some_user_uncompared': sum(r[1] - r[4] for r in part if r[12] == 'no')}
    return s


HEADER = ('address', 'size', 'section', 'kind', 'equal_bytes', 'status', 'basis', 'scope',
          'exchange_users_compared', 'exchange_users_uncompared', 'other_users', 'other_owners',
          'all_users_compared')


def render(rows):
    lines = ['\t'.join(HEADER)]
    for r in rows:
        lines.append('\t'.join([hex(r[0])] + [str(x) for x in r[1:]]))
    return '\n'.join(lines) + '\n'


def main():
    if '--arms' in sys.argv:
        arms = field_links_arms(NODE.read_bytes())
        n = sum(a for a, _ in arms.values())
        e = sum(b for _, b in arms.values())
        print(f'field-links: {len(arms)} tables, {n} cells, {e} equal, {4 * n} bytes')
        return 0 if n == e else 1
    rows, arms = build()
    text = render(rows)
    summary = json.dumps(summarize(rows, arms), indent=1, sort_keys=True) + '\n'
    if '--check' in sys.argv:
        ok = text == (HERE / 'data-inventory.tsv').read_text(encoding="utf-8") and summary == (HERE / 'summary.json').read_text(encoding="utf-8")
        print('check', 'equal' if ok else 'DIFFERS')
        return 0 if ok else 1
    (HERE / 'data-inventory.tsv').write_text(text, encoding="utf-8")
    (HERE / 'summary.json').write_text(summary, encoding="utf-8")
    print(summary)
    return 0


if __name__ == '__main__':
    sys.exit(main())
