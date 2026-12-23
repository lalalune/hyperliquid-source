#!/usr/bin/env python3
"""node-runtime data inventory for node #115 (issue 3927).

Which .rodata, .data.rel.ro and .data objects does node-runtime code reach directly, and which of them equal a build?

Inputs (all repo-relative, static only; the captured node is read, never run):
- the object partition of RE-002-node115-data-objects (objects.tsv.xz) and the reference cache of its scan.py
  (work/RE-002-node115-data-objects/refs.pickle; scan.py rebuilds it, about 10 minutes with 4 jobs);
- the live window registry;
- the node-runtime function inventory (inventory.tsv of RE-012-node115-node-runtime-function-inventory, sets A/B/C);
- the link-data.json fields of RE-010-i3919-exchange-data-inventory (all components: what a compiled object says
  each data relocation field of a rebuilt body points at, compared with the node bytes there).

  python3 data_inventory.py            write data-inventory.tsv and summary.json
  python3 data_inventory.py --check    recompute and compare with the committed files
"""
import bisect
import collections
import json
import lzma
import pickle
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
OBJECTS = ROOT / 'research/work-items/RE-002-node115-data-objects/objects.tsv.xz'
CACHE = ROOT / 'work/RE-002-node115-data-objects/refs.pickle'
INVENTORY = ROOT / 'research/work-items/RE-012-node115-node-runtime-function-inventory/inventory.tsv'
LINK_DATA = ROOT / 'research/work-items/RE-010-i3919-exchange-data-inventory/link-data.json'
NODE = ROOT / 'artifacts/node/115/hl-node'
JUMP_TABLES = ROOT / 'research/work-items/RE-012-node115-node-runtime-jump-tables/tables.json'
JUMP_TABLES_WINDOWS = JUMP_TABLES.with_name('tables-windows.json')
TEXT_KINDS = ('text, referenced', 'text, length from a slice')
ME = 'node-runtime'
TAB, NL = chr(9), chr(10)
sys.path.insert(0, str(ROOT / 'tools'))
from byte_progress import load_registry  # noqa: E402


def section_of(address):
    if address < 0xb9ea40:
        return '.rodata'
    if address < 0x64efa20:
        return '.data.rel.ro'
    return '.data'


def link_checks():
    """Node address -> [(covered length, equal?)] from link-data.json."""
    out = collections.defaultdict(list)
    for r in json.loads(LINK_DATA.read_text())['fields']:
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
    covering = [ok for n, ok in checks.get(a, []) if n >= size]
    if not covering:
        return None
    if all(covering):
        return 'equal'
    return 'differs' if not any(covering) else 'conflict'


def load_objects():
    rows = []
    with lzma.open(OBJECTS, 'rt') as handle:
        for line in handle:
            a, size, kind, equal, owners = line.rstrip(NL).split(TAB)
            rows.append((int(a, 16), int(size), kind, int(equal), owners))
    return rows


def owners_of_functions(funcs):
    """(owner, compared?) per scanned range: the registry window holding its start, else a counted inventory row."""
    registry = load_registry(ROOT)['windows']
    wins = sorted((w['start'], w['end'], w['component'], w.get('dependency') or '')
                  for w in registry if w.get('target') == 'node115')
    starts = [w[0] for w in wins]
    counted = set()
    for line in INVENTORY.read_text().splitlines()[1:]:
        cols = line.split(TAB)
        if cols[3] in ('A', 'B', 'C'):
            counted.add(int(cols[0], 16))
    out = []
    for start, _end, _fde in funcs:
        i = bisect.bisect_right(starts, start) - 1
        if i >= 0 and wins[i][0] <= start < wins[i][1]:
            comp, dep = wins[i][2], wins[i][3]
            out.append((comp + ('/' + dep if dep else ''), True))
        elif start in counted:
            out.append((ME, False))
        else:
            out.append(('(uncompared)', False))
    return out


def build():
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
        i = obj(refs[k + 2])
        if i is not None:
            users[i].add(refs[k])
    for index, t, _count in tables:
        i = obj(t)
        if i is not None:
            users[i].add(index)
    node = NODE.read_bytes()
    source = b''.join(p.read_bytes() for p in sorted((ROOT / 'src').rglob('*.rs')))
    jump_equal = set()
    for path in (JUMP_TABLES, JUMP_TABLES_WINDOWS):
        if path.exists():
            jump_equal |= {int(o['address'], 16) for o in json.loads(path.read_text())['objects']
                           if o['covered'] == 'whole'}
    rows = []
    for i, fn in sorted(users.items()):
        who = [owner[f] for f in fn]
        if not any(o == ME for o, _ in who):
            continue
        a, size, kind, equal, _old = objects[i]
        me_cmp = sum(1 for o, c in who if o == ME and c)
        me_open = sum(1 for o, c in who if o == ME and not c)
        others = sorted({o for o, _ in who if o != ME})
        other_n = sum(1 for o, _ in who if o != ME)
        scope = 'exclusive' if not other_n else 'shared'
        ls = link_status(checks, a, size)
        if equal == size:
            status, basis = 'equal', 'RE-002 build'
        elif a in jump_equal:
            status, basis, equal = 'equal', 'jump-table packet build', size
        elif ls == 'equal':
            status, basis, equal = 'equal', 'link packets build', size
        elif ls:
            status, basis = 'differs', 'link packets build: ' + ls
        elif equal:
            status, basis = 'partly equal', 'RE-002 build'
        else:
            status, basis = 'open', ''
        closed = 'yes' if me_open == 0 and '(uncompared)' not in others else 'no'
        if kind in TEXT_KINDS and a < 0xb9ea40:
            in_src = 'yes' if node[a:a + size] in source else 'no'
        else:
            in_src = '-'
        rows.append((a, size, section_of(a), kind, equal, status, basis, scope, me_cmp, me_open,
                     other_n, ','.join(others), closed, in_src))
    return rows


def summarize(rows):
    s = {}
    for scope in ('exclusive', 'shared'):
        part = [r for r in rows if r[7] == scope]
        kinds = collections.Counter()
        for r in part:
            if r[1] > r[4]:
                kinds[r[3]] += r[1] - r[4]
        s[scope] = {'objects': len(part), 'bytes': sum(r[1] for r in part),
                    'equal_bytes': sum(r[4] for r in part),
                    'equal_objects': sum(r[5] == 'equal' for r in part),
                    'equal_by_link_packets_bytes': sum(r[1] for r in part if r[6] == 'link packets build'),
                    'differs_by_link_packets_bytes': sum(r[1] for r in part if r[6].startswith('link packets build:')),
                    'open_bytes': sum(r[1] - r[4] for r in part),
                    'open_by_kind': dict(sorted(kinds.items(), key=lambda kv: (-kv[1], kv[0]))),
                    'open_bytes_all_users_compared': sum(r[1] - r[4] for r in part if r[12] == 'yes'),
                    'open_bytes_some_user_uncompared': sum(r[1] - r[4] for r in part if r[12] == 'no'),
                    'open_text_in_source': {'objects': sum(1 for r in part if r[5] != 'equal' and r[13] == 'yes'),
                                            'bytes': sum(r[1] for r in part if r[5] != 'equal' and r[13] == 'yes')},
                    'open_text_not_in_source': {'objects': sum(1 for r in part if r[5] != 'equal' and r[13] == 'no'),
                                                'bytes': sum(r[1] for r in part if r[5] != 'equal' and r[13] == 'no')}}
    return s


HEADER = ('address', 'size', 'section', 'kind', 'equal_bytes', 'status', 'basis', 'scope',
          'node_runtime_users_compared', 'node_runtime_users_uncompared', 'other_users', 'other_owners',
          'all_users_compared', 'text_in_src')


def render(rows):
    return NL.join([TAB.join(HEADER)] + [TAB.join([hex(r[0])] + [str(x) for x in r[1:]]) for r in rows]) + NL


def main():
    rows = build()
    text = render(rows)
    summary = json.dumps(summarize(rows), indent=1, sort_keys=True) + NL
    if '--check' in sys.argv:
        ok = text == (HERE / 'data-inventory.tsv').read_text() and summary == (HERE / 'summary.json').read_text()
        print('check', 'equal' if ok else 'DIFFERS')
        return 0 if ok else 1
    (HERE / 'data-inventory.tsv').write_text(text)
    (HERE / 'summary.json').write_text(summary)
    print(summary)
    return 0


if __name__ == '__main__':
    sys.exit(main())
