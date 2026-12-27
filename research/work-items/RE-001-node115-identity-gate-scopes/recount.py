#!/usr/bin/env python3
"""Recount the function lists of the identity gates of transport, fees and bridge (node #115, read as data, never executed).

  recount.py --check [--commit REV]   recount and compare with missing.tsv, other-owner.tsv and summary.json
  recount.py --write [--commit REV]   recount and write them

Everything except the node is read from the commit (default: the one in summary.json), one registry file at a time, so that later owner moves and
filled address fields do not change the record. Peak memory about 300 MB. Standard library only.

Per component:
  list      the functions its identity packet pins
  missing   functions of candidates.tsv that a published answer gives to the component, but the list does not hold; a rule with a question mark
            is our reading where nobody has published an answer, counted apart as unanswered
  other     functions of the list that have a published answer with another owner
The script refuses to run on if a published strong or probable answer for the component lies outside both the list and candidates.tsv.
"""
import argparse, csv, hashlib, io, json, struct, subprocess, sys
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
NODE = ROOT / 'artifacts/node/115/hl-node'
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
W = 'research/work-items/'
LISTS = {
    'transport': (W + 'RE-012-i3911-transport-binary-inventory/transport.tsv', True),
    'fees': (W + 'RE-004-node115-agy-fees-identity-closure/pinned_functions.tsv', False),
    'bridge': (W + 'RE-011-node115-agy-bridge-identity-closure/pinned_functions.tsv', False),
}
ALSO = W + 'RE-011-node115-agy-bridge-identity-closure/pinned_fp_functions.tsv'  # the second list of the bridge packet; it adds 0x5597a60
TABLES = ('effects', 'answers', 'answers-round-3')
RANK = {'strong': 0, 'probable': 1, 'weak': 2}
MISSING = 'component address bytes rule published strength equal_bytes differing outside_fields fields open_fields registered_component dependency window_id file why'.split()
OTHER = 'component address bytes published_owner rule strength'.split()


def compare(body, target, fields):
    """(equal bytes, differing bytes, differing bytes outside the address fields, address fields with a differing byte)"""
    if len(body) != len(target):
        raise ValueError('lengths differ')
    seen = set()
    for o, n in fields:
        if type(o) is not int or type(n) is not int or o < 0 or n <= 0 or o + n > len(target):
            raise ValueError(f'address field outside the body: {(o, n)}')
        if seen & set(range(o, o + n)):
            raise ValueError(f'overlapping address fields at {o}')
        seen.update(range(o, o + n))
    bad = {i for i, (x, y) in enumerate(zip(body, target)) if x != y}
    held = {i for o, n in fields for i in range(o, o + n)}
    return len(target) - len(bad), len(bad), len(bad - held), sum(any(i in bad for i in range(o, o + n)) for o, n in fields)


class Commit:
    def __init__(self, rev):
        self.rev = subprocess.run(['git', '-C', str(ROOT), 'rev-parse', '--verify', rev + '^{commit}'], capture_output=True, text=True, check=True).stdout.strip()
        self.p = subprocess.Popen(['git', '-C', str(ROOT), 'cat-file', '--batch'], stdin=subprocess.PIPE, stdout=subprocess.PIPE)

    def read(self, path):
        self.p.stdin.write(f'{self.rev}:{path}\n'.encode()); self.p.stdin.flush()
        head = self.p.stdout.readline().split()
        if head[-1] == b'missing':
            raise ValueError('not in the commit: ' + path)
        data = self.p.stdout.read(int(head[2])); self.p.stdout.read(1)
        return data

    def table(self, path):
        return list(csv.DictReader(io.StringIO(self.read(path).decode()), delimiter='\t', quoting=csv.QUOTE_NONE))


class Node:
    def __init__(self):
        h = hashlib.sha256()
        self.f = NODE.open('rb')
        while part := self.f.read(1 << 22):
            h.update(part)
        if h.hexdigest() != SHA:
            raise ValueError('wrong node')
        self.f.seek(0); head = self.f.read(64)
        off, = struct.unpack_from('<Q', head, 32); count, = struct.unpack_from('<H', head, 56)
        self.f.seek(off); table = self.f.read(56 * count)
        self.load = [(v, fs, o) for t, _, o, v, _, fs, _, _ in struct.iter_unpack('<IIQQQQQQ', table) if t == 1]

    def read(self, address, size):
        for v, n, o in self.load:
            if v <= address and address + size <= v + n:
                self.f.seek(address - v + o)
                return self.f.read(size)
        raise ValueError(hex(address))


num = lambda x: int(x, 16) if isinstance(x, str) else x


def stored(c, w):
    s = w['source']; data = c.read(s['path'])
    if 'pointer' in s:
        data = json.loads(data)
        for k in s['pointer']:
            data = data[k]
        data = bytes.fromhex(data)
    elif s.get('encoding') == 'hex':
        data = bytes.fromhex(''.join(data.decode().split()))
    o = s.get('offset', 0); ln = s.get('length', num(w['end']) - num(w['start']))
    if type(o) is not int or type(ln) is not int or o < 0 or ln < 0 or o + ln > len(data):
        raise ValueError('stored body slice outside its source: ' + w['id'])
    data = data[o:o + ln]
    if hashlib.sha256(data).hexdigest() != s['body_sha256']:
        raise ValueError('stale body digest: ' + w['id'])
    return data


def fields(c, w):
    r = w.get('relocations') or []
    if isinstance(r, dict):
        d = json.loads(c.read(r['path']))
        for k in r.get('pointer', []):
            d = d[k]
        r = [d] if isinstance(d, dict) else d
    return [(x['offset'], x.get('width', 4)) for x in r]


def recount(c, candidates):
    node = Node()
    rules = c.read(W + 'RE-001-node115-ownership-rules/rules.md').decode()
    lists = {}
    for comp, (path, counted) in LISTS.items():
        rows = c.table(path)
        lists[comp] = {int(r['start'], 16) for r in rows if not counted or r['counted'] == 'yes'}
    answers = {}
    for t in TABLES:
        for r in c.table(f'{W}RE-001-node115-ownership-rules/{t}.tsv'):
            answers.setdefault(int(r['address'], 16), []).append((r['owner_under_rules'], r['rule'], r['strength'], t))
    best = {a: min(v, key=lambda x: RANK.get(x[2], 3)) for a, v in answers.items()}
    cand = {(r['component'], int(r['address'], 16)): r for r in candidates}
    covered = dict(lists, bridge=lists['bridge'] | {int(r['start'], 16) for r in c.table(ALSO)})
    left = [f'{comp} {a:#x}' for a, b in best.items() for comp in lists
            if b[0].split('/')[0] == comp and b[2] in ('strong', 'probable') and a not in covered[comp] and (comp, a) not in cand]
    if left:
        raise ValueError('published answers outside the list and the candidates: ' + ', '.join(sorted(left)))
    inside = [f'{comp} {a:#x}' for comp, a in cand if a in covered[comp]]
    if inside:
        raise ValueError('candidates that the list holds: ' + ', '.join(inside))
    want = set().union(*lists.values()) | {a for _, a in cand}
    names = subprocess.run(['git', '-C', str(ROOT), 'ls-tree', '--full-tree', '-r', '--name-only', c.rev, 'research/byte-windows/'], capture_output=True, text=True, check=True).stdout.split()
    measured, seen = {}, Counter()
    for path in ['research/byte-windows.json'] + [n for n in names if n.endswith('.json')]:
        for w in json.loads(c.read(path)).get('windows') or []:
            a = num(w['start'])
            if a not in want:
                continue
            seen[a] += 1
            size = num(w['end']) - a; f = fields(c, w)
            measured[a] = (size, *compare(stored(c, w), node.read(a, size), f), len(f), w['component'], w.get('dependency') or '-', w['id'], path.split('/')[-1])
    wrong = [hex(a) for a in want if seen[a] != 1]
    if wrong:
        raise ValueError('not exactly one window: ' + ', '.join(sorted(wrong)[:10]))
    missing, other, summary = [], [], {'commit': c.rev, 'node_sha256': SHA, 'components': {}}
    for comp, held in lists.items():
        for (k, a), r in cand.items():
            if k != comp:
                continue
            size, eq, diff, out, opened, nf, reg, dep, wid, shard = measured[a]
            table, strength = 'none', '-'
            if a in best and best[a][0].split('/')[0] == comp:
                table, strength = best[a][3], best[a][2]
            elif r['rule'][-1] != '?':  # answered in the text only
                if a in best or f'`{a:#x}`' not in rules:
                    raise ValueError(f'{comp} {a:#x} has no published answer')
                table, strength = 'rules.md', 'probable'
            missing.append([comp, hex(a), size, r['rule'], table, strength,
                            eq, diff, out, nf, opened, reg, dep, wid, shard, r['why']])
        away = sorted(a for a in held if a in best and best[a][0].split('/')[0] != comp)
        other += [[comp, hex(a), measured[a][0], *best[a][:3]] for a in away]
        group = lambda s: {'functions': len(s), 'bytes': sum(measured[a][0] for a in s)}
        due = [a for (k, a), r in cand.items() if k == comp and r['rule'][-1] != '?']
        ask = [a for (k, a), r in cand.items() if k == comp and r['rule'][-1] == '?']
        lay = lambda s: dict(group(s), equal_bytes=sum(measured[a][1] for a in s), not_raw_equal=sum(measured[a][2] > 0 for a in s),
                             open_bytes=sum(measured[a][2] for a in s), open_bytes_outside_fields=sum(measured[a][3] for a in s))
        summary['components'][comp] = {
            'list': dict(group(held), equal_bytes=sum(measured[a][1] for a in held)),
            'missing': lay(due), 'unanswered_candidates': lay(ask),
            'other_owner': dict(group(away), by_owner={o: group([a for a in away if best[a][0] == o]) for o in sorted({best[a][0] for a in away})}),
            'own_answer': group([a for a in held if a in best and best[a][0].split('/')[0] == comp and best[a][2] != 'weak']),
            'own_weak': group([a for a in held if a in best and best[a][0].split('/')[0] == comp and best[a][2] == 'weak']),
            'no_answer': group([a for a in held if a not in best]),
        }
    return missing, other, summary


def text(head, rows):
    for r in [head, *rows]:
        if len(r) != len(head) or any(any(c in str(x) for c in '\t\r\n') for x in r):
            raise ValueError(f'row is not a plain TSV row: {r}')
    return '\t'.join(head) + '\n' + ''.join('\t'.join(map(str, r)) + '\n' for r in rows)


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument('--commit')
    mode = p.add_mutually_exclusive_group()
    mode.add_argument('--write', action='store_true'); mode.add_argument('--check', action='store_true')
    a = p.parse_args()
    rev = a.commit or json.loads((HERE / 'summary.json').read_text())['commit']
    with (HERE / 'candidates.tsv').open() as f:
        candidates = list(csv.DictReader(f, delimiter='\t', quoting=csv.QUOTE_NONE))
    missing, other, summary = recount(Commit(rev), candidates)
    made = {'missing.tsv': text(MISSING, missing), 'other-owner.tsv': text(OTHER, other), 'summary.json': json.dumps(summary, indent=1) + '\n'}
    for name, data in made.items():
        if a.write:
            (HERE / name).write_text(data)
        elif (HERE / name).read_text() != data:
            sys.exit(f'{name} differs from the recount at {summary["commit"][:10]}')
    print(('wrote' if a.write else 'equal to'), 'the committed tables, commit', summary['commit'][:10])
    for comp, s in summary['components'].items():
        print(f'{comp}: list {s["list"]}; missing {s["missing"]}; unanswered {s["unanswered_candidates"]}; other owner {s["other_owner"]["functions"]} functions {s["other_owner"]["bytes"]} bytes')


if __name__ == '__main__':
    main()
