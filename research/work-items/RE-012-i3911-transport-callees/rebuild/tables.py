#!/usr/bin/env python3
"""Write callees.tsv, callers.tsv, bodies.tsv, destinations.tsv, pairs.tsv and contradictions.tsv from what compare.py found.

  tables.py WORK    reads WORK/alt/*.json, near.tsv, bindings.tsv of RE-012-i3911-transport-compiled-operands and the registry's labels

One compiled instance stands for each function: the one whose operands lead most often to equal code. A function that no harness here
gives is taken from bindings.tsv; its build has a star. Four functions are named by near.tsv; their build has a tilde. judge.py gives the class of callees with other code.
"""
from collections import Counter, defaultdict
import json
from pathlib import Path
import re
import sys

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE.parent), str(HERE)]
import callees  # noqa: E402
from judge import judge  # noqa: E402

GOOD = 'same', 'import', 'jemalloc'
COLUMNS = 'function field destination build compiled size body class kind also also_body'.split()


def labels(wanted):
    """address -> (window id, label) from the registry."""
    found = {}
    for _, doc in callees.engine.shards():
        for w in doc.get('windows', ()):
            if w['target'] == 'node115' and w['start'] in wanted:
                found[w['start']] = w['id'], ' '.join((w.get('label') or '').split())[:160]
    return found


def text(to):
    return hex(to) if isinstance(to, int) else to or ''


class Tables:
    def __init__(self, work):
        self.target = callees.Target()
        self.old = {(r['function'], r['field']): r for r in callees.rows(callees.BINDINGS)}
        self.near = {(r['function'], r['field']): r for r in callees.rows(HERE.parent / 'near.tsv')}
        self.found, self.whole = defaultdict(lambda: defaultdict(list)), defaultdict(list)
        for path in sorted((work / 'alt').glob('*.json')):
            for key, rows in json.loads(path.read_text()).items():
                function, field = key.split('+', 1)
                for r in rows:
                    r = dict(r, build=path.stem)
                    if field == 'code':
                        self.whole[function].append(r)
                    else:
                        self.found[function][field].append(r)
        self.functions = [r['start'] for r in callees.rows(HERE.parent / 'functions.tsv')]
        self.chosen = {f: self.instance(f) for f in self.functions if f in self.found}
        self.bodies, self.callers, self.pairs, self.rows = {}, {}, {}, []

    def close(self, function, field):
        """The name from a build that gives the function with another size (near.py), as a row of bindings.tsv would hold it."""
        r = self.near.get((function, field))
        if not r:
            return None
        name = callees.plain(r['compiled'])
        proof = 'import' if not r['destination'].startswith('0x') else 'jemalloc' if re.match(r'_r?je(m|malloc)?_', name) else ''
        return {'build': '~' + r['build'], 'name': r['compiled'], 'proof': proof}

    def instance(self, function):
        """The (build, symbol) with most operands to equal code."""
        score = defaultdict(lambda: [0, 0])
        for rows in self.found[function].values():
            for build, own, good in {(r['build'], r['own'], r['v'] in GOOD) for r in rows}:
                score[build, own][0] += good
                score[build, own][1] += 1
        return max(sorted(score), key=score.get)

    def body(self, r):
        """The number of a compiled body in bodies.tsv; bodies are told apart by what they are compared with."""
        if not r.get('code'):
            return ''
        return self.bodies.setdefault((text(r['dest']), r['size'], r['holes'], r['code']), len(self.bodies))

    def caller(self, function, build, own):
        r = next(r for r in self.whole[function] if (r['build'], r['own']) == (build, own))
        self.callers[function, build] = function, build, own, r['size'], r['holes'], r['code']

    def add(self, function, field, to):
        found, chosen = self.found[function][field] if function in self.found else [], self.chosen.get(function)
        old = self.old.get((function, field)) or self.close(function, field)
        mine = next((r for r in found if (r['build'], r['own']) == chosen), None)
        good = next((r for r in found if r['v'] == 'same'), None)
        row = dict.fromkeys(COLUMNS, '')
        row.update(function=function, field=field, destination=to)
        mine = mine or (good or next(iter(found), None) if not old else None)
        if mine:
            row.update(build=mine['build'], compiled=mine['name'], size=mine['size'] or '', body=self.body(mine))
            verdict = mine['v']
            self.caller(function, mine['build'], mine['own'])
        elif old:
            row.update(build=old['build'] if old['build'][0] == '~' else '*' + old['build'], compiled=old['name'])
            verdict = {'code': 'same', '': 'other'}.get(old['proof'], old['proof'])
        else:
            verdict = None
        if verdict is None:
            row.update({'class': callees.UNKNOWN, 'kind': 'no build'})
        elif verdict == 'import':
            row['class'] = callees.IMPORT
        elif verdict == 'jemalloc':
            row.update({'class': callees.FUNCTION, 'kind': 'allocator'})
        elif verdict == 'same':
            row['class'] = callees.SAME
        else:
            self.other(row, good, old)
        self.rows.append(row)

    def other(self, row, good, old):
        name = callees.plain(row['compiled'])
        where, kind, reason = judge(int(row['destination'], 16), name)
        if where == callees.FUNCTION and good:
            row.update({'class': callees.SAME, 'kind': 'other build', 'also': good['build'], 'also_body': self.body(good)})
            self.caller(row['function'], good['build'], good['own'])
        elif where == callees.FUNCTION and old and old['proof'] == 'code':
            row.update({'class': callees.SAME, 'kind': 'other build', 'also': '*' + old['build']})
        else:
            row.update({'class': where, 'kind': kind})
            self.pairs.setdefault((row['destination'], name, where, kind), [0, reason])[0] += 1

    def write(self):
        for function in self.functions:
            fields = {str(f): self.target.final(to) for f, to in self.target.operands(int(function, 16)).items()}
            slots = {f: text(rows[0]['dest']) for f, rows in self.found[function].items() if '[' in f} if function in self.found else {}
            fields = {**{f: to for f, to in fields.items() if to}, **{f: to for f, to in slots.items() if to}}
            for field, to in sorted(fields.items(), key=lambda x: [int(n) for n in re.findall(r'\d+', x[0])]):
                self.add(function, field, to)
        places = Counter(r['destination'] for r in self.rows if r['destination'].startswith('0x'))
        said, out = labels({int(d, 16) for d in places}), []
        for to in sorted(places, key=lambda d: int(d, 16)):
            used = {callees.plain(r['compiled']) for r in self.rows if r['destination'] == to and r['class'] == callees.SAME}
            whole = sorted(self.whole.get(to, ()), key=lambda r: callees.plain(r['name']) not in used)
            old = next((r for r in self.old.values() if r['dest'] == to and r['proof'] == 'code'), None)
            row = [to, places[to]]
            if whole:
                row += [whole[0]['build'], whole[0]['name'], self.body(whole[0]), len({r['build'] for r in whole})]
            else:
                row += ['*' + old['build'], old['name'], '', ''] if old else [''] * 4
            out.append(row + list(said.get(int(to, 16), ('', ''))))
        self.put('destinations', 'destination operands build symbol body builds window label', out)
        self.put('callees', ' '.join(COLUMNS), [[r[c] for c in COLUMNS] for r in self.rows])
        self.put('callers', 'function build symbol size holes sha256', [v for _, v in sorted(self.callers.items())])
        self.put('bodies', 'body destination size holes sha256', [(i, *k) for k, i in self.bodies.items()])
        self.put('pairs', 'destination compiled class kind operands reason label',
                 [(*k, n, why, said.get(int(k[0], 16), ('', ''))[1]) for k, (n, why) in sorted(self.pairs.items(), key=lambda x: (x[0][2], int(x[0][0], 16), x[0][1]))])

        self.contradictions(said)

    def contradictions(self, said):
        """Every build, chosen above or not, that calls another function there than #115."""
        out = {}
        for row in self.rows:
            function, field, to = (row[c] for c in ('function', 'field', 'destination'))
            found = [r for r in self.found[function][field] if r['v'] not in GOOD] if function in self.found else []
            old = self.old.get((function, field)) or self.close(function, field)
            if old and old['proof'] in ('', 'other') and old['build'] not in {r['build'] for r in found}:
                found = [*found, {'build': '~*'[old['build'][0] != '~'] + old['build'].lstrip('~'), 'name': old['name']}]
            for r in found if to.startswith('0x') else ():
                where, _, reason = judge(int(to, 16), callees.plain(r['name']))
                if where == callees.WRONG:
                    fixed = row['build'] if row['class'] == callees.SAME else ''
                    out.setdefault((function, int(field), r['build']), [
                        function, field, to, r['build'], r['name'], r.get('size') or '', r.get('holes', ''), r.get('code', ''), fixed,
                        row['compiled'] if fixed else '', reason, said.get(int(to, 16), ('', ''))[1]])
        self.put('contradictions', 'function field destination build compiled size holes sha256 corrected_build corrected reason label',
                 [v for _, v in sorted(out.items(), key=lambda x: (int(x[0][0], 16), x[0][1:]))])

    @staticmethod
    def put(name, head, rows):
        lines = ['\t'.join(head.split()), *('\t'.join(map(str, r)) for r in rows)]
        (HERE.parent / f'{name}.tsv').write_text('\n'.join(lines) + '\n')
        print(name, len(rows), 'rows')


if __name__ == '__main__':
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    Tables(Path(sys.argv[1]).resolve()).write()
