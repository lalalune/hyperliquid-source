#!/usr/bin/env python3
"""current.py: the operand counts of this packet for the vaults list as it is now (RE-001-node115-vaults-binary-inventory).

operands.tsv.gz has the 272 functions of registry 6f0264af00. Functions that left the list are dropped with all their operands. The three Vault
clones joined it later: their operands are decoded from #115 again and classed from the relocation records of their compiled objects.
Nothing is estimated: every function of the list must be in one of the two sources, with the extent of the list.

current.py            checks current.json against the tables and the ELF, and runs the controls
current.py --write    writes it"""
import collections, csv, gzip, json, re, sys
from pathlib import Path
V = Path(__file__).resolve().parent
sys.path.insert(0, str(V))
import content
from content import EQ, EXT, LTO, NONE, OK, PATH, tailpath
W = V.parent
CLONES = W / 'RE-001-i3925-vaults-clone-placement/records.json'
UNBOUND, WRONG = 'our callee, its content is not compared', 'not equal'


def need(ok, what):
    if not ok: raise ValueError(what)


def relocations():
    """{clone: {offset: relocation of the compiled object}}"""
    value = json.loads((W / 'RE-010-node115-vault-clone-51d10d0/records.json').read_text()); rows = json.loads((W / 'RE-010-node115-exchange-state-clones/records.json').read_text())
    found = {value['records'][0]['start']: value['functions'][0]['relocations'], **{int(m['address'], 16): m['fields'] for m in rows['models']}}
    return {a: {r['offset']: r for r in f} for a, f in found.items()}


def proved(rows):
    """{address of a std function: our names of it}, where the table of this packet found the bodies equal"""
    out = collections.defaultdict(set)
    for r in rows:
        if r[4] == EQ and r[6].startswith('GOT fn ') and r[7].startswith('rustc 1.95.0 '): out[int(r[3], 16)].add(r[6][7:])
    return out


def clone(img, std, a, size, rel):
    """{offset: (operand kind, class)}"""
    ops = img.ops(a, size); need(set(ops) == set(rel), '%#x: operands and relocations differ' % a); out = {}
    for off, (kind, to, _, _) in ops.items():
        r = rel[off]; where = r.get('constant') or r.get('object'); name = r['symbol']
        if where:
            want = where.get('path') or where['file'], where['line'], where['column']; have = img.loc(to) if isinstance(to, int) else None
            c = EQ if have == want else PATH if have and have[1:] == want[1:] and tailpath('/' + have[0]) == tailpath('/' + want[0]) else WRONG
        elif isinstance(to, str): c = EQ if to == 'import:' + name else WRONG
        elif not name.startswith('_R'): c = EXT if re.search(r' %s$' % re.escape(name), img.label.get(to) or '') else WRONG
        elif kind == 'got': c = EQ if any(all('%d%s' % (len(p), p) in name for p in n.split('::')) for n in std.get(to, ())) else WRONG
        else: c = UNBOUND
        out[off] = kind, c
    return out


def record_operands(img, table, listed, p, label):
    """Replace only missing builds. Require the same extent, body and operand set."""
    graph = json.loads((p / 'compiled.json').read_text())
    need(graph['target'] == 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301',
         'wrong reader target')
    content.load()
    content.KEYS.update(graph['keys'])
    starts = set(graph['windows'])
    known = {(r[0], r[1]): r for r in table if r[0] in starts}
    need(all(r[4] == NONE for r in known.values()), 'would replace an existing build')
    cap, out = content.judge(graph, img)
    for addr, window in graph['windows'].items():
        a = int(addr, 16)
        need(window['size'] == listed[a] and len(window['builds']) == 1, 'record extent or build count')
        index = window['builds'][0][2]
        need(cap.same_body(index, a) is True, 'record body differs ' + addr)
        fields = [f[0] for f in graph['fns'][index][3]]
        need(sorted(fields) == sorted(out[a]), 'missing or duplicate relocation ' + addr)
    rows = [[content.clean(x) for x in r] for r in content.rows(graph, cap, out, img)]
    need(len(rows) == len(known) and all(r[:4] == known[tuple(r[:2])][:4] for r in rows),
         'record operands differ from original target')
    text = '\n'.join('\t'.join(row).rstrip() for row in [content.COLUMNS] + rows) + '\n'
    if '--write' in sys.argv:
        (p / 'operands.tsv').write_text(text)
    need((p / 'operands.tsv').read_text() == text, 'stale record comparisons')
    checks = {label + ' ' + k: v for k, v in content.controls(graph, img).items()}
    return [r for r in table if r[0] not in starts] + rows, checks


def count(img, table, clones, listed):
    windows = json.loads(gzip.open(V / 'compiled.json.gz').read())['windows']; old = {int(a, 16): w for a, w in windows.items()}
    need(all((old[a]['size'] if a in old else clones.get(a)) == n for a, n in listed.items()), 'a function of the list is in neither source or has another extent')
    late = {(int(a, 16), str(o)) for a, w in windows.items() for o in w['filled']}; std, rel = proved(table), relocations()
    lines = [(int(r[0], 16), r[1], r[2], r[4]) for r in table if int(r[0], 16) in listed]; three = {}
    for a in sorted(set(listed) - set(old)):
        three[a] = clone(img, std, a, listed[a], rel[a]); late |= {(a, str(o)) for o in three[a]}
        lines += [(a, str(o), k, c) for o, (k, c) in three[a].items()]
    kinds = collections.defaultdict(collections.Counter); classes = collections.defaultdict(set)
    for a, o, k, c in lines: kinds[k][c] += 1; classes[a].add(c)
    classes = dict(classes)
    total = sum(kinds.values(), collections.Counter()); content_equal, named = total[EQ] + total[PATH], total[EXT] + total[LTO]
    # Detect any later record builds still missing from this comparison.
    again = {int(w['start'], 16) for p in ('RE-001-i3925-vaults-enum-readers/records.json', 'RE-001-i3925-vaults-enum-readers/typed.json', 'RE-001-i3925-vaults-record-names/records.json')
             for w in json.loads((W / p).read_text())['windows']}
    none = [a for a in sorted(listed) if NONE in classes.get(a, ())]; h = lambda s: [hex(a) for a in sorted(s)]
    return {'functions': len(listed), 'bytes': sum(listed.values()), 'left_since_the_table': {'functions': h(set(old) - set(listed)), 'operands': sum(int(r[0], 16) not in listed for r in table)},
            'joined_since_the_table': {hex(a): dict(sorted(collections.Counter(c for _, c in x.values()).items())) for a, x in three.items()},
            'operands': len(lines), 'by_operand_kind': {k: dict(sorted(v.items())) for k, v in sorted(kinds.items())}, 'by_class': dict(sorted(total.items())),
            'equal_by_content': content_equal, 'equal_by_name_only': named, 'not_shown_equal': len(lines) - content_equal - named,
            'values_put_in_later': sum((a, o) in late for a, o, _, _ in lines), 'functions_with_every_operand_equal': sum(bool(c) and c <= set(OK) for a, c in classes.items()),
            'functions_without_operands': h(set(listed) - set(classes)), 'functions_without_a_build': h(none), 'of_these_built_again_by_a_later_packet': h(set(none) & again)}


def controls(img, table, clones):
    """Every wrong Location line, callee name or missing relocation of the three clones must show."""
    std, rel = proved(table), relocations(); seen, kept = collections.Counter(), collections.Counter()
    def bad(what, a, o, r):
        seen[what] += 1; kept[what] += clone(img, std, a, clones[a], {**rel[a], o: r})[o][1] in OK
    for a in clones:
        for o, r in rel[a].items():
            where = 'constant' if 'constant' in r else 'object' if 'object' in r else None
            if where: bad('line of a Location', a, o, {**r, where: {**r[where], 'line': r[where]['line'] + 1}})
            elif r['kind'] == 9: bad('name of a callee', a, o, {**r, 'symbol': '_RNvNtCs_4core6option13expect_failed' if r['symbol'].startswith('_R') else 'free'})
        seen['relocation left out'] += 1
        try: clone(img, std, a, clones[a], dict(list(rel[a].items())[1:])); kept['relocation left out'] += 1
        except ValueError: pass
    return {k: {'tried': n, 'still equal': kept[k]} for k, n in sorted(seen.items())}


def main():
    listed = {int(r['start'], 16): int(r['bytes']) for r in csv.DictReader((W / 'RE-001-node115-vaults-binary-inventory/inventory.tsv').open(), delimiter='\t')
              if r['decision'] in ('vaults', 'undecided') and r['owner_on_main'] == 'vaults'}
    clones = {int(r['start'], 16): r['bytes'] for r in json.loads(CLONES.read_text())['records']}; img = content.Image()
    table = [l.split('\t') for l in gzip.open(V / 'operands.tsv.gz', 'rt').read().splitlines()[1:]]
    table, checks = record_operands(img, table, listed, V / 'records', 'records')
    table, tracker = record_operands(img, table, listed, V / 'records/tracker', 'tracker')
    checks.update(tracker)
    out = {**count(img, table, clones, listed), 'controls': {**controls(img, table, clones), **checks}}; text = json.dumps(out, indent=1, sort_keys=True) + '\n'
    if '--write' in sys.argv: (V / 'current.json').write_text(text)
    same = (V / 'current.json').read_text() == text
    print(text, end=''); print('current.json', 'recomputes' if same else 'DIFFERS')
    sys.exit(not same or any(x['still equal'] for x in out['controls'].values()))


if __name__ == '__main__': main()
