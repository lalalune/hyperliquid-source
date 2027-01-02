"""Validate the order hypotheses on real ThinLTO sections and linked VAs."""
import argparse
import copy
from collections import defaultdict
import itertools
import json
from pathlib import Path
import re

from extract import MATRIX, LANES, check, sha

HERE = Path(__file__).resolve().parent
NODE = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'


def role_order(rows, suffix, key):
    return tuple(sorted(LANES, key=lambda k:key(rows[k+suffix])))


def linked(row):
    return int(row['va'], 16)


def section(row):
    return row['index']


def spelling(row):
    return row['name']


def report(rows, compiled, primary=False):
    changed = []
    for role, row in rows.items():
        local = compiled[role]
        check(re.sub(r'17h[0-9a-f]{16}E$', '', row['name']) ==
              re.sub(r'17h[0-9a-f]{16}E$', '', local['symbol']), 'function family')
        if primary:
            check((row['name'], row['index'], row['unit']) ==
                  (local['symbol'], local['section'],local['unit']), 'default compiler binding')
        raw = bytes.fromhex(local['raw'])
        if not (row['size']==len(raw) and row['raw_sha256']==sha(raw) and
                row['field_offsets']==[r[0] for r in local['fields']]):
            changed.append(role)
    check(set(rows) == {'prefix'} | {k+t for k in LANES for t in ('','_fold','_extend','_decode')},
          'missing or additional roles')
    check(all(r.endswith('_extend') for r in changed), 'incoming templates changed')
    for t in LANES:
        obj = compiled[t+'_fold']
        frame = bytes.fromhex(obj['fde'])
        fold = rows[t+'_fold']
        check(fold['cfi_sha256']==sha(frame[:4]+frame[8:]) and
              fold['lsda_sha256']==sha(bytes.fromhex(obj['lsda'])), 'distinct unwind payload')
        check(fold['dispatch_offsets'] == [151] and
              rows[t]['fold_offsets']==[off for off, name, _, _ in compiled[t]['fields']
                                       if '5apply17h' in name], 'edge relation changed')
    orders = {}
    for suffix, label in [('', 'scan'), ('_decode','decode'), ('_extend','extend'), ('_fold','fold')]:
        check(len({rows[k+suffix]['unit'] for k in LANES}) == 1, 'different codegen units')
        orders[label] = role_order(rows,suffix,linked)
        check(orders[label] == role_order(rows,suffix,section) ==
              role_order(rows,suffix,spelling), 'section order differs')
    order = sorted(rows, key=lambda k:linked(rows[k]))
    linked_folds = [rows[k+'_fold'] for k in orders['fold']]
    check([linked(r)-linked(linked_folds[0]) for r in linked_folds] == [0,640,1280],
          'nonadjacent folded entries')
    return dict(orders=orders, linked_order=order, changed=changed)


def compact(lanes):
    return ''.join(k[0] for k in lanes)


def rejection_controls(baseline, compiled):
    tests = []
    for case in ('VA', 'section', 'symbol', 'body', 'LSDA', 'CFI', 'edge'):
        rows = copy.deepcopy(baseline)
        a, b = rows['slot_fold'], rows['account_fold']
        if case in ('VA','section','symbol'):
            key = {'VA':'va','section':'index','symbol':'name'}[case]
            a[key], b[key] = b[key], a[key]
        elif case == 'edge':
            a['dispatch_offsets'] = [152]
        else:
            a[case.lower().replace('body', 'raw') + '_sha256'] = '0'*64
        try:
            report(rows, compiled)
        except ValueError:
            tests.append(case)
        else:
            raise AssertionError('undetected change ' + case)
    return tests


def physical(rows):
    # Erase the unknown fold labels only. Keep actual link VAs and all
    # non-fold roles, compiler byte hashes, relocation offsets and fold CFI.
    return [(r['va'], k if not k.endswith('_fold') else 'unknown',
             r['size'], r['raw_sha256'], r['field_offsets'],
             r.get('cfi_sha256'), r.get('lsda_sha256'))
            for k,r in sorted(rows.items(), key=lambda it: linked(it[1]))]


def summarize(measured, compiler, blind):
    check(set(measured)==set(MATRIX), 'partial matrix')
    results, classes = {}, defaultdict(list)
    text = ['variant\tscan\tdecode\textend\tfold\tdispatch_bytes\tidentical_templates']
    for name in MATRIX:
        item = measured[name]
        check('error' not in item, name + ' did not produce a complete link')
        rows = item['symbols']
        entry = results[name] = report(rows, compiler, name=='default-14')
        orders = entry['orders']
        variants = [compact(orders[k]) for k in ('scan','decode','extend','fold')]
        widths = ','.join(str(rows[k+'_extend']['size']) for k in LANES)
        text.append('\t'.join([name, *variants, widths, str(13-len(entry['changed']))]))
        if not entry['changed']:
            outside = tuple(k for k in entry['linked_order'] if not k.endswith('_fold'))
            classes[outside].append(name)
    print('Target', blind['node115'])
    print('Build count', len(results),
          'all 13 templates exact',sum(not v['changed'] for v in results.values()))
    exact = [v['orders'] for v in results.values() if not v['changed']]
    for key in ('scan','decode','extend','fold'):
        states = sorted(set(compact(t[key]) for t in exact))
        print(key, len(states), states)
    print('Linked symbol order agrees with section index and symbol spelling for every triple.')
    external = blind['evidence']['genuinely_disjoint_roles']
    print('Target scanner, decoder, dispatcher order',
          *(compact(external[k]) for k in ('scanners','decoders','dispatchers')))
    for group in ('scan','decode','extend'):
        by_order = defaultdict(set)
        for t in exact:
            by_order[compact(t[group])].add(compact(t['fold']))
        print('Same',group,'order permits fold orders',
              {k:sorted(v) for k,v in sorted(by_order.items())})
    counterexamples = []
    for names in classes.values():
        for x, y in itertools.combinations(names, 2):
            if results[x]['orders']['fold'] != results[y]['orders']['fold']:
                counterexamples.append((x, y))
    print('Equal ten-function exterior order with different fold orders', counterexamples)
    exact_pairs = [(x,y) for x,y in counterexamples
                   if physical(measured[x]['symbols']) == physical(measured[y]['symbols'])]
    print('Same physical exterior and fold starts but distinct roles', exact_pairs)
    check(len(exact_pairs) > 0, 'no exact exterior counterexample')
    for x,y in exact_pairs:
        a,b = (measured[name]['symbols'] for name in (x,y))
        for tag in ('_fold', '_extend'):
            print(x, y, tag, 'ordered addresses',
                  [a[k+tag]['va'] for k in role_order(a, tag, linked)])
        print('Changed role addresses', [k for k in sorted(a) if a[k]['va']!=b[k]['va']])
    print('Rejected controls', rejection_controls(measured['default-14']['symbols'],compiler))
    return '\n'.join(text) + '\n'


if __name__ == '__main__':
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument('--write',action='store_true')
    parser.add_argument('--replay', type=Path)
    args = parser.parse_args()
    blind = json.loads((HERE/'blind.json').read_text())
    check(blind['node115'] == NODE, 'different target')
    measured = json.loads((HERE/'links.json').read_text())
    compiler = json.loads((HERE.parent/'object.json').read_text())['functions']
    summary = summarize(measured, compiler, blind)
    if args.replay:
        replay = json.loads(args.replay.read_text())
        check(summarize(replay, compiler, blind)==summary, 'changed link summary')
        for name in MATRIX:
            left, right = (d[name]['symbols'] for d in (measured, replay))
            check(sorted(left, key=lambda k:linked(left[k])) ==
                  sorted(right, key=lambda k:linked(right[k])), 'changed link order')
            for role in left:
                # A different source directory can move .text in the probe.
                # Keep section numbers, complete symbols, names and lengths.
                fields = lambda r: {k:v for k,v in r.items() if k != 'va'}
                check(fields(left[role])==fields(right[role]), 'changed record ' + name + role)
    path = HERE/'orders.tsv'
    if args.write:
        path.write_text(summary)
    else:
        check(path.read_text()==summary, 'stale summary')
    print('orders.tsv', sha(summary.encode()))
