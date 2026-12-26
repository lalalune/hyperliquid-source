#!/usr/bin/env python3
"""Recheck the facts cited in rulings.tsv and twins.tsv against node #115. Reads the binary as data; exit 1 on any difference.

Rechecked for every row: size, direct callers (GOT calls included), first-party Locations. Rechecked by basis: see README.
Not rechecked: rows with basis reviewed or type-bracket beyond those three facts, and what the registry says.
"""
import collections, csv, hashlib, sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from facts import Facts, PACKET, module_of  # noqa: E402

BASE_BLOCK = (0x14c2a40, 0x15ed290)
SETTLED = {'proof', 'strong', 'convention'}


def table(name):
    with (PACKET / name).open() as f:
        return list(csv.DictReader(f, delimiter='\t'))


def rules(rows):
    """Problems that need no binary: the table's own rules."""
    bad = []
    if len({r['address'] for r in rows}) != len(rows) or [int(r['address'], 16) for r in rows] != sorted(int(r['address'], 16) for r in rows):
        bad.append('addresses not unique and sorted')
    for r in rows:
        a, owner, strength, basis = r['address'], r['owner'], r['strength'], r['basis']
        library = owner.startswith(('sysroot:', 'crate:'))
        if strength not in SETTLED | {'lead', 'undecided', 'registered'}:
            bad.append(f'{a}: strength {strength}')
        if strength == 'lead' and owner != r['table']:
            bad.append(f'{a}: a lead must keep the old owner')
        if (strength == 'undecided') != (owner == 'undecided'):
            bad.append(f'{a}: undecided rows name no owner')
        if (strength == 'registered') != (r['open'] == 'no'):
            bad.append(f'{a}: registered and open disagree')
        if library and (r['locations'] or basis not in ('library-generic', 'crate-location')):
            bad.append(f'{a}: a library owner needs a body without first-party Locations')
        if strength == 'proof' and basis not in ('base-block', 'own-string', 'own-location'):
            bad.append(f'{a}: proof without own evidence')
        if not r['evidence']:
            bad.append(f'{a}: no evidence')
    return bad


def one_side(x, side, module):
    return side is not None and side[2] == module


def basis(x, r):
    """The problem with the fact the row's basis stands on, or None."""
    a, arg = int(r['address'], 16), r['argument']
    kind, own = r['basis'], x.locations[a]
    if kind == 'order-bracket':
        return None if all(one_side(x, s, arg) for s in x.bracket(a)) else f'not between two {arg} functions'
    if kind == 'own-location':
        if arg == 'base':
            mine = [y for y in own if y not in x.travels]
            return None if mine and all(x.component[y[0]] == 'foundation' for y in own) else 'no own base Location'
        return None if x.anchor.get(a, ('',))[0] == arg else f'own Location is not in {arg}'
    if kind == 'cited-neighbours':
        cited = [c.split('@') for c in arg.split()]
        low, high = (int(c[0], 16) for c in cited)
        if not low < a < high or x.index[high] - x.index[low] > 60:
            return 'cited functions do not enclose the row'
        for at, place in cited:
            if not any(s.rstrip('~').startswith(place) for s in x.shown(int(at, 16))):
                return f'{at} has no {place}'
        return None
    if kind == 'masked-copy':
        b = int(arg, 16)
        good = x.masked[a] == x.masked[b] and x.bracket(b)[0] and all(one_side(x, s, x.bracket(b)[0][2]) for s in x.bracket(b))
        return None if good else f'no bracketed copy at {arg}'
    if kind == 'own-string':
        return None if x.loads(a, arg) else f'string {arg!r} not loaded'
    if kind == 'base-block':
        if not BASE_BLOCK[0] <= a <= BASE_BLOCK[1]:
            return 'outside the base block'
        mine = any(y not in x.travels for y in own)
        return None if mine == (r['strength'] == 'proof') else 'strength does not follow the own Location'
    if kind == 'crate-location':
        return None if not own and any(arg in y[0] for y in x.library[a]) else f'no Location of {arg}'
    if kind == 'library-generic':
        return None if not own else 'holds first-party Locations'
    if kind == 'library-closure':
        return None if any(module_of(y[0]).startswith('l1::') for y in own) else 'no first-party code shown'
    if kind == 'library-calls-first-party':
        return None if not own and all(int(t, 16) in x.callees[a] for t in arg.split()) else 'cited callee missing'
    if kind == 'lock-hop':
        for scope in x.callers[a]:
            if {y[0] for y in x.locations[scope]} != {'base/src/lock_id.rs'} or not x.callers[scope]:
                return f'{scope:#x} is not a plain lock scope'
            for user in x.callers[scope]:
                if not any(y[0].startswith(arg) for y in x.locations[user]):
                    return f'{user:#x} has no {arg} Location'
        return None if x.callers[a] else 'no caller'
    return None if kind in ('reviewed', 'type-bracket', 'registered') else f'unknown basis {kind}'


def check(x, rows, twins):
    bad = rules(rows)
    for r in rows:
        a = int(r['address'], 16)
        if a not in x.end:
            bad.append(f"{r['address']}: no function starts here")
            continue
        for name, found in (('size', str(x.end[a] - a)), ('callers', ' '.join(map(hex, sorted(x.callers[a])))), ('locations', ' '.join(x.shown(a)))):
            if r[name] != found:
                bad.append(f"{r['address']}: {name} is {found or 'none'}, table has {r[name] or 'none'}")
        problem = basis(x, r)
        if problem:
            bad.append(f"{r['address']}: {problem}")
    for t in twins:
        if not all(one_side(x, s, t['order_module']) for s in x.bracket(int(t['address'], 16))):
            bad.append(f"twin {t['address']}: not between two {t['order_module']} functions")
    files = {y[0] for a in x.order if BASE_BLOCK[0] <= a <= BASE_BLOCK[1] for y in x.locations[a]}
    if not files or not all(f.startswith('base/') for f in files):
        bad.append('the base block holds a Location of another first-party crate')
    return bad


EXPECTED_TWINS_EXACT = ['address\tsize\tregistered_as\twindow_id\torder_module\tvariant_of', '0x54c5f30\t1383\tassets\tnode115-spot-quote-scales-54c5f30\tl1::exchange\t0x2bec9d0', '0x54c64a0\t1383\tassets\tnode115-spot-quote-scales-54c64a0\tl1::exchange\t0x2bec9d0', '0x54c6f10\t3067\tfees\tnode115-node115-fees-reassess-54c6f10\tl1::exchange\t0x2bed270', '0x54c7b10\t3067\tfees\tnode115-node115-fees-reassess-54c7b10\tl1::exchange\t0x2bed270', '0x54e46c0\t2541\tassets\tnode115-fp-i3908-p02v-54e46c0\tl1::exchange\t0x2bfc4e0', '0x54e50b0\t2541\tassets\tnode115-fp-i3908-p02v-54e50b0\tl1::exchange\t0x2bfc4e0', '0x55c2510\t2204\tassets\tnode115-fp-orderbook-p03-spot-deploy-genesis-55c2510\tl1::exchange\t0x2c52480', '0x55c2db0\t2246\tassets\tnode115-fp-orderbook-p03-spot-deploy-genesis-55c2db0\tl1::exchange\t0x2c52480', '0x55c4cc0\t2148\tassets\tnode115-fp-orderbook-p03-spot-register-55c4cc0\tl1::exchange\t0x2c53850 0x55c5530', '0x55c86c0\t1439\tassets\tnode115-fp-orderbook-p03-usdc-evm-contract-55c86c0\tl1::exchange\t0x2c552f0 0x55c8120']

def twins_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_TWINS_EXACT else 'twins.tsv'

EXPECTED_RULINGS_SHA256 = '52961246ab615bd418037c634791731bfe27ed419d1477510e20530686d1ec63'

def rulings_exact_mismatch(data):
    return None if __import__('hashlib').sha256(data).hexdigest() == EXPECTED_RULINGS_SHA256 else 'rulings.tsv'

def _exact_packet_check():
    _packet = __import__('pathlib').Path(__file__).resolve().parent
    if twins_exact_mismatch((_packet / 'twins.tsv').read_text().splitlines()):
        raise SystemExit('twins.tsv exact mismatch')
    if rulings_exact_mismatch((_packet / 'rulings.tsv').read_bytes()):
        raise SystemExit('rulings.tsv exact mismatch')

def main():
    _exact_packet_check()
    x, rows, twins = Facts(), table('rulings.tsv'), table('twins.tsv')
    bad = check(x, rows, twins)
    print('target sha256', hashlib.sha256(x.image.data).hexdigest())
    block = [a for a in x.order if BASE_BLOCK[0] <= a <= BASE_BLOCK[1] and x.locations[a]]
    print(f'base block {BASE_BLOCK[0]:#x}..{BASE_BLOCK[1]:#x}: {len(block)} functions with first-party Locations, all base/')
    for limit in (50, 300):
        agree, cases, misses = x.leave_one_out(limit)
        print(f'order rule, leave one out, neighbours at most {limit} functions away: {agree} of {cases} same module; misses '
              + ', '.join(f'{a:#x} ({m}, bracket {b})' for a, m, b in misses))
    count, size = collections.Counter(), collections.Counter()
    for r in rows:
        k = (r['table'], r['strength'], 'as registered' if r['strength'] == 'registered' else r['owner'])
        count[k] += 1
        size[k] += int(r['size'])
    for k in sorted(count):
        print(f'{k[0]:11} {k[1]:11} {k[2]:22} {count[k]:4} functions {size[k]:8,} bytes')
    print(f'{len(rows)} rows, {len(twins)} registered variants, by basis:', dict(sorted(collections.Counter(r['basis'] for r in rows).items())))
    for line in bad:
        print('DIFFERS', line)
    print('result:', f'{len(bad)} differences' if bad else 'all cited facts hold')
    return bool(bad)


if __name__ == '__main__':
    sys.exit(main())
