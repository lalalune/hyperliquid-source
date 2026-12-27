"""state.tsv: the argument of a function that is the state Exchange, SpotClearinghouse, Clearinghouse or SpotMeta (rule R4). Nothing here reads the registry. New code, MIT.

One row per proved argument; a row rests on the body alone (line, offsets) or on one other row (from, to). check() follows every row in the binary with the data flow
of receiver.py. Exchange stands here for Exchange or its first field Locus, which have the same address and the same owner.

  line     the function holds an own line of the module of the type and uses offsets that only this type is long enough for
  from     the function `with` hands its proved argument to this one: unchanged, or the field SpotClearinghouse at Exchange+0x80, or SpotMeta at +0x10
           of that. The first field of SpotMeta is a list of 0x18 bytes, so an argument that is used from 0x20 on is SpotMeta and not that list
  to       this function hands the argument unchanged to the proved argument of `with`, and uses it itself further than a short record. A `with` that is only proved by
           `from` must use far offsets itself: a generic function takes many types
  offsets  every offset from 0x700 (Exchange) or 0x60 (Clearinghouse) on is used by functions proved by line, from or to; at least three of them for Clearinghouse. Exchange has two
           layouts: in the second one everything from 0x7c0 on stands 0xb70 bytes later
"""
import csv
from pathlib import Path

import receiver

HERE = Path(__file__).resolve().parent
OWNER = {'Exchange': 'exchange', 'SpotClearinghouse': 'risk', 'Clearinghouse': 'risk', 'SpotMeta': 'assets'}
MODULE = {'Exchange': 'l1/src/exchange/', 'SpotClearinghouse': 'l1/src/spot_clearinghouse/', 'Clearinghouse': 'l1/src/clearinghouse/clearinghouse.rs', 'SpotMeta': 'none'}  # no line of SpotMeta stays at home
FAR = {'Exchange': (0x700, 0x4e60), 'SpotClearinghouse': (0x378, 0x700), 'Clearinghouse': (0x100, 0x700), 'SpotMeta': (0x200, 0x360)}
FIELDS = {('Exchange', 0): 'Exchange', ('Exchange', 0x80): 'SpotClearinghouse', ('SpotClearinghouse', 0): 'SpotClearinghouse', ('Clearinghouse', 0): 'Clearinghouse',
          ('Exchange', 0x90): 'SpotMeta', ('SpotClearinghouse', 0x10): 'SpotMeta', ('SpotMeta', 0): 'SpotMeta'}
LEAST = {'Exchange': 0x100, 'SpotClearinghouse': 0x18, 'Clearinghouse': 0x60, 'SpotMeta': 0x200}  # what a `to` row must use itself
SHIFT = 0xb70


def decided():
    """function -> (type, argument) for the rows whose argument is the receiver: the first argument after the result, rdi or rsi"""
    with (HERE / 'state.tsv').open() as f:
        return {int(r['function'], 16): (r['type'], r['argument']) for r in csv.DictReader(f, delimiter='\t') if r['receiver'] == 'yes'}


def rows():
    with (HERE / 'state.tsv').open() as f:
        return [(int(r['function'], 16), r['argument'], r['type'], r['how'], int(r['with'] or '0', 16)) for r in csv.DictReader(f, delimiter='\t')]


def used(b, a, g):
    t = receiver.trace(b, a)
    return receiver.plain(t.reads.get(g, ())) | receiver.plain(t.writes.get(g, ()))


def handed(b, a, to):
    """(register of a, offset, register of to) for every argument that a hands to `to`"""
    return {(arg, off, receiver.ARGS[n]) for n, arg, off in receiver.trace(b, a).hands.get(to, ())}


def common(b, known):
    """type -> offsets used by the functions that are proved without `offsets`"""
    out = {}
    for (a, g), (kind, how, _) in known.items():
        if how != 'offsets':
            out.setdefault(kind, set()).update(used(b, a, g))
    return out


def shows(b, known, basis, a, g):
    """True if the binary shows this row, given the other rows"""
    kind, how, other = known[a, g]
    seen = used(b, a, g)
    top = max(seen, default=0)
    low, high = FAR[kind]
    if how == 'line':
        return any(x[0].startswith(MODULE[kind]) for x in b.first_party(a)) and low <= top < high
    if how == 'from':
        return any(to == g and (other, arg) in known and FIELDS.get((known[other, arg][0], off)) == kind and (0x20 <= top < high if kind == 'SpotMeta' else off or top >= 0x60) for arg, off, to in handed(b, other, a))
    if how == 'to':
        good = lambda k: known.get(k, ('',))[0] == kind and (known[k][1] != 'from' or max(used(b, *k), default=0) >= low)  # noqa: E731
        return any(arg == g and off == 0 and good((other, to)) for arg, off, to in handed(b, a, other)) and LEAST[kind] <= top < high
    if how == 'offsets':
        far = {o for o in seen if o >= (0x700 if kind == 'Exchange' else 0x60)}
        close = lambda o: o in basis[kind] or kind == 'Exchange' and (o + SHIFT in basis[kind] or o - SHIFT in basis[kind])  # noqa: E731
        return top < high and len(far) >= (1 if kind == 'Exchange' else 3) and all(map(close, far))
    return False


def grounded(known):
    """No circle: every row reaches a row that rests on the body alone"""
    for start in known:
        seen, at = set(), start
        while known[at][1] in ('from', 'to'):
            if at in seen:
                return False
            seen.add(at)
            up = [k for k in known if k[0] == known[at][2] and (known[k][0] == known[at][0] or known[at][1] == 'from')]
            if not up:
                return False
            at = up[0]
    return True


def first(b, a, g):
    """No argument before g is read, except the result, which is written at its start"""
    before = receiver.ARGS[:receiver.ARGS.index(g)]
    return all(x == 'rdi' and receiver.plain(receiver.trace(b, a).writes.get(x, ())) & {0, 8, 0x10} or not used(b, a, x) for x in before)


def proved(b):
    """(function, argument) -> (type, how, with), every row tested; the receivers of decided() must be the first argument after the result"""
    known = {(a, g): (kind, how, other) for a, g, kind, how, other in rows()}
    basis = common(b, known)
    bad = [(hex(a), g) for a, g in known if not shows(b, known, basis, a, g)]
    bad += [(hex(a), g) for a, (_, g) in decided().items() if not first(b, a, g)]
    if bad or not grounded(known):
        raise SystemExit('state.tsv: not shown by the binary: %s' % bad)
    return known
