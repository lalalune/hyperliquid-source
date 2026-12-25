#!/usr/bin/env python3
"""Blind relocation placement of action-dispatch windows of node #115: verify.py [--self-test] [--rebuild] [--write]

Placement rules are those of alone.py (fifth transport wave) over deep.py (third storage wave); build, records and
command line are raw_equal.py of the first transport wave. One addition, ALIAS below.
"""
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-006-node115-transport-4of4-dec24-raw-equal-wave5'))
import alone  # noqa: E402

raw_equal, closure, placer = alone.raw_equal, alone.raw_equal.closure, alone.raw_equal.placer
WI = closure.WI

# The zero-dependency allocator shim of RE-002-i3929-sysroot-btree-fromiter-census (jem_abi.rs) names its entry points
# _rjem_je_<name>; deep.py maps only _rjem_<name>. Both stand for the jemalloc function <name> of the registry
# (placer.JEMALLOC). Without the alias the shim's own stub bodies are looked up by code and placed by near-ref.
_ADDRESSES = alone.Placer.addresses


def addresses(self, symbol):
    name = symbol[0]
    if name.startswith('_rjem_je_') and name[9:] in placer.JEMALLOC:
        return [placer.JEMALLOC[name[9:]]]
    return _ADDRESSES(self, symbol)


alone.Placer.addresses = addresses


def controls(node, rows, bodies):
    """Corruptions of one bit or one entry; every one must be rejected. No field here is placed by sole or near,
    so the controls of alone.py and raw_equal.py, which need such a field, are replaced by these."""
    copy = raw_equal.copy
    i = next(i for i, r in enumerate(rows) if 'content' in {f['rule'] for f in r['fields']})
    j = next(j for j, r in enumerate(rows) if 'unanimous' in {f['rule'] for f in r['fields']})

    def field(row, rule):
        return next(f for f in row['fields'] if f['rule'] == rule)

    def code(row):
        damaged = bytearray.fromhex(row['body'])
        damaged[0] ^= 1
        row['body'] = damaged.hex()

    cases = {'placed value bit': (i, lambda r: field(r, 'content').update(value=field(r, 'content')['value'] ^ 1)),
             'compiled code bit': (i, code),
             'field offset': (i, lambda r: field(r, 'content').update(offset=field(r, 'content')['offset'] ^ 1)),
             'field removed': (i, lambda r: r['fields'].remove(field(r, 'content'))),
             'rule name': (i, lambda r: field(r, 'content').update(rule='')),
             'window start': (i, lambda r: r.update(start=hex(int(r['start'], 16) ^ 16))),
             'window size': (i, lambda r: r.update(bytes=r['bytes'] - 1)),
             'unanimous value bit': (j, lambda r: field(r, 'unanimous').update(
                 value=field(r, 'unanimous')['value'] ^ 16)),
             'unanimous place moved': (j, lambda r: field(r, 'unanimous').update(
                 copies=[c + 1 for c in field(r, 'unanimous')['copies']])),
             'unanimous places dropped': (j, lambda r: field(r, 'unanimous').update(copies=[]))}
    for name, (k, damage) in cases.items():
        row = copy.deepcopy(rows[k])
        damage(row)
        raw_equal.reject(name, node, row, bodies[k])
    for k in (i, j):
        raw_equal.reject(f'placed.bin bit ({rows[k]["start"]})', node, rows[k], bytes([bodies[k][0] ^ 1]) + bodies[k][1:])
    unblinded = copy.copy(node)
    unblinded.data, unblinded.seen = node.target.data, {}
    raw_equal.reject('unblinded window', unblinded, rows[i], bodies[i])


raw_equal.controls = controls


def crate(folder):
    return lambda out, env: [closure.cargo(folder, out, env)]


HARNESSES = {  # name -> (build, program)
    'cancel-collector': (crate(WI / 'RE-027-i3924-central-cancel-collector/crate'), 'collect'),
    'send-asset-prepare': (crate(WI / 'RE-010-node115-i3924-send-asset-prepare/probe'), 'send_asset_prepare')}
WINDOWS = {0x231aec0: ('cancel-collector', None, None), 0x2c36330: ('send-asset-prepare', None, None)}

if __name__ == '__main__':
    sys.exit(raw_equal.main(HERE, 'verify', 'action-dispatch', WINDOWS, HARNESSES))
