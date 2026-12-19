#!/usr/bin/env python3
"""RE-011 #3917: Bridge2 `validator_set_signatures` and `validator_set_finalized_votes` vote maps,
interpreted from the node #115 serializer 0x44d2370.

0x44d2370 writes the key `validator_set_signatures` (0x44f78f0, tail jump to the tracker writer
0x36842c0, state +0xf0) and `validator_set_finalized_votes` (0x44f85b0, tail jump to 0x3685e30,
state +0x128). The vote map `i` of each tracker (tracker +0x18, state +0x108 and +0x140) holds
0x30-byte rows [u64 epoch, UniqueKeyState]; collect_seq 0x4160910 / 0x41964c0 writes the key
through 0x41ce7d0 and the state (row +8) through 0x36811f0 / 0x367ee80 (`qst`, then `vts` through
0x4170970 / 0x416d870). A `vts` row (0x40) is [(), ValueState]: the unit vote through 0x41d0200
and the ValueState through 0x41d0c00 (signatures, as in withdrawal_signatures) / 0x41d1590 (voters,
unit values, as in withdrawal_finalized_votes).

The machine, the state and the run come from RE-011-i3917-bridge-withdrawal-signatures-rmp (and
through it RE-011-i3917-bridge-state-rmp): the binary is read as data and never executed; only the
allocator entry points and libc memcpy/memmove/memset are served by Python, and every run must
free each block it allocates.

    python3 verify.py --write      # regenerate oracle.tsv, functions.tsv, controls.tsv
    python3 verify.py              # recompute all three and compare with the committed files
"""
from __future__ import annotations

import argparse
import collections
import hashlib
import importlib.util
import itertools
import struct
from pathlib import Path

HERE = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location(
    'ws_verify', HERE.parent / 'RE-011-i3917-bridge-withdrawal-signatures-rmp' / 'verify.py')
W = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(W)  # machine, state, L1Map placement, keys, signatures

SR, D, X, Fail, need = W.SR, W.D, W.X, W.Fail, W.need
ORACLE = HERE / 'oracle.tsv'
SERIALIZER = 0x44D2370
UINTS = SR.UINTS
MAPS = {'vss': 0x108, 'vsf': 0x140}   # tracker +0xf0 / +0x128, vote map `i` at tracker +0x18
# B-tree nodes (key size, value size, keys, parent, values, parent index, length, leaf size), found
# by interpretation: of the six orders of keys, parent and values only parent, keys, values gives
# the bytes of the same rows written as a deque at height 0 and 1 (controls.tsv). `vts` keys are
# (): of the two orders only values first gives the deque bytes (a `vts` map has at most one row,
# so its parent and parent-index offsets are not exercised).
OUTER_NODE = (8, 0x28, 0x8, 0x0, 0x60, 0x218, 0x21A, 0x220)      # u64 epoch -> UniqueKeyState
VTS_NODE = (0, 0x40, 0x0, 0x2C0, 0x0, 0x2C8, 0x2CA, 0x2D0)        # () -> ValueState
SIG_VKS_NODE = W.VKS_NODE                                         # validator key -> signature
VOTER_VKS_NODE = (0x20, 0x0, 0x0, 0x160, 0x168, 0x168, 0x16A, 0x170)  # validator key -> ()
HVS_ROW = {'vss': 0x48, 'vsf': 0x20}


def row(epoch, decided, values, vts_form='flat', vks_form='flat'):
    """values None (no vts row) or a list of validators (vsf) / (validator, signature) (vss)."""
    return (epoch, decided, values, vts_form, vks_form)


def vectors():
    rows = []
    sigs3 = sorted((W.validator_of(40 + j), W.sig_of(40 + j)) for j in range(3))
    many = sorted((W.validator_of(400 + j), W.sig_of(400 + j)) for j in range(70))
    for which in ('vss', 'vsf'):
        def vals(sigs):
            return sigs if which == 'vss' or sigs is None else [k for k, _ in sigs]
        for named in (0, 1):
            def add(name, outer='flat', rows_=(), full=False):
                rows.append((which + '-' + name, named, dict(map=which, outer=outer, rows=list(rows_), full=full)))
            add('no-rows')
            add('no-rows-tree', outer='tree')
            add('open', rows_=[row(0, False, None)])
            add('decided-no-vts', rows_=[row(1, True, None)])
            for k, epoch in enumerate(UINTS):
                add('epoch-%d' % k, rows_=[row(epoch, False, vals([(W.validator_of(k), W.sig_of(k))]))])
            if which == 'vss':
                for k, sig in enumerate(W.SPECIAL_SIGS[:3]):
                    add('sig-%d' % k, rows_=[row(30 + k, False, [(W.validator_of(30 + k), sig)])])
            add('voters-3', rows_=[row(40, False, vals(sigs3))])
            add('decided-3', rows_=[row(41, True, vals(sigs3))])
            add('vts-tree', rows_=[row(42, True, vals(sigs3), 'tree')])
            add('vts-wrapped', rows_=[row(43, False, vals(sigs3[:1]), ('flat', 3, 2))])
            for n in (3, 12):
                rs = [row(100 + 3 * j, j % 2 == 1, vals(sigs3[:j % 4]) if j % 3 else None) for j in range(n)]
                add('epochs-%d' % n, rows_=rs)
                add('epochs-%d-tree' % n, outer='tree', rows_=rs)
            add('epochs-23-tree', outer='tree', rows_=[row(300 + j, j % 5 == 0, vals([(W.validator_of(j), W.sig_of(j))]))
                                                       for j in range(23)])
            add('vks-70-tree', rows_=[row(50, False, vals(many), 'flat', 'tree')])
            add('vks-64-flat', rows_=[row(51, False, vals(many[:64]))])
            add('vks-wrapped', rows_=[row(52, False, vals(sigs3), 'flat', ('flat', 5, 3))])
            add('outer-wrapped', outer=('flat', 4, 2), rows_=[row(53 + j, False, vals(sigs3[:1])) for j in range(3)])
            add('full', full=True, rows_=[row(60, True, vals(sigs3)), row(61, False, None)])
    return rows


def uks_bytes(m, heap, which, decided, values, vts_form, vks_form):
    items = []
    if values is not None:
        if which == 'vss':
            vks = W.put_map(m, heap, [(k, s + b'\xa5' * 7) for k, s in values], vks_form, SIG_VKS_NODE, 0x68)
        else:
            vks = W.put_map(m, heap, [(k, b'') for k in values], vks_form, VOTER_VKS_NODE, 0x20)
        hvs = W.put_map(m, heap, [], 'flat', None, HVS_ROW[which])
        items.append((b'', vks + hvs))
    vts = W.put_map(m, heap, items, vts_form, VTS_NODE, 0x40)
    return vts + (b'\x00' if decided else b'\x01') + b'\xa5' * 7


def place_rows(m, heap, st, which, outer, rows, node=OUTER_NODE):
    items = [(struct.pack('<Q', e), uks_bytes(m, heap, which, d, v, f, kf)) for e, d, v, f, kf in rows]
    m.memory.put_bytes(st + MAPS[which], W.put_map(m, heap, items, outer, node, 0x30))


def run(img, v, named, patches=None, node=OUTER_NODE):
    def place(m, heap, st):
        place_rows(m, heap, st, v['map'], v['outer'], v['rows'], node)
    return W.run_with(img, v['full'], named, place, patches)


# ------------------------------------------------------------------ table

def rows_cell(which, rows):
    out = []
    for epoch, decided, values, vts_form, vks_form in rows:
        if values is None:
            vs = '-'
        elif which == 'vss':
            vs = ','.join('%s/%s' % (k.hex(), s.hex()) for k, s in values) or '-'
        else:
            vs = ','.join(k.hex() for k in values) or '-'
        out.append('|'.join([str(epoch), 'Q' if decided else 'N', W.form_cell(vts_form),
                             W.form_cell(vks_form), 'none' if values is None else vs]))
    return ';'.join(out) or '-'


HEADER = ('# name\tstruct_map\tfull (members of state-rmp row `full`)\tmap form\t'
          'rows (epoch|qst|vts form|vks form|values: none for no vts row, else validator/signature65 '
          '(vss) or validator (vsf) joined by ,; rows joined by ;)\tsteps\tmsgpack')


def table(img):
    lines = [HEADER]
    for name, named, v in vectors():
        out, steps, _ = run(img, v, named)
        lines.append('\t'.join([name, str(named), str(int(v['full'])), W.form_cell(v['outer']),
                                rows_cell(v['map'], v['rows']), str(steps), out.hex()]))
    return '\n'.join(lines) + '\n'


# ------------------------------------------------------------------ joins read from the ELF bytes

CALLS = {  # call site -> target
    0x44D26AC: 0x44F78F0,   # state serializer -> validator_set_signatures field
    0x44D26C8: 0x44F85B0,   # state serializer -> validator_set_finalized_votes field
    0x36844E1: 0x4160910,   # vss tracker: i collect_seq
    0x3686051: 0x41964C0,   # vsf tracker: i collect_seq
    0x4160BD3: 0x41CE7D0,   # vss i element: u64 key
    0x4160C92: 0x36811F0,   # vss i element: UniqueKeyState
    0x4196783: 0x41CE7D0,   # vsf i element: u64 key
    0x4196842: 0x367EE80,   # vsf i element: UniqueKeyState
    0x36812DC: 0x41AB1D0,   # vss qst Q (newtype variant)
    0x367EF6C: 0x41AB1D0,   # vsf qst Q (newtype variant)
    0x368142A: 0x4170970,   # vss vts collect_seq
    0x367F0BA: 0x416D870,   # vsf vts collect_seq
    0x4170C3E: 0x41D0200,   # vss vts element: unit vote
    0x4170C55: 0x41D0C00,   # vss vts element: ValueState with signatures
    0x416DB3E: 0x41D0200,   # vsf vts element: unit vote
    0x416DB55: 0x41D1590,   # vsf vts element: ValueState with unit values
    0x41D0CD4: 0x36799D0,   # ValueState {vks, hvs} (signatures)
    0x41D1664: 0x367B220,   # ValueState {vks, hvs} (unit values)
    0x44D6FBE: 0x368E2E0,   # SignValidatorSetUpdate 0x44d69f0 -> vss vote
}
JUMPS = {0x44F792C: 0x36842C0, 0x44F85EC: 0x3685E30}
OPERANDS = [  # (address, bytes, what)
    (0x368447C, '488d3452', 'vss i row stride 3*16 (flat)'),
    (0x3684480, '48c1e604', 'vss i row stride 3*16 (flat)'),
    (0x4160AEF, '488d4830', 'vss i row stride 0x30 (iterator)'),
    (0x4160AFB, '4c8d6008', 'vss UniqueKeyState at row +8'),
    (0x419669F, '488d4830', 'vsf i row stride 0x30 (iterator)'),
    (0x41966AB, '4c8d6008', 'vsf UniqueKeyState at row +8'),
    (0x3681280, '41807f2001', 'vss qst tag byte at +0x20: 1 writes N'),
    (0x36812B9, '498d4721', 'vss Q payload at +0x21'),
    (0x367EF10, '41807f2001', 'vsf qst tag byte at +0x20: 1 writes N'),
    (0x367EF49, '498d4721', 'vsf Q payload at +0x21'),
    (0x4170B3B, '488d4840', 'vss vts row stride 0x40'),
    (0x416DA3B, '488d4840', 'vsf vts row stride 0x40'),
    (0x368E9B9, '41807f2000', 'vss vote: qst tag 0 (Q) skips the quorum test'),
    (0x368EA2D, '41c6472000', 'vss vote: the quorum stores qst tag 0 (Q)'),
]
LITERALS = [(0x79D323, b'qst'), (0x79D326, b'vts'), (0x79CFE3, b'Q'), (0x79CFE4, b'N'), (0x79D31D, b'vks'),
            (0x79D320, b'hvs'), (0x7D0A5D, b'validator_set_signatures'),
            (0x7D0A75, b'validator_set_finalized_votes')]


def joins(img):
    for at, target in CALLS.items():
        need(W.call_target(img, at) == target, 'call at %#x -> %#x' % (at, target))
    for at, target in JUMPS.items():
        need(W.raw(img, at, 1) == b'\xe9' and at + 5 + struct.unpack('<i', W.raw(img, at + 1, 4))[0] == target,
             'jmp at %#x -> %#x' % (at, target))
    for at, text, what in OPERANDS:
        need(W.raw(img, at, len(text) // 2) == bytes.fromhex(text), '%s at %#x' % (what, at))
    for va, text in LITERALS:
        need(W.raw(img, va, len(text)) == text, 'literal %#x' % va)
    for start in set(CALLS.values()) | set(JUMPS.values()) | {SERIALIZER}:
        img.exact_fde(start)


def functions(img):
    reached = collections.defaultdict(set)
    for name, named, v in vectors():
        for pc in run(img, v, named)[2]:
            reached[img.fde(pc)].add(pc)
    lines = ['# fde_start\tfde_end\tinstructions_reached']
    for (start, end), pcs in sorted(reached.items()):
        lines.append('%#x\t%#x\t%d' % (start, end, len(pcs)))
    return '\n'.join(lines) + '\n'


CONTROLS = [
    (0x4160AF2, 0x30, 0x28, 'vss i iterator stride 0x30 -> 0x28'),
    (0x4160AFE, 0x08, 0x10, 'vss UniqueKeyState read from row +0x10'),
    (0x3681284, 0x01, 0x00, 'vss qst test: tag 0 writes N'),
    (0x4170B3E, 0x40, 0x38, 'vss vts stride 0x40 -> 0x38'),
    (0x41966A2, 0x30, 0x28, 'vsf i iterator stride 0x30 -> 0x28'),
    (0x41966AE, 0x08, 0x10, 'vsf UniqueKeyState read from row +0x10'),
    (0x367EF14, 0x01, 0x00, 'vsf qst test: tag 0 writes N'),
    (0x416DA3E, 0x40, 0x38, 'vsf vts stride 0x40 -> 0x38'),
]


def node_orders(img):
    """The outer B-tree node: every order of keys, parent and values, against the deque bytes."""
    lines = []
    for which in MAPS:
        for order in itertools.permutations(('keys', 'parent', 'values')):
            sizes = dict(keys=11 * 8, parent=8, values=11 * 0x28)
            at, off = {}, 0
            for f in order:
                at[f], off = off, off + sizes[f]
            node = (8, 0x28, at['keys'], at['parent'], at['values'], off, off + 2, (off + 4 + 7) & ~7)
            got = []
            for n in (3, 23):
                v = dict(map=which, full=False, outer='tree',
                         rows=[row(k, k % 2 == 0, None if k % 3 == 0 else
                                   ([(W.validator_of(k), W.sig_of(k))] if which == 'vss' else [W.validator_of(k)]))
                               for k in range(1, n + 1)])
                flat = run(img, dict(v, outer='flat'), 1)[0]
                try:
                    got.append('equal' if run(img, v, 1, node=node)[0] == flat else 'differs')
                except (Fail, X.Halt, X.EvidenceError):
                    got.append('stops')
            need((node == OUTER_NODE) == (got == ['equal', 'equal']), 'node order %s: %s' % (order, got))
            lines.append('-\t-\t%s outer node %s (height 0, height 1)\t%s' % (which, ','.join(order), ','.join(got)))
    return lines


def controls(img):
    rows = [x for x in vectors() if x[2]['rows']]
    baseline = {(name, named): run(img, v, named)[0] for name, named, v in rows}
    lines = []
    for addr, before, after, what in CONTROLS:
        m, _ = D.machine(img)
        need(m.read_code(addr, 1)[0] == before, 'control byte at %#x' % addr)
        changed = failed = 0
        for name, named, v in rows:
            try:
                out = run(img, v, named, patches={addr: after})[0]
            except (Fail, X.Halt, X.EvidenceError):
                failed += 1
                continue
            changed += out != baseline[(name, named)]
        need(changed + failed > 0, 'control %s left every row unchanged' % what)
        lines.append('%#x\t%02x->%02x\t%s\tchanged=%d\tstopped=%d\tof=%d' % (addr, before, after, what, changed,
                                                                         failed, len(rows)))
    lines += node_orders(img)
    return '\n'.join(lines) + '\n'


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--write', action='store_true')
    a = ap.parse_args()
    img = X.load_image()
    joins(img)
    outputs = {ORACLE: table(img), HERE / 'functions.tsv': functions(img), HERE / 'controls.tsv': controls(img)}
    for path, text in outputs.items():
        if a.write:
            path.write_text(text)
        else:
            need(path.read_text() == text, '%s differs from the interpretation' % path.name)
        print(path.name, 'rows', text.count('\n') - 1, 'sha256', hashlib.sha256(text.encode()).hexdigest())
    print('controls:')
    print(outputs[HERE / 'controls.tsv'], end='')
    print('ok' if not a.write else 'written')


if __name__ == '__main__':
    main()
