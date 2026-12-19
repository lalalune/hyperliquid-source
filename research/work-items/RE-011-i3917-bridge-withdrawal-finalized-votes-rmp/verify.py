#!/usr/bin/env python3
"""RE-011 #3917: Bridge2 `withdrawal_finalized_votes` vote map, interpreted from the node #115 serializer 0x44d2370.

0x44d2370 writes the key `withdrawal_finalized_votes` (0x44f7b50) and tail-calls the tracker
serializer 0x3683bd0 with state +0xb8. Its vote map `i` (tracker +0x18, state +0xd0) holds 0x68-byte
rows [key, UniqueKeyState]; collect_seq 0x41625c0 writes the key through 0x41d30c0 and the state
through 0x367e750 (`qst` with an H256 vote written inline, then `vts` through 0x414b670). A `vts`
row is [H256 vote, ValueState]; the ValueState goes through 0x41d1590.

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
import struct
from pathlib import Path

HERE = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location(
    'ws_verify', HERE.parent / 'RE-011-i3917-bridge-withdrawal-signatures-rmp' / 'verify.py')
W = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(W)  # machine, state, L1Map placement, keys

SR, D, X, Fail, need = W.SR, W.D, W.X, W.Fail, W.need
ORACLE = HERE / 'oracle.tsv'
SERIALIZER = 0x44D2370
WF_MAP = 0xD0                     # tracker +0xb8, vote map `i` at tracker +0x18
UINTS = SR.UINTS
# B-tree nodes (key size, value size, keys, parent, values, parent index, length, leaf size), found
# by interpretation as in the withdrawal_signatures packet: outer keys first, vts values first, vks
# keys then parent (unit values take no room).
OUTER_NODE = (0x20, 0x48, 0x0, 0x160, 0x168, 0x480, 0x482, 0x488)   # {n, u} -> UniqueKeyState
VTS_NODE = (0x20, 0x40, 0x2C0, 0x420, 0x0, 0x428, 0x42A, 0x430)     # H256 -> ValueState
VKS_NODE = (0x20, 0x0, 0x0, 0x160, 0x168, 0x168, 0x16A, 0x170)      # validator key -> ()
VKS_ROW = 0x20


def hash_of(n):
    return bytes(((n * 41 + k * 13) ^ 0x6B) & 0xFF for k in range(32))


def row(key, qst, votes, vts_form='flat'):
    """key (user, nonce); qst None (N) or a 32-byte hash; votes [(hash, vks form, [validator])]."""
    return (key, qst, vts_form, votes)


def vectors():
    rows = []
    for named in (0, 1):
        def add(name, outer='flat', rows_=(), full=False):
            rows.append((name, named, dict(outer=outer, rows=list(rows_), full=full)))
        add('no-rows')
        add('no-rows-tree', outer='tree')
        add('key-only', rows_=[row(W.key_of(0), None, [])])
        for k in range(len(UINTS)):
            add('one-voter-%d' % k, rows_=[row(W.key_of(10 + k), None, [(hash_of(k), 'flat', [W.validator_of(k)])])])
        add('hash-zero', rows_=[row(W.key_of(30), None, [(bytes(32), 'flat', [bytes(32)])])])
        add('hash-ff', rows_=[row(W.key_of(31), None, [(b'\xff' * 32, 'flat', [b'\xff' * 32])])])
        voters3 = sorted(W.validator_of(40 + j) for j in range(3))
        add('voters-3', rows_=[row(W.key_of(40), None, [(hash_of(40), 'flat', voters3)])])
        add('quorum', rows_=[row(W.key_of(41), hash_of(41), [(hash_of(41), 'flat', voters3)])])
        add('quorum-other-hash', rows_=[row(W.key_of(42), hash_of(43), [(hash_of(42), 'flat', voters3[:1])])])
        add('two-hashes', rows_=[row(W.key_of(43), None, sorted([(hash_of(43), 'flat', voters3[:2]),
                                                                 (hash_of(44), 'flat', voters3[2:])]))])
        add('vts-tree-13', rows_=[row(W.key_of(45), None, sorted((hash_of(500 + j), 'flat', voters3[:1 + j % 3])
                                                                 for j in range(13)), 'tree')])
        for n in (3, 12):
            keys = sorted(W.key_of(100 + j) for j in range(n))
            rs = [row(kk, None, sorted((hash_of(200 + j + i), 'flat', voters3[:1 + (j + i) % 3]) for i in range(j % 3)))
                  for j, kk in enumerate(keys)]
            add('keys-%d' % n, rows_=rs)
            add('keys-%d-tree' % n, outer='tree', rows_=rs)
        keys = sorted(W.key_of(300 + j) for j in range(23))
        add('keys-23-tree', outer='tree', rows_=[row(kk, None, [(hash_of(j), 'flat', [W.validator_of(j)])])
                                                 for j, kk in enumerate(keys)])
        many = sorted(W.validator_of(400 + j) for j in range(70))
        add('vks-70-tree', rows_=[row(W.key_of(50), None, [(hash_of(50), 'tree', many)])])
        add('vks-64-flat', rows_=[row(W.key_of(51), None, [(hash_of(51), 'flat', many[:64])])])
        add('vks-wrapped', rows_=[row(W.key_of(52), None, [(hash_of(52), ('flat', 5, 3), voters3)])])
        add('outer-wrapped', outer=('flat', 4, 2), rows_=[row(kk, None, [(hash_of(53), 'flat', voters3[:1])])
                                                          for kk in sorted(W.key_of(53 + j) for j in range(3))])
        add('full', full=True, rows_=sorted([row(W.key_of(60), None, sorted([(hash_of(60), 'flat', voters3),
                                                                             (hash_of(61), 'flat', voters3[:1])])),
                                             row(W.key_of(61), None, [])]))
    return rows


def uks_bytes(m, heap, qst, vts_form, votes):
    items = []
    for vote, form, voters in votes:
        vks = W.put_map(m, heap, [(k, b'') for k in voters], form, VKS_NODE, VKS_ROW)
        hvs = W.put_map(m, heap, [], 'flat', None, 0x20)
        items.append((vote, vks + hvs))
    vts = W.put_map(m, heap, items, vts_form, VTS_NODE, 0x60)
    status = b'\x01' + b'\xa5' * 0x20 if qst is None else b'\x00' + qst
    return vts + status + b'\xa5' * 7


def run(img, v, named, patches=None):
    def place(m, heap, st):
        items = [(W.key_bytes(k), uks_bytes(m, heap, q, f, votes)) for k, q, f, votes in v['rows']]
        m.memory.put_bytes(st + WF_MAP, W.put_map(m, heap, items, v['outer'], OUTER_NODE, 0x68))
    return W.run_with(img, v['full'], named, place, patches)


# ------------------------------------------------------------------ table

def rows_cell(rows):
    out = []
    for (user, nonce), qst, vts_form, votes in rows:
        vs = '+'.join('%s:%s:%s' % (h.hex(), W.form_cell(form), ','.join(k.hex() for k in voters) or '-')
                      for h, form, voters in votes) or '-'
        out.append('|'.join([user.hex(), str(nonce), 'N' if qst is None else 'Q:' + qst.hex(),
                             W.form_cell(vts_form), vs]))
    return ';'.join(out) or '-'


HEADER = ('# name\tstruct_map\tfull (members of state-rmp row `full`)\twithdrawal_finalized_votes form\t'
          'rows (user|nonce|qst N or Q:hash|vts form|votes hash:vks form:validator,... joined by +; rows '
          'joined by ;)\tsteps\tmsgpack')


def table(img):
    lines = [HEADER]
    for name, named, v in vectors():
        out, steps, _ = run(img, v, named)
        lines.append('\t'.join([name, str(named), str(int(v['full'])), W.form_cell(v['outer']), rows_cell(v['rows']),
                                str(steps), out.hex()]))
    return '\n'.join(lines) + '\n'


# ------------------------------------------------------------------ joins read from the ELF bytes

CALLS = {  # call site -> target
    0x44D2674: 0x44F7B50,   # state serializer -> withdrawal_finalized_votes field
    0x4162883: 0x41D30C0,   # i element: key {u, n}
    0x4162942: 0x367E750,   # i element: UniqueKeyState
    0x367E9B1: 0x414B670,   # vts collect_seq
    0x414BA3C: 0x41D1590,   # vts element: ValueState (tuple element)
    0x41D1664: 0x367B220,   # ValueState {vks, hvs}
    0x367B376: 0x415E1E0,   # vks collect_seq
    0x367B46D: 0x412C4C0,   # hvs collect_seq
    0x415E488: 0x41CF830,   # vks element: 32-byte key
    0x415E49A: 0x41D0200,   # vks element: unit value
}
OPERANDS = [  # (address, bytes, what)
    (0x44F7B8C, 'e9', 'tail jump of the field writer'),
    (0x416279F, '488d4368', 'i row stride 0x68 (flat)'),
    (0x41627AB, '4c8d6320', 'UniqueKeyState at row +0x20'),
    (0x367E7E2, '41807f2001', 'qst tag byte at +0x20: 1 writes N'),
    (0x367E893, '498d5721', 'Q hash at +0x21'),
    (0x414B851, '498d442460', 'vts row stride 0x60 (flat)'),
    (0x414B85E, '4d8d6c2420', 'ValueState at vts row +0x20'),
    (0x414BA07, 'be42000000', 'vote hash: 66-byte hex buffer'),
    (0x414BA0C, 'b920000000', 'vote hash: 32 bytes'),
    (0x415E3A1, '498d4520', 'vks row stride 0x20 (flat)'),
]
LITERALS = [(0x79D323, b'qst'), (0x79D326, b'vts'), (0x79CFE3, b'Q'), (0x79CFE4, b'N'), (0x79D31D, b'vks'),
            (0x79D320, b'hvs'), (0x7D0A28, b'withdrawal_finalized_votes')]


def joins(img):
    for at, target in CALLS.items():
        need(W.call_target(img, at) == target, 'call at %#x -> %#x' % (at, target))
    need(0x44F7B8C + 5 + struct.unpack('<i', W.raw(img, 0x44F7B8D, 4))[0] == 0x3683BD0, 'jmp 0x3683bd0')
    for at, text, what in OPERANDS:
        need(W.raw(img, at, len(text) // 2) == bytes.fromhex(text), '%s at %#x' % (what, at))
    for va, text in LITERALS:
        need(W.raw(img, va, len(text)) == text, 'literal %#x' % va)
    for start in set(CALLS.values()) | {SERIALIZER, 0x3683BD0, 0x41625C0}:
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
    (0x41627A2, 0x68, 0x60, 'i flat row stride 0x68 -> 0x60'),
    (0x367E7E6, 0x01, 0x00, 'qst test: tag 0 writes N'),
    (0x367E896, 0x21, 0x22, 'Q hash read from +0x22'),
    (0x414B862, 0x20, 0x28, 'ValueState read from vts row +0x28'),
    (0x414BA0D, 0x20, 0x1F, 'vote hash hex of 31 bytes'),
    (0x41CF92D, 0x20, 0x1F, 'vks key hex of 31 bytes'),
]


def hvs_row(img):
    """A ValueState with one hvs row (zero-sized rows: count 1, dangling pointer)."""
    rows = []
    for named in (0, 1):
        def place(m, heap, st):
            vks = W.put_map(m, heap, [(W.validator_of(70), b'')], 'flat', VKS_NODE, VKS_ROW)
            hvs = struct.pack('<4Q', 1, 8, 0, 1)
            vts = W.put_map(m, heap, [(hash_of(70), vks + hvs)], 'flat', VTS_NODE, 0x60)
            item = (W.key_bytes(W.key_of(70)), vts + b'\x01' + b'\xa5' * 0x27)
            m.memory.put_bytes(st + WF_MAP, W.put_map(m, heap, [item], 'flat', OUTER_NODE, 0x68))
        try:
            W.run_with(img, False, named, place)
        except Fail as e:
            rows.append(str(e))
            continue
        raise Fail('hvs row serialized')
    return rows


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
    for named, why in enumerate(hvs_row(img)):
        lines.append('-\t-\tone hvs row (struct_map=%d)\t%s' % (named, why))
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
