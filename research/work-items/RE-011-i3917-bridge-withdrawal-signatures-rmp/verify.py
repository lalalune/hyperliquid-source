#!/usr/bin/env python3
"""RE-011 #3917: Bridge2 `withdrawal_signatures` vote map, interpreted from the node #115 serializer 0x44d2370.

0x44d2370 writes the key `withdrawal_signatures` (0x44fb690) and tail-calls the tracker serializer
0x3683980 with state +0x80. Its vote map `i` (tracker +0x18, state +0x98) holds 0x68-byte rows
[key, UniqueKeyState]; collect_seq 0x4186fd0 writes the key through 0x41d30c0 and the state through
0x3680740 (`qst`, then `vts` through 0x414da30). A `vts` row is [vote, ValueState]: the vote through
0x44d6240 ({destination, usd}) and the ValueState through 0x36799d0 (`vks` through 0x4153060, rows
[32-byte key (0x41cf830), signature {r, s, v} (0x41cefc0 -> 0x46e1500)]; `hvs` through 0x4191d40).

This script runs 0x44d2370 from the pinned ELF bytes with tools/x86_115.py (the binary is read as
data, never executed) on states whose only non-empty member is that vote map, plus one state that
also sets every member of RE-011-i3917-bridge-state-rmp. As there, only the allocator entry points
and libc memcpy/memmove/memset are served by Python; the run must free every block it allocates.

    python3 verify.py --write      # regenerate oracle.tsv, functions.tsv, controls.tsv
    python3 verify.py              # recompute all three and compare with the committed files
"""
from __future__ import annotations

import argparse
import collections
import hashlib
import importlib.util
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location('state_verify', HERE.parent / 'RE-011-i3917-bridge-state-rmp' / 'verify.py')
SR = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(SR)  # state layout, allocator machine, B-tree builder

D, X, Fail, need = SR.D, SR.X, SR.Fail, SR.need
ORACLE = HERE / 'oracle.tsv'
SERIALIZER = 0x44D2370
OK = SR.OK
OUT = SR.OUT
TREE_TAG = SR.TREE_TAG
WS_MAP = 0x98                     # tracker +0x80, vote map `i` at tracker +0x18
UINTS = SR.UINTS
# B-tree nodes (key size, value size, keys, parent, values, parent index, length, leaf size), found
# by interpretation: of the six orders of keys, values and parent, only these give the bytes of the
# same rows written as a deque, for trees of height 0 and 1 (README). The outer and `vks` nodes put
# the keys first, the `vts` node the values.
OUTER_NODE = (0x20, 0x48, 0x0, 0x160, 0x168, 0x480, 0x482, 0x488)   # {n, u} -> UniqueKeyState
VTS_NODE = (0x20, 0x40, 0x2C0, 0x420, 0x0, 0x428, 0x42A, 0x430)     # vote -> ValueState: values first
VKS_NODE = (0x20, 0x48, 0x0, 0x160, 0x168, 0x480, 0x482, 0x488)     # validator key -> signature
HVS_ROW = 0x48


def user_of(n):
    return bytes(((n * 29 + k * 7) ^ 0x3C) & 0xFF for k in range(20))


def validator_of(n):
    return bytes(((n * 53 + k * 17) ^ 0xC5) & 0xFF for k in range(32))


def sig_of(n):
    """65 bytes: r and s little endian (the U256 limbs as stored), then v."""
    r = bytes(((n * 31 + k * 3) ^ 0x77) & 0xFF for k in range(32))
    s = bytes(((n * 11 + k * 19) ^ 0x19) & 0xFF for k in range(32))
    return r + s + bytes([27 + n % 2])


def vote_of(n):
    return (user_of(1000 + n), UINTS[n % len(UINTS)])


def key_of(n):
    return (user_of(n), UINTS[(n * 7 + 1) % len(UINTS)])


SPECIAL_SIGS = [
    bytes(65),                                             # r = s = 0, v = 0
    b'\x01' + bytes(31) + b'\x01' + bytes(31) + b'\x1b',   # r = s = 1
    b'\xff' * 64 + b'\x1c',                                # r = s = 2**256 - 1
    bytes(31) + b'\x80' + bytes(31) + b'\x7f' + b'\x01',   # top bit / 0x7f.. top byte
    bytes(range(64)) + b'\xff',                            # ascending limbs, v = 255
    b'\x10' + bytes(63) + b'\x00',                         # r = 0x10 (one odd-length hex digit pair)
]


def row(key, qst, votes, vts_form='flat'):
    """key (user, nonce); qst None (N) or a vote; vts form; votes [(vote, vks form, [(validator, sig)],
    hvs rows)]."""
    return (key, qst, vts_form, votes)


def vectors():
    rows = []
    for named in (0, 1):
        def add(name, outer='flat', rows_=(), full=False):
            rows.append((name, named, dict(outer=outer, rows=list(rows_), full=full)))
        add('no-rows')
        add('no-rows-tree', outer='tree')
        add('key-only', rows_=[row(key_of(0), None, [])])
        for k in range(len(UINTS)):
            add('one-sig-%d' % k, rows_=[row(key_of(10 + k), None, [(vote_of(k), 'flat', [(validator_of(k), sig_of(k))], 0)])])
        for k, sig in enumerate(SPECIAL_SIGS):
            add('sig-%d' % k, rows_=[row(key_of(30 + k), None, [(vote_of(30 + k), 'flat', [(validator_of(30 + k), sig)], 0)])])
        sigs3 = sorted((validator_of(40 + j), sig_of(40 + j)) for j in range(3))
        add('quorum-3', rows_=[row(key_of(40), vote_of(40), [(vote_of(40), 'flat', sigs3, 0)])])
        add('quorum-other-vote', rows_=[row(key_of(41), vote_of(42), [(vote_of(41), 'flat', sigs3[:1], 0)])])
        add('two-votes', rows_=[row(key_of(43), None, sorted([(vote_of(43), 'flat', sigs3[:2], 0),
                                                               (vote_of(44), 'flat', sigs3[2:], 0)]))])
        add('vts-tree', rows_=[row(key_of(45), vote_of(46), sorted([(vote_of(45), 'flat', sigs3[:1], 0),
                                                                     (vote_of(46), 'tree', sigs3, 0)]), 'tree')])
        add('vts-tree-13', rows_=[row(key_of(47), None, sorted((vote_of(500 + j), 'flat', sigs3[:j % 3], 0)
                                                               for j in range(13)), 'tree')])
        for n in (3, 12):
            keys = sorted(key_of(100 + j) for j in range(n))
            rs = [row(kk, vote_of(j) if j % 2 else None,
                      [(vote_of(j), 'flat', sorted((validator_of(200 + j + i), sig_of(200 + j + i)) for i in range(j % 4)), 0)]
                      if j % 3 else [])
                  for j, kk in enumerate(keys)]
            add('keys-%d' % n, rows_=rs)
            add('keys-%d-tree' % n, outer='tree', rows_=rs)
        keys = sorted(key_of(300 + j) for j in range(23))
        add('keys-23-tree', outer='tree', rows_=[row(kk, None, [(vote_of(j), 'flat', [(validator_of(j), sig_of(j))], 0)])
                                                 for j, kk in enumerate(keys)])
        many = sorted((validator_of(400 + j), sig_of(400 + j)) for j in range(70))
        add('vks-70-tree', rows_=[row(key_of(50), vote_of(50), [(vote_of(50), 'tree', many, 0)])])
        add('vks-64-flat', rows_=[row(key_of(51), None, [(vote_of(51), 'flat', many[:64], 0)])])
        add('vks-wrapped', rows_=[row(key_of(52), None, [(vote_of(52), ('flat', 5, 3), sigs3, 0)])])
        add('outer-wrapped', outer=('flat', 4, 2), rows_=[row(kk, None, [(vote_of(53), 'flat', sigs3[:1], 0)])
                                                          for kk in sorted(key_of(53 + j) for j in range(3))])
        add('full', full=True, rows_=sorted([row(key_of(60), vote_of(60), [(vote_of(60), 'flat', sigs3, 0)]),
                                             row(key_of(61), None, [])]))
    return rows


def put_map(m, heap, items, form, node, size):
    """32-byte L1Map header for items [(key bytes, value bytes)] in the given form."""
    mem = m.memory
    if form == 'tree':
        root, height = SR.build_tree(m, heap, items, node)
        return struct.pack('<4Q', TREE_TAG, root, height, len(items))
    cap, head = (len(items), 0) if form == 'flat' else form[1:]
    data = heap.take(size * cap) if cap else 8
    if cap:
        slots = [b'\xcc' * size] * cap
        for k, (key, value) in enumerate(items):
            slots[(head + k) % cap] = (key + value).ljust(size, b'\xa5')
        mem.put_bytes(data, b''.join(slots))
    return struct.pack('<4Q', cap, data, head, len(items))


def vote_bytes(vote):
    destination, usd = vote
    return struct.pack('<Q', usd) + destination + b'\xa5' * 4


def uks_bytes(m, heap, qst, vts_form, votes):
    items = []
    for vote, form, sigs, hvs in votes:
        vks = put_map(m, heap, [(v, s + b'\xa5' * 7) for v, s in sigs], form, VKS_NODE, 0x68)
        hvs_hdr = put_map(m, heap, [(b'', b'\xdd' * HVS_ROW)] * hvs, 'flat', None, HVS_ROW)
        items.append((vote_bytes(vote), vks + hvs_hdr))
    vts = put_map(m, heap, items, vts_form, VTS_NODE, 0x60)
    if qst is None:
        tag = struct.pack('<I', 1) + b'\xa5' * 4 + b'\xa5' * 0x20
    else:
        tag = struct.pack('<I', 0) + b'\xa5' * 4 + vote_bytes(qst)
    return tag + vts


def key_bytes(key):
    user, nonce = key
    return struct.pack('<Q', nonce) + user + b'\xa5' * 4


def run(img, v, named, patches=None):
    def place(m, heap, st):
        items = [(key_bytes(k), uks_bytes(m, heap, q, f, votes)) for k, q, f, votes in v['rows']]
        m.memory.put_bytes(st + WS_MAP, put_map(m, heap, items, v['outer'], OUTER_NODE, 0x68))
    return run_with(img, v['full'], named, place, patches)


def run_with(img, full, named, place, patches=None):
    """Run 0x44d2370 on the empty state (or the state-rmp row `full`) after place(m, heap, state)
    has written the vote maps under test."""
    m, heap = D.machine(img, patches)
    mem = m.memory
    mem.reset()
    buf = heap.take(16)
    mem.put_bytes(SR.VEC, struct.pack('<3Q', 16, buf, 0))
    mem.put_bytes(SR.SER, struct.pack('<QHBBB', SR.VEC, 1024, 0, named, 0) + b'\x00' * 3)
    st = SR.STATE
    base = SR.base()
    if full:
        base = dict([x for x in SR.vectors() if x[0] == 'full' and x[1] == named][0][2])
    mem.put_bytes(st, b'\xee' * SR.SIZE)
    if base['r'] is None:
        mem.put_bytes(st, struct.pack('<IIQQ', 0, 0x33333333, 0x4444444444444444, 0x5555555555555555))
    else:
        mem.put_bytes(st, struct.pack('<IIQQ', 1, 0x33333333, *base['r']))
    for at, name in zip(SR.TRACKERS, base['names']):
        raw = name.encode()
        ptr = heap.take(len(raw)) if raw else 1
        if raw:
            mem.put_bytes(ptr, raw)
        mem.put_bytes(st + at, struct.pack('<3Q', len(raw), ptr, len(raw)))
    for at in SR.EMPTY_MAPS:
        if base['empty'] == 'tree':
            mem.put_bytes(st + at, struct.pack('<4Q', TREE_TAG, 0, 0, 0))
        else:
            mem.put_bytes(st + at, struct.pack('<4Q', 0, 8, 0, 0))
    mem.put_bytes(st + SR.HSC, struct.pack('<QQ', *base['hsc']))
    recs = base['dvp']
    data = heap.take(80 * len(recs)) if recs else 8
    if recs:
        mem.put_bytes(data, b''.join(D.record_bytes(r) for r in recs))
    mem.put_bytes(st + SR.DVP, struct.pack('<4Q', len(recs), data, 0, len(recs)))
    SR.put_map(m, heap, st + SR.DVS, *base['dvs'])
    if base['fd']:
        SR.put_rows(m, heap, st + SR.FD, base['fd'], SR.fd_bytes, SR.FD_NODE)
    if base['fw']:
        SR.put_rows(m, heap, st + SR.FW, base['fw'], SR.fw_bytes, SR.FW_NODE)
    mem.put_bytes(st + SR.DVPD, struct.pack('<QQQ', base['dvpd'], base['bal'], base['lpdbn']))
    mem.put_bytes(st + SR.LFD, SR.time_words(base['lfd']))
    mem.put_bytes(st + SR.OAW, struct.pack('<B', base['oaw']) + b'\xee' * 3)
    place(m, heap, st)
    keep = set(heap.live) - {buf}
    m.run(SERIALIZER, {X.RDI: OUT, X.RSI: st, X.RDX: SR.SER})
    word = mem.read(OUT, 8)
    need(word == OK, 'result word %#x' % word)
    cap_out, ptr, length = struct.unpack('<3Q', mem.bytes_at(SR.VEC, 24))
    out = mem.bytes_at(ptr, length)
    left = set(heap.live) - keep
    need(left == {ptr} and heap.live[ptr] == cap_out, 'leaked or missing blocks: %s' % sorted(map(hex, left)))
    need(set(heap.live) >= keep, 'input block freed')
    return out, m.steps, m.seen


# ------------------------------------------------------------------ table

def form_cell(form):
    return form if isinstance(form, str) else 'flat-c%d-h%d' % form[1:]


def vote_cell(vote):
    return '%s:%d' % (vote[0].hex(), vote[1])


def rows_cell(rows):
    out = []
    for (user, nonce), qst, vts_form, votes in rows:
        vs = '+'.join('%s:%s:%s' % (vote_cell(vote), form_cell(form),
                                    ','.join('%s/%s' % (k.hex(), sig.hex()) for k, sig in sigs) or '-')
                      for vote, form, sigs, _ in votes) or '-'
        out.append('|'.join([user.hex(), str(nonce), 'N' if qst is None else 'Q:' + vote_cell(qst),
                             form_cell(vts_form), vs]))
    return ';'.join(out) or '-'


HEADER = ('# name\tstruct_map\tfull (members of state-rmp row `full`)\twithdrawal_signatures form\t'
          'rows (user|nonce|qst N or Q:destination:usd|vts form|votes destination:usd:vks form:'
          'validator/signature65,... joined by +; rows joined by ;)\tsteps\tmsgpack')


def table(img):
    lines = [HEADER]
    for name, named, v in vectors():
        out, steps, _ = run(img, v, named)
        lines.append('\t'.join([name, str(named), str(int(v['full'])), form_cell(v['outer']), rows_cell(v['rows']),
                                str(steps), out.hex()]))
    return '\n'.join(lines) + '\n'


# ------------------------------------------------------------------ joins read from the ELF bytes

def raw(img, va, n):
    off = img.offset(va)
    return bytes(img.blob[off:off + n])


def call_target(img, at):
    need(raw(img, at, 1) == b'\xe8', 'call at %#x' % at)
    return at + 5 + struct.unpack('<i', raw(img, at + 1, 4))[0]


CALLS = {  # call site -> target, the chain from the state serializer down to the signature fields
    0x44D2658: 0x44FB690,   # state serializer -> withdrawal_signatures field
    0x4187293: 0x41D30C0,   # i element: key {u, n}
    0x4187352: 0x3680740,   # i element: UniqueKeyState
    0x368085F: 0x44D6240,   # qst Q payload {destination, usd}
    0x36809D9: 0x414DA30,   # vts collect_seq
    0x414DD5C: 0x44D6240,   # vts element: vote
    0x414DD76: 0x41D0C00,   # vts element: ValueState (tuple element)
    0x41D0CD4: 0x36799D0,   # ValueState {vks, hvs}
    0x3679B28: 0x4153060,   # vks collect_seq
    0x3679C32: 0x4191D40,   # hvs collect_seq
    0x4153341: 0x41CF830,   # vks element: 32-byte key
    0x4153358: 0x41CEFC0,   # vks element: signature
    0x41CF094: 0x46E1500,   # signature {r, s, v}
    0x46E15A5: 0x41FA1B0,   # r (U256)
    0x46E15E7: 0x41FA1B0,   # s (U256)
}
OPERANDS = [  # (address, bytes, what)
    (0x44FB6CC, 'e9', 'tail jump of the field writer'),
    (0x41871AF, '488d4368', 'i row stride 0x68 (flat)'),
    (0x41871BB, '4c8d6320', 'UniqueKeyState at row +0x20'),
    (0x36807DA, '41833f01', 'qst tag at +0: 1 writes N'),
    (0x3680853, '498d7708', 'Q payload at +8'),
    (0x36808B9, '498b4728', 'vts at +0x28'),
    (0x44D62D2, '498d5708', 'destination at vote +8'),
    (0x44D630E, '4d8b3f', 'usd at vote +0'),
    (0x41CF927, 'be42000000', 'vks key: 66-byte hex buffer'),
    (0x41CF92C, 'b920000000', 'vks key: 32 bytes'),
    (0x46E15DB, '498d7720', 's at signature +0x20'),
    (0x46E15F3, '450fb67f40', 'v at signature +0x40'),
    (0x4191EAA, '488d4848', 'hvs row stride 0x48'),
    (0x4153231, '498d4568', 'vks row stride 0x68 (flat)'),
    (0x415323D, '498d5d20', 'vks signature at row +0x20'),
]
LITERALS = [(0x79D323, b'qst'), (0x79D326, b'vts'), (0x79CFE3, b'Q'), (0x79CFE4, b'N'), (0x79D31D, b'vks'),
            (0x79D320, b'hvs'), (0x7D057D, b'destination'), (0x7D16C8, b'usd'), (0x7DA049, b'r'),
            (0x7D9F8C, b's'), (0x7DA15F, b'v'), (0x7D0A13, b'withdrawal_signatures')]


def joins(img):
    for at, target in CALLS.items():
        need(call_target(img, at) == target, 'call at %#x -> %#x' % (at, target))
    need(0x44FB6CC + 5 + struct.unpack('<i', raw(img, 0x44FB6CD, 4))[0] == 0x3683980, 'jmp 0x3683980')
    for at, text, what in OPERANDS:
        need(raw(img, at, len(text) // 2) == bytes.fromhex(text), '%s at %#x' % (what, at))
    for va, text in LITERALS:
        need(raw(img, va, len(text)) == text, 'literal %#x' % va)
    for start in set(CALLS.values()) | {SERIALIZER, 0x3683980, 0x4186FD0}:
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


# Byte patches of #115 code (address, original byte, patched byte, what it breaks).
CONTROLS = [
    (0x41871B2, 0x68, 0x60, 'i flat row stride 0x68 -> 0x60'),
    (0x36807DD, 0x01, 0x00, 'qst test: tag 0 writes N'),
    (0x44D62D5, 0x08, 0x10, 'destination read from vote +0x10'),
    (0x41CF92D, 0x20, 0x1F, 'vks key hex of 31 bytes'),
    (0x46E15F7, 0x40, 0x41, 'v read from signature +0x41'),
    (0x4153240, 0x20, 0x28, 'vks signature read from row +0x28'),
]


def hvs_row(img):
    """A ValueState with one hvs row: 0x4191d40 writes the pair header and returns an error."""
    rows = []
    for named in (0, 1):
        v = dict(outer='flat', full=False, rows=[row(key_of(70), None, [(vote_of(70), 'flat', [], 1)])])
        try:
            run(img, v, named)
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
