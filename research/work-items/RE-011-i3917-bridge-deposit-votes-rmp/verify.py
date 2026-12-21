#!/usr/bin/env python3
"""RE-011 #3917: Bridge2 `eth_id_to_deposit_votes` vote map, interpreted from the node #115
serializer 0x44d2370.

0x44d2370 writes the key `eth_id_to_deposit_votes` and calls the tracker serializer 0x3685970 with
state +0x18 (`hsc` {q, i} via 0x420ccf0, then vote map `i` at state +0x30 via 0x4155130). Each
0x88-byte outer row holds [EthEventId (0x40 bytes, 0x41d2550 -> 0x44d3300), UniqueKeyState (0x48
bytes, 0x3682ea0)]. `UniqueKeyState` holds `qst` at +0 (tag word 1 writes "N"; tag 0 writes
{"Q": {user, usd}} from +8 via 0x44d39a0) and `vts` at +0x28 (`0x4173a70`, 0x60-byte rows
[DepositVotePayload (0x20), ValueState (0x40)]). `ValueState` (`0x367ba50`) writes `vks` via
0x415e1e0 (0x20-byte rows [32-byte validator key (0x41cf830), () (0x41d0200)]) and `hvs` via
0x414fbb0 (0x14-byte rows [20-byte deposit member address (0x41cf6c0), () (0x41d0200)]).

Unlike the other four Bridge2 trackers, `hvs` is live (20-byte member addresses instead of the
uninhabited `NoVoter`). This completes all 15/15 Bridge2 fields and 5/5 tracker vote maps.

The machine, state and L1Map placement come from RE-011-i3917-bridge-withdrawal-signatures-rmp and
RE-011-i3917-bridge-validator-set-vote-maps-rmp (and through them RE-011-i3917-bridge-state-rmp):
the binary is read as data and never executed; only allocator entry points and libc
memcpy/memmove/memset are served by Python, and every run must free every block it allocates.

    python3 -B verify.py --write        # regenerate oracle.tsv, functions.tsv, controls.tsv
    python3 -B verify.py [--check]      # recompute all three and compare with committed files
    python3 -B verify.py --rust-mutants # run Rust mutation controls (asserts rc==101 + FAILED.)
"""
from __future__ import annotations

if not __debug__:
    raise SystemExit("verify.py requires Python assertions enabled (do not run with -O)")

import argparse
import collections
import hashlib
import importlib.util
import itertools
import os
import struct
import subprocess
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]

_ws_spec = importlib.util.spec_from_file_location(
    'ws_verify', HERE.parent / 'RE-011-i3917-bridge-withdrawal-signatures-rmp' / 'verify.py')
W = importlib.util.module_from_spec(_ws_spec)
_ws_spec.loader.exec_module(W)  # machine, state, L1Map placement, withdrawal_signatures

_vs_spec = importlib.util.spec_from_file_location(
    'vs_verify', HERE.parent / 'RE-011-i3917-bridge-validator-set-vote-maps-rmp' / 'verify.py')
VS = importlib.util.module_from_spec(_vs_spec)
_vs_spec.loader.exec_module(VS)  # validator_set_signatures & validator_set_finalized_votes

_wf_spec = importlib.util.spec_from_file_location(
    'wf_verify', HERE.parent / 'RE-011-i3917-bridge-withdrawal-finalized-votes-rmp' / 'verify.py')
WF = importlib.util.module_from_spec(_wf_spec)
_wf_spec.loader.exec_module(WF)  # withdrawal_finalized_votes

SR, D, X, Fail, need = W.SR, W.D, W.X, W.Fail, W.need
ORACLE = HERE / 'oracle.tsv'
SERIALIZER = 0x44D2370
UINTS = SR.UINTS
DEP_MAP = 0x30  # tracker +0x18, vote map `i` at tracker +0x18 -> state +0x30

# B-tree nodes (key size, value size, keys, parent, values, parent index, length, leaf size),
# uniquely identified by interpretation against the flat deque bytes at height 0 and height 1
# (controls.tsv):
# - outer (EthEventId 0x40 -> UniqueKeyState 0x48): keys +0, parent +0x2c0, values +0x2c8
# - vts   (DepositVotePayload 0x20 -> ValueState 0x40): values +0, keys +0x2c0, parent +0x420
# - vks   (ValidatorKey 0x20 -> ()): keys +0, parent +0x160
# - hvs   (Address 0x14 -> ()): parent +0, keys +0x8 (11*20 = 0xdc -> pidx +0xe4, len +0xe6, leaf 0xe8)
OUTER_NODE = (0x40, 0x48, 0x0, 0x2C0, 0x2C8, 0x5E0, 0x5E2, 0x5E8)
VTS_NODE = (0x20, 0x40, 0x2C0, 0x420, 0x0, 0x428, 0x42A, 0x430)
VKS_NODE = (0x20, 0x0, 0x0, 0x160, 0x168, 0x168, 0x16A, 0x170)
HVS_NODE = (0x14, 0x0, 0x8, 0x0, 0x0, 0xE4, 0xE6, 0xE8)


def member_of(n):
    return bytes(((n * 41 + k * 13) ^ 0x6A) & 0xFF for k in range(20))


def dep_vote_of(n):
    return (W.user_of(2000 + n), UINTS[n % len(UINTS)])


def dep_event_of(n, ev_tag=None):
    b, t, e, i, h = SR.event_of(n)
    if ev_tag is not None:
        e = ev_tag
    return (b, t, e, i, h)


def event_sort_key(ev):
    b, t, e, i, h = ev
    return (b, t, e, i, h)


def row(event, qst, votes, vts_form='flat'):
    """event (b,t,e,i,h); qst None (N) or (user, usd); vts_form;
    votes [(vote, vks_form, [validator32], hvs_form, [member20])]."""
    return (event, qst, vts_form, votes)


def all_five_other_trackers(m, heap, st):
    """Populate the other 4 tracker vote maps on top of `state-rmp` row `full` so one run of
    0x44d2370 exercises all 15/15 Bridge2 fields and all 5/5 tracker vote maps simultaneously."""
    sigs2 = sorted((W.validator_of(810 + j), W.sig_of(810 + j)) for j in range(2))
    vks2 = [k for k, _ in sigs2]
    # 1. withdrawal_signatures (state +0x98): 1 decided request with 2 validator signatures
    ws_key = (W.user_of(801), 77)
    ws_vote = (W.user_of(802), 500_000)
    ws_items = [(W.key_bytes(ws_key), W.uks_bytes(m, heap, ws_vote, 'flat', [(ws_vote, 'flat', sigs2, 0)]))]
    m.memory.put_bytes(st + W.WS_MAP, W.put_map(m, heap, ws_items, 'flat', W.OUTER_NODE, 0x68))
    # 2. withdrawal_finalized_votes (state +0xd0): 1 pending request with 1 reported tx hash
    wf_key = (W.user_of(803), 88)
    wf_hash = W.validator_of(804)
    wf_items = [(W.key_bytes(wf_key), WF.uks_bytes(m, heap, None, 'flat', [(wf_hash, 'flat', vks2)]))]
    m.memory.put_bytes(st + WF.WF_MAP, W.put_map(m, heap, wf_items, 'flat', WF.OUTER_NODE, 0x68))
    # 3. validator_set_signatures (state +0x108): 1 decided epoch with 2 signatures
    VS.place_rows(m, heap, st, 'vss', 'flat', [VS.row(64, True, sigs2)])
    # 4. validator_set_finalized_votes (state +0x140): 1 open epoch with 2 voters
    VS.place_rows(m, heap, st, 'vsf', 'flat', [VS.row(65, False, vks2)])


def vectors():
    rows = []
    vks3 = sorted(W.validator_of(40 + j) for j in range(3))
    hvs3 = sorted(member_of(40 + j) for j in range(3))
    many_vks = sorted(W.validator_of(400 + j) for j in range(70))
    many_hvs = sorted(member_of(400 + j) for j in range(70))
    for named in (0, 1):
        def add(name, outer='flat', rows_=(), base_mode=0):
            rows.append((name, named, dict(outer=outer, rows=list(rows_), base_mode=base_mode)))

        add('no-rows')
        add('no-rows-tree', outer='tree')
        add('key-only', rows_=[row(dep_event_of(0), None, [])])
        add('decided-no-vts', rows_=[row(dep_event_of(1), dep_vote_of(1), [])])

        # All 6 EthEventId event_type variants (0..=5).
        for tag in range(6):
            add('event-tag-%d' % tag, rows_=[
                row(dep_event_of(10 + tag, ev_tag=tag), None,
                    [(dep_vote_of(10 + tag), 'flat', vks3[:1], 'flat', hvs3[:1])])
            ])

        # All 11 MessagePack uint widths for block_number, log_index, usd.
        for k, u in enumerate(UINTS):
            ev = (u, 0x60000000 + k, k % 6, UINTS[-1 - k], W.validator_of(20 + k))
            vt = (W.user_of(20 + k), u)
            add('uint-%d' % k, rows_=[row(ev, None, [(vt, 'flat', [W.validator_of(20 + k)], 'flat', [member_of(20 + k)])])])

        # Boundary addresses and hashes (all-0x00 and all-0xff).
        ev_zero = (0, 0, 0, 0, bytes(32))
        ev_max = (UINTS[-1], UINTS[-1], 5, UINTS[-1], b'\xff' * 32)
        vt_zero = (bytes(20), 0)
        vt_max = (b'\xff' * 20, UINTS[-1])
        add('special-addrs', rows_=[
            row(ev_zero, vt_zero, [(vt_zero, 'flat', [bytes(32), b'\xff' * 32], 'flat', [bytes(20), b'\xff' * 20])]),
            row(ev_max, vt_max, [(vt_max, 'flat', [b'\xff' * 32], 'flat', [b'\xff' * 20])]),
        ])

        # Voter combinations: vks-only, hvs-only, both, quorum matching, quorum other, empty both.
        add('vks-only', rows_=[row(dep_event_of(40), None, [(dep_vote_of(40), 'flat', vks3, 'flat', [])])])
        add('hvs-only', rows_=[row(dep_event_of(41), None, [(dep_vote_of(41), 'flat', [], 'flat', hvs3)])])
        add('both-vks-hvs', rows_=[row(dep_event_of(42), None, [(dep_vote_of(42), 'flat', vks3, 'flat', hvs3)])])
        add('quorum-both', rows_=[row(dep_event_of(43), dep_vote_of(43), [(dep_vote_of(43), 'flat', vks3, 'flat', hvs3)])])
        add('quorum-other-vote', rows_=[row(dep_event_of(44), dep_vote_of(45), [(dep_vote_of(44), 'flat', vks3[:1], 'flat', hvs3[:1])])])
        add('empty-voters', rows_=[row(dep_event_of(45), None, [(dep_vote_of(45), 'flat', [], 'flat', [])])])

        # Multiple deposit votes per event, vts B-tree (height 0 & height 1) and wrapped deque.
        add('two-votes', rows_=[row(dep_event_of(46), None, sorted([
            (dep_vote_of(46), 'flat', vks3[:2], 'flat', hvs3[:1]),
            (dep_vote_of(47), 'flat', [], 'flat', hvs3[1:]),
        ]))])
        add('vts-tree', rows_=[row(dep_event_of(47), dep_vote_of(48), sorted([
            (dep_vote_of(47), 'tree', vks3[:1], 'tree', hvs3[:2]),
            (dep_vote_of(48), 'tree', vks3, 'tree', hvs3),
        ]), 'tree')])
        add('vts-tree-13', rows_=[row(dep_event_of(48), None, sorted(
            (dep_vote_of(500 + j), 'flat', vks3[:j % 4], 'flat', hvs3[:(j + 1) % 4])
            for j in range(13)), 'tree')])
        add('vts-wrapped', rows_=[row(dep_event_of(49), None, sorted(
            (dep_vote_of(520 + j), 'flat', vks3[:1], 'flat', hvs3[:1])
            for j in range(3)), ('flat', 5, 3))])

        # vks and hvs scaling: 64 flat, 70 height-1 B-tree, wrapped flat deque.
        add('vks-64-flat', rows_=[row(dep_event_of(50), None, [(dep_vote_of(50), 'flat', many_vks[:64], 'flat', hvs3[:1])])])
        add('vks-70-tree', rows_=[row(dep_event_of(51), dep_vote_of(51), [(dep_vote_of(51), 'tree', many_vks, 'flat', hvs3)])])
        add('vks-wrapped', rows_=[row(dep_event_of(52), None, [(dep_vote_of(52), ('flat', 5, 3), vks3, 'flat', hvs3[:1])])])
        add('hvs-64-flat', rows_=[row(dep_event_of(53), None, [(dep_vote_of(53), 'flat', vks3[:1], 'flat', many_hvs[:64])])])
        add('hvs-70-tree', rows_=[row(dep_event_of(54), dep_vote_of(54), [(dep_vote_of(54), 'flat', vks3, 'tree', many_hvs)])])
        add('hvs-wrapped', rows_=[row(dep_event_of(55), None, [(dep_vote_of(55), 'flat', vks3[:1], ('flat', 5, 3), hvs3)])])

        # Outer map scaling: 3, 12 (flat & tree), 23 (height-1 tree), wrapped deque.
        for n in (3, 12):
            evs = sorted((dep_event_of(100 + j) for j in range(n)), key=event_sort_key)
            rs = [row(ev, dep_vote_of(j) if j % 2 else None,
                      [(dep_vote_of(j), 'flat', sorted(W.validator_of(200 + j + i) for i in range(j % 4)),
                        'flat', sorted(member_of(200 + j + i) for i in range((j + 1) % 3)))]
                      if j % 3 else [])
                  for j, ev in enumerate(evs)]
            add('keys-%d' % n, rows_=rs)
            add('keys-%d-tree' % n, outer='tree', rows_=rs)
        evs23 = sorted((dep_event_of(300 + j) for j in range(23)), key=event_sort_key)
        add('keys-23-tree', outer='tree', rows_=[
            row(ev, dep_vote_of(j) if j % 5 == 0 else None,
                [(dep_vote_of(j), 'flat', [W.validator_of(j)], 'flat', [member_of(j)])])
            for j, ev in enumerate(evs23)
        ])
        evs_wrap = sorted((dep_event_of(56 + j) for j in range(3)), key=event_sort_key)
        add('outer-wrapped', outer=('flat', 4, 2), rows_=[
            row(ev, None, [(dep_vote_of(56 + j), 'flat', vks3[:1], 'flat', hvs3[:1])])
            for j, ev in enumerate(evs_wrap)
        ])

        # Full state-rmp base + deposit votes, and all-five-trackers simultaneously!
        full_rows = sorted([
            row(dep_event_of(60), dep_vote_of(60), [(dep_vote_of(60), 'flat', vks3, 'flat', hvs3)]),
            row(dep_event_of(61), None, [(dep_vote_of(61), 'flat', vks3[:1], 'flat', hvs3[:2])]),
        ], key=lambda r: event_sort_key(r[0]))
        add('full', base_mode=1, rows_=full_rows)
        add('all-five-trackers', base_mode=2, rows_=full_rows)
    return rows


def event_key_bytes(ev):
    b, t, e, i, h = ev
    return struct.pack('<QQQ', b, t, i) + h + bytes([e]) + b'\xa5' * 7


def dep_vote_bytes(vote):
    user, usd = vote
    return struct.pack('<Q', usd) + user + b'\xa5' * 4


def uks_bytes(m, heap, qst, vts_form, votes, vts_node=VTS_NODE, vks_node=VKS_NODE, hvs_node=HVS_NODE):
    items = []
    for vote, vks_form, vks_list, hvs_form, hvs_list in votes:
        vks = W.put_map(m, heap, [(k, b'') for k in vks_list], vks_form, vks_node, 0x20)
        hvs = W.put_map(m, heap, [(a, b'') for a in hvs_list], hvs_form, hvs_node, 0x14)
        items.append((dep_vote_bytes(vote), vks + hvs))
    vts = W.put_map(m, heap, items, vts_form, vts_node, 0x60)
    if qst is None:
        tag = struct.pack('<I', 1) + b'\xa5' * 4 + b'\xa5' * 0x20
    else:
        tag = struct.pack('<I', 0) + b'\xa5' * 4 + dep_vote_bytes(qst)
    return tag + vts


def run(img, v, named, patches=None, outer_node=OUTER_NODE, vts_node=VTS_NODE, vks_node=VKS_NODE, hvs_node=HVS_NODE):
    def place(m, heap, st):
        items = [
            (event_key_bytes(ev), uks_bytes(m, heap, q, vf, votes, vts_node, vks_node, hvs_node))
            for ev, q, vf, votes in v['rows']
        ]
        m.memory.put_bytes(st + DEP_MAP, W.put_map(m, heap, items, v['outer'], outer_node, 0x88))
        if v['base_mode'] == 2:
            all_five_other_trackers(m, heap, st)
    return W.run_with(img, v['base_mode'] >= 1, named, place, patches)


# ------------------------------------------------------------------ table

def event_cell(ev):
    b, t, e, i, h = ev
    return '%d/%d/%d/%d/%s' % (b, t, e, i, h.hex())


def vote_cell(vote):
    return '%s:%d' % (vote[0].hex(), vote[1])


def rows_cell(rows):
    out = []
    for ev, qst, vts_form, votes in rows:
        vs = '+'.join(
            '%s:%s:%s:%s:%s' % (
                vote_cell(vote),
                W.form_cell(vks_form),
                ','.join(k.hex() for k in vks_list) or '-',
                W.form_cell(hvs_form),
                ','.join(a.hex() for a in hvs_list) or '-',
            )
            for vote, vks_form, vks_list, hvs_form, hvs_list in votes
        ) or '-'
        out.append('|'.join([
            event_cell(ev),
            'N' if qst is None else 'Q:' + vote_cell(qst),
            W.form_cell(vts_form),
            vs,
        ]))
    return ';'.join(out) or '-'


HEADER = (
    '# name\tstruct_map\tbase_mode (0=empty, 1=state-rmp full, 2=full+all-4-other-trackers)\t'
    'outer form\trows (b/t/e/i/h|qst N or Q:user:usd|vts form|'
    'votes user:usd:vks_form:vks_keys:hvs_form:hvs_addrs joined by +; rows joined by ;)\tsteps\tmsgpack'
)


def table_and_functions(img):
    lines = [HEADER]
    reached = collections.defaultdict(set)
    baseline = {}
    for name, named, v in vectors():
        out, steps, seen = run(img, v, named)
        lines.append('\t'.join([
            name, str(named), str(v['base_mode']), W.form_cell(v['outer']),
            rows_cell(v['rows']), str(steps), out.hex(),
        ]))
        for pc in seen:
            reached[img.fde(pc)].add(pc)
        if v['rows']:
            baseline[(name, named)] = out
    fn_lines = ['# fde_start\tfde_end\tinstructions_reached']
    for (start, end), pcs in sorted(reached.items()):
        fn_lines.append('%#x\t%#x\t%d' % (start, end, len(pcs)))
    return '\n'.join(lines) + '\n', '\n'.join(fn_lines) + '\n', baseline


# ------------------------------------------------------------------ joins read from the ELF bytes

CALLS = {  # call site -> target
    0x44D240E: 0x3685970,   # state serializer -> eth_id_to_deposit_votes tracker
    0x3685A5C: 0x420CCF0,   # deposit tracker -> hsc {q, i}
    0x3685BB8: 0x4155130,   # deposit tracker -> i collect_seq
    0x41553F3: 0x41D2550,   # i element -> EthEventId wrapper
    0x41D2624: 0x44D3300,   # EthEventId wrapper -> EthEventId writer
    0x41554B2: 0x3682EA0,   # i element -> UniqueKeyState
    0x3682FBF: 0x44D39A0,   # UniqueKeyState qst Q -> DepositVotePayload
    0x3683139: 0x4173A70,   # UniqueKeyState -> vts collect_seq
    0x4173D78: 0x44D39A0,   # vts element -> DepositVotePayload
    0x4173D91: 0x367BA50,   # vts element -> ValueState {vks, hvs}
    0x367BBA6: 0x415E1E0,   # ValueState -> vks collect_seq
    0x415E488: 0x41CF830,   # vks element -> 32-byte ValidatorKey
    0x415E49A: 0x41D0200,   # vks element -> unit ()
    0x367BCB0: 0x414FBB0,   # ValueState -> hvs collect_seq
    0x414FE68: 0x41CF6C0,   # hvs element -> 20-byte member Address
    0x414FE7A: 0x41D0200,   # hvs element -> unit ()
}

OPERANDS = [  # (address, bytes, what)
    (0x3685B4D, '48c1e607', 'deposit tracker i flat stride part 1 (<<7)'),
    (0x3685B51, '488d34d6', 'deposit tracker i flat stride part 2 (+8*idx = 0x88)'),
    (0x415530F, '488d8388000000', 'i iterator stride 0x88'),
    (0x415531E, '4c8d6340', 'UniqueKeyState at row +0x40'),
    (0x3682F3A, '41833f01', 'qst tag word at +0: 1 writes N'),
    (0x3682FB3, '498d7708', 'qst Q payload at +8'),
    (0x3683019, '498b4728', 'vts L1Map at +0x28'),
    (0x36830D6, '488d3452', 'vts flat stride part 1 (*3)'),
    (0x36830DA, '48c1e605', 'vts flat stride part 2 (<<5 = 0x60)'),
    (0x4173C41, '498d4560', 'vts iterator stride 0x60'),
    (0x4173C4D, '4d8d7d20', 'ValueState at vts row +0x20'),
    (0x44D3A32, '498d5708', 'DepositVotePayload user at +8'),
    (0x44D3A4A, 'be2a000000', 'DepositVotePayload user 42-byte hex buffer'),
    (0x44D3A4F, 'b914000000', 'DepositVotePayload user 20 bytes'),
    (0x44D3A6E, '4d8b3f', 'DepositVotePayload usd at +0'),
    (0x367BB4F, '48c1e205', 'vks flat stride 0x20 (<<5)'),
    (0x415E3A1, '498d4520', 'vks iterator stride 0x20'),
    (0x367BC56, '488d0c89', 'hvs flat stride part 1 (*5)'),
    (0x367BC5A, '488d3c8a', 'hvs flat stride part 2 (*4 = 0x14)'),
    (0x414FD81, '498d4514', 'hvs iterator stride 0x14'),
    (0x41CF7AB, 'be2a000000', 'hvs member 42-byte hex buffer'),
    (0x41CF7B0, 'b914000000', 'hvs member 20 bytes'),
    (0x414FE16, 'ba02000000', 'hvs pair array header length 2'),
    (0x41CF92C, 'b920000000', 'vks validator key 32 bytes'),
    (0x368DDED, '48c70300000000', 'deposit vote 0x368d380: quorum stores qst tag 0 (Q)'),
    (0x368DE06, 'f30f7f4308', 'deposit vote 0x368d380: quorum stores decided payload lo at +8'),
    (0x368DE0B, 'f30f7f4b18', 'deposit vote 0x368d380: quorum stores decided payload hi at +0x18'),
    (0x3688223, '49c70600000000', 'deposit recheck 0x36879a0: quorum stores qst tag 0 (Q)'),
    (0x3688234, '410f114608', 'deposit recheck 0x36879a0: quorum stores decided payload lo at +8'),
    (0x3688239, '410f114e18', 'deposit recheck 0x36879a0: quorum stores decided payload hi at +0x18'),
]

LITERALS = [
    (0x7D09DD, b'eth_id_to_deposit_votes'),
    (0x459FA4, b'user'),
    (0x7D16C8, b'usd'),
    (0x79D323, b'qst'),
    (0x79D326, b'vts'),
    (0x79CFE3, b'Q'),
    (0x79CFE4, b'N'),
    (0x79D31D, b'vks'),
    (0x79D320, b'hvs'),
]

EXPECTED_FDES = {
    0x367BA50: 0x367BCEA,
    0x3682EA0: 0x3683166,
    0x3685970: 0x3685BF5,
    0x36879A0: 0x368851F,
    0x368D380: 0x368E2DD,
    0x414FBB0: 0x414FFF5,
    0x4155130: 0x4155978,
    0x415E1E0: 0x415E615,
    0x4173A70: 0x4173EB9,
    0x41CF6C0: 0x41CF825,
    0x41CF830: 0x41CF9A1,
    0x41D0200: 0x41D03C4,
    0x41D2550: 0x41D2666,
    0x420CCF0: 0x420CE28,
    0x44D2370: 0x44D279A,
    0x44D3300: 0x44D3575,
    0x44D39A0: 0x44D3AD2,
}


def joins(img):
    for at, target in CALLS.items():
        need(W.call_target(img, at) == target, 'call at %#x -> %#x' % (at, target))
    for at, text, what in OPERANDS:
        need(W.raw(img, at, len(text) // 2) == bytes.fromhex(text), '%s at %#x' % (what, at))
    for va, text in LITERALS:
        need(W.raw(img, va, len(text)) == text, 'literal %#x' % va)
    for start, end in EXPECTED_FDES.items():
        need(img.exact_fde(start) == (start, end), 'FDE %#x != (%#x, %#x)' % (start, start, end))


def functions(img):
    reached = collections.defaultdict(set)
    for _, named, v in vectors():
        for pc in run(img, v, named)[2]:
            reached[img.fde(pc)].add(pc)
    lines = ['# fde_start\tfde_end\tinstructions_reached']
    for (start, end), pcs in sorted(reached.items()):
        lines.append('%#x\t%#x\t%d' % (start, end, len(pcs)))
    return '\n'.join(lines) + '\n'


CONTROLS = [
    (0x4155312, 0x88, 0x80, 'i iterator stride 0x88 -> 0x80'),
    (0x4155321, 0x40, 0x48, 'UniqueKeyState read from row +0x48'),
    (0x3682F3D, 0x01, 0x00, 'qst test: tag 0 writes N'),
    (0x3682FB6, 0x08, 0x10, 'qst Q payload read from +0x10'),
    (0x4173C44, 0x60, 0x58, 'vts iterator stride 0x60 -> 0x58'),
    (0x4173C50, 0x20, 0x28, 'ValueState read from vts row +0x28'),
    (0x44D3A35, 0x08, 0x10, 'DepositVotePayload user read from +0x10'),
    (0x41CF92D, 0x20, 0x1F, 'vks validator key hex length 32 -> 31'),
    (0x41CF7B1, 0x14, 0x13, 'hvs member hex length 20 -> 19'),
    (0x414FE17, 0x02, 0x03, 'hvs pair array header length 2 -> 3'),
]


def _make_node(ksz, vsz, order):
    sizes = dict(keys=11 * ksz, parent=8, values=11 * vsz)
    at, off = {}, 0
    for f in order:
        at[f], off = off, off + sizes[f]
    return (ksz, vsz, at['keys'], at['parent'], at['values'], off, off + 2, (off + 4 + 7) & ~7)


def node_orders(img):
    """Test every permutation of B-tree node layouts at height 0 and height 1 across all 4 levels."""
    lines = []
    # 1. Outer node (EthEventId 0x40 -> UniqueKeyState 0x48)
    for order in itertools.permutations(('keys', 'parent', 'values')):
        nd = _make_node(0x40, 0x48, order)
        got = []
        for n in (3, 23):
            evs = sorted((dep_event_of(900 + k) for k in range(n)), key=event_sort_key)
            rs = [row(ev, dep_vote_of(k) if k % 2 == 0 else None,
                      [(dep_vote_of(k), 'flat', [W.validator_of(k)], 'flat', [member_of(k)])])
                  for k, ev in enumerate(evs)]
            flat = run(img, dict(outer='flat', rows=rs, base_mode=0), 1)[0]
            try:
                got.append('equal' if run(img, dict(outer='tree', rows=rs, base_mode=0), 1, outer_node=nd)[0] == flat else 'differs')
            except (Fail, X.Halt, X.EvidenceError):
                got.append('stops')
        need((nd == OUTER_NODE) == (got == ['equal', 'equal']), 'outer node %s: %s' % (order, got))
        lines.append('-\t-\touter node %s (height 0, height 1)\t%s' % (','.join(order), ','.join(got)))

    # 2. vts node (DepositVotePayload 0x20 -> ValueState 0x40)
    for order in itertools.permutations(('keys', 'parent', 'values')):
        nd = _make_node(0x20, 0x40, order)
        got = []
        for n in (3, 13):
            votes = sorted((dep_vote_of(950 + k), 'flat', [W.validator_of(k)], 'flat', [member_of(k)]) for k in range(n))
            flat = run(img, dict(outer='flat', rows=[row(dep_event_of(950), None, votes, 'flat')], base_mode=0), 1)[0]
            try:
                out = run(img, dict(outer='flat', rows=[row(dep_event_of(950), None, votes, 'tree')], base_mode=0), 1, vts_node=nd)[0]
                got.append('equal' if out == flat else 'differs')
            except (Fail, X.Halt, X.EvidenceError):
                got.append('stops')
        need((nd == VTS_NODE) == (got == ['equal', 'equal']), 'vts node %s: %s' % (order, got))
        lines.append('-\t-\tvts node %s (height 0, height 1)\t%s' % (','.join(order), ','.join(got)))

    # 3. vks node (ValidatorKey 0x20 -> ())
    vks_candidates = [
        ('keys,parent,pidx,len', VKS_NODE),
        ('parent,keys,pidx,len', (0x20, 0, 0x8, 0x0, 0x0, 0x168, 0x16A, 0x170)),
        ('parent,pidx,len,keys', (0x20, 0, 0xC, 0x0, 0x0, 0x8, 0xA, 0x170)),
    ]
    for label, nd in vks_candidates:
        got = []
        for n in (3, 23):
            ks = sorted(W.validator_of(970 + k) for k in range(n))
            flat = run(img, dict(outer='flat', rows=[row(dep_event_of(970), None, [(dep_vote_of(970), 'flat', ks, 'flat', [])])], base_mode=0), 1)[0]
            try:
                out = run(img, dict(outer='flat', rows=[row(dep_event_of(970), None, [(dep_vote_of(970), 'tree', ks, 'flat', [])])], base_mode=0), 1, vks_node=nd)[0]
                got.append('equal' if out == flat else 'differs')
            except (Fail, X.Halt, X.EvidenceError):
                got.append('stops')
        need((nd == VKS_NODE) == (got == ['equal', 'equal']), 'vks node %s: %s' % (label, got))
        lines.append('-\t-\tvks node %s (height 0, height 1)\t%s' % (label, ','.join(got)))

    # 4. hvs node (Address 0x14 -> ())
    hvs_candidates = [
        ('parent,keys,pidx,len', HVS_NODE),
        ('parent,pidx,len,keys', (0x14, 0, 0xC, 0x0, 0x0, 0x8, 0xA, 0xE8)),
        ('keys,pidx,len,parent', (0x14, 0, 0x0, 0xE0, 0x0, 0xDC, 0xDE, 0xE8)),
        ('keys,parent,pidx,len', (0x14, 0, 0x0, 0xE0, 0x0, 0xE8, 0xEA, 0xF0)),
    ]
    for label, nd in hvs_candidates:
        got = []
        for n in (3, 23):
            ms = sorted(member_of(990 + k) for k in range(n))
            flat = run(img, dict(outer='flat', rows=[row(dep_event_of(990), None, [(dep_vote_of(990), 'flat', [], 'flat', ms)])], base_mode=0), 1)[0]
            try:
                out = run(img, dict(outer='flat', rows=[row(dep_event_of(990), None, [(dep_vote_of(990), 'flat', [], 'tree', ms)])], base_mode=0), 1, hvs_node=nd)[0]
                got.append('equal' if out == flat else 'differs')
            except (Fail, X.Halt, X.EvidenceError):
                got.append('stops')
        need((nd == HVS_NODE) == (got == ['equal', 'equal']), 'hvs node %s: %s' % (label, got))
        lines.append('-\t-\thvs node %s (height 0, height 1)\t%s' % (label, ','.join(got)))
    return lines


def controls(img, baseline=None):
    rows = [x for x in vectors() if x[2]['rows']]
    if baseline is None:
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
        lines.append('%#x\t%02x->%02x\t%s\tchanged=%d\tstopped=%d\tof=%d' % (
            addr, before, after, what, changed, failed, len(rows)))
    lines += node_orders(img)
    return '\n'.join(lines) + '\n'


def run_rust_mutants():
    """Verify every Rust mutation compiles and kills state_rmp_emulated (rc==101 + test result: FAILED.)."""
    target = ROOT / 'src/bridge/src/state_rmp.rs'
    orig = target.read_text()
    mutants = [
        (
            'deposit vote key "user" renamed to "destination"',
            '        key(out, named, "user");\n        put_str(out, encode_0x_hex(&self.user).as_bytes());',
            '        key(out, named, "destination");\n        put_str(out, encode_0x_hex(&self.user).as_bytes());',
        ),
        (
            'deposit qst always written N in deposit_vote_rows join',
            '            Some((\n                id,\n                DepositVoteState {\n                    qst: entry.decided.clone(),',
            '            Some((\n                id,\n                DepositVoteState {\n                    qst: None,',
        ),
        (
            'deposit hvs written always empty (0x90)',
            '            key(out, named, "hvs");\n            put_array_len(out, u32::try_from(voters.hvs.len()).ok()?);\n            for member in &voters.hvs {',
            '            key(out, named, "hvs");\n            put_array_len(out, 0);\n            for member in &voters.hvs[..0] {',
        ),
        (
            'deposit hvs member written without nil wrapper',
            '            for member in &voters.hvs {\n                out.push(0x92);\n                put_str(out, encode_0x_hex(member).as_bytes());\n                out.push(0xc0);\n            }',
            '            for member in &voters.hvs {\n                put_str(out, encode_0x_hex(member).as_bytes());\n            }',
        ),
        (
            'deposit vks validators reversed in deposit_vote_rows join',
            'vks: voters.validators.iter().copied().collect(),',
            'vks: voters.validators.iter().rev().copied().collect(),',
        ),
        (
            'deposit hvs members reversed in deposit_vote_rows join',
            'hvs: voters.members.iter().copied().collect(),',
            'hvs: voters.members.iter().rev().copied().collect(),',
        ),
        (
            'deposit vote map written empty in encode_bridge2_msgpack',
            '    encode_deposit_vote_map(&deposit_rows, named, &mut out)?;',
            '    let _ = &deposit_rows;\n    out.push(0x90);',
        ),
        (
            'deposit vote usd written before user',
            '        key(out, named, "user");\n        put_str(out, encode_0x_hex(&self.user).as_bytes());\n        key(out, named, "usd");\n        put_uint(out, self.usd);',
            '        key(out, named, "usd");\n        put_uint(out, self.usd);\n        key(out, named, "user");\n        put_str(out, encode_0x_hex(&self.user).as_bytes());',
        ),
    ]
    for label, old, _ in mutants:
        need(orig.count(old) == 1, 'rust mutant anchor not unique: %s' % label)

    cmd = [
        'cargo', 'test', '--manifest-path', str(ROOT / 'src/bridge/Cargo.toml'),
        '--offline', '--locked', '--test', 'state_rmp_emulated',
    ]
    env = dict(os.environ)
    env.setdefault('CARGO_TARGET_DIR', str(ROOT / 'work/target-bridge-mutants'))

    base = subprocess.run(cmd, capture_output=True, text=True, env=env)
    need(base.returncode == 0 and 'test result: ok.' in base.stdout,
         'baseline cargo test failed: rc=%d\n%s\n%s' % (base.returncode, base.stdout, base.stderr))
    print('baseline rc=0 ok')

    try:
        for label, old, new in mutants:
            target.write_text(orig.replace(old, new, 1))
            r = subprocess.run(cmd, capture_output=True, text=True, env=env)
            combined = r.stdout + '\n' + r.stderr
            need(r.returncode == 101 and 'test result: FAILED.' in combined,
                 'mutant %s did not fail tests cleanly: rc=%d\n%s' % (label, r.returncode, combined))
            failed_tests = [
                line.split()[1]
                for line in r.stdout.splitlines()
                if line.startswith('test ') and line.endswith('... FAILED')
            ]
            need(len(failed_tests) > 0, 'mutant %s had no named FAILED tests' % label)
            print('mutant %-56s rc=101 FAILED: %s' % (label, ', '.join(sorted(failed_tests))))
            target.write_text(orig)
    finally:
        target.write_text(orig)
    need(target.read_text() == orig, 'failed to restore state_rmp.rs')
    print('rust-mutants %d/%d killed' % (len(mutants), len(mutants)))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--write', action='store_true')
    ap.add_argument('--check', action='store_true')
    ap.add_argument('--rust-mutants', action='store_true')
    a = ap.parse_args()
    if a.rust_mutants:
        run_rust_mutants()
        return
    img = X.load_image()
    joins(img)
    oracle_text, fn_text, baseline = table_and_functions(img)
    outputs = {
        ORACLE: oracle_text,
        HERE / 'functions.tsv': fn_text,
        HERE / 'controls.tsv': controls(img, baseline),
    }
    for path, text in outputs.items():
        if a.write:
            path.write_text(text)
        else:
            need(path.read_text() == text, '%s differs from the interpretation' % path.name)
        data_rows = sum(1 for line in text.splitlines() if line and not line.startswith('#'))
        print(path.name, 'rows', data_rows, 'sha256', hashlib.sha256(text.encode()).hexdigest())
    print('controls:')
    print(outputs[HERE / 'controls.tsv'], end='')
    print('ok' if not a.write else 'written')


if __name__ == '__main__':
    main()
