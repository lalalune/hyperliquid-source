#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""RE-015 #3921: the validatorL1Votes reply when a row votes on an outcome deploy operation (`O`).

Static reading of the pinned ELF plus the shared offline interpreter tools/x86_115.py; the target
is never executed. The machine, allocator, payload builders and reply plumbing are those of
RE-015-i3921-info-reply-bytes-115/verify.py (imported): the reply selector 0x2f00c30 runs from
#115 bytes on a validatorL1Votes payload (arm 33 -> 0x2ef9dd0 -> 0x2eb6900 -> row writer 0x2ed6430
-> action writer 0x2ee2f60), and the selector's own drop of the payload (row destructor 0x2ee8d20)
must free every block the builder made, at its size.

This adds the dataful entry 5 of the action table 0x64233c (`O`): the arm writes `"O":` and calls
0x2f10d70, which dispatches on the operation's first word (kind = word ^ i64::MIN for a negative
word, else 8) through the 13-entry table at 0x643d60. Kinds built here: 0, 1, 2, 3, 4, 5, 6, 12.
The template kinds 7..11 are not built.

Writes observations.txt (stdout) and vectors.tsv (input notation of the imported packet; body).
"""
import importlib.util
import pathlib
import struct
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115 as X  # noqa: E402

_spec = importlib.util.spec_from_file_location(
    "reply_bytes_115", ROOT / "research/work-items/RE-015-i3921-info-reply-bytes-115/verify.py")
RB = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(RB)

O_ENTRY = 5                       # entry of 0x64233c whose arm writes "O" and calls 0x2f10d70
O_WRITER, O_TABLE = 0x2F10D70, 0x643D60
O_CALL = 0x2EE3588                # call 0x2f10d70 inside the action writer 0x2ee2f60
KINDS = (0, 1, 2, 3, 4, 5, 6, 12)
# BTreeSet<OutcomeSettlement> node (std B-tree, capacity 11): parent +0, 0x98-byte keys from +8,
# parent_idx u16 +0x690, len u16 +0x692; leaf 0x698 B, internal node adds 12 edges (0x6f8 B).
SETTLE_SET = dict(leaf=0x698, key=0x98, val_at=None, val=0, pidx=0x690, len=0x692)

_base_vote_action = RB.vote_action


def require(ok, label):
    if not ok:
        raise SystemExit(f"FAILED: {label}")


def outcome_args(b, at, quote, name, desc, side0, side1):
    """OutcomeArgs (0x68 B, writer 0x2f12880): nameAndDescription Strings +0x00/+0x18,
    sideNames Strings +0x30/+0x48, quoteToken u64 +0x60."""
    for off, text in ((0, name), (0x18, desc), (0x30, side0), (0x48, side1)):
        b.string(at + off, text)
    b.m.memory.write(at + 0x60, 8, quote)


def settlement(b, at, s):
    """OutcomeSettlement (0x98 B, writer 0x2f10ab0): settleFraction String +0x00, details +0x18,
    nameAndDescription +0x30/+0x48, sideNames +0x60/+0x78, outcome u64 +0x90."""
    outcome, fraction, details, name, desc, side0, side1 = s
    for off, text in ((0, fraction), (0x18, details), (0x30, name), (0x48, desc), (0x60, side0), (0x78, side1)):
        b.string(at + off, text)
    b.m.memory.write(at + 0x90, 8, outcome)


def outcome_op(b, at, op):
    """OutcomeDeployOperation in the 0xb0-byte action, first word = i64::MIN ^ kind."""
    mem = b.m.memory
    kind, *f = op
    require(kind in KINDS, f"kind {kind}")
    mem.write(at, 8, (1 << 63) | kind)
    if kind == 0:                                  # registerTokensAndStandaloneOutcome(args +8)
        outcome_args(b, at + 8, *f)
    elif kind == 1:                                # registerTokensAndQuestion
        quote, qn, qd, fn, fd, named = f
        for off, text in ((8, qn), (0x20, qd), (0x38, fn), (0x50, fd)):
            b.string(at + off, text)
        if named:
            p = b.heap.take(0x30 * len(named))
            for i, (x, y) in enumerate(named):
                b.string(p + 0x30 * i, x)
                b.string(p + 0x30 * i + 0x18, y)
            mem.put_bytes(at + 0x68, struct.pack('<3Q', len(named), p, len(named)))
        else:
            mem.put_bytes(at + 0x68, struct.pack('<3Q', 0, 8, 0))
        mem.write(at + 0x80, 8, quote)
    elif kind == 2:                                # settleOutcome(settlement +8)
        settlement(b, at + 8, f[0])
    elif kind == 3:                                # settleQuestion2
        question, name, desc, rows = f
        b.string(at + 8, name)
        b.string(at + 0x20, desc)
        mem.write(at + 0x38, 8, question)
        root, height, n = RB.btree(b, SETTLE_SET, rows, lambda k, _v, e: settlement(b, k, e))
        mem.put_bytes(at + 0x40, struct.pack('<3Q', root, height, n))
    elif kind in (4, 6):                           # change{Outcome,Question}Description
        number, text = f
        b.string(at + 8, text)
        mem.write(at + 0x20, 8, number)
    elif kind == 5:                                # registerAndAssociateNamedOutcome
        question, *args = f
        outcome_args(b, at + 8, *args)
        mem.write(at + 0x70, 8, question)
    elif kind == 12:                               # setSubDeployers: Vec of 0x16-byte inputs
        rows = f[0]
        if rows:
            p = b.heap.take(0x16 * len(rows))
            for i, (variant, user, allowed) in enumerate(rows):
                mem.put_bytes(p + 0x16 * i, bytes([allowed, variant]) + RB.addr(user))
            mem.put_bytes(at + 8, struct.pack('<3Q', len(rows), p, len(rows)))
        else:
            mem.put_bytes(at + 8, struct.pack('<3Q', 0, 1, 0))


def vote_action(b, at, action):
    if action[0] != O_ENTRY:
        return _base_vote_action(b, at, action)
    b.m.memory.put_bytes(at, b'\xa5' * 0xB0)
    outcome_op(b, at, action[1])


RB.vote_action = vote_action

A, B, C = RB.A, RB.B, RB.C
ESC = RB.ESC
S1 = (9, b'0.5', b'resolved by oracle', b'BTC>100k', b'by 2027', b'Yes', b'No')
S2 = (3, b'1', b'', b'', b'', b'', b'')
S3 = (2 ** 64 - 1, ESC, b'd"x', b'n', b'\\', b'A', b'B')
MANY = [(i, b'0.%d' % i, b'det', b'n%02d' % i, b'', b'Y', b'N') for i in range(13)]

O = lambda op: (O_ENTRY, op)  # noqa: E731

CASES = [
    [(None, O((4, 7, b'new description')), 1700000000000, 0)],
    [([A], O((6, 2 ** 64 - 1, ESC)), 5, 1), (None, O((4, 0, b'')), 6, 0)],
    [([B, C], O((0, 150, b'BTC above 100k?', b'resolves YES if ...', b'Yes', b'No')), 1, 0)],
    [(None, O((0, 0, b'', b'', b'', b'')), 2, 1)],
    [([A], O((5, 3, 1, b'Outcome', b'desc', b'Up', b'Down')), 3, 0)],
    [(None, O((5, 2 ** 64 - 1, 2 ** 64 - 1, ESC, b'\x00', b'', b'')), 4, 1)],
    [(None, O((1, 2, b'Who wins?', b'q desc', b'Other', b'fallback', [(b'Alice', b'a'), (b'Bob', b'')])), 9, 0)],
    [([C], O((1, 0, b'', b'', b'', b'', [])), 10, 1)],
    [(None, O((1, 1, b'Q', b'D', b'F', b'G', [(b'o%02d' % i, b'd%d' % i) for i in range(5)])), 11, 0)],
    [(None, O((2, S1)), 12, 1)],
    [([A, B], O((2, S3)), 13, 0)],
    [(None, O((3, 4, b'Question', b'qd', [])), 14, 0)],
    [(None, O((3, 5, b'q', b'', [S2, S1])), 15, 1)],
    [([A], O((3, 2 ** 64 - 1, ESC, b'x', [S3])), 16, 0)],
    [(None, O((3, 6, b'big', b'set', MANY)), 17, 1)],
    [(None, O((12, [])), 18, 0)],
    [(None, O((12, [(0, A, 1), (1, B, 0), (2, C, 1), (3, A, 0), (4, B, 1)])), 19, 1)],
    # O rows next to the other action kinds.
    [(None, (0, b'1.5'), 20, 0), ([A], O((4, 1, b'x')), 21, 1), ([B], (3, b'xyz', 1), 22, 0),
     (None, O((12, [(3, C, 1)])), 23, 0)],
]


def run(img, patches=None):
    rows = []
    for args in CASES:
        try:
            index, status, key, ctype, body = RB.run_case(img, 'validatorL1Votes', args, patches)
            out = (str(status), body.decode('utf-8'))
        except (RB.Fail, X.Halt, X.EvidenceError, X.Panicked, UnicodeDecodeError) as e:
            out = ('-', 'FAIL: %s' % e)
        rows.append((RB.encode_input('validatorL1Votes', args),) + out)
    return rows


def static_checks(img):
    """The O arm of 0x2ee2f60 calls 0x2f10d70; the 13-entry table at 0x643d60 lands inside it."""
    from x86_115 import decode
    read = lambda va, n: bytes(img.blob[img.offset(va):img.offset(va) + n])  # noqa: E731
    row = decode(read, O_CALL)
    require(row.op == 'call' and row.target == O_WRITER, 'call 0x2f10d70 at 0x2ee3588')
    targets = []
    for k in range(13):
        rel = struct.unpack_from('<i', img.blob, img.offset(O_TABLE + 4 * k))[0]
        t = (O_TABLE + rel) & X.MASK[8]
        require(O_WRITER < t < 0x2F122A6, f'table entry {k} inside the writer FDE')
        targets.append(t)
    return targets


CONTROLS = [
    # (label, kind, address, original byte, new byte)
    ('kind table base read of entry 4 -> entry 6 (data 0x643d70)', 'table', 0x643D70, None, None),
    ('key "settleFraction" s -> x (0x643e73)', 'data', 0x643E73, ord('s'), ord('x')),
    ('key "sideNames" s -> x (0x643e9a)', 'data', 0x643E9A, ord('s'), ord('x')),
    ('changeOutcomeDescription number +0x20 -> +0x28 (0x2f10ff3)', 'code', 0x2F10FF3, 0x20, 0x28),
    ('OutcomeArgs quoteToken +0x60 -> +0x68 (0x2f128ba)', 'code', 0x2F128BA, 0x60, 0x68),
    ('settlement outcome +0x90 -> +0x88 (0x2f10aea)', 'code', 0x2F10AEA, 0x90, 0x88),
]


def mutated(img, kind, at, old, new):
    if kind == 'code':
        require(img.blob[img.offset(at)] == old, f'control byte at {at:#x}')
        return img, {at: new}
    blob = bytearray(img.blob)
    if kind == 'data':
        require(blob[img.offset(at)] == old, f'control byte at {at:#x}')
        blob[img.offset(at)] = new
    else:  # entry 4 takes entry 6's offset (entries are relative to the table base)
        rel6 = struct.unpack_from('<i', blob, img.offset(O_TABLE + 24))[0]
        struct.pack_into('<i', blob, img.offset(O_TABLE + 16), rel6)
    return X.Image(bytes(blob)), None


def main():
    img = X.load_image()
    targets = static_checks(img)
    print('O writer 0x2f10d70 reached by call at 0x2ee3588; kind table 0x643d60 entries:',
          ' '.join('%d:%#x' % (k, t) for k, t in enumerate(targets)))
    rows = run(img)
    fails = [r for r in rows if r[-1].startswith('FAIL')]
    for r in rows:
        print('\t'.join(r))
    require(not fails, f'{len(fails)} cases failed')
    with open(HERE / 'vectors.tsv', 'w') as fh:
        fh.write('input\tstatus\tbody\n' + ''.join('\t'.join(r) + '\n' for r in rows))
    rejected = 0
    for label, kind, at, old, new in CONTROLS:
        mimg, patches = mutated(img, kind, at, old, new)
        changed = sum(1 for x, y in zip(run(mimg, patches), rows) if x != y)
        print('control %-62s changes %2d/%d replies' % (label, changed, len(rows)))
        rejected += changed > 0
    require(rejected == len(CONTROLS), 'a mutation control left every reply unchanged')
    print('OK: %d replies, %d O rows over kinds %s; %d/%d mutation controls rejected'
          % (len(rows), sum(1 for c in CASES for r in c if r[1][0] == O_ENTRY),
             ','.join(map(str, KINDS)), rejected, len(CONTROLS)))


if __name__ == '__main__':
    main()
