"""RE-001 #3925: the evidence of the 25 owner moves in agreed-vaults-moves.tsv, read again from node #115. Static only; needs no registry.

python3 agreed_vaults_moves.py --check
"""
from bisect import bisect_right
import csv
from pathlib import Path
import re
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-001-node115-exact-copy-registration'))
from equiv import Image  # noqa: E402

OPTION = (0x22a79f0, 0x4515ea0, 0x4d43240)                                        # load a table and the text VaultSpotMode
VISIT = (0x28656c0, 0x2865780, 0x4446840, 0x4446900, 0x4d63350, 0x4d63410)        # load a table
ENUM = {0x2861210: 0x1fa2f70, 0x2861370: 0x1fa7d70, 0x4440270: 0x3941ce0,         # visit_enum -> the body it calls, which
        0x4440530: 0x3949e30, 0x4d60f00: 0x567dc80}                               # loads a table and has no other caller
JSON = (0x28bb280, 0x28bb360, 0x44a7d60, 0x4d7ff00, 0x4d7ffe0)                    # write "D" or "U" as JSON
RMP = (0x28bb440, 0x44a7c10, 0x4d7fdb0)                                           # write fixstr a1 'D' or a1 'U'
CHILD = {0x27690d0: 0x2bce570, 0x53cde80: 0x4d84400}                              # writer of the child vault record -> its only caller
WITHDRAW, TWINS, BRIDGE = 0x5597a60, (0x2c3edb0, 0x559e320), 0x44d83f0            # withdraw3, its two other instances, a Bridge2 function
VAULTS = {0x1defea0, 0x1e23c40, 0x3f7d250, 0x3fb8b50, *ENUM.values()}             # table users registered under vaults before these moves


def need(ok, what):
    if not ok:
        raise SystemExit('FAIL  ' + what)
    print('ok    ' + what)


def tables(im):
    """Every [&str; 2] in .data.rel.ro that is D, U."""
    s = next(s for s in im.sec if s['name'] == '.data.rel.ro')
    one, out = (1).to_bytes(8, 'little'), []
    for a in range(s['address'], s['address'] + s['size'] - 31, 8):
        p, q = im.rel.get(a), im.rel.get(a + 16)
        if isinstance(p, int) and isinstance(q, int) and im.read(a + 8, 8) == one == im.read(a + 24, 8) \
                and im.read(p, 1) == b'D' and im.read(q, 1) == b'U':
            out.append(a)
    return out


def users(im, wanted):
    """wanted address -> functions with a decoded branch or rip-relative operand that reaches it, directly or through a pointer slot."""
    text = next(s for s in im.sec if s['name'] == '.text')
    code, base, order = im.read(text['address'], text['size']), text['address'], sorted(im.frames)
    slot = {k: v for k, v in im.rel.items() if v in wanted}
    out = {w: set() for w in wanted}
    # rel32 call, jump or jcc, or any modrm byte that names rip; every hit is then decoded
    for m in re.finditer(rb'(?=(?:[\xe8\xe9]|\x0f[\x80-\x8f]|[\x05\x0d\x15\x1d\x25\x2d\x35\x3d])(....))', code, re.S):
        # a rip-relative operand may be followed by an imm8/16/32 (cmp/test/mov [rip+x], imm):
        # the disp32 is relative to the end of the whole instruction, not to the end of the disp32.
        # Every candidate is still verified against the decoded refs below, so trying the
        # possible immediate lengths cannot invent a user.
        for extra in (0, 1, 2, 4):
            d = base + m.end(1) + extra + int.from_bytes(m[1], 'little', signed=True)
            w = d if d in wanted else slot.get(d)
            if w is not None:
                f = order[bisect_right(order, base + m.start(1)) - 1]
                if any(f + o == base + m.start(1) and x == d for o, _, x, _ in im.refs(f)[1]):
                    out[w].add(f)
    return out


def calls(im, f):
    return [im.rel.get(x, x) for _, _, x, _ in im.refs(f)[1] if im.rel.get(x, x) in im.frames]


def loads(im, f, text):
    return any(im.read(x, len(text)) == text for _, k, x, _ in im.refs(f)[1] if k == 'd')


def stores(im, f, value):
    """f stores this byte into memory."""
    return any(i.mnemonic == 'mov' and i.op_str.startswith('byte ptr [') and i.op_str.endswith(f', {value:#x}')
               for i in im.md.disasm(im.read(f, im.frames[f] - f), f))


def shape(im, f):
    return [i.mnemonic for i in im.md.disasm(im.read(f, im.frames[f] - f), f)]


def check():
    im = Image()
    with (HERE / 'agreed-vaults-moves.tsv').open() as fh:
        rows = {int(r['start_va'], 16): r for r in csv.DictReader(fh, delimiter='\t', quoting=csv.QUOTE_NONE)}
    into = {*OPTION, *VISIT, *ENUM, *JSON, *RMP}
    need({a for a, r in rows.items() if r['new_component'] == 'vaults'} == into and len(into) == 22
         and {a for a, r in rows.items() if r['new_component'] == 'action-wire'} == set(CHILD)
         and [a for a, r in rows.items() if r['new_component'] == 'bridge'] == [WITHDRAW], '25 rows: 22 to vaults, 2 to action-wire, 1 to bridge')
    need(all(im.frames.get(a) == a + int(r['bytes']) for a, r in rows.items()), 'every row is one whole function')

    names = tables(im)
    parts = {t + o for t in names for o in (0, 8, 16, 24)}
    found = users(im, parts | set(ENUM) | set(ENUM.values()) | set(CHILD) | {WITHDRAW, *TWINS})
    use = set().union(*(found[p] for p in parts))
    need(len(names) == 3 and use == VAULTS | set(OPTION) | set(VISIT),
         f"three tables [D, U] ({', '.join(map(hex, names))}); their {len(use)} users are nine functions of vaults and nine of these rows")
    need(all(loads(im, a, b'VaultSpotMode') for a in OPTION), 'three rows load the text VaultSpotMode beside a table')
    need(all(callee in calls(im, a) and callee in use and found[callee] == {a} for a, callee in ENUM.items()),
         'five visit_enum rows each call one user of a table, which nothing else calls')
    need(all(loads(im, a, b'D') and loads(im, a, b'U') and stores(im, a, 0x22) for a in JSON), 'five rows write D or U between two quotes')
    need(all(stores(im, a, v) for a in RMP for v in (0xa1, 0x44, 0x55)), "three rows write the MessagePack string 'D' or 'U'")
    need(all(loads(im, a, b'childVaultAddresses') and loads(im, a, b'assets') and found[a] == {c} for a, c in CHILD.items()),
         'two rows write childVaultAddresses and assets; the action serializers 0x2bce570 and 0x4d84400 are their only callers')
    need(all(shape(im, WITHDRAW) == shape(im, t) and im.frames[t] - t == im.frames[WITHDRAW] - WITHDRAW and BRIDGE in calls(im, t) for t in TWINS)
         and BRIDGE in calls(im, WITHDRAW) and not any(loads(im, WITHDRAW, t) for t in (b'Vault', b'vault')),
         f'0x5597a60 has the size and the {len(shape(im, WITHDRAW))} mnemonics of 0x2c3edb0 and 0x559e320, and all three call the Bridge2 function 0x44d83f0')

    # controls
    need(not loads(im, 0x2861210, b'VaultSpotMode') and not loads(im, 0x28bb280, b'A') and not stores(im, 0x28bb440, 0x41),
         'control: a text or a letter that is not there is not found')
    slot = names[0]
    kept, im.rel[slot] = im.rel[slot], im.rel[slot + 16]
    need(tables(im) == names[1:], 'control: a table with a changed first name is not counted')
    im.rel[slot] = kept
    need(shape(im, WITHDRAW) != shape(im, 0x27690d0), 'control: another function has other mnemonics')


if __name__ == '__main__':
    if sys.argv[1:] != ['--check']:
        raise SystemExit(__doc__)
    check()
