"""Follow normal successors from action-zero LSDA pads to imported resume calls."""
import sys
import subprocess
from pathlib import Path
from collections import Counter

sys.path.insert(0, str(Path(__file__).resolve().parent.with_name('l1map-cleanup-dispatch')))
from dispatch import visitors, pc, u, cs

PLT = 0x63f0a50
RESUME = (4, '_Unwind_Resume', -4)


def check_plt(t):
    off = t._offset('.plt', PLT)
    raw = t.data[off:off+16]
    assert raw[:2] == b'\xff\x25'
    slot = pc(raw, PLT, 2)
    assert slot == 0x64ee178
    rows = subprocess.check_output(['readelf', '-Wr', 'artifacts/node/115/hl-node'], text=True)
    row, = [line.split() for line in rows.splitlines() if line.startswith(f'{slot:016x} ')]
    assert row[2:] == ['R_X86_64_JUMP_SLOT', '0000000000000000', '_Unwind_Resume@GCC_3.0', '+', '0']
    print(hex(PLT), raw.hex(), *row)


def walk(a, code, ins, candidates, pad):
    active, done, calls, branches = set(), set(), {}, {}

    def visit(x):
        assert x in ins, (hex(a), x)
        if x in active or x in done:
            return
        active.add(x)
        i = ins[x]
        end = x + i.size
        follow = True
        if i.mnemonic == 'call':
            rels = {r[end-4] for _, r in candidates}
            calls[x] = rels
            if i.op_str == hex(PLT):
                assert rels == {RESUME} and i.size == 5 and code[x] == 0xe8
                assert pc(code, a, x+1) == PLT
                bad = bytes([code[x+1]^1]) + code[x+2:end]
                assert pc(bad, a+x+1, 0) != PLT
                follow = False
            else:
                assert RESUME not in rels
        elif i.mnemonic.startswith('j'):
            dest = int(i.op_str, 16)-a
            branches[x] = dest
            visit(dest)
            follow = i.mnemonic != 'jmp'
        else:
            assert i.mnemonic not in ('ret', 'ud2', 'int3', 'hlt', 'syscall')
        if follow:
            visit(end)
        active.remove(x)
        done.add(x)

    visit(pad)
    return calls, branches


def main():
    if not __debug__:
        raise RuntimeError('enable assertions')
    t = u.load_target()
    print(u.SHA256, cs.__version__)
    check_plt(t)
    frames, pads, exits = set(), set(), set()
    counts = Counter()
    loops = set()
    for a, f, code, ins, candidates in visitors(t):
        for s, n, p, action in f['sites'] or []:
            if action or not p:
                continue
            calls, branches = walk(a, code, ins, candidates, p)
            ends = sorted(x for x, r in calls.items() if RESUME in r)
            assert ends
            counts[len(ends)] += 1
            loops.update((a,x) for x,y in branches.items() if y <= x)
            frames.add(a)
            pads.add(a+p)
            exits.update(a+x for x in ends)
            print(hex(a), s, n, hex(a+p), 'branches',
                  *(f'{x:x}:{ins[x].bytes.hex()}>{branches[x]:x}' for x in sorted(branches)),
                  'resume', *(f'{a+x:x}:{ins[x].bytes.hex()}' for x in ends))
    print('distinct backward edges', len(loops))
    print('frames pads exits sites_by_exit_count', len(frames), len(pads), len(exits), sorted(counts.items()))
    assert counts == {1: 367, 2: 131}


if __name__ == '__main__':
    main()
