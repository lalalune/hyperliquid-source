# SPDX-License-Identifier: MIT
"""Compare the vault caller and single-waiter recheck with the offline Rust model."""
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'wake-contended'))
from release import HEAD, NODE, SLOW, X, setup, check

BUCKET = HEAD + 512
END = 0x2a4ab1e


def simulate(img, hit, held, replacement, stage, patches=None, trace=False):
    m = X.Machine(img, patches)
    mem, reg = m.memory, m.regs
    mem.statics[0x64ec150] = SLOW
    m.real |= {SLOW}
    reg[X.RSP] = X.STACK_TOP - 128
    mem.write(reg[X.RSP]+56, 8, END)
    reg[X.R14], reg[X.R15] = BUCKET, NODE
    mem.write(BUCKET, 8, held)
    mem.write(HEAD, 8, HEAD)
    mem.write(HEAD+8, 8, 0)
    mem.write(HEAD+24, 4, 1)
    mem.write(NODE+32, 4, 0)
    pc = 0x5bb2358 if hit else 0x5bb23a7
    entered = injected = False
    wakes = []
    for _ in range(120):
        if pc == END:
            break
        if pc == SLOW:
            entered = True
            check(reg[X.RDI], BUCKET)
        if not injected and (pc, stage) in [(SLOW, 'load'), (0x5bb66df, 'claim')]:
            mem.write(BUCKET, 8, replacement)
            injected = True
        if pc in (0x5bb235f, 0x5bb23ae):
            size = 5
            check(m.read_code(pc, size), bytes.fromhex('f0490fc106'))
            check((reg[X.R14], reg[X.RAX]), (BUCKET, 2**64-1))
            reg[X.RAX] = mem.read(BUCKET, 8)
            mem.write(BUCKET, 8, reg[X.RAX]-1)
            nxt = pc+size
        else:
            row = X.decode(m.read_code, pc)
            size = row.size
            if pc in (0x5bb239c, 0x5bb6785):
                check((row.op, m.address(row.a)), ('jmpi', 0x64e06b8))
                check((reg[X.RDI], reg[X.RDX], reg[X.RCX], reg[X.RAX]), (202, 129, 1, 0))
                addr = HEAD+24 if pc == 0x5bb6785 else NODE+32
                check(reg[X.RSI], addr)
                check(mem.read(addr, 4), 0)
                wakes.append(addr)
                m.stub(lambda cpu: cpu.regs.__setitem__(X.RAX, 0))
                nxt = m.pop()
            else:
                nxt = m.step(row)
        if trace:
            print(hex(pc), m.read_code(pc, size).hex(), hex(nxt), hex(mem.read(BUCKET, 8)))
        pc = nxt
    check(pc, END)
    check(reg[X.RSP], X.STACK_TOP-64)
    check(injected, stage != 'stable')
    inner = HEAD+24 in wakes
    check(mem.read(HEAD+24, 4), int(not inner))
    check(wakes, [a for a in (HEAD+24, NODE+32) if a in wakes])
    return (mem.read(BUCKET, 8), int(entered), int(inner), int(NODE+32 in wakes))


img = setup()
cases = []
for hit in [False, True]:
    cases.extend((hit, old, 0, 'stable') for old in (1, 3, HEAD+1, HEAD+3))
    for stage in ('load', 'claim'):
        cases.extend((hit, HEAD+1, word, stage) for word in (0, 1, 2, 3, HEAD+1, HEAD+2, HEAD+3))
inputs = ''.join(f'{old} {word} {stage} {str(hit).lower()}\n' for hit, old, word, stage in cases)
rows = subprocess.check_output([sys.argv[1]], input=inputs, text=True).splitlines()
for case, row in zip(cases, rows, strict=True):
    hit, old, word, stage = case
    trace = stage == 'claim' and word == (HEAD+1 if hit else HEAD+2)
    result = simulate(img, *case, trace=trace)
    check(result, tuple(map(int, row.split())))
    print(case, result)
for va, old, new, i in [(0x5bb23b7, 2, 0, 3), (0x5bb236c, 2, 0, 21),
                        (0x5bb66ce, 2, 0, 9), (0x5bb6717, 1, 0, 33),
                        (0x5bb6756, 253, 255, 33)]:
    check(img.blob[img.offset(va)], old)
    try:
        check(simulate(img, *cases[i], patches={va: new}), tuple(map(int, rows[i].split())))
    except ValueError as exc:
        print('rejected', hex(va), old, new, cases[i], exc)
    else:
        raise AssertionError('mutation passed')
