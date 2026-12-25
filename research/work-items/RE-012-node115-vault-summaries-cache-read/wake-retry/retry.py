# SPDX-License-Identifier: MIT
"""Interleave the vault slow lock callers at their two compare/exchanges."""
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'wake-publish'))
from check import BUCKET, HEAD, X, check, setup
from release import join

LOCK, RETURN, WAIT = 0x5bb6790, 0x5bb2221, 0x5bb68b7
CAS = (0x5bb67cb, 0x5bb687a)
FIRST, NODE = HEAD+8, HEAD+264


def caller(img, node, mem=None, patch=None):
    cpu = X.Machine(img, patch)
    if mem is not None:
        cpu.memory = mem
    cpu.real |= {LOCK}
    cpu.memory.statics.update({0x64ec160: LOCK, 0x64e1558: 0, 0x64e06b8: 0x11110000})
    cpu.regs[X.R14], cpu.regs[X.RSP] = BUCKET, node+88
    return cpu


def step(cpu, pc, trace):
    row = X.decode(cpu.read_code, pc)
    nxt = cpu.step(row)
    if trace:
        print(hex(pc), cpu.read_code(pc, row.size).hex(), hex(nxt),
              hex(cpu.regs[X.RAX]), hex(cpu.memory.read(BUCKET, 8)))
    return nxt


def interfere(img, mem, event, node, trace):
    old = mem.read(BUCKET, 8)
    rival = caller(img, node, mem)
    if event == 'u':
        # Pause the holder immediately after the miss-edge XADD.
        pc = step(rival, 0x5bb23a7, trace)
        check(rival.read_code(pc, 5), bytes.fromhex('f0490fc106'))
        check((rival.regs[X.RAX], rival.regs[X.R14], old & 1), (2**64-1, BUCKET, 1))
        mem.write(BUCKET, 8, old-1)
        return
    pc = 0x5bb2214
    for _ in range(80):
        if pc in (RETURN, WAIT):
            break
        pc = step(rival, pc, trace)
    if event == 'p':
        check((pc, mem.read(node+16, 8), mem.read(BUCKET, 8)), (WAIT, old & ~3, node | (old & 3)))
    else:
        check((event, pc, mem.read(BUCKET, 8)), ('a', RETURN, old | 1))


def run(img, tag, events, patch=None, trace=False):
    cpu = caller(img, NODE, patch=patch)
    mem, r = cpu.memory, cpu.regs
    mem.write(BUCKET, 8, FIRST | tag)
    mem.write(FIRST, 8, FIRST)
    mem.write(FIRST+24, 4, 1)
    inputs = [NODE, FIRST | tag]
    out = []
    pc, i = 0x5bb2214, 0
    for _ in range(400):
        if pc in (WAIT, RETURN):
            break
        if pc in CAS:
            if i < len(events):
                interfere(img, mem, events[i], HEAD+2056+256*i, trace)
            inputs.append(mem.read(BUCKET, 8))
            out.extend([r[X.RAX], r[X.RCX], mem.read(NODE+16, 8)])
            i += 1
        pc = step(cpu, pc, trace)
    check(i, len(events)+1)
    check(pc in (WAIT, RETURN), True)
    if pc == WAIT:
        check([mem.read(NODE+off, 8) for off in (0, 8)], [0, 0])
        check((mem.read(NODE+24, 4), r[X.RDX], r[X.RCX]), (1, 128, 1))
    out.extend([mem.read(BUCKET, 8), r[X.RSI] if pc == WAIT else 0])
    return inputs, out


def prepare():
    img = setup()
    join.bounds(img, [(LOCK, 0x5bb68d9)])
    rel = subprocess.check_output(['readelf', '-rW', 'artifacts/node/115/hl-node'], text=True)
    line, = [s for s in rel.splitlines() if s.startswith('00000000064ec160 ')]
    check(line.split()[2:], ['R_X86_64_RELATIVE', '5bb6790'])
    print(line)
    return img


if __name__ == '__main__':
    img = prepare()
    for tag in (1, 3):
        for events in ('', 'p', 'pp', 'ppp', 'u', 'pu', 'ppu', 'ua', 'pua', 'uap', 'uapu', 'puap'):
            args, expected = run(img, tag, events, trace=tag == 3 and events == 'puap')
            raw = ' '.join(map(str, args))
            actual = subprocess.check_output([sys.argv[1]], input=raw+'\n', text=True)
            check(list(map(int, actual.split())), expected)
            print(tag, events or '-', raw, '=>', actual.strip())
    for va, old, new in [(0x5bb6881, 0x3b, 0x3f), (0x5bb67d1, 0xee, 0xf2),
                         (0x5bb685a, 252, 254), (0x5bb6876, 3, 1), (0x5bb67ca, 1, 0)]:
        check(img.blob[img.offset(va)], old)
        try:
            check(run(img, 3, 'uap', {va: new}), run(img, 3, 'uap'))
        except ValueError as error:
            print('rejected', hex(va), old, new, error)
        else:
            raise AssertionError(va)
