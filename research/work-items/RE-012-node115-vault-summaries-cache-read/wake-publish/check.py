# SPDX-License-Identifier: MIT
"""Static differential for a competing publication during singleton removal."""
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'wake-contended'))
from release import HEAD, SLOW, X, check, setup

BUCKET = HEAD + 1024
END = 0x2a4ab1e


def replay(img, nodes, owner, attempt, patch=None, trace=False, publish=None):
    cpu = X.Machine(img, patch)
    mem, r = cpu.memory, cpu.regs
    r[X.RDI] = BUCKET
    r[X.RSP] = X.STACK_TOP - 64
    mem.write(r[X.RSP], 8, END)
    mem.write(BUCKET, 8, nodes[0])
    for i, node in enumerate(nodes):
        mem.write(node, 8, 0 if i else node)
        mem.write(node+8, 8, 0)
        mem.write(node+16, 8, nodes[i-1] if i else 0)
        mem.write(node+24, 4, 1)
    pc, tries, wake = SLOW, 0, 0
    cas = []
    for _ in range(240):
        if pc == END:
            break
        if pc == 0x5bb6735:
            tries += 1
            if tries == attempt:
                check(mem.read(BUCKET, 8), nodes[0] | 2)
                if publish:
                    publish(cpu, nodes, owner)
                else:
                    mem.write(BUCKET, 8, nodes[-1] | 2 | owner)
        row = X.decode(cpu.read_code, pc)
        if pc == 0x5bb6785:
            check((row.op, cpu.address(row.a)), ('jmpi', 0x64e06b8))
            check((r[X.RDI], r[X.RDX], r[X.RCX], r[X.RAX]), (202, 129, 1, 0))
            wake = r[X.RSI]
            check(mem.read(wake, 4), 0)
            nxt = cpu.pop()
        else:
            nxt = cpu.step(row)
        if row.op == 'cmpxchg':
            cas.append((hex(pc), int(cpu.zf)))
        if trace:
            print(hex(pc), cpu.read_code(pc, row.size).hex(), hex(nxt), hex(mem.read(BUCKET, 8)))
        pc = nxt
    check(pc, END)
    check(r[X.RSP], X.STACK_TOP - 56)
    stable = len(nodes) == 1 and not owner
    expected = [('0x5bb66df', 1)] + [('0x5bb6735', 0)] * (1 if stable else attempt)
    if stable or owner:
        expected.append(('0x5bb6757' if owner else '0x5bb6735', 1))
    check(cas, expected)
    return [mem.read(BUCKET, 8), wake] + [
        mem.read(n+off, size) for n in nodes for off, size in [(0, 8), (8, 8), (16, 8), (24, 4)]
    ]


def compare(img, cases, publish=None):
    data = ''.join(f'{str(bool(o)).lower()} ' + ' '.join(map(str, ns)) + '\n'
                   for ns, o, _ in cases)
    rows = subprocess.check_output([sys.argv[1]], input=data, text=True).splitlines()
    for case, line in zip(cases, rows, strict=True):
        ns, owner, attempt = case
        result = replay(img, *case, trace=len(ns) == 3 and attempt == 2, publish=publish)
        check(result, list(map(int, line.split())))
        print(case, result)
    return rows


if __name__ == '__main__':
    img = setup()
    order = [HEAD + 64*i for i in (0, 5, 2, 7, 4, 3, 1, 6)]
    cases = [(order[:n], o, a) for n in range(1, 9) for o in (0, 1) for a in (1, 2)]
    rows = compare(img, cases)
    for va, old, new, idx in [(0x5bb6717, 1, 0, 11), (0x5bb6756, 253, 255, 11),
                              (0x5bb6768, 253, 255, 9), (0x5bb6707, 8, 16, 9),
                              (0x5bb676b, 24, 28, 9)]:
        check(img.blob[img.offset(va)], old)
        try:
            check(replay(img, *cases[idx], patch={va: new}), list(map(int, rows[idx].split())))
        except ValueError as error:
            print('rejected', hex(va), old, new, error)
        else:
            raise AssertionError(va)
