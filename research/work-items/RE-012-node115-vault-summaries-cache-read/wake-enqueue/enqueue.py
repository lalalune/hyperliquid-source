# SPDX-License-Identifier: MIT
"""Construct competing bucket publications from the vault's actual slow lock edge."""
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'wake-publish'))
from check import BUCKET, END, HEAD, X, check, compare, replay, setup
from release import join

ACQUIRE = 0x5bb6790


def compete(parent, nodes, owner):
    mem = parent.memory
    mem.statics[0x64ec160] = ACQUIRE
    mem.statics[0x64e1558] = 0
    mem.statics[0x64e06b8] = 0x11110000
    trace = len(nodes) == 2 and parent.regs[X.RAX] == nodes[0] + 2 and not owner
    # Caller RSP minus call return, six pushes, 40 bytes, plus 8 = waiter.
    for i, node in enumerate(nodes):
        cpu = X.Machine(parent.image, parent.patches)
        cpu.memory = mem
        cpu.real |= {ACQUIRE}
        r = cpu.regs
        r[X.R14] = BUCKET
        r[X.RSP] = (node if i else HEAD+4104) + 88
        if i:
            for off in range(0, 32, 8):
                mem.write(node+off, 8, 0xabababababababab)
        pc = 0x5bb2214
        stop = 0x5bb68b7 if i else 0x5bb2221
        for _ in range(80):
            if pc == stop:
                break
            row = X.decode(cpu.read_code, pc)
            nxt = cpu.step(row)
            if trace:
                print(hex(pc), cpu.read_code(pc, row.size).hex(), hex(nxt), hex(mem.read(BUCKET, 8)))
            pc = nxt
        check(pc, stop)
        check(mem.read(BUCKET, 8), node | 3)
        if i:
            check(cpu.read_code(stop, 3), bytes.fromhex("41ffd5"))
            check((r[X.RDI], r[X.RSI], r[X.RDX], r[X.RCX], r[X.R8], r[X.RAX], r[X.R13]),
                  (202, node+24, 128, 1, 0, 0, 0x11110000))
            check([mem.read(node+off, 8) for off in (0, 8, 16)], [0, 0, nodes[i-1]])
            check(mem.read(node+24, 4), 1)
    if not owner:
        # Release by the competing holder, miss path. Bit one prevents recursion.
        cpu = X.Machine(parent.image, parent.patches)
        cpu.memory = mem
        r = cpu.regs
        r[X.R14], r[X.RSP] = BUCKET, HEAD+4096
        mem.write(r[X.RSP]+56, 8, END)
        pc = 0x5bb23a7
        for _ in range(32):
            if pc == END:
                break
            if pc == 0x5bb23ae:
                size = 5
                check(cpu.read_code(pc, size), bytes.fromhex('f0490fc106'))
                check((r[X.R14], r[X.RAX]), (BUCKET, 2**64-1))
                r[X.RAX] = mem.read(BUCKET, 8)
                mem.write(BUCKET, 8, r[X.RAX]-1)
                nxt = pc+size
            else:
                row = X.decode(cpu.read_code, pc)
                size, nxt = row.size, cpu.step(row)
            if trace:
                print(hex(pc), cpu.read_code(pc, size).hex(), hex(nxt), hex(mem.read(BUCKET, 8)))
            pc = nxt
        check(pc, END)
        check(mem.read(BUCKET, 8), nodes[-1] | 2)


img = setup()
join.bounds(img, [(ACQUIRE, 0x5bb68d9)])
rel = subprocess.check_output(['readelf', '-rW', 'artifacts/node/115/hl-node'], text=True)
line, = [s for s in rel.splitlines() if s.startswith('00000000064ec160 ')]
check(line.split()[2:], ['R_X86_64_RELATIVE', '5bb6790'])
print(line)
order = [HEAD + 8 + 256*i for i in (0, 5, 2, 7, 3, 1, 6)]
cases = [(order[:n], o, a) for n in range(2, 8) for o in (0, 1) for a in (1, 2)]
rows = compare(img, cases, compete)
for va, old, new in [(0x5bb67ca, 1, 0), (0x5bb684d, 1, 2), (0x5bb6861, 24, 16),
                     (0x5bb6876, 3, 1), (0x5bb68a9, 128, 129)]:
    check(img.blob[img.offset(va)], old)
    try:
        check(replay(img, *cases[4], patch={va: new}, publish=compete), list(map(int, rows[4].split())))
    except ValueError as error:
        print('rejected', hex(va), old, new, error)
    else:
        raise AssertionError(va)
# OR 3 is indistinguishable from OR 1 when the release tag is already set.
check(replay(img, *cases[4], patch={0x5bb67ca: 3}, publish=compete), list(map(int, rows[4].split())))
print('neutral', hex(0x5bb67ca), 1, 3)
