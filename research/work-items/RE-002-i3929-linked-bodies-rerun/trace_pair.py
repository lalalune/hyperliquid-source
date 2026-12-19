#!/usr/bin/env python3
"""Usage: trace_pair.py ELF SYMBOL_SUBSTRING TARGET_VA [--section-data]  (run from the repository root)

Explain why a body of ELF whose .symtab name contains SYMBOL_SUBSTRING does or does not stay paired
with the #115 FDE at TARGET_VA. For each masked operand it prints what both files name and whether the
names correspond; for a callee that is not a surviving pair it follows the callee the same way (depth
first, at most 6 levels) until it reaches a pair that never had equal masked bytes, a constant that
differs or another root cause.
"""
import importlib.util
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('rerun', HERE / 'rerun.py')
rr = importlib.util.module_from_spec(spec)
spec.loader.exec_module(rr)

args = [a for a in sys.argv[1:] if not a.startswith('--')]
lb = rr.load_tool(data='section' if '--section-data' in sys.argv else 'relocs')
ours, target = lb.Elf(args[0]), lb.Elf(lb.TARGET)
first, final, skipped, fields = lb.match(ours, target)
symbols = ours.symbols()


def name(va):
    return symbols.get(va, '?')


def where(elf, start, at, end):
    return start + end + struct.unpack_from('<i', elf.body(start), at)[0]


def explain(a, b, depth, seen):
    pad = '  ' * depth
    print(f'{pad}{a:#x} ({ours.fdes[a]} B) {name(a)[:150]}')
    print(f'{pad}  vs #115 {b:#x} ({target.fdes.get(b)} B): first={b in first.get(a, ())} final={b in final.get(a, ())}')
    if (a, b) in seen or depth > 6:
        return
    seen.add((a, b))
    if b not in first.get(a, ()):
        if ours.fdes[a] != target.fdes.get(b):
            print(f'{pad}  ROOT: lengths differ')
            return
        mine = lb.masked(ours.body(a), fields[a])
        theirs = lb.masked(target.body(b), fields[a])
        diff = [i for i in range(len(mine)) if mine[i] != theirs[i]]
        print(f'{pad}  ROOT: masked bytes differ at {len(diff)} offsets, first {diff[:8]}')
        print(f'{pad}    ours {ours.body(a)[max(0, diff[0] - 8):diff[0] + 16].hex()}')
        print(f'{pad}    #115 {target.body(b)[max(0, diff[0] - 8):diff[0] + 16].hex()}')
        return
    for at, end in fields[a]:
        x, y = where(ours, a, at, end), where(target, b, at, end)
        nx, ny = ours.names(x), target.names(y)
        ok = lb.same_reference(nx, ny, final)
        const = True
        if nx[0] == 'data' and ny[0] == 'data' and nx[1] == ny[1]:
            const = lb.same_constant(ours, a, x, target, b, y)
        flag = 'ok' if ok and const else 'DIFFERS'
        print(f'{pad}  +{at:#x}: ours {x:#x} {str(nx)[:60]} | #115 {y:#x} {str(ny)[:60]} {flag}'
              + ('' if const else ' (constant)'))
        if not const:
            print(f'{pad}    ours {ours.bytes_at(x, 32)!r}')
            print(f'{pad}    #115 {target.bytes_at(y, 32)!r}')
        if ok and const:
            continue
        if nx[0] == 'function' and ny[0] == 'function':
            explain(nx[1], ny[1], depth + 1, seen)
        elif nx[0] == 'inside' and ny[0] == 'inside':
            print(f'{pad}    inside host {nx[1]:#x}+{nx[2]:#x} vs {ny[1]:#x}+{ny[2]:#x}')
            if nx[2] == ny[2]:
                explain(nx[1], ny[1], depth + 1, seen)
        elif nx[0] == 'function':
            print(f'{pad}    our callee {name(nx[1])[:150]}; #115 names {ny}')


want = int(args[2], 0)
hits = [a for a in ours.fdes if args[1] in name(a)]
print(f'{len(hits)} bodies named *{args[1]}*; {len(skipped)} not decoded')
for a in sorted(hits):
    if want in first.get(a, ()):
        explain(a, want, 0, set())
    else:
        print(f'{a:#x} ({ours.fdes[a]} B) {name(a)[:150]}: no masked pair with {want:#x}')
