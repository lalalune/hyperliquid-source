#!/usr/bin/env python3
"""Read compare.py output; per function, drop diff lines that agree once r12/r13/r15/rbp are interchangeable."""
import re, sys
blocks = ('\n' + open(sys.argv[1]).read()).split('\n== ')
for b in blocks[1:]:
    name = b.splitlines()[0][:60]
    minus = [l[1:] for l in b.splitlines() if l.startswith('-') and not l.startswith('---')]
    plus = [l[1:] for l in b.splitlines() if l.startswith('+') and not l.startswith('+++')]
    can = lambda l: re.sub(r'\b(r12d?|r13d?|r15d?|rbp)\b', 'R', l)
    pm, pp = [can(l) for l in minus], [can(l) for l in plus]
    left = list(pm)
    only_plus = []
    for l in pp:
        if l in left: left.remove(l)
        else: only_plus.append(l)
    print(name, 'node-lines', len(minus), 'built-lines', len(plus), 'after register canonicalisation: node-only', len(left), 'built-only', len(only_plus))
    print('  node-only:', left)
    print('  built-only:', only_plus)
