#!/usr/bin/env python3
"""Compare the rebuilt new_buckets with #115 0x420fe10..0x42100b9 (681 bytes).

Usage, from the repository root: python3 compare.py BUILT_BINARY
Both bodies are disassembled with objdump. Only rip-relative displacements and direct
call/jump targets are masked; stack offsets and immediates are compared as they are.
"""
import difflib, hashlib, re, subprocess, sys

NODE = 'artifacts/node/115/hl-node'
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
LO, HI = 0x420fe10, 0x42100b9


def dis(path, lo, hi):
    out = subprocess.run(['objdump', '-d', '--no-show-raw-insn', '-M', 'intel',
                          '--start-address=%#x' % lo, '--stop-address=%#x' % hi, path],
                         capture_output=True, text=True, check=True).stdout
    rows = []
    for line in out.splitlines():
        if not re.match(r'^ +[0-9a-f]+:\t', line):
            continue
        ins = line.split('\t', 1)[1]
        ins = re.sub(r' *#.*', '', ins)
        ins = re.sub(r'rip\+0x[0-9a-f]+', 'rip+X', ins)
        ins = re.sub(r'^(call|jmp|j[a-z]+) +[0-9a-f]+( <[^>]*>)?$', r'\1 X', ins.strip())
        rows.append(re.sub(r' +', ' ', ins.strip()))
    return rows


def main():
    built = sys.argv[1]
    assert hashlib.sha256(open(NODE, 'rb').read()).hexdigest() == SHA, 'wrong target'
    syms = subprocess.run(['nm', '-S', built], capture_output=True, text=True, check=True).stdout
    (addr, size), = [(int(a, 16), int(s, 16)) for a, s, _, n in
                     (l.split() for l in syms.splitlines() if len(l.split()) == 4)
                     if '11new_buckets' in n]
    mine, target = dis(built, addr, addr + size), dis(NODE, LO, HI)
    diff = [l for l in difflib.unified_diff(mine, target, 'rebuilt', '0x420fe10', n=0, lineterm='')
            if not l.startswith('@@')]
    print('rebuilt %d bytes %d instructions; target %d bytes %d instructions'
          % (size, len(mine), HI - LO, len(target)))
    sm = difflib.SequenceMatcher(None, mine, target, autojunk=False)
    print('equal instructions after masking: %d' % sum(b.size for b in sm.get_matching_blocks()))
    if '--quiet' in sys.argv[2:]:
        return
    print('\n'.join(diff[2:]) if len(diff) > 2 else 'no differing lines')


main()
