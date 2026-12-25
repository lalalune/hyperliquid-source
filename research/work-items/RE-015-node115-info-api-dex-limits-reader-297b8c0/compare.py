#!/usr/bin/env python3
"""Build the harness and compare its perpDexLimits (0x297b8c0) and perpAnnotation (0x297bfa0) readers with node #115. Static only; nothing from the node runs.

compare.py [TARGET_DIR]   prints the lengths, the instruction counts and a diff of the two listings with immediates and
                          displacements masked (relocation fields are not bound here; this is a partial comparison).
"""
import difflib, os, re, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import build  # noqa: E402  (copy of RE-012-node115-dex-named-reads/verify.py: rebuild() and the node reader)
import capstone  # noqa: E402

READERS = [
    (0x297b8c0, 'dex_limits', r'lock10dex_limits(\.llvm\.\d+)?$'),
    (0x297bfa0, 'annotation', r'lock10annotation(\.llvm\.\d+)?$'),
]


def listing(body):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.syntax = capstone.CS_OPT_SYNTAX_INTEL
    out = []
    for i in md.disasm(body, 0):
        t = re.sub(r'rip( [+-] 0x[0-9a-f]+)?\]', 'rip+R]', (i.mnemonic + ' ' + i.op_str).strip())
        if i.mnemonic in ('call', 'jmp') or i.mnemonic.startswith('j'):
            t = re.sub(r' 0x[0-9a-f]+$', ' T', t)
        out.append(re.sub(r'0x[0-9a-f]+', 'X', t))
    return out


def main():
    target = os.path.abspath(sys.argv[1]) if len(sys.argv) > 1 else str(build.ROOT / 'work/hlm-target')
    node = build.Node()
    built = build.rebuild('main', target)
    for addr, name, symbol in READERS:
        one(node, built, addr, name, symbol)


def one(node, built, ADDR, name, SYMBOL):
    funcs = [f for n, l in built.items() if re.search(SYMBOL, n) for f in l]
    build.need(len({f['body'] for f in funcs}) == 1, 'reader bodies', len(funcs))
    b = funcs[0]['body']
    n = node.read(ADDR, node.extent(ADDR))
    lb, ln = listing(b), listing(n)
    d = [x for x in difflib.unified_diff(lb, ln, 'built', 'node', n=0, lineterm='') if x[:1] in '+-' and x[:3] not in ('+++', '---')]
    print('node 0x%x: %d bytes, %d instructions' % (ADDR, len(n), len(ln)))
    print('built %s: %d bytes, %d instructions' % (name, len(b), len(lb)))
    print('raw equal:', b == n, '; byte positions that differ (relocation fields of the build are zero):', sum(x != y for x, y in zip(b, n)) if len(b) == len(n) else 'length differs')
    print('masked listing lines only in built: %d, only in node: %d' % (sum(x[0] == '-' for x in d), sum(x[0] == '+' for x in d)))
    print('equal masked instructions (SequenceMatcher blocks): %d' % sum(m.size for m in difflib.SequenceMatcher(None, lb, ln, autojunk=False).get_matching_blocks()))
    case = dict(address=hex(ADDR), symbol=SYMBOL, component='info-api', label=name, build='main')
    try:
        r = build.compare(node, case, funcs[0])
        print('build.compare (relocation fields of the build masked):', {k: r[k] for k in r if k in ('raw_equal', 'bytes')})
    except SystemExit as e:
        print('build.compare:', str(e)[:300])
    for x in difflib.unified_diff(lb, ln, 'built', 'node', n=1, lineterm=''):
        print(x)


if __name__ == '__main__':
    main()
