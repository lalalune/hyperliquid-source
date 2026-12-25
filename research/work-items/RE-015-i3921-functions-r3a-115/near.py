"""Builds the harness and reports how far each reader is from the node. Static; nothing is executed.

near.py [-d] [ADDRESS ..]   -d prints the differing instructions; the target folder root comes from HLM_TARGET
"""
import difflib, os, re, subprocess, sys, tempfile
from pathlib import Path
import verify as V

READERS = {'0x297b8c0': r'lock10dex_limits', '0x297bfa0': r'lock10annotation', '0x297bcb0': r'7outcome7settled',
           '0x2b7cdb0': r'4user4role', '0x2b7ca30': r'4user6answer'}


def dis(body):
    """Instruction texts with branch destinations and RIP displacements left out."""
    with tempfile.NamedTemporaryFile() as f:
        Path(f.name).write_bytes(body)
        text = subprocess.run(['objdump', '-D', '-b', 'binary', '-mi386:x86-64', '-Mintel', '--no-show-raw-insn', f.name],
                              check=True, capture_output=True, text=True).stdout
    rows = [re.match(r'\s*([0-9a-f]+):\s+(.*?)\s*(#.*)?$', x) for x in text.splitlines()[7:]]
    return [(int(m[1], 16), re.sub(r'^(call|j\w+)\s+0x\S+', r'\1', re.sub(r'\[rip[^\]]*\]', '[rip]', re.sub(r'\s+', ' ', m[2]))))
            for m in rows if m]


def main():
    free = os.statvfs(Path.home())
    if free.f_bavail * free.f_frsize < 3000 << 20:
        raise SystemExit('less than 3000 MB free: not building')
    node, built = V.Node(), V.rebuild('main')
    only = [a for a in sys.argv[1:] if a.startswith('0x')]
    for a, symbol in READERS.items():
        if only and a not in only:
            continue
        va = int(a, 16)
        bodies = {f['body']: (n, f) for n, l in built.items() if re.search(symbol + r'(\.llvm\.\d+)?$|' + symbol + r'17h[0-9a-f]{16}E', n) for f in l}
        if not bodies:
            print(a, 'not built')
        for name, f in bodies.values():
            _, cfi, lsda, aug = node.func(va, len(f['lsda']))
            body = node.read(va, node.extent(va))
            x, y = dis(body), dis(f['body'])
            ops = [o for o in difflib.SequenceMatcher(None, [i[1] for i in x], [i[1] for i in y], autojunk=False).get_opcodes() if o[0] != 'equal']
            print(a, 'node', len(body), 'bytes', len(x), 'instructions; built', len(f['body']), 'bytes', len(y), 'instructions;',
                  len(ops), 'differing runs,', sum(o[2] - o[1] for o in ops), 'node and', sum(o[4] - o[3] for o in ops),
                  'built instructions in them; unwind', 'equal' if (cfi, aug) == (f['cfi'], f['augmentation']) else 'different',
                  '; exception table', 'equal' if lsda == f['lsda'] else 'different')
            if '-d' in sys.argv:
                for _, i, j, k, l in ops:
                    for t, r in ((x[i:j], 'N'), (y[k:l], 'B')):
                        for o, s in t:
                            print('   ', r, '%#x' % o, s)
                    print('    --')


if __name__ == '__main__':
    main()
