"""Builds the harness and reports how far the three open functions are from the node. Static; nothing is executed.

near.py [folder]   target folder root; exits 1 if an open function became equal (then move it to cases.json)
"""
import difflib, re, subprocess, sys, tempfile
from pathlib import Path
import verify as V

LIMIT = '-Cllvm-args=-import-instr-limit=60'
OPEN = [('0x26994a0', r'VoteState6voters', 'votes,hint', 16, []),
        ('0x2343d20', r'spec_from_iter(?=.*8interest).*9from_iterB', 'interest', 8, []),
        ('0x2360db0', r'spec_from_iter(?=.*5votes).*9from_iterB', 'votes', 16, [LIMIT])]


def dis(body):
    """Instruction texts with branch destinations and RIP displacements left out."""
    with tempfile.NamedTemporaryFile() as f:
        Path(f.name).write_bytes(body)
        text = subprocess.run(['objdump', '-D', '-b', 'binary', '-mi386:x86-64', '-Mintel', '--no-show-raw-insn', f.name],
                              check=True, capture_output=True, text=True).stdout
    rows = [re.match(r'\s*([0-9a-f]+):\s+(.*?)\s*(#.*)?$', x) for x in text.splitlines()[7:]]
    return [(int(m[1], 16), re.sub(r'^(call|j\w+)\s+0x\S+', r'\1', re.sub(r'\[rip[^\]]*\]', '[rip]', re.sub(r'\s+', ' ', m[2]))))
            for m in rows if m]


def pick(built, symbol, want):
    hits = [f for nm, l in built.items() if re.search(symbol, nm) for f in l]
    V.need(hits, symbol, 'is not in the build')
    return min(hits, key=lambda f: abs(len(f['body']) - want))


def main():
    node = V.Node()
    equal = 0
    for a, symbol, features, units, flags in OPEN:
        V.DOC['builds'] = {'near': {'manifest': 'harness/Cargo.toml', 'units': units, 'cargo': ['--features', features], 'flags': flags}}
        built = V.rebuild('near', *sys.argv[1:2])
        va = int(a, 16)
        f = pick(built, symbol, node.extent(va))
        body = node.read(va, node.extent(va))
        _, cfi, lsda, aug = node.func(va, len(f['lsda']))
        x, y = dis(body), dis(f['body'])
        ops = [o for o in difflib.SequenceMatcher(None, [i[1] for i in x], [i[1] for i in y], autojunk=False).get_opcodes() if o[0] != 'equal']
        equal += not ops
        print(a, 'node', len(body), 'bytes', len(x), 'instructions; built', len(f['body']), 'bytes', len(y), 'instructions;',
              'similarity %.3f;' % difflib.SequenceMatcher(None, [i[1] for i in x], [i[1] for i in y], autojunk=False).ratio(), len(ops), 'differing runs,', sum(o[2] - o[1] for o in ops), 'node and', sum(o[4] - o[3] for o in ops),
              'built instructions in them; unwind', 'equal' if (cfi, aug) == (f['cfi'], f['augmentation']) else 'different',
              '; exception table', 'equal' if lsda == f['lsda'] else 'different')
        for o in ops[:1]:
            print('  first difference at +%#x: node "%s", built "%s"' % (x[o[1]][0], x[o[1]][1], y[o[3]][1]))
    raise SystemExit(1 if equal else 0)


if __name__ == '__main__':
    main()
