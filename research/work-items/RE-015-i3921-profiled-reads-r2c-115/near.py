"""Builds the harness and reports how far the two open closures are from the node. Static; nothing is executed.

near.py [folder]   target folder root; exits 1 if an open case became equal (then move it to cases.json)
"""
import difflib, re, subprocess, sys, tempfile
from pathlib import Path
import verify as V

OPEN = ['0x2a57250', '0x2a48e80']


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
    node = V.Node()
    built = V.rebuild('main', sys.argv[1]) if len(sys.argv) > 1 else V.rebuild('main')
    equal = 0
    for a in OPEN:
        va = int(a, 16)
        f = V.pick(built, {'symbol': '^_RNCINvM.*r_' + a[2:], 'bytes': node.extent(va)})
        body = node.read(va, node.extent(va))
        _, cfi, lsda, aug = node.func(va, len(f['lsda']))
        x, y = dis(body), dis(f['body'])
        ops = [o for o in difflib.SequenceMatcher(None, [i[1] for i in x], [i[1] for i in y], autojunk=False).get_opcodes() if o[0] != 'equal']
        equal += not ops
        if len(body) == len(f['body']):
            rel = {k for r in f['rel'] for k in range(r['offset'], r['offset'] + 4)}
            print(a, 'fixed bytes that differ:', sum(p != q and k not in rel for k, (p, q) in enumerate(zip(body, f['body']))))
        print(a, 'node', len(body), 'bytes', len(x), 'instructions; built', len(f['body']), 'bytes', len(y), 'instructions;',
              len(ops), 'differing runs,', sum(o[2] - o[1] for o in ops), 'node and', sum(o[4] - o[3] for o in ops),
              'built instructions in them; unwind', 'equal' if (cfi, aug) == (f['cfi'], f['augmentation']) else 'different',
              '; exception table', 'equal' if lsda == f['lsda'] else 'different')
        for o in ops[:4]:
            print('  difference at +%#x: node "%s", built "%s"' % (x[o[1]][0], ' ; '.join(i[1] for i in x[o[1]:o[2]][:3]), ' ; '.join(i[1] for i in y[o[3]:o[4]][:3])))
    raise SystemExit(1 if equal else 0)


if __name__ == '__main__':
    main()
