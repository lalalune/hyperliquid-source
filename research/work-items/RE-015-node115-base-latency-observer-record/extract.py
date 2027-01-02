#!/usr/bin/env python3
"""Write ours.bin and records.json for 0x1547530 from a harness build, or check them (--check, no build needed).

Usage: extract.py OURS_BINARY      (writes ours.bin and records.json next to this script)
       extract.py --check          (recomputes records.json from ours.bin and the node and compares)
       extract.py --analyze BIN    (prints the comparison numbers of BIN without writing anything)
ours.bin holds the linked bytes of base::histogram::Histogram::observe from build.sh with the default probe.
The counts compare instruction text with rip displacements and branch/call targets masked (as compare.py).
"""
import difflib, hashlib, json, os, re, subprocess, sys, tempfile

def _strict_object_pairs_267_0104(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate JSON key: %r" % (key,))
        obj[key] = value
    return obj



HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, '..', '..', '..'))
NODE = os.path.join(ROOT, 'artifacts', 'node', '115', 'hl-node')
TARGET_SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START, END = 0x1547530, 0x1548ba3


def node_bytes():
    out = subprocess.check_output(['readelf', '-SW', NODE], text=True)
    for line in out.splitlines():
        f = line.replace('[', ' ').replace(']', ' ').split()
        if len(f) > 6 and f[1] == '.text':
            addr, off = int(f[3], 16), int(f[4], 16)
            with open(NODE, 'rb') as fh:
                fh.seek(off + START - addr)
                return fh.read(END - START)
    raise SystemExit('no .text')


def dis_raw(data):
    with tempfile.NamedTemporaryFile(suffix='.bin') as t:
        t.write(data); t.flush()
        out = subprocess.check_output(['objdump', '-D', '-b', 'binary', '-m', 'i386:x86-64', '-M', 'intel',
                                       '--no-show-raw-insn', t.name], text=True)
    rows = []
    for line in out.splitlines():
        m = re.match(r'\s*([0-9a-f]+):\s+(.*)', line)
        if not m:
            continue
        x = m.group(2).split('#')[0].strip()
        x = re.sub(r'<[^>]*>', '', x)
        x = re.sub(r'\[rip[+-]0x[0-9a-f]+\]', '[rip+X]', x)
        if re.match(r'(call|j[a-z]+)\s+(0x)?[0-9a-f]+\s*$', x):
            x = x.split()[0] + ' T'
        rows.append(re.sub(r'\s+', ' ', x.strip()))
    return rows


def lcs(a, b):
    return sum(x.size for x in difflib.SequenceMatcher(None, a, b, autojunk=False).get_matching_blocks())


def analyze(ours):
    node = node_bytes()
    A, B = dis_raw(node), dis_raw(ours)
    frame = lambda r: next(x for x in r if x.startswith('sub rsp'))
    return {
        'target': TARGET_SHA,
        'start': hex(START), 'end': hex(END), 'node_size': len(node),
        'node_sha256': hashlib.sha256(node).hexdigest(),
        'ours_symbol': 'base::histogram::Histogram::observe (probe-delta/base/src/histogram.rs, build.sh defaults)',
        'ours_size': len(ours), 'ours_sha256': hashlib.sha256(ours).hexdigest(),
        'node_instructions': len(A), 'ours_instructions': len(B),
        'mnemonic_lcs': lcs([x.split()[0] for x in A], [x.split()[0] for x in B]),
        'operand_exact_lcs': lcs(A, B),
        'frame': [frame(A), frame(B)],
        'matched': False,
        'comparison_mode': 'extent-mismatch',
    }


def main():
    if sys.argv[1:] == ['--check']:
        ours = open(os.path.join(HERE, 'ours.bin'), 'rb').read()
        want = json.load(open(os.path.join(HERE, 'records.json')), object_pairs_hook=_strict_object_pairs_267_0104)
        got = analyze(ours)
        print('records reproduce' if got == want else 'MISMATCH')
        return 0 if got == want else 1
    analyze_only = sys.argv[1] == '--analyze'
    binary = sys.argv[-1]
    syms = [l.split() for l in subprocess.check_output(['nm', '-S', '--defined-only', binary], text=True).splitlines()
            if 'Histogram7observe' in l and len(l.split()) == 4]
    assert len(syms) == 1, syms
    addr, size = int(syms[0][0], 16), int(syms[0][1], 16)
    out = subprocess.check_output(['readelf', '-SW', binary], text=True)
    for line in out.splitlines():
        f = line.replace('[', ' ').replace(']', ' ').split()
        if len(f) > 6 and f[1] == '.text':
            sa, so = int(f[3], 16), int(f[4], 16)
    with open(binary, 'rb') as fh:
        fh.seek(so + addr - sa)
        ours = fh.read(size)
    if analyze_only:
        rec = analyze(ours)
        print(json.dumps({k: rec[k] for k in ('ours_size', 'ours_instructions', 'mnemonic_lcs', 'operand_exact_lcs', 'frame')}))
        return 0
    open(os.path.join(HERE, 'ours.bin'), 'wb').write(ours)
    rec = analyze(ours)
    with open(os.path.join(HERE, 'records.json'), 'w') as fh:
        json.dump(rec, fh, indent=1, sort_keys=True)
        fh.write(chr(10))
    print(json.dumps(rec, sort_keys=True))
    return 0


if __name__ == '__main__':
    sys.exit(main())
