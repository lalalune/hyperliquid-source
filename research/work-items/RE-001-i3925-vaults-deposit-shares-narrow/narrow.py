"""Narrowing evidence for the vault deposit share update at node 115 0x44ad9e0 (issue 3925).

Default: target-side facts read from the node binary only (no build).
--rebuild: build harness/ in a fresh temp CARGO_TARGET_DIR and diff the linked rebuilt body.
"""
import difflib
import hashlib
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
NODE = ROOT / 'artifacts/node/115/hl-node'
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
VA, SIZE = 0x44ad9e0, 2367
sys.path.insert(0, str(ROOT / 'tools'))
HASH = chr(35)
TAB = chr(9)
ROLES = {
    0x44a9430: 'vault amount (RE-007 batch 3)',
    0x3bcc440: 'L1Map<User,f64> from_iter',
    0x3cd3dd0: 'L1Map<User,f64> entry',
    0x3f170d0: 'Entry<User,f64> or_default',
    0x3905690: 'btree IntoIter<User,f64> dying_next',
    0x3cd3550: 'L1Map<User,FollowerState> entry',
    0x3f19c20: 'Entry<User,FollowerState> or_insert',
    0x37c2a90: 'btree Iter<User,FollowerState> next',
    0x44e42a0: 'drop L1Map<User,f64> (unwind)',
    0x44e46e0: 'drop IntoIter<User,f64> (unwind)',
    0x63f0a50: '_Unwind_Resume PLT',
}


def norm(ins):
    ins = ins.split(HASH)[0].split('<')[0].strip().lower()
    for w in ('xmmword ptr', 'qword ptr', 'dword ptr', 'word ptr', 'byte ptr'):
        ins = ins.replace(w, '')
    ins = re.sub(r'\s+', ' ', ins)
    ins = re.sub(r' ?([,\[\]+-]) ?', r'\1', ins)
    ins = re.sub(r'^(call|j\w+) \S+', r'\1 X', ins)
    ins = re.sub(r'rip[+-]0x[0-9a-f]+', 'rip', ins)
    return ins.strip()


def disasm(path, start, size, raw=False):
    args = ['objdump', '-d', '-M', 'intel', '--start-address=%d' % start, '--stop-address=%d' % (start + size), str(path)]
    if not raw:
        args.insert(2, '--no-show-raw-insn')
    out = subprocess.run(args, capture_output=True, text=True, check=True).stdout
    return [l for l in out.splitlines() if re.match(r'^ +[0-9a-f]+:', l) and TAB in l]


def call_kinds(lines):
    direct = sum(1 for l in lines if l.split(TAB)[1].strip().startswith('e8 '))
    got = sum(1 for l in lines if l.split(TAB)[1].strip().startswith('ff 15 '))
    return direct, got


def facts():
    data = NODE.read_bytes()
    if not (hashlib.sha256(data).hexdigest() == SHA):
        raise AssertionError()
    print('node sha256', SHA)
    import foundation_lsda_call_site as L
    S = {s['name']: s for s in L.parse_sections(data)}
    eh = S['.eh_frame']
    _, fdes = L.walk_eh_frame(data[eh['offset']:eh['offset'] + eh['size']], eh['va'])
    size = {f['entry']: f['range'] for f in fdes}
    print('target FDE 0x44ad9e0 size', size[VA])
    lines = disasm(NODE, VA, SIZE)
    print('target insns', len(lines))
    calls = []
    for l in lines:
        m = re.search(r'call +([0-9a-f]+) ', l.split(TAB, 1)[1])
        if m:
            calls.append(int(m.group(1), 16))
    for t in sorted(set(calls), key=calls.index):
        print('target direct call %s x%d FDE size %s : %s' % (hex(t), calls.count(t), hex(size.get(t, 0)), ROLES.get(t, '?')))
    print('target call encodings (e8 direct, ff15 GOT):', call_kinds(disasm(NODE, VA, SIZE, raw=True)))
    rodata = S['.rodata']
    for va in (0x4599a0, 0x459920, 0x459ba0, 0x459010):
        off = rodata['offset'] + va - rodata['va']
        print('target f64 constant', hex(va), struct.unpack('<d', data[off:off + 8])[0])
    import vaults_registry_i3925 as R
    hits = [w['id'] for w in R.load()['windows'] if w['start'] < VA + SIZE and w['end'] > VA]
    print('registry windows overlapping 0x44ad9e0..0x44ae31f:', hits)


def build():
    tmp = Path(tempfile.mkdtemp(prefix='i3925-deposit-'))
    src = tmp / 'harness'
    shutil.copytree(PACKET / 'harness', src)
    cmd = ['cargo', '+1.95.0', 'build', '--locked', '--offline', '--release', '--target',
           'x86_64-unknown-linux-gnu', '--manifest-path', str(src / 'Cargo.toml')]
    env = dict(os.environ, CARGO_TARGET_DIR=str(tmp / 't'))
    print('$ CARGO_TARGET_DIR=<fresh temp>', ' '.join(cmd[:-1]), '<packet>/harness/Cargo.toml')
    subprocess.run(cmd, env=env, check=True, capture_output=True)
    exe = tmp / 't/x86_64-unknown-linux-gnu/release/hl_i3925_dep_bin'
    syms = subprocess.run(['nm', '-S', '-C', str(exe)], capture_output=True, text=True, check=True).stdout.splitlines()
    return tmp, exe, syms


def rebuild():
    tmp, exe, syms = build()
    def find(pat):
        out = []
        for s in syms:
            p = s.split(None, 3)
            if len(p) == 4 and re.search(pat, p[3]):
                out.append((int(p[0], 16), int(p[1], 16)))
        return out
    (start, size), = find(r'Vault::add_deposit$')
    mine = disasm(exe, start, size)
    tgt = disasm(NODE, VA, SIZE)
    a = [norm(x.split(TAB, 1)[1]) for x in mine]
    b = [norm(x.split(TAB, 1)[1]) for x in tgt]
    sm = difflib.SequenceMatcher(None, a, b, autojunk=False)
    eq = sum(m.size for m in sm.get_matching_blocks())
    print('rebuilt add_deposit %d B, %d insns; target %d B, %d insns; equal normalized insns %d' % (size, len(a), SIZE, len(b), eq))
    print('rebuilt call encodings (e8 direct, ff15 GOT):', call_kinds(disasm(exe, start, size, raw=True)))
    print('rebuilt btree IntoIter dying_next sizes:', sorted(hex(s) for _, s in find(r'btree::map::IntoIter<.*>::dying_next$')))
    print('rebuilt out-of-line btree Iter::next sizes:', sorted(hex(s) for _, s in find(r'btree::map::Iter<K,V> as core::iter::traits::iterator::Iterator>::next$')))
    called = set()
    for x in mine:
        m = re.search(r'call +[0-9a-f]+ <(.*)>', x)
        if m:
            called.add(re.sub(r'::h[0-9a-f]{16}', '', m.group(1)))
    print('rebuilt add_deposit calls btree Iter::next:', any('btree::map::Iter<' in c and c.endswith('>::next') for c in called))
    ops = [o for o in sm.get_opcodes() if o[0] != 'equal']
    print('non-equal opcode groups:', len(ops))
    for o in ops:
        print(' ', o[0], a[o[1]:o[2]][:6], '||', b[o[3]:o[4]][:6])
    shutil.rmtree(tmp)


if __name__ == '__main__':
    facts()
    if '--rebuild' in sys.argv:
        rebuild()
