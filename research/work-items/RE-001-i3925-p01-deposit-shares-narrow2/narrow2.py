"""RE-001-i3925-p01-deposit-shares-narrow2: rebuild Vault::add_deposit (node 115 0x44ad9e0) from harness/
with the recorded flags and with three LLVM import-instr-limit settings, and compare each build with the target.

Usage (repo root): python3 -B research/work-items/RE-001-i3925-p01-deposit-shares-narrow2/narrow2.py [--rebuild]
Without --rebuild it prints only the target facts (no build).
"""
import difflib
import hashlib
import importlib.util
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
NODE = ROOT / 'artifacts/node/115/hl-node'
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
VA, SIZE = 0x44ad9e0, 2367
TAB = chr(9)
sys.path.insert(0, str(ROOT / 'tools'))
_spec = importlib.util.spec_from_file_location(
    'lead_narrow', ROOT / 'research/work-items/RE-001-i3925-vaults-deposit-shares-narrow/narrow.py')
LEAD = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(LEAD)
FLAGS = [
    ('recorded', ''),
    ('limit57', '-Cllvm-args=-import-instr-limit=57'),
    ('limit58', '-Cllvm-args=-import-instr-limit=58'),
    ('limit59', '-Cllvm-args=-import-instr-limit=59'),
]


def kinds_seq(lines):
    out = []
    for l in lines:
        if len(l.split(TAB)) < 3:
            continue
        b = l.split(TAB)[1].strip()
        if b.startswith('e8 '):
            out.append('e8')
        elif b.startswith('ff 15 '):
            out.append('ff15')
    return out


def target_facts():
    data = NODE.read_bytes()
    if not (hashlib.sha256(data).hexdigest() == SHA):
        raise AssertionError()
    print('node sha256', SHA)
    raw = LEAD.disasm(NODE, VA, SIZE, raw=True)
    print('target insns', len(LEAD.disasm(NODE, VA, SIZE)))
    print('target call encoding sequence:', ' '.join(kinds_seq(raw)))
    import vaults_registry_i3925 as R
    hits = [w['id'] for w in R.load()['windows'] if w['start'] < VA + SIZE and w['end'] > VA]
    print('registry windows overlapping 0x44ad9e0..0x44ae31f:', hits)
    return [LEAD.norm(x.split(TAB, 1)[1]) for x in LEAD.disasm(NODE, VA, SIZE)], kinds_seq(raw)


def build(flags):
    tmp = Path(tempfile.mkdtemp(prefix='i3925-p01-deposit-'))
    src = tmp / 'harness'
    shutil.copytree(PACKET / 'harness', src)
    cmd = ['cargo', '+1.95.0', 'build', '--locked', '--offline', '--release', '--target',
           'x86_64-unknown-linux-gnu', '--manifest-path', str(src / 'Cargo.toml')]
    env = dict(os.environ, CARGO_TARGET_DIR=str(tmp / 't'), CARGO_INCREMENTAL='0', RUSTFLAGS=flags)
    print('$ RUSTFLAGS=%r CARGO_TARGET_DIR=<fresh temp>' % flags, ' '.join(cmd[:-1]), '<packet>/harness/Cargo.toml')
    subprocess.run(cmd, env=env, check=True, capture_output=True)
    exe = tmp / 't/x86_64-unknown-linux-gnu/release/hl_i3925_dep_bin'
    syms = subprocess.run(['nm', '-S', '-C', str(exe)], capture_output=True, text=True, check=True).stdout.splitlines()
    return tmp, exe, syms


def rebuild(name, flags, tgt, tseq):
    tmp, exe, syms = build(flags)
    try:
        hit = []
        for s in syms:
            p = s.split(None, 3)
            if len(p) == 4 and re.search(r'Vault::add_deposit$', p[3]):
                hit.append((int(p[0], 16), int(p[1], 16)))
        (start, size), = hit
        lines = LEAD.disasm(exe, start, size)
        mine = [LEAD.norm(x.split(TAB, 1)[1]) for x in lines]
        sm = difflib.SequenceMatcher(None, mine, tgt, autojunk=False)
        eq = sum(m.size for m in sm.get_matching_blocks())
        seq = kinds_seq(LEAD.disasm(exe, start, size, raw=True))
        nxt = sum(1 for x in lines if re.search(r'call +[0-9a-f]+ <.*btree.*Iter.*Iterator.*4next', x))
        print('%s: rebuilt add_deposit %d B, %d insns; target %d B, %d insns; equal normalized insns %d'
              % (name, size, len(mine), SIZE, len(tgt), eq))
        print('%s: call encodings (e8, ff15) %s; sequence equal to target: %s; out-of-line btree Iter::next calls: %d'
              % (name, (seq.count('e8'), seq.count('ff15')), seq == tseq, nxt))
    finally:
        shutil.rmtree(tmp)


if __name__ == '__main__':
    tgt, tseq = target_facts()
    if '--rebuild' in sys.argv:
        for name, flags in FLAGS:
            rebuild(name, flags, tgt, tseq)
