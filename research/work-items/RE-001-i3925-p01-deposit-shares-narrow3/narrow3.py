"""RE-001-i3925-p01-deposit-shares-narrow3: rebuild Vault::add_deposit (node 115 0x44ad9e0) from harness/ with the
recorded flags (no RUSTFLAGS) and compare it with the target; then two controls that undo one change each, and one
diagnostic build with -Cllvm-args=-print-imports (prints ThinLTO imports; the body must stay the same).

Usage (repo root): python3 -B research/work-items/RE-001-i3925-p01-deposit-shares-narrow3/narrow3.py [--rebuild]
Without --rebuild it prints only the target facts (no build).
"""
import difflib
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
_spec = importlib.util.spec_from_file_location(
    'narrow2', ROOT / 'research/work-items/RE-001-i3925-p01-deposit-shares-narrow2/narrow2.py')
N2 = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(N2)
LEAD, TAB = N2.LEAD, N2.TAB
REG = re.compile(r'\b(r[a-z0-9]+|e[a-z]{2}|[a-d]l|[sd]il|bpl|[re]?[sb]p|xmm\d+)\b')
L1MAP = 'bin/src/vault/l1_map.rs'
HINT_AT = '    // No inline hint (narrow3 README)'

VARIANTS = [
    ('recorded', 3, False, ''),
    ('control-cgu4', 4, False, ''),
    ('control-inline-hint', 3, True, ''),
    ('diag-print-imports', 3, False, '-Cllvm-args=-print-imports'),
]


def build(cgu, hint, flags):
    tmp = Path(tempfile.mkdtemp(prefix='i3925-p01-dep3-'))
    src = tmp / 'harness'
    shutil.copytree(PACKET / 'harness', src)
    toml = src / 'Cargo.toml'
    t = toml.read_text()
    assert t.count('codegen-units = 3') == 1
    toml.write_text(t.replace('codegen-units = 3', 'codegen-units = %d' % cgu))
    if hint:
        m = src / L1MAP
        s = m.read_text()
        assert s.count(HINT_AT) == 1
        m.write_text(s.replace(HINT_AT, '    #[inline]' + chr(10) + HINT_AT))
    cmd = ['cargo', '+1.95.0', 'build', '--locked', '--offline', '--release', '--target',
           'x86_64-unknown-linux-gnu', '--manifest-path', str(src / 'Cargo.toml')]
    env = dict(os.environ, CARGO_TARGET_DIR=str(tmp / 't'), CARGO_INCREMENTAL='0', RUSTFLAGS=flags)
    print('$ (codegen-units=%d, inline hint on l1_map Iter::next: %s) RUSTFLAGS=%r CARGO_TARGET_DIR=<fresh temp> %s'
          ' <packet>/harness/Cargo.toml' % (cgu, hint, flags, ' '.join(cmd[:-1])))
    r = subprocess.run(cmd, env=env, check=True, capture_output=True, text=True)
    exe = tmp / 't/x86_64-unknown-linux-gnu/release/hl_i3925_dep_bin'
    return tmp, exe, r.stderr


def rebuild(name, cgu, hint, flags, tgt, tseq):
    tmp, exe, err = build(cgu, hint, flags)
    try:
        syms = subprocess.run(['nm', '-S', '-C', str(exe)], capture_output=True, text=True, check=True).stdout
        (start, size), = [(int(p[0], 16), int(p[1], 16)) for p in (l.split(None, 3) for l in syms.splitlines())
                          if len(p) == 4 and re.search(r'Vault::add_deposit$', p[3])]
        lines = LEAD.disasm(exe, start, size)
        mine = [LEAD.norm(x.split(TAB, 1)[1]) for x in lines]
        eq = sum(m.size for m in difflib.SequenceMatcher(None, mine, tgt, autojunk=False).get_matching_blocks())
        rb = sum(m.size for m in difflib.SequenceMatcher(
            None, [REG.sub('R', x) for x in mine], [REG.sub('R', x) for x in tgt], autojunk=False).get_matching_blocks())
        seq = N2.kinds_seq(LEAD.disasm(exe, start, size, raw=True))
        nxt = sum(1 for x in lines if re.search(r'call +[0-9a-f]+ <.*btree.*Iter.*Iterator.*4next', x))
        dsp = sum(1 for x in lines if re.search(r'call +[0-9a-f]+ <.*l1_map.*Iter.*Iterator.*4next', x))
        print('%s: rebuilt add_deposit %d B, %d insns; target %d B, %d insns; equal normalized insns %d; '
              'equal with registers masked %d' % (name, size, len(mine), N2.SIZE, len(tgt), eq, rb))
        print('%s: call encodings (e8, ff15) %s; sequence equal to target: %s; out-of-line btree Iter::next calls: %d; '
              'out-of-line l1_map Iter::next calls: %d' % (name, (seq.count('e8'), seq.count('ff15')), seq == tseq, nxt, dsp))
        if 'print-imports' in flags:
            imp = [l for l in err.splitlines() if 'hl_i3925_dep_bin' in l and ': Import ' in l and '4next17h' in l
                   and ('btree..map..Iter' + chr(36) + 'LT' in l or 'l1_map..Iter' + chr(36) + 'LT' in l)]
            for l in sorted(imp):
                into, rest = l.split(': Import ', 1)
                fn, frm = rest.split(' from ', 1)
                kind = 'l1_map Iter::next' if 'l1_map' in fn else 'btree map Iter::next'
                print('%s: import %s %s into %s from %s' % (name, kind, fn.rsplit('17h', 1)[1][:16],
                                                            into.rsplit('-', 1)[1], frm.rsplit('-', 1)[1]))
            print('%s: %d such import lines' % (name, len(imp)))
    finally:
        shutil.rmtree(tmp)


def calls_to(callee):
    """Byte scan of .text for e8 rel32 calls whose target is callee (candidates; each is then disassembled)."""
    import struct
    data = N2.NODE.read_bytes()
    shoff, = struct.unpack_from('<Q', data, 0x28)
    shentsize, shnum, shstrndx = struct.unpack_from('<HHH', data, 0x3a)
    secs = [struct.unpack_from('<IIQQQQIIQQ', data, shoff + i * shentsize) for i in range(shnum)]
    strtab = secs[shstrndx][4]
    addr = None
    for sec in secs:
        name = data[strtab + sec[0]:data.index(0, strtab + sec[0])]
        if name == b'.text':
            addr, off, size = sec[3], sec[4], sec[5]
    if addr is None:
        raise ValueError('no .text section in node image')
    hits = []
    for i in range(off, off + size - 5):
        if data[i] == 0xe8:
            va = addr + i - off
            rel, = struct.unpack_from('<i', data, i + 1)
            if va + 5 + rel == callee:
                insn = LEAD.disasm(N2.NODE, va, 5)
                if insn and 'call' in insn[0]:
                    hits.append(va)
    return hits


if __name__ == '__main__':
    tgt, tseq = N2.target_facts()
    hits = calls_to(0x37c2a90)
    print('direct calls to 0x37c2a90 (btree Iter::next): %d at %s' % (len(hits), ' '.join(hex(h) for h in hits)))
    if '--rebuild' in sys.argv:
        for v in VARIANTS:
            rebuild(*v, tgt, tseq)
