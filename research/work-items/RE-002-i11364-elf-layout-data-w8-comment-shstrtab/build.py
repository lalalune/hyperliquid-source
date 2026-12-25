#!/usr/bin/env python3
"""Build probe.rs with rustc 1.95.0 (its default rust-lld link) and extract the
non-allocated .comment and .shstrtab sections of the linked PIE.

  build.py OUT.bin            build, then write .comment followed by .shstrtab
  build.py --compare OUT.bin  also compare against node #115 (verification only)
  build.py --self-test        negative controls (no output file)

The build reads nothing from node #115. Only --compare and --self-test open
the target, and they only compare against it.
"""
import hashlib, struct, subprocess, sys, tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
TARGET = ROOT / 'artifacts/node/115/hl-node'
TARGET_SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
SECTIONS = ('.comment', '.shstrtab')
# -u __popcountdi2 selects compiler-builtins member 45c91108d938afe8-popcountdi2.o,
# the source of the clang stamp (RE-001-i11391-r6w11-clang-stamp-origin).
FLAGS = ['-C', 'opt-level=3', '-C', 'codegen-units=1', '-C', 'strip=symbols',
         '-C', 'link-arg=-Wl,-u,__popcountdi2']


def elf_sections(data):
    shoff, = struct.unpack_from('<Q', data, 0x28)
    shentsize, shnum, shstrndx = struct.unpack_from('<HHH', data, 0x3a)
    rows = [struct.unpack_from('<IIQQQQIIQQ', data, shoff + i * shentsize) for i in range(shnum)]
    names = data[rows[shstrndx][4]:rows[shstrndx][4] + rows[shstrndx][5]]
    out = {}
    for r in rows:
        name = names[r[0]:names.index(b'\0', r[0])].decode()
        out[name] = data[r[4]:r[4] + r[5]] if r[1] != 8 else b''
    return out


def build(flags=FLAGS):
    with tempfile.TemporaryDirectory(prefix='w8-probe-') as d:
        out = Path(d) / 'probe'
        subprocess.run(['rustc', '+1.95.0', *flags, '-o', str(out), str(HERE / 'probe.rs')],
                       check=True, cwd=d)
        secs = elf_sections(out.read_bytes())
    return {n: secs.get(n, b'') for n in SECTIONS}, list(secs)


def target():
    data = TARGET.read_bytes()
    assert hashlib.sha256(data).hexdigest() == TARGET_SHA, 'target digest'
    secs = elf_sections(data)
    return {n: secs[n] for n in SECTIONS}, list(secs)


def main(argv):
    if argv and argv[0] == '--self-test':
        tgt, tnames = target()
        good, names = build()
        assert good == tgt and names == tnames
        print('self-test baseline: .comment and .shstrtab equal; 33 section names in node order')
        bad, _ = build(FLAGS[:-2])
        assert bad['.comment'] != tgt['.comment'] and b'clang version' not in bad['.comment']
        print('self-test without -u __popcountdi2: .comment differs (no clang stamp)')
        bad, _ = build(FLAGS[:4] + FLAGS[6:])
        assert bad['.shstrtab'] != tgt['.shstrtab'] and b'.symtab' in bad['.shstrtab']
        print('self-test without strip=symbols: .shstrtab differs (.symtab/.strtab names)')
        for n in SECTIONS:
            b = bytearray(good[n]); b[len(b) // 2] ^= 1
            assert hashlib.sha256(b).digest() != hashlib.sha256(tgt[n]).digest()
        print('self-test corruption: 2/2 flipped sections rejected')
        print('self-test PASS')
        return 0
    secs, names = build()
    blob = b''.join(secs[n] for n in SECTIONS)
    Path(argv[-1]).write_bytes(blob)
    off = 0
    for n in SECTIONS:
        print(f'{n:10} offset={off:4} size={len(secs[n]):4} sha256={hashlib.sha256(secs[n]).hexdigest()}')
        off += len(secs[n])
    print('probe sections:', ' '.join(names[1:]))
    if argv[0] == '--compare':
        tgt, tnames = target()
        print('section name list equal to node #115:', names == tnames)
        for n in SECTIONS:
            print(f'target {n:10} size={len(tgt[n])} equal={tgt[n] == secs[n]}')
        assert names == tnames and all(tgt[n] == secs[n] for n in SECTIONS)
        print('compare PASS: 2/2 sections raw-equal')
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
