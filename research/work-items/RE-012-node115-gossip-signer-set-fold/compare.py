#!/usr/bin/env python3
"""Build the probe with a given codegen-unit count and compare its folds with node 115 (static only, nothing is run).

usage: compare.py UNITS [UNITS ...]   (needs cargo +1.95.0 with the crates in probe/Cargo.lock available offline)
For each unit count it lists every fold-like function of the probe crate with its size and, for those the same size as
0x543d2b0 (526 B) or 0x543d120 (387 B), the number of differing bytes outside relocation fields and an instruction diff.
"""
import difflib, glob, os, re, struct, subprocess, sys, tempfile
from pathlib import Path
import capstone
from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationSection

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
NODE = (ROOT/'artifacts/node/115/hl-node').read_bytes()
TARGETS = {526: (0x543d2b0, 0x543d4be), 387: (0x543d120, 0x543d2a3)}


def node_bytes(va, n):
    shoff = struct.unpack_from('<Q', NODE, 40)[0]
    count = struct.unpack_from('<H', NODE, 60)[0]
    for i in range(count):
        _, kind, _, addr, off, size = struct.unpack_from('<IIQQQQ', NODE, shoff+64*i)
        if addr and addr <= va < addr+size and kind != 8:
            return NODE[off+va-addr:off+va-addr+n]
    raise SystemExit('address %x not in a section' % va)


CS = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)


def norm(code, base):
    out = []
    for i in CS.disasm(code, base):
        s = i.mnemonic+' '+i.op_str
        if i.mnemonic.startswith('j') or i.mnemonic == 'call':
            s = re.sub(r'0x[0-9a-f]+', 'X', s)
        out.append(re.sub(r'rip [+-] 0x[0-9a-f]+|rip\b', 'RIP', s))
    return out


def functions(obj):
    elf = ELFFile(open(obj, 'rb'))
    for sym in elf.get_section_by_name('.symtab').iter_symbols():
        if sym['st_info']['type'] != 'STT_FUNC' or not sym['st_size'] or not re.search('fold|flatten', sym.name):
            continue
        sec = elf.get_section(sym['st_shndx'])
        code = sec.data()[sym['st_value']:sym['st_value']+sym['st_size']]
        mask = set()
        for rel in elf.iter_sections():
            if isinstance(rel, RelocationSection) and elf.get_section(rel['sh_info']).name == sec.name:
                for r in rel.iter_relocations():
                    o = r['r_offset']-sym['st_value']
                    if 0 <= o < len(code):
                        mask.update(range(o, o+4))
        yield sym.name, code, mask


def label(name):
    """Short demangled name: generic arguments dropped, closures kept."""
    text = subprocess.run(['c++filt'], input=name, capture_output=True, text=True).stdout.strip()
    text = re.sub(r'\[[0-9a-f]+\]', '', text)
    out, depth = [], 0
    for ch in text:
        depth += ch == '<'
        if depth <= 3:
            out.append(ch)
        depth -= ch == '>'
    text = re.sub(r'<>', '', ''.join(out).replace('core::iter::adapters::', '').replace('core::iter::traits::', ''))
    return text[:170]


def run(units, target):
    env = {**os.environ, 'CARGO_TARGET_DIR': target, 'CARGO_INCREMENTAL': '0',
           'CARGO_PROFILE_RELEASE_CODEGEN_UNITS': str(units), 'RUSTFLAGS': '-Csymbol-mangling-version=v0'}
    for old in sorted(glob.glob(target+'/release/deps/gossip_signer_set-*')):
        os.remove(old)
    subprocess.run(['cargo', '+1.95.0', 'rustc', '--release', '--locked', '--offline', '-q', '--', '-Csave-temps'],
                   cwd=HERE/'probe', env=env, check=True)
    print('== codegen-units', units)
    for obj in sorted(glob.glob(target+'/release/deps/gossip_signer_set-*.gossip_signer_set.*rcgu.o')):
        for name, code, mask in functions(obj):
            kind = label(name)
            print('  %4d  %s' % (len(code), kind))
            if len(code) in TARGETS:
                lo, hi = TARGETS[len(code)]
                node = node_bytes(lo, hi-lo)
                diff = [i for i in range(len(code)) if i not in mask and code[i] != node[i]]
                a, b = norm(code, 0), norm(node, lo)
                lines = [l for l in difflib.unified_diff(a, b, 'probe', 'node', n=0, lineterm='') if l[:1] in '+-' and l[:3] not in ('+++', '---')]
                print('        vs %x: %d differing bytes outside relocations, %d/%d insns, %d diff lines' % (lo, len(diff), len(a), len(b), len(lines)))
                for l in lines[:12]:
                    print('          '+l)


if __name__ == '__main__':
    with tempfile.TemporaryDirectory() as tmp:
        target = os.environ.get('PROBE_TARGET') or tmp
        for u in sys.argv[1:] or ['4', '16']:
            run(int(u), target)
