#!/usr/bin/env python3
'''RE-009 (#3910): Route release shape for node #115 0x5b0a510, 0x5b0d4b0 and 0x5b27940.

--static checks target facts only. --build DIR builds harness/ (rustc 1.95.0, ThinLTO,
codegen-units=16, save-temps) into DIR and compares drop_in_place::<Route<5>> with the
target body by normalized instruction listing. Relative call and jump operands are
replaced by a marker; GOT and direct call forms stay visible.
'''
import argparse
import hashlib
import subprocess
import sys
from pathlib import Path

import capstone
from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationSection

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
TARGET = ROOT / 'artifacts/node/115/hl-node'
TARGET_SHA256 = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
RELEASES = (0x5b0a510, 0x5b0d4b0, 0x5b27940)
RELEASE_LEN = 153
CALLER = 0x5b57a00
ROUTER_NONE = ((0x57c5abd, bytes.fromhex('49bc0000000000000080')), (0x57c5b9b, bytes.fromhex('4c896348')))
MODEL_SYMBOL = 'drop_in_place$LT$rt..routes..Route$LT$5_usize$GT$$GT$'
sys.path.insert(0, str(ROOT / 'tools'))
from elf_index import sections  # noqa: E402
from fde_extents import fde_extents  # noqa: E402

MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)


def target_bytes(data, va, n):
    t = [s for s in sections(data) if s['name'] == '.text'][0]
    off = t['offset'] + va - t['address']
    return data[off:off + n]


def norm(body, base, relocated=()):
    out = []
    for i in MD.disasm(body, base):
        op = i.op_str
        hit = any(i.address - base < r < i.address - base + i.size for r in relocated)
        if (i.mnemonic == 'call' or i.mnemonic.startswith('j')) and hit and op.startswith('0x'):
            op = '<rel>'
        elif i.mnemonic == 'call' or i.mnemonic.startswith('j'):
            if op.startswith('0x'):
                op = '<rel>' if not (base <= int(op, 16) < base + len(body)) else '<local>'
            elif 'rip' in op:
                op = 'qword ptr [rip + <got>]'
        elif 'rip' in op:
            op = op.split('[')[0] + '[rip + <disp>]'
        out.append(i.mnemonic + ' ' + op)
    return out


def static_facts():
    data = TARGET.read_bytes()
    assert hashlib.sha256(data).hexdigest() == TARGET_SHA256, 'target SHA-256 mismatch'
    _, fdes, _ = fde_extents(data)
    ext = dict((f['start'], f['end']) for f in fdes)
    bodies = [target_bytes(data, a, RELEASE_LEN) for a in RELEASES]
    for a in RELEASES:
        assert ext[a] - a == RELEASE_LEN, hex(a)
    print('target releases (start, bytes, sha256):')
    for a, b in zip(RELEASES, bodies):
        print('  %#x %d %s' % (a, len(b), hashlib.sha256(b).hexdigest()))
    shapes = set(tuple(norm(b, a)) for a, b in zip(RELEASES, bodies))
    print('distinct normalized shapes among the three releases:', len(shapes))
    for va, want in ROUTER_NONE:
        got = target_bytes(data, va, len(want))
        assert got == want, hex(va)
        print('router %#x bytes %s ok' % (va, want.hex()))
    print('None of the writer field at Route+0x48 is stored as 0x8000000000000000 (single niche value)')
    return norm(bodies[0], RELEASES[0])


def model_body(deps):
    for o in sorted(Path(deps).glob('rt-*.rcgu.o')):
        with open(o, 'rb') as fh:
            elf = ELFFile(fh)
            symtab = elf.get_section_by_name('.symtab')
            for s in symtab.iter_symbols():
                if MODEL_SYMBOL in s.name and s['st_shndx'] not in ('SHN_UNDEF',) and s['st_size']:
                    sec = elf.get_section(s['st_shndx'])
                    body = sec.data()[s['st_value']:s['st_value'] + s['st_size']]
                    rels = []
                    for rs in elf.iter_sections():
                        if isinstance(rs, RelocationSection) and rs['sh_info'] == s['st_shndx']:
                            st = elf.get_section(rs['sh_link'])
                            for r in rs.iter_relocations():
                                rels.append((r['r_offset'], st.get_symbol(r['r_info_sym']).name))
                    return o.name, s.name, body, sorted(rels)
    raise SystemExit('model symbol not found')


def build(out):
    out = Path(out).resolve()
    cmd = ['cargo', '+1.95.0', 'build', '--release', '--offline', '--locked']
    env = dict(__import__('os').environ, CARGO_TARGET_DIR=str(out), RUSTFLAGS='-C save-temps -C codegen-units=16')
    print('$ rustc +1.95.0 --version')
    print(subprocess.check_output(['rustc', '+1.95.0', '--version'], text=True).strip())
    print('$ (cd harness) RUSTFLAGS="-C save-temps -C codegen-units=16" ' + ' '.join(cmd))
    r = subprocess.run(cmd, cwd=HERE / 'harness', env=env, capture_output=True, text=True)
    print(r.stderr.strip().splitlines()[-1])
    r.check_returncode()
    return out / 'release' / 'deps'


def main():
    ap = argparse.ArgumentParser(allow_abbrev=False, description=__doc__)
    ap.add_argument('--static', action='store_true')
    ap.add_argument('--build')
    a = ap.parse_args()
    tgt = static_facts()
    if not a.build:
        return
    deps = build(a.build)
    obj, sym, body, rels = model_body(deps)
    print('model %s in %s: %d bytes, %d relocations' % (sym[:90], obj.split('.')[0], len(body), len(rels)))
    for off, name in rels:
        print('  reloc +%d %s' % (off, name[:100]))
    mdl = norm(body, 0, [off for off, _ in rels])
    tnorm = [x for x in tgt]
    import difflib
    diff = [l for l in difflib.unified_diff(tnorm, mdl, 'target 0x5b0a510', 'model', n=0, lineterm='') if not l.startswith('@@')]
    print('normalized instructions: target %d, model %d; differing lines:' % (len(tnorm), len(mdl)))
    for l in diff:
        print('  ' + l)


if __name__ == '__main__':
    main()
