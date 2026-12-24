"""Build the harness and compare hyper_chain_spec with node #115 0x4345010 (1,123 bytes).

Usage, from the repository root:
    python3 -B research/work-items/RE-011-node115-evm-hyper-chain-spec/compare.py OUTDIR
Needs rustc/cargo 1.95.0 with the crates of harness/Cargo.lock in the local Cargo cache
(the build uses --frozen and fetches nothing), pyelftools and capstone. The probe is never run.
"""
import hashlib, os, re, subprocess, sys
from pathlib import Path
import capstone
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
import unwind_compare_115 as uw

TARGET = ROOT / 'artifacts/node/115/hl-node'
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START, LENGTH = 0x4345010, 1123
SYMBOL = '_ZN5probe16hyper_chain_spec'


def target_bytes(data):
    elf = ELFFile(open(TARGET, 'rb'))
    for seg in elf.iter_segments():
        if seg['p_type'] == 'PT_LOAD' and seg['p_vaddr'] <= START < seg['p_vaddr'] + seg['p_filesz']:
            off = seg['p_offset'] + START - seg['p_vaddr']
            return data[off:off + LENGTH]
    raise SystemExit('address not mapped')


def symbol(path):
    elf = ELFFile(open(path, 'rb'))
    hits = [s for s in elf.get_section_by_name('.symtab').iter_symbols() if s.name.startswith(SYMBOL)]
    assert len(hits) == 1, hits
    sym = hits[0]
    sec = elf.get_section(sym['st_shndx'])
    off = sym['st_value'] - sec['sh_addr']
    return sym['st_value'], sec.data()[off:off + sym['st_size']]


def listing(code, base):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    return [(i.address - base, i.size, i.mnemonic, i.op_str) for i in md.disasm(code, base)]


def main():
    out = Path(sys.argv[1]).resolve()
    out.mkdir(parents=True, exist_ok=True)
    env = dict(os.environ, CARGO_TARGET_DIR=str(out), CARGO_INCREMENTAL='0', RUSTFLAGS='-A warnings')
    cmd = ['cargo', '+1.95.0', 'build', '--release', '--frozen', '--quiet']
    subprocess.run(cmd, check=True, env=env, cwd=HERE / 'harness')
    print('command (in harness/)', 'CARGO_INCREMENTAL=0', ' '.join(cmd))
    data = TARGET.read_bytes()
    assert hashlib.sha256(data).hexdigest() == SHA, 'node #115 digest'
    want = target_bytes(data)
    probe = out / 'release' / 'probe'
    addr, have = symbol(probe)
    print('target', hex(START), len(want), hashlib.sha256(want).hexdigest())
    print('probe hyper_chain_spec', len(have), hashlib.sha256(have).hexdigest())
    a, b = listing(want, START), listing(have, 0)
    print('instructions target', len(a), 'probe', len(b))
    norm = lambda r: re.sub(r'0x[0-9a-f]+', 'N', r[2] + ' ' + r[3])
    sa, sb = [norm(x) for x in a], [norm(y) for y in b]
    import difflib
    sm = difflib.SequenceMatcher(None, sa, sb, autojunk=False)
    print('instructions equal with numbers masked (aligned)', sum(m.size for m in sm.get_matching_blocks()))
    for tag, i1, i2, j1, j2 in sm.get_opcodes():
        if tag == 'equal':
            continue
        print('%s target[%d:%d] probe[%d:%d]' % (tag, i1, i2, j1, j2))
        for x in a[i1:i2]:
            print('   target +0x%03x %s %s' % (x[0], x[2], x[3]))
        for y in b[j1:j2]:
            print('   probe  +0x%03x %s %s' % (y[0], y[2], y[3]))
    t = uw.load_target().frame(START)
    p = uw.Image(probe.read_bytes(), {}).frame(addr)
    print('target call sites', [tuple(hex(v) for v in s) for s in t['sites']])
    print('probe  call sites', [tuple(hex(v) for v in s) for s in p['sites']])
    print('call-site ranges equal up to the first difference', next((k for k, (x, y) in enumerate(zip(t['sites'], p['sites'])) if x != y), len(t['sites'])))
    print('result', 'same length' if len(have) == len(want) else 'length differs by %+d' % (len(have) - len(want)))


main()
