"""Build model.rs and compare put_account with node #115 0x38c2a40 (953 bytes).

Usage, from the repository root: python3 -B research/work-items/RE-011-node115-evm-account-put-model/compare.py OUTDIR
Needs rustc 1.95.0 (RUSTC_BOOTSTRAP=1 for core_intrinsics::abort, the ud2 of Arc::clone), pyelftools and capstone.
"""
import hashlib, os, re, subprocess, sys
from pathlib import Path
import capstone
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
TARGET = ROOT / 'artifacts/node/115/hl-node'
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START, LENGTH = 0x38c2a40, 953
FLAGS = ['-O', '-Coverflow-checks=true', '-Clto=thin', '-Ccodegen-units=16',
         '-Clink-arg=-Wl,--unresolved-symbols=ignore-all']


def target_bytes():
    data = TARGET.read_bytes()
    assert hashlib.sha256(data).hexdigest() == SHA, 'node #115 digest'
    elf = ELFFile(open(TARGET, 'rb'))
    for seg in elf.iter_segments():
        if seg['p_type'] == 'PT_LOAD' and seg['p_vaddr'] <= START < seg['p_vaddr'] + seg['p_filesz']:
            off = seg['p_offset'] + START - seg['p_vaddr']
            return data[off:off + LENGTH]
    raise SystemExit('address not mapped')


def symbol_bytes(path, name):
    elf = ELFFile(open(path, 'rb'))
    for sym in elf.get_section_by_name('.symtab').iter_symbols():
        if sym.name == name:
            sec = elf.get_section(sym['st_shndx'])
            off = sym['st_value'] - sec['sh_addr']
            return sec.data()[off:off + sym['st_size']]
    raise SystemExit('symbol missing: ' + name)


def listing(code, base):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    return [(i.address - base, i.size, i.mnemonic, i.op_str) for i in md.disasm(code, base)]


def main():
    out = Path(sys.argv[1]).resolve()
    out.mkdir(parents=True, exist_ok=True)
    cmd = ['rustc', '+1.95.0', '--edition=2021'] + FLAGS + [str(HERE / 'model.rs'), '-o', str(out / 'model')]
    env = dict(os.environ, RUSTC_BOOTSTRAP='1')
    subprocess.run(cmd, check=True, env=env, stderr=subprocess.DEVNULL)
    print('command', ' '.join(['RUSTC_BOOTSTRAP=1'] + cmd[:-3] + ['model.rs']))
    want = target_bytes()
    have = symbol_bytes(out / 'model', 'put_account')
    print('target', hex(START), len(want), hashlib.sha256(want).hexdigest())
    print('model put_account', len(have), hashlib.sha256(have).hexdigest())
    a, b = listing(want, START), listing(have, 0)
    print('instructions target', len(a), 'model', len(b))
    norm = lambda r: re.sub(r'0x[0-9a-f]+', 'N', r[2] + ' ' + r[3])
    same = sum(1 for x, y in zip(a, b) if norm(x) == norm(y))
    print('same mnemonic and operands (numbers masked) at the same index', same)
    sizes = sum(1 for x, y in zip(a, b) if x[1] == y[1])
    print('same encoded length at the same index', sizes)
    for k, (x, y) in enumerate(zip(a, b)):
        if norm(x) != norm(y):
            print('differs %3d target +0x%03x %-44s model +0x%03x %s' % (k, x[0], x[2] + ' ' + x[3], y[0], y[2] + ' ' + y[3]))
    print('result', 'same length' if len(have) == len(want) else 'length differs by %+d' % (len(have) - len(want)))


main()
