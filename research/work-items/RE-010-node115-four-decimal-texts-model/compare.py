"""Build model.rs and compare convert with node #115 0x4493270 (1,699 bytes).

Usage, from the repository root:
  python3 -B research/work-items/RE-010-node115-four-decimal-texts-model/compare.py OUTDIR
Needs rustc/cargo 1.95.0 with the RE-010-node115-end-block-caller harness dependencies cached
(tikv-jemallocator), pyelftools and capstone. The node binary is read as data only.
"""
import difflib, hashlib, os, re, subprocess, sys
from pathlib import Path
import capstone
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
TARGET = ROOT / 'artifacts/node/115/hl-node'
HARNESS = ROOT / 'research/work-items/RE-010-node115-end-block-caller/harness'
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START, LENGTH = 0x4493270, 1699
FLAGS = ('--crate-type bin --edition 2021 --emit=obj -Copt-level=3 -Coverflow-checks=yes '
         '-Ccodegen-units=16 -Clto=thin -Csave-temps --crate-name probe -Awarnings').split()
REG = re.compile(r'\b[re]?(ax|bx|cx|dx|si|di|bp|[0-9]+)[dwb]?\b|\b(r8|r9|r1[0-5])[dwb]?\b|\b[abcd]l\b|\b(sil|dil|bpl)\b')


def target_bytes():
    data = TARGET.read_bytes()
    assert hashlib.sha256(data).hexdigest() == SHA, 'node #115 digest'
    elf = ELFFile(open(TARGET, 'rb'))
    for seg in elf.iter_segments():
        if seg['p_type'] == 'PT_LOAD' and seg['p_vaddr'] <= START < seg['p_vaddr'] + seg['p_filesz']:
            off = seg['p_offset'] + START - seg['p_vaddr']
            return data[off:off + LENGTH]
    raise SystemExit('address not mapped')


def model_bytes(out):
    for path in sorted(out.glob('probe.*.rcgu.o')):
        elf = ELFFile(open(path, 'rb'))
        tab = elf.get_section_by_name('.symtab')
        if tab is None:
            continue
        for sym in tab.iter_symbols():
            if re.fullmatch(r'_ZN5probe7convert17h[0-9a-f]{16}E', sym.name) and sym['st_size']:
                sec = elf.get_section(sym['st_shndx'])
                return sym.name, sec.data()[sym['st_value']:sym['st_value'] + sym['st_size']]
    raise SystemExit('convert not found')


def listing(code, base):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    return [(i.address - base, i.size, i.mnemonic, i.op_str) for i in md.disasm(code, base)]


def norm(row, regs):
    text = row[2] + ' ' + row[3]
    text = re.sub(r'0x[0-9a-f]+|\b[0-9]+\b', 'N', text)
    text = re.sub(r'rip( [+-] N)?', 'rip+N', text)
    if regs:
        text = REG.sub('R', text)
    return text


def main():
    out = Path(sys.argv[1]).resolve()
    out.mkdir(parents=True, exist_ok=True)
    subprocess.run(['cargo', '+1.95.0', 'build', '--quiet', '--locked', '--release', '--offline', '-p', 'probe'],
                   cwd=HARNESS, check=True, env=dict(os.environ, CARGO_TARGET_DIR=str(out / 'deps')))
    deps = out / 'deps/release/deps'
    lib, = sorted(deps.glob('libtikv_jemallocator-*.rlib'))
    obj = out / 'obj'
    obj.mkdir(exist_ok=True)
    (obj / 'probe.rs').write_bytes((HERE / 'model.rs').read_bytes())
    cmd = ['rustc', '+1.95.0', *FLAGS, '-L', 'dependency=' + str(deps), '--extern', 'tikv_jemallocator=' + str(lib), 'probe.rs']
    subprocess.run(cmd, cwd=obj, check=True)
    print('command rustc +1.95.0', ' '.join(FLAGS), '--extern tikv_jemallocator=<RE-010-node115-end-block-caller harness build> model.rs')
    want = target_bytes()
    name, have = model_bytes(obj)
    print('target', hex(START), len(want), hashlib.sha256(want).hexdigest())
    print('model', name.split('17h')[0], len(have), hashlib.sha256(have).hexdigest())
    a, b = listing(want, START), listing(have, 0)
    print('instructions target', len(a), 'model', len(b))
    for regs in (False, True):
        x, y = [norm(r, regs) for r in a], [norm(r, regs) for r in b]
        sm = difflib.SequenceMatcher(None, x, y, autojunk=False)
        same = sum(blk.size for blk in sm.get_matching_blocks())
        print('aligned equal instructions (numbers masked%s): %d of %d, ratio %.4f'
              % (', registers masked' if regs else '', same, len(a), sm.ratio()))
    x, y = [norm(r, True) for r in a], [norm(r, True) for r in b]
    for tag, i1, i2, j1, j2 in difflib.SequenceMatcher(None, x, y, autojunk=False).get_opcodes():
        if tag == 'equal':
            continue
        for k in range(i1, i2):
            print('target only' if tag != 'replace' else 'target', '+0x%03x %s %s' % (a[k][0], a[k][2], a[k][3]))
        for k in range(j1, j2):
            print('model only' if tag != 'replace' else 'model', '+0x%03x %s %s' % (b[k][0], b[k][2], b[k][3]))
    print('result', 'same length' if len(have) == len(want) else 'length differs by %+d' % (len(have) - len(want)))


main()
