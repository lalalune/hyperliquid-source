"""Build harness/ and compare From<TransactionSignedWire> with node #115 0x176d6c0 (5,588 bytes).

Usage, from the repository root:
  python3 -B research/work-items/RE-011-node115-evm-wire-tx-signed-176d6c0/compare.py OUTDIR
Needs cargo 1.95.0 with the locked crates cached (offline), pyelftools and capstone.
The node binary is read as data only.
"""
import difflib, hashlib, os, re, subprocess, sys
from pathlib import Path
import capstone
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
TARGET = ROOT / 'artifacts/node/115/hl-node'
HARNESS = HERE / 'harness'
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START, LENGTH = 0x176d6c0, 5588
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


def model_bytes(binary):
    elf = ELFFile(open(binary, 'rb'))
    for sym in elf.get_section_by_name('.symtab').iter_symbols():
        if 'From$LT$uses..TransactionSignedWire$GT$' in sym.name and sym.name.endswith('E') and sym['st_size']:
            sec = elf.get_section(sym['st_shndx'])
            off = sym['st_value'] - sec['sh_addr']
            return sym.name, sec.data()[off:off + sym['st_size']], sym['st_value']
    raise SystemExit('From<TransactionSignedWire> not found')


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
    cmd = ['cargo', '+1.95.0', 'rustc', '--release', '--locked', '--offline', '--quiet', '--bin', 'evm_wire_tx_signed',
           '--', '-A', 'warnings']
    subprocess.run(cmd, cwd=HARNESS, check=True, env=dict(os.environ, CARGO_TARGET_DIR=str(out), CARGO_INCREMENTAL='0'))
    print('command (in harness/) CARGO_INCREMENTAL=0', ' '.join(cmd))
    want = target_bytes()
    name, have, base = model_bytes(out / 'release/evm_wire_tx_signed')
    print('target', hex(START), len(want), hashlib.sha256(want).hexdigest())
    print('model From<TransactionSignedWire>', len(have), hashlib.sha256(have).hexdigest())
    a, b = listing(want, START), listing(have, base)
    print('instructions target', len(a), 'model', len(b))
    for regs in (False, True):
        x, y = [norm(r, regs) for r in a], [norm(r, regs) for r in b]
        sm = difflib.SequenceMatcher(None, x, y, autojunk=False)
        same = sum(blk.size for blk in sm.get_matching_blocks())
        print('aligned equal instructions (numbers masked%s): %d of %d, ratio %.4f'
              % (', registers masked' if regs else '', same, len(a), sm.ratio()))
    sm = difflib.SequenceMatcher(None, [r[2] for r in a], [r[2] for r in b], autojunk=False)
    print('aligned equal mnemonics: %d of %d, ratio %.4f' % (sum(k.size for k in sm.get_matching_blocks()), len(a), sm.ratio()))
    calls = lambda rows: [r[2] for r in rows if r[2] == 'call']
    print('call instructions target', len(calls(a)), 'model', len(calls(b)))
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
