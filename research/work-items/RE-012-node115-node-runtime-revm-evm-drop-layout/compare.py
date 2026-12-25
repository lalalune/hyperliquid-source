"""Compare the 0x563a360 Evm drop of node #115 with the model's PadDb<K> instances (K = 1..6, 8).

Usage (repository root):
    python3 research/work-items/RE-012-node115-node-runtime-revm-evm-drop-layout/compare.py [--model BIN]
Without --model only the target side is listed (field offsets and length).
"""
import argparse, difflib, re, sys
from pathlib import Path
import capstone
from elftools.elf.elffile import ELFFile

ROOT = Path(__file__).resolve().parents[3]
TARGET = ROOT / 'artifacts/node/115/hl-node'
T_START, T_END = 0x563a360, 0x563a526
T_LOCAL = (0x5637990, 0x56379fd)
SYM = re.compile(r'drop_in_place.*revm_context\.\.evm\.\.Evm.*PadDb\$LT\$([0-9]+)_usize')
LOCAL = re.compile(r'drop_in_place\$LT\$revm_context\.\.local\.\.LocalContext\$GT\$')


def text(path, start, end):
    f = ELFFile(open(path, 'rb'))
    for sec in f.iter_sections():
        a = sec['sh_addr']
        if sec['sh_type'] == 'SHT_PROGBITS' and a <= start < a + sec['sh_size']:
            return sec.data()[start - a:end - a]
    raise SystemExit('address not in a section')


def listing(path, start, end):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    return [(i.mnemonic + ' ' + i.op_str).strip() for i in md.disasm(text(path, start, end), start)]


def symbols(path, rx):
    f = ELFFile(open(path, 'rb'))
    out = []
    for s in f.get_section_by_name('.symtab').iter_symbols():
        if s['st_info']['type'] == 'STT_FUNC' and rx.search(s.name):
            out.append((s['st_value'], s['st_size'], s.name))
    return sorted(set(out))


def norm(lines):
    return [re.sub(r'0x[0-9a-f]+', '', l) for l in lines]


def offsets(lines):
    return [m for l in lines for m in re.findall(r'\[rbx \+ 0x[0-9a-f]+\]', l)]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--model')
    a = ap.parse_args()
    t = listing(TARGET, T_START, T_END)
    print('target 0x563a360 bytes', T_END - T_START, 'instructions', len(t))
    print('target rbx offsets', ' '.join(sorted(set(offsets(t)))))
    tl = listing(TARGET, *T_LOCAL)
    print('target LocalContext drop 0x5637990 bytes', T_LOCAL[1] - T_LOCAL[0], 'unmerged check', 'cmp rsi, r15' in tl)
    if not a.model:
        return 0
    for addr, size, name in symbols(a.model, LOCAL):
        m = listing(a.model, addr, addr + size)
        print('model LocalContext drop', hex(addr), 'bytes', size, 'unmerged check', 'cmp rsi, r15' in m)
    syms = symbols(a.model, SYM)
    if not syms:
        print('model symbol not found')
        return 1
    for addr, size, name in syms:
        m = listing(a.model, addr, addr + size)
        d = [l for l in difflib.unified_diff(norm(t), norm(m), 'target', 'model', n=0, lineterm='') if l[:1] in '+-' and l[:3] not in ('+++', '---')]
        print('model PadDb<%s>' % SYM.search(name).group(1), hex(addr), 'bytes', size, 'instructions', len(m))
        print('rbx offset sequence equal', offsets(t) == offsets(m) or 'no')
        print('normalized differing lines', len(d))
        for l in d:
            print('  ', l)
    return 0


if __name__ == '__main__':
    sys.exit(main())
