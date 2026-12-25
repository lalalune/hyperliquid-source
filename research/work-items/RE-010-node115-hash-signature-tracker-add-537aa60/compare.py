"""Build the probe (and optional source variants of Signers::all) and compare instruction streams with node 115.

Usage, from the repository root: python3 research/work-items/RE-010-node115-hash-signature-tracker-add-537aa60/compare.py OUT [VARIANT ...]
OUT is a fresh scratch directory. Static comparison only: nothing built here and no node binary is executed.
Instructions are compared after masking every rip-relative or absolute address (cmp below), so the counts say how many
instructions agree in mnemonic and register/stack operands; they are not a raw byte comparison.
"""
import difflib, os, re, shutil, subprocess, sys

HERE = os.path.dirname(os.path.abspath(__file__))
NODE = os.path.join(HERE, '..', '..', '..', 'artifacts', 'node', '115', 'hl-node')
FUNCS = [('a537aa60', 0x537aa60, 0x537b867), ('a368d380', 0x368d380, 0x368e2dd), ('a368acd0', 0x368acd0, 0x368b9c4),
         ('a368b9d0', 0x368b9d0, 0x368c5ab), ('a368e2e0', 0x368e2e0, 0x368eeac)]
KEPT = '            It(self.first.take().map(Signer::First).into_iter().chain(self.second.take().map(Signer::Second).into_iter()))'
VARIANTS = {
    'kept': KEPT,
    'orig': '            It(self.first.take().map(Signer::First).into_iter().chain(self.second.take().map(Signer::Second)))',
    'arr': '            It([self.first.take().map(Signer::First), self.second.take().map(Signer::Second)].into_iter().flatten())',
    'iterchain': '            It(self.first.take().into_iter().map(Signer::First).chain(self.second.take().into_iter().map(Signer::Second)))',
    'mixed': '            It(self.first.take().into_iter().map(Signer::First).chain(self.second.take().map(Signer::Second)))',
    'mapinto': '            It(self.first.take().map(Signer::First).into_iter().chain(self.second.take().into_iter().map(Signer::Second)))',
}


def dis(path, lo, hi):
    out = subprocess.run(['objdump', '-d', '--no-show-raw-insn', '-M', 'intel', '--start-address=%d' % lo,
                          '--stop-address=%d' % hi, path], capture_output=True, text=True, check=True).stdout
    rows = []
    for line in out.splitlines():
        if not re.match(r'^ +[0-9a-f]+:\t', line):
            continue
        ins = line.split('\t', 1)[1]
        ins = re.sub(r'[0-9a-f]+ <[^>]*>', 'X', ins)
        ins = re.sub(r' *#.*', '', ins)
        ins = re.sub(r'0x[0-9a-f]{3,}\]', 'X]', ins)
        ins = re.sub(r'0x[0-9a-f]{5,}', 'X', ins)
        rows.append(re.sub(r' +', ' ', ins.strip()))
    return rows


def symbols(path):
    syms = {}
    for line in subprocess.run(['nm', '-S', path], capture_output=True, text=True, check=True).stdout.splitlines():
        f = line.split()
        if len(f) == 4:
            syms[f[3]] = (int(f[0], 16), int(f[1], 16))
    return syms


def build(out, name):
    work = os.path.join(out, name)
    shutil.rmtree(work, ignore_errors=True)
    shutil.copytree(os.path.join(HERE, 'probe'), work, ignore=shutil.ignore_patterns('target'))
    main = os.path.join(work, 'src', 'main.rs')
    text = open(main).read()
    assert text.count(KEPT) == 1
    open(main, 'w').write(text.replace(KEPT, VARIANTS[name]))
    env = dict(os.environ, CARGO_INCREMENTAL='0', CARGO_TARGET_DIR=os.path.join(work, 'target'))
    subprocess.run(['cargo', '+1.95.0', 'build', '--offline', '--locked', '--release', '-q'], cwd=work, env=env,
                   check=True, stderr=subprocess.DEVNULL)
    return os.path.join(work, 'target', 'release', 'signature_pair_probe')


def main():
    out = os.path.realpath(sys.argv[1])
    names = sys.argv[2:] or ['kept']
    for name in names:
        binary = build(out, name)
        syms = symbols(binary)
        cells = []
        for sym, lo, hi in FUNCS:
            a, size = syms[sym]
            mine, target = dis(binary, a, a + size), dis(NODE, lo, hi)
            sm = difflib.SequenceMatcher(None, mine, target, autojunk=False)
            eq = sum(b.size for b in sm.get_matching_blocks())
            cells.append('%s %d B %d ins, target %d B %d ins, equal %d' % (sym, size, len(mine), hi - lo, len(target), eq))
        print(name)
        for c in cells:
            print('  ' + c)


main()
