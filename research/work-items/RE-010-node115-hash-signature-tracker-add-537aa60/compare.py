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
    'tvar': '''            let mut t;
            t = self.first.take().map(Signer::First);
            let a = t.into_iter();
            t = self.second.take().map(Signer::Second);
            It(a.chain(t))''',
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


LOOP_OLD = '''        for signer in x.all() {
            let r = self.add_one(signer, digest.clone(), key.clone(), value, qa, qb);'''
LOOP_MD = '''        let t = x.all();
        let mut it = std::mem::ManuallyDrop::new(t);
        while let Some(signer) = it.next() {
            let r = self.add_one(signer, digest.clone(), key.clone(), value, qa, qb);'''
VARIANTS['lets2'] = '''            let a = { let t = self.first.take(); t.map(Signer::First) }.into_iter();
            let b = { let t = self.second.take(); t.map(Signer::Second) };
            It(a.chain(b))'''
VARIANTS['lets3'] = '''            let a = self.first.take().map(Signer::First);
            let a = a.into_iter();
            let b = self.second.take().map(Signer::Second);
            It(a.chain(b))'''
VARIANTS['tvar3'] = '''            let mut t;
            t = self.first.take().map(Signer::First);
            let a = t.into_iter();
            t = self.second.take().map(Signer::Second);
            It(a.chain(t.into_iter()))'''
VARIANTS['tvar4'] = '''            let mut t = self.first.take().map(Signer::First);
            let a = t.into_iter();
            t = self.second.take().map(Signer::Second);
            It(a.chain(t))'''
VARIANTS['tv5'] = '''            let mut t;
            t = self.first.take().map(Signer::First);
            let a = t.into_iter();
            let b = self.second.take().map(Signer::Second);
            t = b;
            It(a.chain(t))'''
VARIANTS['tv6'] = '''            let mut t;
            t = self.first.take().map(Signer::First);
            let a = t.into_iter();
            t = None;
            t = t.or(self.second.take().map(Signer::Second));
            It(a.chain(t))'''
VARIANTS['tv7'] = '''            let mut t;
            t = self.first.take().map(Signer::First);
            let a = t.into_iter();
            t = match self.second.take() { Some(b) => Some(Signer::Second(b)), None => None };
            It(a.chain(t))'''
VARIANTS['tv8'] = '''            let mut t = None;
            t = t.or(self.first.take().map(Signer::First));
            let a = t.into_iter();
            t = self.second.take().map(Signer::Second);
            It(a.chain(t))'''
LOOPS = {'tvar-md': LOOP_MD, 'kept-md': LOOP_MD}
VARIANTS['tvar-md'] = VARIANTS['tvar']
VARIANTS['kept-md'] = KEPT


def build(out, name):
    work = os.path.join(out, name)
    shutil.rmtree(work, ignore_errors=True)
    shutil.copytree(os.path.join(HERE, 'probe'), work, ignore=shutil.ignore_patterns('target'))
    main = os.path.join(work, 'src', 'main.rs')
    text = open(main).read()
    assert text.count(KEPT) == 1
    text = text.replace(KEPT, VARIANTS[name])
    if name in LOOPS:
        assert text.count(LOOP_OLD) == 1
        text = text.replace(LOOP_OLD, LOOPS[name])
    open(main, 'w').write(text)
    env = dict(os.environ, CARGO_INCREMENTAL='0', CARGO_TARGET_DIR=os.path.join(work, 'target'))
    subprocess.run(['cargo', '+1.95.0', 'build', '--offline', '--locked', '--release', '-q'], cwd=work, env=env,
                   check=True, stderr=subprocess.DEVNULL)
    return os.path.join(work, 'target', 'release', 'signature_pair_probe')


PAIR = os.path.join(HERE, '..', 'RE-010-node115-signature-tracker-pair-add', 'probe')
PAIR_FORM = """        let mut t;
        t = self.first.take().map(Signer::First);
        let a = t.into_iter();
        t = self.second.take().map(Signer::Second);
        It(a.chain(t))"""


def pair(out, name):
    """The same Signers::all variant in the probe that matches 0x368eeb0 (Signers<Address, Address>)."""
    if name in LOOPS:
        return None
    work = os.path.join(out, 'pair-' + name)
    shutil.rmtree(work, ignore_errors=True)
    shutil.copytree(PAIR, work, ignore=shutil.ignore_patterns('target'))
    main = os.path.join(work, 'src', 'main.rs')
    text = open(main).read()
    assert text.count(PAIR_FORM) == 1
    form = '\n'.join(line[4:] for line in VARIANTS[name].split('\n'))
    open(main, 'w').write(text.replace(PAIR_FORM, form))
    env = dict(os.environ, CARGO_INCREMENTAL='0', CARGO_TARGET_DIR=os.path.join(work, 'target'))
    subprocess.run(['cargo', '+1.95.0', 'build', '--offline', '--locked', '--release', '-q'], cwd=work, env=env,
                   check=True, stderr=subprocess.DEVNULL)
    binary = os.path.join(work, 'target', 'release', 'signature_pair_probe')
    sym = [n for n in symbols(binary) if re.search(r'signature_pair_probe3add17h', n)]
    assert len(sym) == 1, sym
    a, size = symbols(binary)[sym[0]]
    mine, target = dis(binary, a, a + size), dis(NODE, 0x368eeb0, 0x368fa2f)
    sm = difflib.SequenceMatcher(None, mine, target, autojunk=False)
    eq = sum(b.size for b in sm.get_matching_blocks())
    return 'pair-add 0x368eeb0: %d B %d ins, target 2943 B %d ins, equal %d' % (size, len(mine), len(target), eq)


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
        p = pair(out, name)
        if p:
            cells.append(p)
        print(name)
        for c in cells:
            print('  ' + c)


main()
