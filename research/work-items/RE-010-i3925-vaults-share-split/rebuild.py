"""Add settlement to the locked deposit comparison. Run from repository root."""
from pathlib import Path
import hashlib
import shutil
import subprocess
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-010-i3925-vaults-deposit-core'))
from build import edit, two_units

CASES = Path('src/vaults/tests/share_split_115.tsv')


def extend(out):
    root = out / 'src'
    base = root / 'base/src'
    module = base / 'vault.rs'
    s = edit(module.read_text(encoding="utf-8"), '    V5,', '    V5([f64; 5], User, User),')
    s = edit(s, 'fn equity(', '#[inline(always)]\nfn equity(')
    s = edit(s, '    Parent(BTreeSet<User>),', '    Parent(BTreeSet<User>),\n    Other,')
    s = edit(s, 'black_box((v,', 'black_box((&mut *v,')
    s = edit(s, '    crate::vectors::settled(equity);',
             '''    if !crate::cases::apply(v, user, amount) {
        crate::vectors::settled(equity);
    }''')
    s = edit(s, '    black_box(&e);',
             '    black_box(&e);\n    #[cfg(test)] crate::cases::diagnostic();')
    module.write_text(s + '\n' + (HERE / 'split.rs').read_text(encoding="utf-8"), encoding="utf-8")
    helpers = base / 'helpers.rs'
    h = helpers.read_text(encoding="utf-8")
    ratio = h[h.index('#[track_caller]'):h.index('pub const PROTECTED')]
    h += ratio.replace('checked_ratio', 'inline_ratio').replace('inline(never)', 'inline(always)')
    h = edit(h, '    ledger.available', '''    #[cfg(test)]
    if let Some(b) = crate::cases::balance() { return b as u64; }
    ledger.available''')
    h = edit(h, '    black_box((ledger, &mut user, units));',
             '    black_box((ledger, &mut user, units));\n    #[cfg(test)] crate::cases::debit(units);')
    helpers.write_text(h, encoding="utf-8")
    anchor = root / 'l1/src/vault_new.rs'
    anchor.write_text(edit(anchor.read_text(encoding="utf-8"), 'pub fn anchor() {', '''pub fn anchor() {
    black_box(hl_i3925_b2_base::vault::settle as *const ());'''), encoding="utf-8")
    if hashlib.sha256(CASES.read_bytes()).hexdigest() != (
            '3537614e693c17a3b6288daef082ce46498bb61ce1d38c66fafe6e11c0250f85'):
        raise ValueError('split fixture drift')
    shutil.copyfile(CASES, base / 'split.tsv')
    shutil.copyfile(HERE / 'cases.rs', base / 'cases.rs')
    with (base / 'lib.rs').open('a') as f:
        f.write('\n#[cfg(test)] mod cases;\n')


def compile_probe(out, units):
    for package, args in [('bin', ['-Clink-arg=-Wl,--emit-relocs']),
                          ('base', ['--check-cfg=cfg(split)'])]:
        tests = ['--tests'] if package == 'base' else []
        subprocess.run(['cargo', '+1.95.0', 'rustc', *tests, '--offline', '--locked', '-j4',
                        '--release', '--manifest-path', str(out / f'src/{package}/Cargo.toml'),
                        '--target-dir', str(out), '--config',
                        f'profile.release.package.hl_i3925_b2_base.codegen-units={units}',
                        '--', *args], check=True)
    for binary in (out / 'release/deps').glob('hl_i3925_b2_base-*'):
        if not binary.suffix:
            subprocess.run([binary], check=True)
    shutil.copyfile(out / 'release/hl_i3925_b2_bin', out / f'probe{units}')


if __name__ == '__main__':
    for path in map(Path, sys.argv[1:]):
        two_units(path, True, True)
        extend(path)
        for units in (1, 2):
            compile_probe(path, units)
