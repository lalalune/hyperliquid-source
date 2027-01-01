#!/usr/bin/env python3
"""repair.py OUT: copies the vault harnesses of other packets to OUT and moves the checked arithmetic of the amounts into the files and
lines that node #115 names in its panic Locations (qtys_mod.rs, qtys_impl_ntl.rs, clearinghouses.rs). Nothing else changes."""
import re, shutil, sys
from pathlib import Path
HERE = Path(__file__).resolve().parent
ITEMS = HERE.parents[1]


def placed(name):
    """`//@N`: what follows starts at line N."""
    out = []
    for line in (HERE / name).read_text().splitlines():
        if m := re.match(r'//@(\d+)$', line):
            if int(m[1]) <= len(out):
                raise ValueError(f'{name}: bad line marker {line!r}')
            out += [''] * (int(m[1]) - 1 - len(out))
        else: out.append(line)
    return '\n'.join(out) + '\n'


OPS = {('add', 'i64'): 'ntli_add', ('add', 'u64'): 'ntl_add', ('sub', 'i64'): 'ntli_sub', ('sub', 'u64'): 'ntl_sub'}
FN = re.compile(r'(?:^ *#\[track_caller\]\n)?^( *)(?:pub )?fn (\w+)\(a: (\w+), b: \w+\) -> \w+ \{\n +match a\.checked_(\w+)\(b\) \{\n(?:.*\n)*?\1\}\n', re.M)


def crate(folder, lib, files, ops=OPS, report=None, conversions=()):
    """replaces the helpers of the files by the ones of l1/src/qtys, included in the same modules"""
    src = folder / 'src'; count = 0
    for f in files:
        p = src / f; s = p.read_text(); done = {}
        def use(m):
            nonlocal count; count += 1; vis = 'pub ' if re.search(r'\bpub fn', m[0]) else ''; head = ''
            if m[1] not in done:
                done[m[1]] = d = ('' if not done else 'inner/') + 'l1/src/qtys'; q = p.parent / d; q.mkdir(parents=True)
                for name, t in ('mod.rs', 'qtys_mod.rs'), ('impl_ntl.rs', 'qtys_impl_ntl.rs'):
                    (q / name).write_text(placed(t).replace('VIS ', vis)); head += '%sinclude!("%s/%s");\n' % (m[1], d, name)
            return head + '%s%suse self::%s as %s;\n' % (m[1], vis, ops[m[4], m[3]], m[2])
        s = FN.sub(use, s)
        for old, new in conversions: s, n = s.replace(old, new), s.count(old); count += n
        p.write_text(s)
    if report:
        p = src / lib; s = p.read_text(); at = re.search(r'^(?!//!|#!\[|$)', s, re.M).start(); p.write_text(s[:at] + 'use %s as report;\n' % report + s[at:])
    assert count, folder


def main(out):
    out.mkdir(parents=True)
    def take(packet, name, sub='harness'):
        shutil.copytree(ITEMS / packet / sub, out / name, ignore=shutil.ignore_patterns('target'))
        for m in (out / name).rglob('Cargo.toml'): m.write_text(re.sub(r'"(\.\./){3,}src/', '"%s/src/' % ITEMS.parents[1], m.read_text()))
        return out / name
    signed = ('fn signed(x: u64) -> i64 {\n    i64::try_from(x).unwrap()\n}\n', 'use self::to_ntli as signed;\n')
    inner = ('    fn signed(x: u64) -> i64 {\n        i64::try_from(x).unwrap()\n    }\n', '    use self::to_ntli as signed;\n')
    for n in 1, 4: crate(take('RE-007-node115-vaults-identity-batch-%d' % n, 'batch-%d' % n) / 'eq', 'lib.rs', ['lib.rs'], report='hl_i3925_b%d_base::report_overflow' % n)
    h = take('RE-007-node115-vaults-identity-batch-5', 'batch-5'); crate(h / 'eq', 'lib.rs', ['lib.rs'])
    h = take('RE-007-node115-vaults-identity-batch-6', 'batch-6'); crate(h / 'eq', 'lib.rs', ['lib.rs'], conversions=[('i64::try_from(units).unwrap()', 'to_ntli(units)')])
    h = take('RE-001-i3925-vaults-holding-value', 'holding-value'); crate(h / 'l1', 'lib.rs', ['vault_amount.rs'], ops={**OPS, ('add', 'u64'): 'spot_ntl_add'}, report='hl_i3925_b3_base::report')
    h = take('RE-001-node115-vaults-add-deposit', 'add-deposit'); crate(h / 'bin', 'main.rs', ['vault.rs'], report='hl_i3925_dep_base::report')
    h = take('RE-001-i3925-vaults-deposit-core-match', 'deposit-core'); crate(h / 'eq', 'lib.rs', ['lib.rs'])
    h = take('RE-001-i3925-vaults-distribute-match', 'distribute')
    crate(h / 'eq', 'lib.rs', ['lib.rs']); crate(h / 'dist', 'lib.rs', ['lib.rs'], conversions=[inner])
    crate(h / 'base', 'lib.rs', ['amounts.rs', 'lib.rs'], conversions=[('pub ' + signed[0], 'pub ' + signed[1]), ('u64::try_from(amount).unwrap()', 'amounts::to_ntl(amount)')])
    h = take('RE-001-i3925-vaults-share-split-match', 'share-split')
    crate(h / 'split', 'lib.rs', ['lib.rs'], conversions=[inner]); crate(h / 'base', 'lib.rs', ['amounts.rs', 'lib.rs'], conversions=[('pub ' + signed[0], 'pub ' + signed[1]), ('u64::try_from(amount).unwrap()', 'amounts::to_ntl(amount)')])
    h = take('RE-001-i3925-vaults-create-vault', 'create-vault'); d = h / 'l/src/l1/src/dex_registry'; d.mkdir(parents=True); (d / 'clearinghouses.rs').write_text(placed('clearinghouses.rs'))
    p = h / 'l/src/state.rs'; s = p.read_text(); old = 'self.dexs.first().ok_or(L1Err::NoDex).unwrap();'; assert old in s
    p.write_text(s.replace(old, 'clearinghouses::first_house(&self.dexs);') + '\n#[path = "l1/src/dex_registry/clearinghouses.rs"]\nmod clearinghouses;\n')
    h = take('RE-007-i3920-dex-registry-upper-vault', 'upper-vault', 'probe'); d = h / 'src/l1/src/dex_registry'; d.mkdir(parents=True); (h / 'src/clearinghouses.rs').rename(d / 'clearinghouses.rs')
    p = h / 'src/main.rs'; s = p.read_text(); assert s.count('clearinghouses.rs') == 1, s.count('clearinghouses.rs')
    p.write_text(s.replace('clearinghouses.rs', 'l1/src/dex_registry/clearinghouses.rs'))


if __name__ == '__main__': main(Path(sys.argv[1]).absolute())
