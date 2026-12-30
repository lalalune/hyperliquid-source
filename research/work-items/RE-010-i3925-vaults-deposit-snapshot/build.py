"""Compose a new caller probe in a fresh output directory."""
import shutil
import subprocess
import sys
from pathlib import Path

base = Path('research/work-items/RE-001-i3925-vaults-deposit-shares-narrow/harness')
for name in sys.argv[1:]:
    out = Path(name)
    src = out/'src'
    shutil.copytree(base, src, ignore=shutil.ignore_patterns('target'))
    vault = src/'bin/src/vault.rs'
    hybrid = src/'bin/src/vault/l1_map.rs'

    def change(file, old, new):
        text = file.read_text(encoding="utf-8")
        if text.count(old) != 1:
            raise ValueError(old)
        file.write_text(text.replace(old, new), encoding="utf-8")

    change(vault, 'saturating_add(deposit, equity)', 'saturating_add(equity, deposit)')
    change(vault, 'let total = to_f64(total);',
           'let total = if total > 0 { to_f64(total) } else { 0.0 };')
    change(vault, '.map(|(_, follower)| follower.share).sum();', '.map(|(_, f)| f).map(|f| f.share).sum();')
    change(hybrid, '    pub(crate) fn iter(', '    #[inline(always)]\n    pub(crate) fn iter(')
    change(hybrid, 'Self::Large(rows) => rows.next(),\n        }\n    }\n\n    // The child-peer',
           'Self::Large(rows) => tree_next(rows),\n        }\n    }\n\n    // The child-peer')
    with hybrid.open('a') as f:
        f.write("""
#[inline(never)]
fn tree_next<'a, K, V>(it: &mut btree_map::Iter<'a, K, V>) -> Option<(&'a K, &'a V)> {
    it.next()
}
""")
    subprocess.run(['cargo', '+1.95.0', 'rustc', '-j4', '--offline', '--locked', '--release',
                    '--manifest-path', str(src/'bin/Cargo.toml'), '--target-dir', str(out),
                    '--', '-Clink-arg=-Wl,--emit-relocs', '-Ccodegen-units=4'], check=True)
