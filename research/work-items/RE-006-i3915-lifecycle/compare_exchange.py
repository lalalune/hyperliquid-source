"""Replay the extended #115 vectors using the repository Exchange test world.

Cash, stale positions and map printing are local to the copied test. Only
--without-owner mutates the copied Exchange source as a negative control.
"""
import argparse
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
SRC = ROOT / 'src'


def replace_once(source, original, replacement):
    if source.count(original) != 1:
        raise RuntimeError('test harness changed: ' + original)
    return source.replace(original, replacement)


def compare(temp, old_projection, without_owner):
    crate = SRC / 'exchange'
    shutil.copytree(crate / 'src', temp / 'src')
    if without_owner:
        queue = temp / 'src/perp_reduce_queue.rs'
        queue.write_text(replace_once(queue.read_text(), '        book.note_owner(user);', ''))
    shutil.copy(crate / 'Cargo.lock', temp)
    toml = (crate / 'Cargo.toml').read_text().replace('path = "../', f'path = "{SRC}/')
    (temp / 'Cargo.toml').write_text(toml)
    tests = temp / 'tests'
    tests.mkdir()
    (tests / 'data').symlink_to(crate / 'tests/data')
    source = (crate / 'tests/whole_call_115.rs').read_text()
    source = replace_once(source, 'let mut out = match f[0] {', '''let mut out = match f[0] {
            "position" => {
                let house = &mut self.ex.dex_registry.get_mut(registry::Pdi(0)).unwrap().clearinghouse;
                let account = house.funding.accounts.get_mut(&user(f[1])).unwrap();
                let pos = account.positions.get_mut(&ASSET.0).unwrap();
                assert_eq!(pos.size.abs(), 1000);
                pos.size = f[2].parse().unwrap();
                return vec![];
            }
            "cash" => {
                self.set_cash(user(f[1]), int(2) as i64);
                return vec![];
            }''')
    vectors = (HERE / 'exchange.tsv').read_text()
    if old_projection:
        # Compare the old boolean printer with the target length at event
        # payload +24, precisely the word the older packet called a flag.
        def legacy(line):
            if not line.startswith('event open '):
                return line
            count = 0 if line.endswith(' -') else len(line.split()) - 2
            return f'event open {count}'
        vectors = '\n'.join(map(legacy, vectors.splitlines())) + '\n'
    else:
        source = replace_once(source, '''let self_trade = done.statuses.iter().any(|s| s.status == 9);
        out.push(format!("event open {}", u8::from(self_trade)));''',
                              '''out.push(format!("event open {}", removal_map(&done.sweep.progress.removals)));''')
    source += '''
#[test]
fn lifecycle() {
    let (n, failed) = differences(include_str!("lifecycle.tsv"));
    assert_eq!(n, 222);
    println!("{} of {n} operations differ", failed.len());
    assert!(failed.is_empty(), "{}", failed.join("\\n"));
}
'''
    (tests / 'lifecycle.rs').write_text(source)
    (tests / 'lifecycle.tsv').write_text(vectors)
    env = os.environ.copy()
    # Temporary crate copies share a package identity. Keep their Cargo
    # artifacts private even when the caller exports CARGO_TARGET_DIR.
    env['CARGO_TARGET_DIR'] = str(temp / 'target')
    command = ['cargo', 'test', '--locked', '--offline', '--quiet', '--test', 'lifecycle',
               '--', 'lifecycle', '--exact', '--nocapture']
    return subprocess.run(command, cwd=temp, env=env, check=False).returncode


if __name__ == '__main__':
    ap = argparse.ArgumentParser()
    ap.add_argument('--old-projection', action='store_true')
    ap.add_argument('--without-owner', action='store_true')
    args = ap.parse_args()
    base = ROOT / 'work/lifecycle'
    base.mkdir(exist_ok=True, parents=True)
    with tempfile.TemporaryDirectory(dir=base) as tmp:
        raise SystemExit(compare(Path(tmp), args.old_projection, args.without_owner))
