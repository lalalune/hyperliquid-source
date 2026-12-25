#!/usr/bin/env python3
"""Build the harnesses of recipes.tsv offline and keep the bytes of every equal data object.

The runner, the comparison and the captures are those of RE-002-node115-data-objects-recipes. This script only prepares the
environment: a private CARGO_HOME (cargo_home.py) and a compiler wrapper (remap.sh) that names each vendored crate directory as the
node does. Nothing is fetched, and no node code or harness program is run.

  run.py [NAME...]     results in work/dobj/captures/<name>[.<directory>].pickle; rows that have a result already are left out
"""
import importlib.util
import os
from pathlib import Path
import shutil
import subprocess
import sys
import time

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('recipes', HERE.parent / 'RE-002-node115-data-objects-recipes/recipes.py')
recipes = importlib.util.module_from_spec(spec)
spec.loader.exec_module(recipes)
ROOT = HERE.parents[2]
FORKS = {'hyper-0.14.16': 'hyper-fork', 'hyper-tls-0.5.0': 'hyper-tls-fork', 'bincode-1.3.3': 'bincode-fork',
         'revm-precompile-36.0.3': 'revm-precompile'}     # crates.io base of a z_forks directory


def environment():
    sys.path.insert(0, str(HERE.parent / 'RE-002-node115-data-objects'))
    import build
    names, home = build.crate_directories(), ROOT / 'work/ch'
    rows = []
    for path in sorted((home / 'registry/cache').glob('*/*.crate')):
        package = path.name[:-6]
        name = package.rsplit('-', 1)[0] if package not in names else package
        while name not in names and '-' in name and package != name:      # versions such as 1.0.0-rc.1
            name = name.rsplit('-', 1)[0]
        if package in FORKS:
            rows.append(f'{package}\tz_forks/{FORKS[package]}\n')
        elif name in names:
            rows.append(f'{package}\t{build.VENDOR}{name}\n')
    table = ROOT / 'work/remap.tsv'
    table.write_text(''.join(rows))
    os.environ.update(CARGO_HOME=str(home), REMAP_TABLE=str(table), RUSTC_WRAPPER=str(HERE / 'remap.sh'))


def one(tag, objects, command, target):
    """Run one recipe in a directory on /dev/shm (the shared disk is nearly full), which work/dv-<tag> points to."""
    out, store, start = ROOT / f'work/dv-{tag}', Path(f'/dev/shm/i11363-{tag}'), time.time()
    store.mkdir()
    out.symlink_to(store)
    try:
        run = subprocess.run(['bash', '-c', command.replace('{}', f'work/dv-{tag}')], cwd=ROOT, capture_output=True, text=True,
                             env=dict(os.environ, JOBS=os.environ.get('JOBS', '4'), CARGO_BUILD_JOBS=os.environ.get('JOBS', '4'), CARGO_NET_OFFLINE='true'))
        # a recipe that stops at its final link has written its objects before
        size = sum(p.stat().st_size for p in store.rglob('*') if p.is_file() and not p.is_symlink()) >> 20
        print(tag, 'status', run.returncode, f'{time.time() - start:.0f}s {size} MiB', flush=True)
        paths = sorted({p for pattern in objects.split(',') for p in store.glob(pattern) if p.is_dir()})
        for path in paths:
            part = [p for p in path.relative_to(store).parts if p not in ('o', 'release', 'deps', rerun.build.TRIPLE)]
            name = tag if len(paths) == 1 else '.'.join([tag, *part])
            print(' ', name, rerun.capture(name, [path], target), flush=True)
            target.index.clear()
        if run.returncode or not paths:
            at = run.stderr.find('error')
            print('  STDERR', repr(run.stderr[max(at, 0):][:700]), flush=True)
    finally:
        out.unlink()
        shutil.rmtree(store, ignore_errors=True)


if __name__ == '__main__':
    environment()
    rerun = recipes.load(HERE.parent / 'RE-002-node115-data-objects-rerun/rerun.py', 'rerun')
    rerun.build.WORK.mkdir(parents=True, exist_ok=True)
    comparison = rerun.compare.Target(rerun.scan.Node())
    done = {p.name[:-7] for p in rerun.OUT.glob('*.pickle')}
    for line in (HERE / 'recipes.tsv').read_text().splitlines()[1:]:
        row = line.split('\t')
        if (sys.argv[1:] and row[0] not in sys.argv[1:]) or any(d == row[0] or d.startswith(row[0] + '.') for d in done):
            continue
        try:
            one(*row, comparison)
        except Exception as error:
            print(row[0], 'FAILED', type(error).__name__, str(error)[-300:], flush=True)
