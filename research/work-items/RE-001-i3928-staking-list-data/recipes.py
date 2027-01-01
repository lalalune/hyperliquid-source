#!/usr/bin/env python3
"""Build the harnesses of recipes.tsv, keep their relocatable objects, and compare every data object with node #115.

The comparison and the captures are those of RE-002-node115-data-objects-rerun. In a command `{}` is a new directory work/dv-<build>. gsed.py
stands in for GNU sed on another host. Nothing is fetched, and no node code or harness program is run.

  recipes.py --build [NAME...]     build; objects in work/staking-list-objects/<name>/
  recipes.py --capture [NAME...]   captures of the kept objects in work/dobj/captures/<name>.pickle
"""
import importlib.util
import os
from pathlib import Path
import shutil
import subprocess
import sys
import time

HERE = Path(__file__).resolve().parent
ITEMS = HERE.parent
ROOT = next(p for p in HERE.parents if (p / 'AGENTS.md').is_file())
KEPT = ROOT / 'work/staking-list-objects'
sys.dont_write_bytecode = True


def recipes(wanted):
    for line in (HERE / 'recipes.tsv').read_text().splitlines()[1:]:
        tag, objects, command = line.split('\t')
        if not wanted or tag in wanted:
            yield tag, objects.split(','), command


def build(wanted):
    env = dict(os.environ, JOBS='4', CARGO_BUILD_JOBS='4', CARGO_NET_OFFLINE='true', CARGO_INCREMENTAL='0',
               CARGO_BUILD_TARGET='x86_64-unknown-linux-gnu', CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER='/usr/bin/true')
    head = f'sed() {{ python3 -B {HERE}/gsed.py "$@"; }}; export -f sed; set -e; N=$(basename {{}}); '
    for tag, patterns, command in recipes(wanted):
        out, kept, start = ROOT / f'work/dv-{tag}', KEPT / tag, time.time()
        shutil.rmtree(kept, ignore_errors=True)
        out.mkdir()
        # The allocator's C library is not built: its archive is empty and no object of it is used.
        (out / 'libjemalloc.a').write_bytes(b'!<arch>\n')
        run = subprocess.run(['bash', '-c', (head + command).replace('{}', f'work/dv-{tag}')], cwd=ROOT, capture_output=True, text=True,
                             env=dict(env, JEMALLOC_OVERRIDE=str(out / 'libjemalloc.a')))
        kept.mkdir(parents=True)
        n = 0
        for path in sorted({p for pattern in patterns for d in sorted(out.glob(pattern)) for p in sorted(d.rglob('*.o'))}):
            with path.open('rb') as handle:
                first = handle.read(17)
            if first[:4] == b'\x7fELF' and first[16] == 1:
                shutil.copyfile(path, kept / f'{n:05d}-{path.name[-120:]}')
                n += 1
        shutil.rmtree(out, ignore_errors=True)
        print(tag, 'status', run.returncode, f'{time.time() - start:.0f}s', n, 'objects', '' if n else repr(run.stderr[-900:]), flush=True)


def capture(wanted):
    spec = importlib.util.spec_from_file_location('rerun', ITEMS / 'RE-002-node115-data-objects-rerun/rerun.py')
    rerun = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(rerun)
    target = rerun.compare.Target(rerun.scan.Node())
    for tag, _, _ in recipes(wanted):
        print(tag, rerun.capture(tag, [KEPT / tag], target), flush=True)
        target.index.clear()


if __name__ == '__main__':
    mode = {'--build': build, '--capture': capture}.get((sys.argv + [''])[1])
    if not mode:
        raise SystemExit(__doc__)
    mode(sys.argv[2:])
