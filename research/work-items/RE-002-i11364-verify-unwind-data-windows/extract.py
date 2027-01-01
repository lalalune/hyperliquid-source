#!/usr/bin/env python3
"""RE-002 #11364: keep the unwind records that the builds of verify.py packets give.

Many packets compare their functions in a verify.py that builds a harness (`verify.py --rebuild`) and commits only the
call-frame program, the augmentation and the table. This script runs the same build, the packet's own rebuild() with the
flags in its cases.json, and stores the whole records of the objects through the matcher of
RE-002-i11364-sweep-unwind-data-windows/extract.py: a compiled function counts for a window when its record has the
window's hash, its size is the window's, its code is equal outside relocation fields, and at least 8 code bytes lie
outside them. Every registered window without a record is wanted, not only those of the packet that is built.

  extract.py plan                          packets with such a verify.py and an open function, as OUT/list.txt
  extract.py packets LIST [I/N [JOBS]]     build them; one shared target folder for each shard

rebuild() is used with two changes: the target folder is shared, so that packets with the same dependencies build them
once, and cargo gets JOBS jobs. Neither changes a compiler argument.
Records go to work/verify-unwind-data/extract/. CARGO_HOME may name a folder with more package archives. Builds are
offline: a missing package is written to the log and nothing is downloaded. The node is only parsed.
"""
import glob
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import sys

HERE = Path(__file__).resolve().parent
ITEMS, ROOT = HERE.parent, HERE.parents[2]
sys.dont_write_bytecode = True
OUT = ROOT / 'work/verify-unwind-data'
SPEC = importlib.util.spec_from_file_location('sweep_extract', ITEMS / 'RE-002-i11364-sweep-unwind-data-windows/extract.py')
sweep = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(sweep)
FOLDER, JOBS = '/ HERE.name / name', "'-j4'"


def plan(target):
    wanted, rows = set(sweep.wanted_starts(target)), []
    for script in sorted(ITEMS.glob('*/verify.py')):
        text, records = script.read_text(errors='replace'), script.parent / 'records.json'
        if 'def rebuild(' not in text or FOLDER not in text or JOBS not in text or not records.is_file():
            continue
        starts = {int(m['address'], 16) for m in json.loads(records.read_text()).get('models', [])}
        if starts & wanted:
            rows.append((-len(starts & wanted), script.parent.name))
    (OUT / 'list.txt').write_text(''.join(f'{name}\n' for _, name in sorted(rows)))
    print(len(rows), 'packets')


def objects(folder):
    """Objects of the final crate, the only one that rebuild() compiles with -Csave-temps."""
    found = sorted(glob.glob(f'{folder}/release/deps/*.rcgu.o')) + sorted(glob.glob(f'{folder}/release/examples/*.rcgu.o'))
    blobs = sorted(Path(path).read_bytes() for path in found)
    for path in sorted(glob.glob(f'{folder}/release/*/*.rcgu.*')):
        os.remove(path)
    return blobs


def build(keeper, name, folder, jobs):
    """Every build of one packet. Returns what failed."""
    script, failed = ITEMS / name / 'verify.py', []
    text = script.read_text().replace(FOLDER, '').replace(JOBS, f"'-j{jobs}'")
    packet = {'__name__': 'packet', '__file__': str(script)}
    exec(compile(text, str(script), 'exec'), packet)
    for variant in packet['builds']():
        objects(folder)
        try:
            packet['rebuild'](variant, str(folder))
        except SystemExit as stop:
            missing = re.search(r'failed to (?:download|select)[^\n]*|no matching package[^\n]*|error[^\n]*', str(stop))
            failed.append(f'{variant}: {missing.group(0) if missing else str(stop)[:200]}')
            if 'build failed' in str(stop):
                continue
        label = f'research/work-items/{name} (verify.py {variant})'
        keeper.keep(label, keeper.readable(label, objects(folder)))
    return failed


def packets(target, names, shard, jobs):
    index, count = map(int, shard.split('/'))
    keeper, folder = sweep.Keeper(target), OUT / f'target-{index}'
    os.environ.update(CARGO_NET_OFFLINE='true', CARGO_BUILD_JOBS=jobs)
    with (OUT / f'log-{index}.tsv').open('a') as log:
        for name in names[index::count]:
            try:
                note = '; '.join(build(keeper, name, folder, jobs)) or 'ok'
            except Exception as error:  # a packet of another form must not stop the rest
                note = f'not run: {error!r}'
            print(name, note, sep='\t', file=log, flush=True)
            if folder.exists() and sum(p.stat().st_size for p in sorted(folder.rglob('*')) if p.is_file()) > 6e9:
                shutil.rmtree(folder)


def main():
    if len(sys.argv) < 2 or sys.argv[1] not in ('plan', 'packets'):
        sys.exit(__doc__)
    OUT.mkdir(parents=True, exist_ok=True)
    sweep.OUT = OUT
    target = sweep.unwind.load_target()
    if sys.argv[1] == 'plan':
        return plan(target)
    more = sys.argv[3:] + ['0/1', '4'][len(sys.argv) - 3:]
    return packets(target, Path(sys.argv[2]).read_text().split(), *more)


if __name__ == '__main__':
    main()
