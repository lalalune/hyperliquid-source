#!/usr/bin/env python3
"""Compare every data object of the kept builds with node #115.

The builds are those of RE-002-i11364-unwind-sweep-abci-list/capture.py and those of recipes.tsv, made by the same script.

  capture.py --build [PACKET...]   the builds of recipes.tsv; objects in work/abci-list-objects/<packet>/
  capture.py [PACKET...]   work/abci-list-objects/<packet>/ -> work/dobj/captures/abci-list-<packet>.pickle
"""
import importlib.util
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
ROOT = next(p for p in HERE.parents if (p / 'AGENTS.md').is_file())
sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location('rerun', HERE.parent / 'RE-002-node115-data-objects-rerun/rerun.py')
rerun = importlib.util.module_from_spec(spec)
spec.loader.exec_module(rerun)



def build(wanted):
    spec = importlib.util.spec_from_file_location('builds', HERE.parent / 'RE-002-i11364-unwind-sweep-abci-list/capture.py')
    builds = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(builds)
    rows = [line.split('\t') for line in (HERE / 'recipes.tsv').read_text().splitlines()[1:]]
    builds.recipes = lambda _: [r for r in rows if not wanted or r[0] in wanted]
    builds.main(wanted)


if __name__ == '__main__':
    if sys.argv[1:2] == ['--build']:
        build(sys.argv[2:])
        raise SystemExit
    target = rerun.compare.Target(rerun.scan.Node())
    for folder in sorted((ROOT / 'work/abci-list-objects').iterdir()):
        if not sys.argv[1:] or folder.name in sys.argv[1:]:
            print(folder.name, rerun.capture('abci-list-' + folder.name, [folder], target), flush=True)
            target.index.clear()
