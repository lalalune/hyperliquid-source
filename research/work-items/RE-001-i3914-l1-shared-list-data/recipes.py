#!/usr/bin/env python3
"""Build the harnesses of recipes.tsv and keep every equal data object and the ELF objects, for the functions of the l1-shared list.

Driver, comparison and captures are those of RE-002-node115-data-objects-recipes/recipes.py; only recipes.tsv differs. `{}` in a command is
a new directory work/dv-<build>. Nothing is fetched, and no node code or harness program is run.

  recipes.py [NAME...]              captures in work/dobj/captures/<name>.pickle, objects in work/l1l-objects/<name>/
  recipes.py --tail DIR CRATE FILE TAIL
                          copy a harness crate to DIR and add tails/TAIL.rs to FILE, so that the matched function is not the last one of its
                          object: LLVM pads the last FDE of an object to eight bytes and every other to four
"""
import importlib.util
from pathlib import Path
import shutil
import sys
import types

HERE = Path(__file__).resolve().parent
ITEMS = HERE.parent
sys.dont_write_bytecode = True


def keep_and_remove(out, **_):
    """In place of shutil.rmtree in the driver: copy the relocatable ELF objects of a build, then delete it."""
    out = Path(out)
    kept = ITEMS.parents[1] / 'work/l1l-objects' / out.name.removeprefix('dv-')
    shutil.rmtree(kept, ignore_errors=True)
    kept.mkdir(parents=True)
    for i, path in enumerate(sorted(out.rglob('*.o'))):
        with path.open('rb') as handle:
            head = handle.read(17)
        if head[:4] == b'\x7fELF' and head[16] == 1:
            shutil.copyfile(path, kept / f'{i:05d}-{path.name[-120:]}')
    shutil.rmtree(out, ignore_errors=True)


def load(path):
    spec = importlib.util.spec_from_file_location('loaded_' + path.stem, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def tail(out, crate, name, text):
    shutil.copytree(ITEMS / crate, out)
    path = Path(out) / name
    path.write_text(path.read_text() + (HERE / f'tails/{text}.rs').read_text())


if __name__ == '__main__' and sys.argv[1:2] == ['--tail']:
    tail(*sys.argv[2:])
elif __name__ == '__main__':
    driver = load(ITEMS / 'RE-002-node115-data-objects-recipes/recipes.py')
    driver.HERE = HERE
    driver.shutil = types.SimpleNamespace(rmtree=keep_and_remove)
    driver.main(sys.argv[1:])
