#!/usr/bin/env python3
"""Build the harnesses behind the l1-shared windows by the recipes of their own packets and keep every equal data object.

The driver, the comparison and the captures are those of RE-002-node115-data-objects-recipes/recipes.py. Only recipes.tsv
differs. `{}` in a command is a new directory work/dv-<build>. Nothing is fetched and no node code is run. The ELF objects are
also kept in work/l1s-objects/<build>/, for unwind/register.py.

  recipes.py [NAME...]        build and capture; results in work/dobj/captures/<name>[.<directory>].pickle
  recipes.py --tail DIR HARNESS FILE...
                              copy a harness to DIR/a/h and add two functions to each FILE (FILE@MODULE: to a module in
                              it; FILE!: with plain symbol names, which sort behind the mangled ones), so that the
                              matched function is not the last one of its object. LLVM pads the last FDE of an object
                              to eight bytes and every other to four.
  recipes.py --user-usd DIR   run the build of RE-008-i3926-user-usd/verify.py and keep its objects in DIR
"""
import contextlib
import importlib.util
from pathlib import Path
import shutil
import sys
import tempfile
import types

HERE = Path(__file__).resolve().parent


def load(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


# FDEs are ordered by CIE first, so there is one function without and one with a landing pad.
TAIL = """
#[used]
static ZZ_TAIL_USED: (fn(&mut u64), fn(fn(&[u64]))) = (zz_tail_plain, zz_tail_unwind);
#[inline(never)]
fn zz_tail_plain(x: &mut u64) {
    *x = x.rotate_left(7) ^ 1;
}
#[inline(never)]
fn zz_tail_unwind(f: fn(&[u64])) {
    let v = vec![1, 2, 3];
    f(&v);
}
"""


def tail(out, harness, files):
    copy = Path(out) / 'a/h'          # as deep as a harness in a packet, for its relative dependency paths
    shutil.copytree(HERE.parent / harness, copy)
    for place in dict.fromkeys(files):
        name, _, module = place.rstrip('!').partition('@')
        added = TAIL.replace('#[inline', '#[no_mangle]\n#[inline') if place.endswith('!') else TAIL
        text = (copy / name).read_text()
        head = f'mod {module} {{\n'
        if module and text.count(head) != 1:
            raise SystemExit(f'{name}: no module {module}')
        text = text.replace(head, head + added) if module else text + added
        (copy / name).write_text(text)


def keep_and_remove(out, **_):
    """Stands in for shutil.rmtree in the driver: copy the relocatable ELF objects of a build, then delete it."""
    out = Path(out)
    kept = HERE.parents[2] / 'work/l1s-objects' / out.name.removeprefix('dv-')
    shutil.rmtree(kept, ignore_errors=True)
    kept.mkdir(parents=True)
    for i, path in enumerate(sorted(out.rglob('*.o'))):
        with path.open('rb') as handle:
            head = handle.read(17)
        if head[:4] != b'\x7fELF' or head[16] != 1:
            continue
        shutil.copyfile(path, kept / f'{i:05d}-{path.name[-120:]}')
    shutil.rmtree(out, ignore_errors=True)


if __name__ == '__main__':
    if sys.argv[1:2] == ['--tail']:
        tail(sys.argv[2], sys.argv[3], sys.argv[4:])
    elif sys.argv[1:2] == ['--user-usd']:
        out = sys.argv.pop()
        sys.argv.pop()
        tempfile.TemporaryDirectory = lambda **_: contextlib.nullcontext(out)
        load(HERE.parent / 'RE-008-i3926-user-usd/verify.py', 'user_usd')
    else:
        driver = load(HERE.parent / 'RE-002-node115-data-objects-recipes/recipes.py', 'recipes_driver')
        driver.HERE = HERE
        driver.shutil = types.SimpleNamespace(rmtree=keep_and_remove)
        driver.main(sys.argv[1:])
