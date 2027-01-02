#!/usr/bin/env python3
"""Controls: the probe at other LLVM inline thresholds and with a single IntoIter user, against node 115's 0x5b0e1b0.

  python3 -B controls.py DIR   build each variant into DIR/<name> and report

For each build it prints the length of the array::Guard drop, how many bytes outside its relocation fields differ
from the node (only when the lengths agree), and whether the body still calls the BTreeMap Drop::drop (the tree arm
not inlined). Static only: nothing is run.
"""
import json
import os
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import rebuild  # noqa: E402

START, END = 0x5b0e1b0, 0x5b0e27f
VARIANTS = [('t300', '-Cllvm-args=-inline-threshold=300'), ('t225', '-Cllvm-args=-inline-threshold=225'),
            ('default', ''), ('t300-single-user', '-Cllvm-args=-inline-threshold=300 --cfg single_user')]


def build(directory, flags):
    env = {**os.environ, 'CARGO_TARGET_DIR': str(directory), 'CARGO_INCREMENTAL': '0',
           'RUSTFLAGS': ('-Csymbol-mangling-version=v0 -Csave-temps '+flags).strip()}
    subprocess.run(['cargo', '+1.95.0', 'build', '--release', '--locked', '--bins'], cwd=HERE, env=env, check=True,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def main():
    base = Path(sys.argv[1]).resolve()
    rebuild.rows.MINIMUM = 1  # the failing variants are shorter than the rows packet's 150-byte floor
    target = rebuild.insert.Target()
    node = target.body(START)
    if not (len(node) == END-START):
        raise AssertionError()
    for name, flags in VARIANTS:
        directory = base/name
        build(directory, flags)
        built = rebuild.ops.functions(directory)
        for symbol in sorted(n for n in built if 'array5Guard' in n):
            code, links = built[symbol][:2]
            masked = {i for r in links for i in range(r[0], r[0]+4)}
            differ = sum(1 for i, (a, b) in enumerate(zip(code, node)) if i not in masked and a != b)
            print(json.dumps(dict(variant=name, length=len(code), node_length=len(node),
                                  differing_bytes_outside_relocations=differ if len(code) == len(node) else None,
                                  calls_btreemap_drop=any('5btree3map' in l[3] and '4drop' in l[3] and 'IntoIter' not in l[3]
                                                         for l in links),
                                  relocations=len(links))))


if __name__ == '__main__':
    main()
