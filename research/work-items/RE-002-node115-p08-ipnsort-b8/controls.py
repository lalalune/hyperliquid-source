#!/usr/bin/env python3
"""Controls: the probe at other codegen-unit counts, compared with node 115's ipnsort at 0x5bd0a80.

  python3 -B controls.py DIR [UNITS ...]   build the probe into DIR/cuN for each N (default 1 2 3) and report

For each build it prints the length of the ipnsort function, how many bytes outside its relocation fields differ from
the node, whether it reloads the comparison-closure pointer into r8 for quicksort (mov r8,[rsp]) and how many movups
store opcodes (0f 11) the body holds (the vectorised row swap). Static only: nothing is run.
"""
import json
import os
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import rebuild  # noqa: E402

START, END = 0x5bd0a80, 0x5bd0dd5


def build(directory, units):
    env = {**os.environ, 'CARGO_TARGET_DIR': str(directory), 'CARGO_INCREMENTAL': '0',
           'CARGO_PROFILE_RELEASE_CODEGEN_UNITS': str(units),
           'RUSTFLAGS': '-Csymbol-mangling-version=v0 -Csave-temps'}
    subprocess.run(['cargo', '+1.95.0', 'build', '--release', '--locked', '--bins'], cwd=HERE, env=env, check=True,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def main():
    base = Path(sys.argv[1]).resolve()
    target = rebuild.insert.Target()
    node = target.body(START)
    assert len(node) == END-START
    for units in [int(u) for u in sys.argv[2:]] or [1, 2, 3]:
        directory = base/('cu%d' % units)
        build(directory, units)
        built = rebuild.ops.functions(directory)
        names = [n for n in built if rebuild.kind(n) == 'ipnsort']
        for name in names:
            code, links = built[name][:2]
            masked = {i for r in links for i in range(r[0], r[0]+4)}
            differ = sum(1 for i, (a, b) in enumerate(zip(code, node)) if i not in masked and a != b)
            print(json.dumps(dict(codegen_units=units, symbol=name, length=len(code), node_length=len(node),
                                  differing_bytes_outside_relocations=differ if len(code) == len(node) else None,
                                  movups_store_opcodes=code.count(bytes.fromhex('0f11')),
                                  reloads_closure_from_stack=bytes.fromhex('4c8b0424') in code,
                                  relocations=len(links))))


if __name__ == '__main__':
    main()
