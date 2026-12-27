#!/usr/bin/env python3
"""Capture every equal data object of finished harness builds, for the functions of the evm-rpc list of node #115.

Comparison and capture are those of RE-002-node115-data-objects-rerun/rerun.py. The builds of builds.tsv are made first, each with the command of the
packet that owns the harness; this script only reads their relocatable ELF objects. No node code and no harness program is run.

  capture.py DIR      DIR/<key>/ has the *.o files of a build; captures go to work/dobj/captures/erl-<key>.pickle
"""
import importlib.util
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.dont_write_bytecode = True


def main(folder):
    spec = importlib.util.spec_from_file_location('rerun', HERE.parent / 'RE-002-node115-data-objects-rerun/rerun.py')
    rerun = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(rerun)
    target = rerun.compare.Target(rerun.scan.Node())
    seen = set()
    for line in (HERE / 'builds.txt').read_text().splitlines():
        if not line.split():
            continue
        if len(line.split()) < 2:
            raise SystemExit('builds.txt line without a tag: %r' % line)
        tag = line.split()[1]
        if tag in seen:
            raise SystemExit('duplicate builds.txt tag: %s' % tag)
        seen.add(tag)
        print(tag, rerun.capture(tag, [Path(folder).resolve() / tag.removeprefix('erl-')], target), flush=True)
        target.index.clear()


if __name__ == '__main__':
    main(sys.argv[1])
