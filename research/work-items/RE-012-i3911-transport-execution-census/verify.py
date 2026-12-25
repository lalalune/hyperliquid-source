#!/usr/bin/env python3
"""Which of the 248 transport functions of node #115 (#3911) have run in an emulation packet.

The method is that of RE-005-i3907-codec-execution-census: a function counts when a verifier interpreted at least one of
its instructions from the unmodified bytes of #115 and exited 0. This script only gives it the transport list.

  verify.py                 check executed.tsv and functions.tsv against the binary, with two controls
  verify.py --trace SCRIPT  run one verifier again and require its recorded rows
  verify.py --add SCRIPT... trace verifiers and add or replace their rows
"""
import csv
import importlib.util
from pathlib import Path

HERE = Path(__file__).resolve().parent
ITEMS = HERE.parent
spec = importlib.util.spec_from_file_location('codec_census', ITEMS / 'RE-005-i3907-codec-execution-census/verify.py')
census = importlib.util.module_from_spec(spec)
spec.loader.exec_module(census)
plain_trace = census.trace


def inventory():
    with (ITEMS / 'RE-012-i3911-transport-identity-closure/functions.tsv').open() as f:
        return [(int(r['start'], 16), int(r['start'], 16) + int(r['bytes']), 'transport', '-') for r in csv.DictReader(f, delimiter='\t')]


def trace(script, out, *args):
    """trace_run.py stays in the folder of the first census."""
    census.HERE = ITEMS / 'RE-005-i3907-codec-execution-census'
    try:
        return plain_trace(script, out, *args)
    finally:
        census.HERE = HERE


census.HERE, census.inventory, census.trace = HERE, inventory, trace

if __name__ == '__main__':
    raise SystemExit(census.main())
