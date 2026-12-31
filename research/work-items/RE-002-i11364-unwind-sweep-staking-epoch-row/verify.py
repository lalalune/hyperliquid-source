#!/usr/bin/env python3
"""Compare the kept unwind record with node #115, without a build, and refuse changed records. `--write` writes results.tsv. Nothing is run. New code, MIT."""
import importlib.util
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location('staking_last_verify', HERE.parent / 'RE-002-i11364-unwind-sweep-staking-last/verify.py')
last = importlib.util.module_from_spec(spec)
spec.loader.exec_module(last)
last.HERE, last.SOURCES = HERE, {'cme': 'RE-001-i3929-pretty-cme-row/probe.rs'}


def main():
    if sys.argv[1:] not in ([], ['--write']):
        raise SystemExit(__doc__)
    target, rows = last.uc.load_target(), last.compiled()
    text = last.table(rows, target)
    if '--write' in sys.argv:
        (HERE / 'results.tsv').write_text(text)
    last.require((HERE / 'results.tsv').read_text() == text, 'results.tsv')
    print(text, end='')
    print('changed unwind records refused', last.unwind_controls(rows, target))
    return text


if __name__ == '__main__':
    main()
