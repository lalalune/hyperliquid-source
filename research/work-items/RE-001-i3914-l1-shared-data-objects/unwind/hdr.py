#!/usr/bin/env python3
""".eh_frame_hdr search-table entries of the FDEs that register.py of this directory registers.

Runs RE-002-i11364-elf-layout-data-w2-eh-frame-hdr/register.py unchanged with records.tsv as its only input.

  hdr.py              import
  hdr.py --check      verify every committed entry against the node again
  hdr.py --self-test  the corruption controls of that script on these entries
"""
import importlib.util
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[3]
sys.dont_write_bytecode = True
SPEC = importlib.util.spec_from_file_location(
    'w2_register', ROOT / 'research/work-items/RE-002-i11364-elf-layout-data-w2-eh-frame-hdr/register.py')
W2 = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(W2)
PACKET = HERE.relative_to(ROOT).as_posix()
W2.HERE = HERE / 'hdr'
W2.PACKET = f'{PACKET}/hdr'
W2.SHARD = 'research/data-windows/fp-l1-shared-i3914-unwind-eh-frame-hdr.json'
W2.INPUTS = (PACKET,)
BUILD = W2.build


def build(*args):
    files, shard = BUILD(*args)
    return files, shard.replace('"id":"node115-elf-layout-w2-hdr-', '"id":"node115-i3914-unwind-hdr-')


W2.build = build

if __name__ == '__main__':
    W2.HERE.mkdir(exist_ok=True)
    W2.main()
