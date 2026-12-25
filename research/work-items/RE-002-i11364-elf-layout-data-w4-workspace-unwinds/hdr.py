#!/usr/bin/env python3
"""RE-002 #11364 elf-layout-data w4: .eh_frame_hdr search-table entries of this packet's FDEs.

MIT. The method is RE-002-i11364-elf-layout-data-w2-eh-frame-hdr/register.py, run unchanged with
this packet's records.tsv as its only input and its own shard, so the w2 shard is not rewritten.
An entry is (initial_location - H, fde_address - H) for an FDE that lies inside a registered
raw-equal .eh_frame window, with initial_location decoded from that window's source bytes and
equal to the start of a registered .text window. The 8 bytes must equal the node's slot that names
the FDE. Files go to hdr/ (hdr.bin, entries.tsv, summary.json).

  hdr.py              import
  hdr.py --check      verify every committed entry against the node again
  hdr.py --self-test  the w2 corruption controls on these entries
"""
import importlib.util
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location(
    'w2_register', ROOT / 'research/work-items/RE-002-i11364-elf-layout-data-w2-eh-frame-hdr/register.py')
W2 = importlib.util.module_from_spec(spec)
spec.loader.exec_module(W2)

W2.HERE = HERE / 'hdr'
W2.PACKET = 'research/work-items/' + HERE.name + '/hdr'
W2.SHARD = 'research/data-windows/elf-layout-data-w4-eh-frame-hdr.json'
W2.INPUTS = ('research/work-items/' + HERE.name,)
_build = W2.build


def build(*args):
    files, shard = _build(*args)
    return files, shard.replace('"id":"node115-elf-layout-w2-hdr-', '"id":"node115-elf-layout-w4-hdr-')


W2.build = build

if __name__ == '__main__':
    W2.HERE.mkdir(exist_ok=True)
    W2.main()
