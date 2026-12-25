#!/usr/bin/env python3
"""RE-006 #3915: .eh_frame_hdr search-table entries of this packet's FDEs.

Runs RE-002-i11364-elf-layout-data-w2-eh-frame-hdr/register.py unchanged with this packet's records.tsv as its only
input. An entry is (initial_location - H, fde_address - H) for an FDE inside a registered raw-equal .eh_frame window,
with initial_location decoded from the source bytes of that window and equal to the start of a registered .text
window. The 8 bytes must equal the node's slot that names the FDE. Files go to hdr/.

  hdr.py              import
  hdr.py --check      verify every committed entry against the node again
  hdr.py --self-test  the corruption controls of that script on these entries
"""
import importlib.util
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
ROOT = next(p for p in HERE.parents if (p / 'AGENTS.md').is_file())
sys.dont_write_bytecode = True
SPEC = importlib.util.spec_from_file_location(
    'w2_register', ROOT / 'research/work-items/RE-002-i11364-elf-layout-data-w2-eh-frame-hdr/register.py')
W2 = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(W2)
W2.HERE = HERE / 'hdr'
W2.PACKET = f'research/work-items/{HERE.name}/hdr'
W2.SHARD = 'research/data-windows/orderbook-unwind-eh-frame-hdr.json'
W2.INPUTS = (f'research/work-items/{HERE.name}',)
BUILD = W2.build


def build(*args):
    files, shard = BUILD(*args)
    return files, shard.replace('"id":"node115-elf-layout-w2-hdr-', '"id":"node115-orderbook-unwind-hdr-')


W2.build = build

if __name__ == '__main__':
    W2.HERE.mkdir(exist_ok=True)
    W2.main()
