#!/usr/bin/env python3
"""RE-006 #3915: .eh_frame and .gcc_except_table data windows of order book functions.

Runs RE-002-node115-unwind-data-windows/register.py (its filling, checks and outputs, unchanged) on the records that
extract.py of this packet kept, with this packet as its home:

  records   work/i3915-unwind-data/extract/*.json
  shards    research/data-windows/orderbook-unwind-{eh-frame,gcc-except-table}.json

The compiled bytes are kept. The CIE pointer, pc_begin, the LSDA pointer and the type entries are computed from node
addresses, and the result must equal the node. The table address L is read from the node FDE, so the LSDA pointer only
repeats the node; the table itself is compared byte for byte.

  register.py                    packet files, both shards and their pins from the kept records
  register.py --check            recompute everything from the committed files
  register.py --refresh-owners   owners again from the registered .text windows
  register.py --self-test        corruption controls on the committed records
"""
import importlib.util
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
ROOT = next(p for p in HERE.parents if (p / 'AGENTS.md').is_file())
sys.dont_write_bytecode = True
SPEC = importlib.util.spec_from_file_location(
    'sweep_register', ROOT / 'research/work-items/RE-002-i11364-sweep-unwind-data-windows/register.py')
SWEEP = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(SWEEP)
R, self_test = SWEEP.R, SWEEP.self_test
R.HERE = HERE
R.EXTRACT = ROOT / 'work/i3915-unwind-data/extract'
R.PACKET = 'research/work-items/' + HERE.name
R.SHARDS = {'.eh_frame': 'research/data-windows/orderbook-unwind-eh-frame.json',
            '.gcc_except_table': 'research/data-windows/orderbook-unwind-gcc-except-table.json'}
R.TAGS = {'.eh_frame': 'orderbook-fde', '.gcc_except_table': 'orderbook-lsda'}
R.REGISTERED = ('.eh_frame', '.gcc_except_table')

if __name__ == '__main__':
    if '--self-test' in sys.argv:
        LAYOUT = R.Layout(R.unwind.load_target())
        self_test(LAYOUT, R.committed(LAYOUT, R.text_windows())[0])
    else:
        R.main()
