#!/usr/bin/env python3
"""RE-002 #11364 elf-layout-data w11: .gcc_except_table catch-up from more rebuild packets.

MIT. The w1 method (RE-002-i11364-elf-layout-data-w1-lsda/register.py), run unchanged with this
packet's own folder, shard and window ids, over the exception tables that more unwind rebuild
packets extracted from rustc 1.95.0 objects and checked but did not register: their records.tsv
and lsda.bin rows of section .gcc_except_table. Tables that any other shard already holds (w1,
w3, w4, w6, w10 and the input packets' own shards) are left out. Nothing is read from the node
except to compare and to place the type entries (D - P, D the recorded DW.ref slot).

  register.py              import -> lsda.bin, records.tsv, summary.json, shard and pins
  register.py --check      verify every committed table against the node again
  register.py --self-test  the w1 corruption controls on this packet's tables
"""
import importlib.util
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location(
    'w1_register', ROOT / 'research/work-items/RE-002-i11364-elf-layout-data-w1-lsda/register.py')
W1 = importlib.util.module_from_spec(spec)
spec.loader.exec_module(W1)

W1.HERE = HERE
W1.PACKET = 'research/work-items/' + HERE.name
W1.SHARD = 'research/data-windows/elf-layout-data-w11-lsda.json'
W1.INPUTS = ('research/work-items/RE-011-i3918-evm-unwind-data-windows',
             'research/work-items/RE-007-i3920-dex-registry-unwind-data-windows',
             'research/work-items/RE-002-i11364-sweep-unwind-data-windows',
             'research/work-items/RE-002-node115-unwind-data-windows',
             'research/work-items/RE-011-i3922-evm-rpc-unwind-data-windows')
_build = W1.build


def build(*args):
    files, shard = _build(*args)
    return files, shard.replace('"id":"node115-elf-layout-w1-lsda-', '"id":"node115-elf-layout-w11-lsda-')


W1.build = build
_self_test = W1.self_test


def self_test(layout, windows, rows):
    """The w1 controls. No table here has a type entry, so the moved-DW.ref-slot control runs on the
    first w1 table that has one (same verify(), same node)."""
    if not any(r[4] for r in rows):
        W1.HERE = ROOT / 'research/work-items/RE-002-i11364-elf-layout-data-w1-lsda'
        try:
            rows = rows + [next(r for r in W1.read_committed() if r[4])]
        finally:
            W1.HERE = HERE
    _self_test(layout, windows, rows)


W1.self_test = self_test

if __name__ == '__main__':
    W1.main()
