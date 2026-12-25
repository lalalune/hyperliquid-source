#!/usr/bin/env python3
"""RE-002 #11364: .eh_frame and .gcc_except_table data windows of functions that the unwind sweeps bound.

Runs RE-002-node115-unwind-data-windows/register.py (its filling, checks and outputs, unchanged) on the records that
extract.py of this packet kept, with this packet as its home and with both sections registered:

  records   work/sweep-unwind-data/extract/*.json
  shards    research/data-windows/sweep-unwind-{eh-frame,gcc-except-table}.json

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
ROOT = HERE.parents[2]
sys.dont_write_bytecode = True
SPEC = importlib.util.spec_from_file_location(
    'unwind_register', ROOT / 'research/work-items/RE-002-node115-unwind-data-windows/register.py')
R = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(R)
R.HERE = HERE
R.EXTRACT = ROOT / 'work/sweep-unwind-data/extract'
R.PACKET = 'research/work-items/' + HERE.name
R.SHARDS = {'.eh_frame': 'research/data-windows/sweep-unwind-eh-frame.json',
            '.gcc_except_table': 'research/data-windows/sweep-unwind-gcc-except-table.json'}
R.TAGS = {'.eh_frame': 'sweep-fde', '.gcc_except_table': 'sweep-lsda'}
R.REGISTERED = ('.eh_frame', '.gcc_except_table')


def self_test(layout, rows):
    """Each changed input must give other bytes than the node has."""
    fde = next(r for r in rows if r[0] == '.eh_frame' and layout.target.fdes[r[3]]['lsda'])
    typed = next((r for r in rows if r[0] == '.gcc_except_table' and r[5]), None)
    _, va, blob, start, _, fields = fde
    node, compiled = layout.target.fdes[start], bytearray(blob)
    for field in fields:
        offset, _, _, value = field.split(':')
        R.put(compiled, int(offset), int(value))
    cie = int(fields[0].split(':')[2], 16)
    want = layout.bytes('.eh_frame', va, len(blob))
    fill = R.fill_fde
    R.unwind.require(fill(compiled, va, start, cie, node['lsda']) == want, 'the unchanged record differs')
    flipped = bytearray(compiled)
    flipped[-1] ^= 1
    cases = {'function start one byte later': fill(compiled, va, start + 1, cie, node['lsda']),
             'another CIE': fill(compiled, va, start, next(c for c in layout.cies if c != cie), node['lsda']),
             'table four bytes later': fill(compiled, va, start, cie, node['lsda'] + 4),
             'compiled record without filled fields': bytes(compiled),
             'last call-frame byte flipped': fill(flipped, va, start, cie, node['lsda'])}
    for name, got in cases.items():
        R.unwind.require(got != want, f'control accepted: {name}')
        print(f'control: {name}: rejected')
    if typed:
        _, va, blob, _, _, fields = typed
        entries = [(int(f.split(':')[0]), int(f.split(':')[2], 16)) for f in fields]
        want = layout.bytes('.gcc_except_table', va, len(blob))
        R.unwind.require(R.fill_lsda(blob, va, entries) == want, 'the unchanged table differs')
        R.unwind.require(R.fill_lsda(blob, va, [(at, slot + 8) for at, slot in entries]) != want, 'control: slot')
        print('control: type entry bound to the next slot: rejected')


if __name__ == '__main__':
    if '--self-test' in sys.argv:
        LAYOUT = R.Layout(R.unwind.load_target())
        self_test(LAYOUT, R.committed(LAYOUT, R.text_windows())[0])
    else:
        R.main()
