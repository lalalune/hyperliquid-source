#!/usr/bin/env python3
"""What the seven points of the identity bar still miss for the functions that inventory.tsv counts, beside unwind.tsv, data.tsv and calls.tsv. See README.md.

  gate.py --check    find every data operand of the counted windows again in #115 and compare it with operands.tsv; recount gate.json; controls

operands.tsv   one row per operand of a counted window that reaches .rodata, .data.rel.ro, .data or .bss: was the content of the compiled object behind it recorded, and is
               it that of #115? Made by the scripts of RE-001-node115-five-operand-audit (audit.py --collect) with this list as the set of windows
reuse.tsv      windows that carry a body compiled for another window, and what #115 says about the two (reuse.py of the same packet)
unwind-open.tsv  counted functions without an equal compiled unwind record, the data windows over .eh_frame and .gcc_except_table included
"""
import collections, json, sys

import inventory as I
import measure as M

OPEN = 'not recorded in the evidence'
WITHOUT = ('texts or data differ', 'callees differ', 'only general', 'no witness', 'not comparable')


def operands(b, starts):
    """(window, field, address) of every rip-relative operand that reaches a data section."""
    import capstone
    from capstone import x86 as X
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    spans = [(at, at + n) for name, (at, _, n, *_) in b.image.sections.items() if name in M.PARTS + ('.bss',)]
    out = set()
    for a in starts:
        for i in md.disasm(b.image.read('.text', a, b.size[a]), a):
            for o in i.operands:
                if o.type == X.X86_OP_MEM and o.mem.base == X.X86_REG_RIP:
                    to = i.address + i.size + o.mem.disp
                    if any(lo <= to < hi for lo, hi in spans):
                        out.add(('%#x' % a, '+%d' % (i.address - a + i.disp_offset), '%#x' % to))
    return out


def windowed():
    return [int(r['start'], 16) for r in I.read('inventory.tsv') if I.counted(r) and r['compare_state'] != 'none']


def numbers(rows, reuse, unwind):
    fields, at = collections.Counter(r['class'] for r in rows), collections.defaultdict(set)
    for r in rows:
        at[r['class']].add(r['window'])
    whole = collections.defaultdict(set)
    for r in rows:
        whole[r['window']].add(r['class'])
    n = len(windowed())
    return {'windows': n,
            'operand_content': {'fields': dict(sorted(fields.items())), 'windows': {k: len(v) for k, v in sorted(at.items())}, 'windows_without_a_data_operand': n - len(whole),
                                'windows_with_every_operand_equal': sum(v == {'equal'} for v in whole.values())},
            'reused_bodies': dict(sorted(collections.Counter(r['verdict'] for r in reuse).items())),
            'reused_bodies_without_a_witness': [r['window'] for r in reuse if r['verdict'].startswith(WITHOUT)],
            'unwind_open': dict(sorted(collections.Counter(r['verdict'] for r in unwind).items()))}


def check():
    from checks import need
    rows, reuse, unwind = I.read('operands.tsv'), I.read('reuse.tsv'), I.read('unwind-open.tsv')
    b, starts = I.features.Binary(), windowed()
    kept = [(r['window'], r['field'], r['address']) for r in rows]
    found = operands(b, starts)
    need(len(kept) == len(set(kept)) and set(kept) == found, '%d data operands of %d windows are found again at the recorded addresses' % (len(kept), len(starts)))
    want = json.loads((I.HERE / 'gate.json').read_text())
    need(numbers(rows, reuse, unwind) == want, 'gate.json follows from the three tables')
    own = {r['start']: r for r in I.read('unwind.tsv')}
    need(all(own[r['start']]['verdict'] != 'equal' for r in unwind) and {r['window'] for r in reuse} <= {'%#x' % a for a in starts}, 'the open unwind records and the reused bodies are those of counted functions')
    need(operands(b, starts[1:]) != set(kept) or not any(k[0] == '%#x' % starts[0] for k in kept), 'control: one missing window changes the operands')
    k = next(iter(kept))
    need((k[0], k[1], '%#x' % (int(k[2], 16) + 1)) not in found, 'control: an address moved by one byte is refused')
    worse = [dict(r) for r in rows]
    next(r for r in worse if r['class'] == OPEN)['class'] = 'equal'
    need(numbers(worse, reuse, unwind) != want, 'control: one field called equal changes the totals')


if __name__ == '__main__':
    if sys.argv[1:] == ['--check']:
        check()
    else:
        raise SystemExit(__doc__)
