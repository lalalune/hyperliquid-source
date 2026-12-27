#!/usr/bin/env python3
"""What the points of the identity bar still miss for the functions that inventory.tsv counts, beside unwind.tsv, data.tsv and calls.tsv. See README.md.

  gate.py --check    find every operand of the counted windows again in #115 and compare it with the tables; recount gate.json; controls

operands.tsv      one row per operand of a counted window that reaches .rodata, .data.rel.ro, .data or .bss: was the content of the compiled object behind it recorded, and is
                  it that of #115? Made by the scripts of RE-001-node115-five-operand-audit (audit.py --collect) with this list as the set of windows
notable.tsv       the operands whose recorded content is not equal, with both contents
reuse.tsv         windows that carry a body compiled for another window, and what #115 says about the two (reuse.py of the same packet)
unwind-open.tsv   counted functions without an equal compiled unwind record, the data windows over .eh_frame and .gcc_except_table included
fields.tsv        relocation fields that a matching window leaves open (the four bytes differ from #115), the destination in #115 and what is registered there
unrecorded.tsv    operands that the linker filled, for which no evidence of the window has a relocation record
callees.tsv       per window: relocation fields that reach code, and how many of them have a record that names the compiled symbol
undecided.tsv     functions without evidence of an owner that are not counted, and the binary inventories that count them
counted-twice.tsv functions that another binary inventory counts as well
"""
import collections, json, sys

import inventory as I
import measure as M

OPEN = 'not recorded in the evidence'
TABLES = ('operands.tsv', 'reuse.tsv', 'unwind-open.tsv', 'fields.tsv', 'unrecorded.tsv', 'callees.tsv', 'undecided.tsv', 'notable.tsv')
NOTABLE = 'window field address class compiled node origin'.split()
FIELDS = 'window field type symbol destination section target registered'.split()
UNRECORDED = 'window field problem destination section target registered'.split()
CALLEES = 'start bytes code_fields symbol_recorded no_symbol_recorded'.split()
UNDECIDED = 'start bytes paths counted_by evidence'.split()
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
    """Counted functions whose window is a match: only there does an operand of the compiled body stand where that of #115 stands."""
    return [int(r['start'], 16) for r in I.read('inventory.tsv') if I.counted(r) and r['compare_state'] in ('raw-equal', 'relocation-qualified')]


def template(r):
    """A format template of core::fmt ends with a zero byte. The record of the compiled object runs past that end into the next template; up to the end both sides are the same."""
    c, n = (r[k].removeprefix('hex:').removesuffix('...') for k in ('compiled', 'node'))
    return r['class'] == 'differs' and r['node'].startswith('hex:') and n.endswith('00') and len(c) > len(n) and c.startswith(n)


def numbers(rows, reuse, unwind, fields_open, unrecorded, callees, undecided, notable):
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
            'reused_bodies_with_another_callee': [r['window'] for r in reuse if 'another differs' in r['verdict']],
            'unwind_open': dict(sorted(collections.Counter(r['verdict'] for r in unwind).items())),
            'differing_contents_that_are_the_same_template_in_a_longer_record': sum(map(template, notable)),
            'open_relocation_fields': {'fields': len(fields_open), 'windows': len({r['window'] for r in fields_open}),
                                       'registered_at_the_destination': dict(sorted(collections.Counter('no' if r['registered'] in ('no window', 'no data window', 'not an operand') else 'yes' for r in fields_open).items()))},
            'operands_without_a_relocation_record': {'operands': len(unrecorded), 'windows': len({r['window'] for r in unrecorded})},
            'fields_that_reach_code': {k: sum(int(r[k]) for r in callees) for k in CALLEES[2:]} | {'windows_with_one_without_a_symbol': sum(r['no_symbol_recorded'] != '0' for r in callees)},
            'undecided': {'functions': len(undecided), 'bytes': sum(int(r['bytes']) for r in undecided),
                          'counted_by_no_inventory': {'functions': sum(not r['counted_by'] for r in undecided), 'bytes': sum(int(r['bytes']) for r in undecided if not r['counted_by'])}}}


def field_at(b, a, at):
    """Destination of the four bytes at offset `at` of function a, if they are the operand of one of its instructions; read from #115."""
    d = int.from_bytes(b.image.read('.text', a + at, 4), 'little', signed=True)
    refs = {to for _, to, _ in M.decode(b, a)}
    return next((x for x in (a + at + k + d for k in (4, 5, 6, 8, 12)) if x in refs), None)


def check():
    from checks import need
    tables = [I.read(n) for n in TABLES]
    rows, reuse, unwind, fields_open, unrecorded, callees, undecided, notable = tables
    b, starts = I.features.Binary(), windowed()
    kept = [(r['window'], r['field'], r['address']) for r in rows]
    found = operands(b, starts)
    need(len(kept) == len(set(kept)) and set(kept) == found, '%d data operands of %d windows are found again at the recorded addresses' % (len(kept), len(starts)))
    want = json.loads((I.HERE / 'gate.json').read_text())
    need(numbers(*tables) == want, 'gate.json follows from the tables')
    names = {'%#x' % a for a in starts}
    own = {r['start']: r for r in I.read('unwind.tsv')}
    need(all(own[r['start']]['verdict'] != 'equal' for r in unwind) and {r['window'] for r in reuse} <= names, 'the open unwind records and the reused bodies are those of counted functions')
    here = {r['start']: r for r in I.read('inventory.tsv')}
    need({r['window'] for r in fields_open} == {a for a in names if here[a]['compare_state'] == 'relocation-qualified'}, 'every window that is equal only outside its fields has its open fields listed, and no other')
    for name, t in (('open relocation fields', fields_open), ('operands without a relocation record', [r for r in unrecorded if r['destination']])):
        bad = [r for r in t if '%#x' % (field_at(b, int(r['window'], 16), int(r['field'][1:])) or 0) != r['destination']]
        need(t and not bad, '%d %s: each sits on an operand of #115 and leads to the recorded destination' % (len(t), name))
    need([r['start'] for r in callees] == ['%#x' % a for a in starts], 'callees.tsv has every counted window')
    need({r['start'] for r in undecided} == {a for a, r in here.items() if r['decision'] == 'undecided' and not I.counted(r)}, 'undecided.tsv has the undecided functions of inventory.tsv')
    bytes_at = lambda r: r['node'].removeprefix('hex:')  # noqa: E731
    same = [r for r in notable if template(r)]
    need(all(b.image.read('.rodata', int(r['address'], 16), len(bytes_at(r)) // 2).hex() == bytes_at(r) for r in same) and len(same) == sum(r['class'] == 'differs' for r in notable),
         'all %d contents of class differs are the template of #115 up to its end byte; the record runs on into the next one' % len(same))
    need({(r['window'], r['field']) for r in notable} == {(r['window'], r['field']) for r in rows if r['class'] not in ('equal', OPEN)}, 'notable.tsv has every recorded content that is not equal')
    need(operands(b, starts[1:]) != set(kept) or not any(k[0] == '%#x' % starts[0] for k in kept), 'control: one missing window changes the operands')
    k = next(iter(kept))
    need((k[0], k[1], '%#x' % (int(k[2], 16) + 1)) not in found, 'control: an address moved by one byte is refused')
    f = fields_open[0]
    need(field_at(b, int(f['window'], 16), int(f['field'][1:]) + 1) != int(f['destination'], 16), 'control: a field moved by one byte does not lead to the recorded destination')
    worse = [dict(r) for r in rows]
    next(r for r in worse if r['class'] == OPEN)['class'] = 'equal'
    need(numbers(worse, *tables[1:]) != want, 'control: one field called equal changes the totals')
    bad = dict(same[0], compiled='hex:00' + same[0]['compiled'][6:])
    need(not template(bad), 'control: a template with another first byte is not the same')


if __name__ == '__main__':
    if sys.argv[1:] == ['--check']:
        check()
    else:
        raise SystemExit(__doc__)
