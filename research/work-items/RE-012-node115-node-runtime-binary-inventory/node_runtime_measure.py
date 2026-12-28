#!/usr/bin/env python3
"""Measure the identity bar for the functions that inventory.tsv counts as node-runtime. See README.md.

  node_runtime_measure.py --write    the same as node_runtime_inventory.py --write: unwind.tsv, data.tsv, calls.tsv, fields.tsv and measure.json
  node_runtime_measure.py --check    find every reference and call again from the binary and compare the tables with the records; controls

unwind.tsv  one row per owned function: verdict of the committed unwind ledgers, and the verdict that also counts compiled .eh_frame/.gcc_except_table data windows
data.tsv    one row per address in .rodata, .data.rel.ro or .data that an owned function refers to, and the registered data window around it
calls.tsv   one row per function that an owned function calls, jumps to or takes the address of, and its registered window
fields.tsv  one row per owned function: relocation fields of the oldest row that still lists them, how many lie on an operand of 4 bytes, and the others
References, tables and data windows come from measure.py of RE-001-node115-staking-binary-inventory, reused unchanged. New code, MIT.
"""
import collections, json, struct, sys  # noqa: E401
from pathlib import Path

import node_runtime_inventory as I
import facts
import measure as M  # of the staking inventory

HERE, ROOT = I.HERE, I.ROOT
FIELDS = 'start state fields on_an_operand elsewhere destination_differs'.split()
UNWIND = 'start bytes ledger with_data_windows evidence'.split()


def owned():
    return [int(r['start'], 16) for r in I.read('inventory.tsv') if I.counted(r)]


def resolve(ref, files={}):  # noqa: B006
    """A relocation list, or the {path, pointer} that names one in a packet of this checkout."""
    if isinstance(ref, dict):
        if ref['path'] not in files:
            files[ref['path']] = json.loads((ROOT / ref['path']).read_text(encoding="utf-8"))
        x = files[ref['path']]
        for step in ref['pointer']:
            x = x[step]
        return x
    return ref


def oldest_fields(w):
    """The relocation records of the newest row in the chain that still has them: the fields that were filled later, or are open now."""
    while w is not None:
        if w.get('relocations'):
            return resolve(w['relocations'])
        w = w.get('prior_candidate')
    return []


def operands(b, a):
    """offset of every rip-relative displacement and branch immediate of 4 bytes -> the address it reaches"""
    import capstone
    from capstone import x86 as X
    md, out = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64), {}
    md.detail = True
    for i in md.disasm(b.image.read('.text', a, b.size[a]), a):
        at = i.address - a
        for o in i.operands:
            if o.type == X.X86_OP_MEM and o.mem.base == X.X86_REG_RIP:
                out[at + i.disp_offset] = i.address + i.size + o.mem.disp
            elif o.type == X.X86_OP_IMM and (i.group(X.X86_GRP_CALL) or i.group(X.X86_GRP_JUMP)) and i.imm_size == 4:
                out[at + i.imm_offset] = o.imm
            elif i.imm_size >= 4 and o.type == X.X86_OP_IMM or i.disp_size == 4 and o.type == X.X86_OP_MEM:
                out.setdefault(at + (i.imm_offset if o.type == X.X86_OP_IMM else i.disp_offset), None)
    return out


def names(b, a, at, to, addend):
    """What a packet may write down as the destination of a field: the address, the function behind the GOT slot, or the symbol before the addend."""
    return {to, b.image.relative.get(to), a + at + struct.unpack('<i', b.image.read('.text', a + at, 4))[0] - addend}


def number(x):
    return int(x, 0) if isinstance(x, str) and x[:2] == '0x' else x if isinstance(x, int) else None


def field_table(b, starts, windows, state):
    out = []
    for a in starts:
        w = windows.get(a)
        fields = oldest_fields(w) if w else []
        if not fields:
            out.append(['%#x' % a, state[a], '0', '0', '', ''])
            continue
        have, off, moved = operands(b, a), [], []
        for r in fields:
            at = number(r.get('offset'))
            if at not in have:
                off.append(str(at))
            said = next((number(r[k]) for k in ('observed_destination', 'target_destination', 'target_va', 'destination', 'target') if number(r.get(k))), None)
            if said and have.get(at) and said not in names(b, a, at, have[at], number(r.get('addend')) or 0):
                moved.append(str(at))
        out.append(['%#x' % a, state[a], str(len(fields)), str(len(fields) - len(off)), ' '.join(off), ' '.join(moved)])
    return out


def unwind_table(starts, size):
    sys.path[:0] = [str(ROOT / 'tools'), str(I.ITEMS / 'RE-010-i3912-action-wire-unwind-records')]
    import records
    import unwind_registry as ur
    node = records.close.Node()
    got, more = ur.import_ledgers(node.unwind), records.close.unwind_states(node)
    out = []
    for a in starts:
        q = got.get(a) or {}
        verdict = q.get('result') or 'no verdict'
        out.append(['%#x' % a, str(size[a]), verdict, 'equal' if 'equal' in (verdict, more.get(a)) else more.get(a) or verdict, (q.get('evidence') or '').removeprefix('research/work-items/')])
    return out


def numbers(unwind, data, calls, fields, extra):
    old = M.numbers([[r[0], r[1], r[3]] for r in unwind], data, calls, extra)
    old['unwind_by_the_ledgers_alone'] = dict(sorted(collections.Counter(r[2] for r in unwind).items()))
    old['relocation_fields'] = {'windows_with_records': sum(r[2] != '0' for r in fields), 'fields': sum(int(r[2]) for r in fields), 'on_an_operand': sum(int(r[3]) for r in fields),
                                'windows_with_a_field_elsewhere': [r[0] for r in fields if r[4]], 'windows_with_another_destination': [r[0] for r in fields if r[5]]}
    return old


def write():
    b, windows, index = I.write()
    starts, rows = owned(), I.read('inventory.tsv')
    state = {int(r['start'], 16): r['compare_state'] for r in rows}
    found = M.references(b, starts)
    others = [windows[f] for f in found[1] if f in windows]
    st = I.states(others, index)
    reg = {w['start']: (I.owner_of(w), ' '.join((w.get('label') or '').split())[:150], st.get(w['start'], 'extent-mismatch')) for w in others}
    data, calls = M.data_table(b, found[0], M.Cover(M.windows())), M.call_table(found[1], found[4], reg)
    fields = field_table(b, starts, windows, state)
    for name, columns, table in (('data.tsv', M.DATA, data), ('calls.tsv', M.CALLS, calls), ('fields.tsv', FIELDS, fields)):
        (HERE / name).write_text(I.text(columns, table), encoding="utf-8")
    del windows, others
    unwind = unwind_table(starts, b.size)
    (HERE / 'unwind.tsv').write_text(I.text(UNWIND, unwind), encoding="utf-8")
    out = numbers(unwind, data, calls, fields, M.extras(found, data))
    (HERE / 'measure.json').write_text(json.dumps(out, indent=2) + '\n', encoding="utf-8")
    print(json.dumps(out, indent=2))


if __name__ == '__main__':
    if sys.argv[1:] == ['--write']:
        write()
    elif sys.argv[1:] == ['--check']:
        import node_runtime_checks
        node_runtime_checks.measured()
    else:
        raise SystemExit(__doc__)
