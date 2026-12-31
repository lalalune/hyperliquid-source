"""Static comparison of the #115 checked-row partition. Run at repository root."""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
FOLD = HERE.parent / 'RE-009-node115-abci-batch-fold'
spec = importlib.util.spec_from_file_location('fold', FOLD / 'record.py')
fold = importlib.util.module_from_spec(spec)
spec.loader.exec_module(fold)
sys.path.insert(0, str(HERE.parent / 'RE-009-node115-abci-state-writer-copies'))
from record import Target, compare, operands, require, sha
import unwind_compare_115 as unwind

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START = 0x548c8e0
# Effective address, expected symbol fragment, destination (None for direct calls).
CALLS = {
    0x64df508: ('memcpy', 'memcpy'),
    0x64e4f50: ('8grow_one', 0x5962fc0),
    0x64e4f58: ('ext_bool', 0x36c5b00),
    0x64e4f60: ('ext_alo', 0x36c5680),
    0x64df4c0: ('16panic_in_cleanup', 0x1680cab),
    0x59d2e10: ('into_iter..IntoIter', None),
    0x5b6ee00: ('SpecFromIterNested', None),
    0x5630000: ('drop_in_place$LT$base..Status$GT$', None),
    0x562c460: ('drop_in_place$LT$alloc..vec..Vec$LT$up..Checked$GT$', None),
    0x63f0a50: ('_Unwind_Resume', None),
}


COLLECT = 0x5b6ee00
DROP = 0x5b28650
DROP_LINKS = {va: CALLS[va] for va in (0x59d2e10, 0x64df4c0, 0x63f0a50)}
COLLECT_LINKS = {
    **DROP_LINKS,
    0x64df498: ('12handle_error', 0x141e264),
    0x64df480: ('_rjem_malloc', 0x6355830),
    0x64df568: ('memmove', 'memmove'),
    0x5963a10: ('do_reserve_and_handle', None),
    DROP: ('adapters..chain..Chain', None),
    0x5b16ef0: CALLS[0x562c460],
}


OUTCOME = 0x59557a0
TABLE = 0x937988
OUTCOME_LINKS = {
    TABLE: ('.rodata._ZN4core3ptr32drop_in_place$LT$up..Outcome', None),
    0x64df4a0: ('_rjem_sdallocx', 0x635de30),
}


def outcome_table(t, unit):
    obj, name, code, fields = unit
    elf = unwind.Object(obj.data)
    sec, off, size = next((s, p, n) for names, s, p, n in elf.functions() if name in names)
    require(code == elf.section(sec)[off:off+size], 'outcome STT_FUNC')
    table, pos = elf.place(elf.relocations(sec)[off + fields[0][0]])
    require(pos == -4 and elf.section_name(table) == fields[0][3], 'table base')
    rels = elf.relocations(table)
    require(len(elf.section(table)) == 64 and sorted(rels) == list(range(0, 64, 4)), '16 cases')
    target = t.read(TABLE, 64)
    starts = {i.address for i in t.disassemble(OUTCOME, t.body(OUTCOME))}
    rows = []
    for p in sorted(rels):
        dest, value = elf.place(rels[p])
        delta = value - p - off
        require(dest == sec and OUTCOME + delta in starts, 'case instruction')
        rows.append(dict(offset=p, kind=rels[p][0], addend=rels[p][2], case_offset=delta))
    expected = b''.join(struct.pack('<i', OUTCOME + r['case_offset'] - TABLE) for r in rows)
    require(expected == target, 'table placement')
    for p in range(64):
        bad = bytearray(target)
        bad[p] ^= 1
        require(expected != bad, 'table corruption')
    print('outcome cases', [hex(r['case_offset']) for r in rows], '64 table mutations rejected')
    return dict(start=TABLE, target_bytes=target.hex(), source_bytes=elf.section(table).hex(),
                relocations=rows)


def outcome(t, units, again, offset):
    def select(items):
        one, = [u for u in items if 'ptr32drop_in_place$LT$up..Outcome$GT$' in u[1]
                and len(u[2]) == 359]
        return one

    unit, second = select(units), select(again)
    require(unit[2:] == second[2:], 'outcome repeat build')
    row = measure(t, unit, units, OUTCOME, OUTCOME_LINKS, 5, 359, offset)
    row['table'] = outcome_table(t, unit)
    require(row['table'] == outcome_table(t, second), 'table repeat build')
    parent = 0x5961310
    code = t.body(parent)
    ins, address = operands(t.disassemble(parent, code), parent, parent+len(code))[0xd4]
    require(len(code) == 356 and ins.mnemonic == 'call' and address == OUTCOME, 'outcome drop')
    row.update(parent=hex(parent), call=hex(ins.address), call_bytes=bytes(ins.bytes).hex())
    return row, unit[2]


def prepare(root):
    """Reuse the existing MIT runner. Share the checked row with the upstream crate."""
    src = {k: (FOLD / 'probe' / (k + '.rs')).read_text() for k in fold.CRATES}
    run = src['run']
    types = run[run.index('#[repr(C)]'):run.index('type Group')]
    run = run.replace(types, '')
    types = re.sub(r'([,{] )(\w+): ', r'\1pub \2: ', types)
    src['up'] += '\nuse base::Status;\n' + types.replace('type Prior', 'pub type Prior')
    src['up'] += """
#[inline(never)]
pub fn append<'a>(v: &mut Vec<Checked<'a>>, x: Checked<'a>) { v.push(x) }
"""
    old = run[run.index('fn by_priority'):run.index('#[inline(never)]\nfn prepare')]
    src['run'] = run.replace(old, (HERE / 'priority.rs').read_text() + '\n')
    (root / 'probe').mkdir()
    for name, text in src.items():
        (root / 'probe' / (name + '.rs')).write_text(text)
    fold.HERE = root
    fold.UNITS, fold.MODULES = 5, ((2, 60),)
    return {k: sha(v.encode()) for k, v in src.items()}


def build(root, deps, change=None):
    units = fold.rustc(root / 'build', deps, change)
    unit, = [u for u in units if '11by_priority' in u[1]]
    return unit, units


def symbols(t):
    def read(name):
        s, = [s for s in t.sections if s['name'] == name]
        return t.read(s['address'], s['size'])
    names, table = read('.dynstr'), read('.dynsym')
    for slot, name in [(0x64df508, b'memcpy'), (0x64df568, b'memmove')]:
        info, = [info for at, info, add in struct.iter_unpack('<QQq', read('.rela.dyn'))
                 if at == slot and info & 0xffffffff == 6 and add == 0]
        pos, = struct.unpack_from('<I', table, 24 * (info >> 32))
        require(names[pos:names.index(0, pos)] == name, 'GLOB_DAT')
    require(fold.prior.imports(t)[0x63f0a50] == '_Unwind_Resume', 'PLT')


def bind(t, unit, units, start, calls, count):
    obj, _, code, fields = unit
    native = t.body(start)
    decoded = operands(t.disassemble(start, native), start, start + len(native))
    require(set(decoded) == {f[0] for f in fields} and len(fields) == count, 'fields')
    linked = bytearray(code)
    links, seen = [], {}
    for p, kind, add, ref, *_ in fields:
        ins, va = decoded[p]
        token, dest = calls[va]
        mnemonic = 'mov' if dest == 'memmove' else 'jmp' if (start, p) == (DROP, 0x5a) else 'call'
        expected_kind = 4 if dest is None else 9
        if start == OUTCOME:
            mnemonic = {28: 'lea', 79: 'mov', 146: 'mov', 234: 'mov', 345: 'jmp'}[p]
            expected_kind = 2 if va == TABLE else 9
        require(ins.mnemonic == mnemonic and add == -4 and token in ref and
                kind == expected_kind and seen.setdefault(va, ref) == ref, ref)
        if isinstance(dest, int):
            require(t.relative[va] == dest, hex(va))
        struct.pack_into('<i', linked, p, va + add - start - p)
        item = dict(offset=p, instruction=hex(ins.address), effective_va=hex(va),
                    destination=dest if isinstance(dest, str) else hex(dest or va),
                    symbol=fold.parallel.stable(ref))
        # Local section references can only select a definition from this object.
        candidates = [u for u in units if u[1] == ref.removeprefix('.text.')
                      and (not ref.startswith('.text.') or u[0] == obj)]
        if candidates and va != 0x63f0a50 and not isinstance(dest, str):
            body = t.body(dest or va)
            item['target_length'] = len(body)
            item['source_lengths'] = sorted({len(c[2]) for c in candidates})
            item['helper_shape_match'] = any(fold.prior.qualifies(c[2], body, c[3]) for c in candidates)
        links.append(item)
    require(set(seen) == set(calls) and len(set(seen.values())) == len(calls), 'bijection')
    require(linked == native, 'relocation placement')
    return links


def result_exports(root):
    fold.MODULES = ()
    code = (root / 'probe/run.rs').read_text()
    extra = """
#[unsafe(no_mangle)] pub fn clear(rows:&mut Vec<Vec<Outcome>>) { rows.clear(); }
#[unsafe(no_mangle)] pub fn discard(rows:Vec<(Outcome,usize)>) { drop(rows); }
"""
    return code, code + extra


def measure_callers(root, deps, t):
    code, text = result_exports(root)
    _, units = build(root, deps, ('run', code, text))
    parents = [u for u in units if any(f[3] == 'ext_gate' for f in u[3])]
    require(len(parents) == 2, 'both folds')
    data = []
    for a, gate in [(0x58679a0, 0xd88), (0x5868030, 0x18f8)]:
        native = t.body(a)
        unit, = [u for u in parents if b'\x49\x8d\xb8' + struct.pack('<I', gate) in u[2]]
        obj, name, body, fields = unit
        decoded = operands(t.disassemble(a, native), a, a + len(native))
        require(len(body) == 887 and len(native) == 881 and len(fields) == 15 and len(decoded) == 14,
                hex(a))
        require('panic_in_cleanup' in dict((p, sym) for p, _, _, sym, *_ in fields)[0x330]
                and 0x330 not in decoded, 'additional cleanup')
        elf = unwind.Object(obj.data)
        frame, = [elf.frame(sec, off) for names, sec, off, _ in elf.functions() if name in names]
        target = unwind.Image(t.data).frame(a)
        print(hex(a), 'unmatched extents', len(body), len(native), 'LSDA sites',
              len(frame['sites']), len(target['sites']))
        data.append(dict(start=a, end=a+len(native), target_sha256=sha(native),
                         target_refs={hex(p): hex(v[1]) for p, v in decoded.items()},
                         source_sha256=sha(body), source_body=body.hex(),
                         source_refs={hex(p): fold.parallel.stable(s) for p, _, _, s, *_ in fields},
                         source_frame=frame, target_frame=target))
    return data


def measure(t, unit, units, start, calls, count, size, offset):
    obj, name, body, fields = unit
    native = t.body(start)
    rows = fold.prior.rows(fields)
    result = compare(body, native, rows)
    require(result['relocation_qualified'] and len(body) == len(native) == size, result)
    hits = sorted(a for a, f in t.fdes.items() if 0x4303b90 <= a < 0x6400000
                  and f['end'] - a == len(body) and fold.prior.qualifies(body, t.body(a), fields))
    require(hits == [start], hits)
    print('comparison', hex(start), 'raw', result['raw_equal_bytes'], '/', len(body),
          'outside fields', result['equal_non_relocation_bytes'], '/', result['non_relocation_bytes'])
    links = bind(t, unit, units, start, calls, count)
    for va in calls:
        selected = [link for link in links if link['effective_va'] == hex(va)]
        first = selected[0]
        print(hex(va), len(selected), 'references', first['destination'], 'shape',
              first.get('helper_shape_match'), first.get('source_lengths'), first.get('target_length'))
    image = unwind.Image(t.data)
    target = image.frame(start)
    elf = unwind.Object(obj.data)
    frame, = [elf.frame(sec, off) for names, sec, off, _ in elf.functions() if name in names]
    if start == OUTCOME:
        require(frame['personality'] is target['personality'] is None and
                frame['lsda'] is target['lsda'] is None, 'plain outcome frame')
    else:
        require(frame['personality'] == 'rust_eh_personality' and
                target['personality'] == '0x5cad7b0', 'Rust unwind personality')
    status = unwind.cause(dict(frame, personality=target['personality']), target)
    print('unwind', status, 'LSDA equal', frame['lsda'] == target['lsda'])
    require(status in ('equal', 'padding'), status)
    masked = {f[0]+i for f in fields for i in range(4)}
    for p in range(len(body)):
        bad = bytearray(native)
        bad[p] ^= 1
        ok = compare(body, bad, rows)['relocation_qualified']
        require(ok == (p in masked), p)
        if ok:
            pos, = [f[0] for f in fields if f[0] <= p < f[0]+4]
            require(start+pos+4+struct.unpack_from('<i', bad, pos)[0] !=
                    int(next(l['effective_va'] for l in links if l['offset'] == pos), 16), p)
    print('all', len(body), 'single-byte mutations rejected by comparator or binding')
    row = dict(start=start, end=start+len(body), target_body_sha256=sha(native),
               source_offset=offset, source_body_sha256=sha(body), symbol=fold.parallel.stable(name),
               relocations=rows, bindings=links, comparison=result, fde=t.fdes[start],
               source_frame=frame, target_frame=target, unwind_status=status)
    return row


def collect_build(root, deps):
    code, text = result_exports(root)
    # In this profile the runner does its own stable sort.
    text = text.replace('            restore(done)',
                        '            let mut done = done; done.sort_by_key(|r| r.1); '
                        'done.into_iter().map(|r| r.0).collect()')
    partition, units = build(root, deps, ('run', code, text))

    def follow(parent, token):
        ref, = [s for _, _, _, s, *_ in parent[3] if token in s]
        found, = [v for v in units if v[1] == ref.removeprefix('.text.')
                  and (not ref.startswith('.text.') or v[0] == parent[0])]
        return found

    collect = follow(partition, 'SpecFromIterNested')
    # Both cleanup references name the same local drop.
    refs = [s for _, _, _, s, *_ in collect[3] if 'adapters..chain..Chain' in s]
    require(len(refs) == 2 and refs[0] == refs[1], refs)
    drop, = [v for v in units if v[0] == collect[0] and v[1] == refs[0].removeprefix('.text.')]
    return collect, drop, units


def fold_links(admit, collect, slot, sort):
    return {
        0x64e6430: ('ext_gate', 0x3c3cfc0),
        admit: ('3run5admit', None),
        0x5951270: CALLS[0x5630000],
        START: ('3run11by_priority', None),
        collect: ('in_place_collect108', None),
        0x5961310: ('18from_iter_in_place', None),
        0x53ebd70: ('insertion_sort_shift_left', None),
        slot: ('driftsort_main', sort),
        0x5945660: ('Vec$LT$$LP$up..Outcome$C$usize', None),
        0x594eb80: CALLS[0x562c460],
        0x64df4c0: CALLS[0x64df4c0],
        0x59598a0: ('drop_in_place$LT$$u5b$alloc..vec..Vec$LT$up..Outcome', None),
        0x63f0a50: CALLS[0x63f0a50],
    }


def final_folds(t, root, deps, records, body):
    code, text = result_exports(root)
    text = text.replace('let done: Vec<(Outcome, usize)>', 'let mut done: Vec<(Outcome, usize)>')
    text = text.replace('            restore(done)',
                        '            order(&mut done); done.into_iter().map(|r| r.0).collect()')
    upstream = root / 'probe/up.rs'
    up = upstream.read_text().replace('done.sort_by_key(|r| r.1);', 'order(&mut done);')
    up = up.replace('use base::Status;', '''#[inline]
pub fn order<T>(done: &mut [(T, usize)]) { done.sort_by_key(|r| r.1); }
use base::Status;''')
    upstream.write_text(up)
    _, units = build(root, deps, ('run', code, text))
    _, again = build(root, deps, ('run', code, text))
    profiles = (
        (0x58679a0, 0x5961480, (0xd88, 0xb9a, 0x3e28),
         fold_links(0x560dca0, 0x5b31fc0, 0x64e6438, 0x4f3cdd0)),
        (0x5868030, 0x59618e0, (0x18f8, 0x170a, 0x4998),
         fold_links(0x560dbb0, 0x5b324b0, 0x64ebae8, 0x4f401e0)),
    )
    built = []
    for a, parent, offsets, calls in profiles:
        def select(items):
            match, = [u for u in items if fold.TOKEN in u[1] and len(u[2]) == 881
                      and tuple(struct.unpack_from('<I', u[2], p)[0]
                                for p in (0xd8, 0xe0, 0xe7)) == offsets]
            return match

        unit = select(units)
        require(unit[2:] == select(again)[2:], 'second fold build')
        row = measure(t, unit, units, a, calls, 14, 881, len(body))
        caller = t.body(parent)
        inst, va = operands(t.disassemble(parent, caller), parent, parent+len(caller))[0x45]
        require(len(caller) == 328 and inst.mnemonic == 'call' and va == a, hex(parent))
        row.update(exchange_offsets=offsets, parent=hex(parent), call=hex(inst.address),
                   call_bytes=bytes(inst.bytes).hex())
        built.append(unit)
        records.append(row)
        body += unit[2]
    left, right = built
    diff = [p for p, (x, y) in enumerate(zip(left[2], right[2], strict=True)) if x != y]
    require(diff == [0xd8, 0xd9, 0xe0, 0xe1, 0xe7, 0xe8], diff)
    for u, other in zip(built, reversed(profiles)):
        require(not fold.prior.qualifies(u[2], t.body(other[0]), u[3]), 'wrong exchange')
    print('two builds per fold agree, exchanged layouts rejected at', [hex(i) for i in diff])
    # Preserve the type layout while changing refusal handling.
    bad = text.replace('Err(e) => { ok = false; drop(e) }', 'Err(e) => drop(e)')
    require(bad != text, 'refusal control')
    _, variants = build(root, deps, ('run', code, bad))
    sizes = [len(v[2]) for v in variants if any(f[3] == 'ext_gate' for f in v[3])]
    require(sizes and not any(fold.prior.qualifies(v[2], t.body(a), v[3])
                              for a, *_ in profiles for v in variants if fold.TOKEN in v[1]), sizes)
    print('rejected keep flag on admission error', sorted(sizes))
    return body


def replay(t, root, deps):
    source = prepare(root)
    unit, units = build(root, deps)
    body, fields = unit[2:]
    row = measure(t, unit, units, START, CALLS, 32, 1358, 0)
    native = t.body(START)
    growth = t.body(0x5962fc0)
    require(len(growth) == 100 and growth[38:50] == bytes.fromhex(
        '41b81000000041b990000000'), 'checked row alignment and size')
    edges = operands(t.disassemble(0x5962fc0, growth), 0x5962fc0, 0x5962fc0+len(growth))
    require(edges[0x36][1] == 0x5963650 and t.relative[edges[0x60][1]] == 0x141e264, 'grow')
    callers = []
    for a in (0x58679a0, 0x5868030):
        code = t.body(a)
        inst, dest = operands(t.disassemble(a, code), a, a + len(code))[0x1d0]
        require(len(code) == 881 and dest == START and inst.mnemonic == 'call', hex(a))
        callers.append(dict(start=a, end=a+len(code), call=hex(inst.address), raw=bytes(inst.bytes).hex()))
    again, _ = build(root, deps)
    require(body == again[2] and fields == again[3], 'second build')
    print('two builds agree on bytes and relocations')
    controls = []
    for old, new in [('0x86', '0x85'), ('first.push(row)', 'rest.push(row)'),
                     ('.chain(alo)', '.chain(cancel)'), ('ext_bool(kind)', 'ext_alo(kind)')]:
        if old == '.chain(alo)':
            text = (HERE / 'priority.rs').read_text()
            old = text[text.index('.chain(alo)'):text.index('.chain(rest)')]
            new = old.replace('alo', 'tmp').replace('cancel', 'alo').replace('tmp', 'cancel')
        wrong, variants = build(root, deps, ('run', old, new))
        same = fold.prior.qualifies(wrong[2], native, wrong[3])
        refs = [fold.parallel.stable(f[3]) for f in wrong[3]]
        if same:
            try:
                bind(t, wrong, variants, START, CALLS, 32)
            except ValueError as err:
                require(str(err) == 'ext_alo', str(err))
            else:
                raise ValueError('mutated predicate still bound')
        require(same == (old == 'ext_bool(kind)'), old)
        controls.append(dict(old=old, new=new, length=len(wrong[2]), shape_match=same,
                             source_sha256=sha(wrong[2]), references=refs))
        print('rejected', repr(old), '->', repr(new), 'bytes', len(wrong[2]), 'shape', same)
    unmatched = measure_callers(root, deps, t)
    collect, drop, units = collect_build(root, deps)
    records = [row, measure(t, collect, units, COLLECT, COLLECT_LINKS, 23, 2529, len(body))]
    body += collect[2]
    records.append(measure(t, drop, units, DROP, DROP_LINKS, 11, 192, len(body)))
    body += drop[2]
    second, cleanup, repeat_units = collect_build(root, deps)
    require(second[2:] == collect[2:] and cleanup[2:] == drop[2:], 'second collector build')
    print('two collector and cleanup builds agree on bytes and relocations')
    body = final_folds(t, root, deps, records, body)
    drop_row, drop_bytes = outcome(t, units, repeat_units, len(body))
    records.append(drop_row)
    body += drop_bytes
    return body, dict(target_sha256=SHA, growth=growth.hex(), sources=source,
                      callers=callers, records=records, controls=controls, prior_fold_attempts=unmatched)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--write', action='store_true')
    parser.add_argument('--deps', type=Path)
    args = parser.parse_args()
    os.environ['CARGO_BUILD_JOBS'] = '5'
    t = Target()
    require(sha(t.data) == SHA, 'target')
    print('RE-009 #3923', SHA, flush=True)
    subprocess.run(['rustc', '+1.95.0', '-Vv'], check=True)
    symbols(t)
    with tempfile.TemporaryDirectory(dir='work') as tmp:
        root = Path(tmp).resolve()
        if not args.deps:
            fold.runner.dependencies(root / 'deps')
        body, result = replay(t, root, (args.deps or root / 'deps/release/deps').resolve())
    raw = (json.dumps(result, indent=2, default=bytes.hex, sort_keys=True) + '\n').encode()
    for filename, data in [('bodies.bin', body), ('census.json', raw)]:
        path = HERE / filename
        if args.write:
            path.write_bytes(data)
        require(path.read_bytes() == data, filename)
        print(filename, sha(data))
