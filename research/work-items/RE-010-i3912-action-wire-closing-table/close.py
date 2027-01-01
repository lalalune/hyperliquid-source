#!/usr/bin/env python3
"""RE-010 #3912: one row per action-wire function of node #115, with the state of each kind of identity evidence.

  close.py            decode the functions of functions.tsv again and compare every column that depends on the binary alone;
                      then print what the registry, the data windows and the unwind ledgers have gained or lost since
  close.py --write    write functions.tsv, callees.tsv, data.tsv and summary.json from the current checkout
  close.py --self-test   negative controls
  close.py --keep DIR...   add to unwind.jsonl the compiled records that a replay of packet builds left in DIR/extract
                      (format of RE-002-i11364-sweep-unwind-data-windows/extract.py) for functions without a result

The scope is the counted rows of RE-010-node115-action-wire-binary-inventory, which decides the list from the binary.
The node is read as data and never run.
"""
import argparse
import bisect
from collections import Counter, defaultdict
import csv
import hashlib
import json
from pathlib import Path
import struct
import sys

import capstone

HERE = Path(__file__).resolve().parent
ITEMS = HERE.parent
ROOT = HERE.parents[2]
sys.path[:0] = [str(ROOT / 'tools')]
import byte_progress  # noqa: E402
import unwind_compare_115 as unwind  # noqa: E402
import unwind_registry  # noqa: E402

sys.path.append(str(ITEMS / 'RE-002-node115-unwind-data-windows'))
import register  # noqa: E402

sys.path.append(str(HERE))
import frame  # noqa: E402

INVENTORY = ITEMS / 'RE-010-node115-action-wire-binary-inventory/action-wire.tsv'
PARTS = ITEMS / 'RE-010-i3912-payload-recovery/records.json'
PADDING = HERE / 'unwind-other.jsonl'
BODIES = ITEMS / 'RE-005-i3912-unwind-action-bodies/records.tsv'
OWN = HERE / 'unwind.jsonl'
# x86-64 psABI types that a registered field may have, and the operand each one needs.
KINDS = {2: 'PC32', 4: 'PLT32', 9: 'GOTPCREL', 41: 'GOTPCRELX', 42: 'REX_GOTPCRELX', 19: 'TLSGD', 22: 'GOTTPOFF', 23: 'TPOFF32'}


class Node:
    def __init__(self):
        self.unwind = unwind.load_target()
        self.data = (ROOT / unwind.TARGET).read_bytes()
        from elf_index import sections
        self.sections = sorted((s['address'], s['address'] + s['size'], s['name'], s['offset'], s['type'])
                               for s in sections(self.data) if s['address'] and s['size'] and s['flags'] & 2)
        self.lows = [s[0] for s in self.sections]
        rela = next(s for s in sections(self.data) if s['name'] == '.rela.dyn')
        self.dynamic = {}
        for off in range(rela['offset'], rela['offset'] + rela['size'], 24):
            slot, info, addend = struct.unpack_from('<QQq', self.data, off)
            self.dynamic[slot] = (info & 0xffffffff, addend)
        self.ends = {start: row['end'] for start, row in self.unwind.fdes.items()}
        self.md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
        self.md.detail = True

    def section(self, va):
        i = bisect.bisect_right(self.lows, va) - 1
        return self.sections[i][2] if i >= 0 and va < self.sections[i][1] else None

    def body(self, start, end):
        low, _, _, off, _ = self.sections[bisect.bisect_right(self.lows, start) - 1]
        return self.data[off + start - low:off + end - low]

    def operands(self, start, end, code=None):
        """{offset of the four bytes: (use, address)} of every operand that leaves [start, end)."""
        code, out, last = self.body(start, end) if code is None else code, {}, 0
        for i in self.md.disasm(code, start):
            at, last = i.address - start, i.address - start + i.size
            branch = i.group(capstone.CS_GRP_JUMP) or i.group(capstone.CS_GRP_CALL)
            # ModRM decides, not Capstone's disp_size: it is 2 for 66-prefixed SSE forms such as pcmpeqb.
            if i.encoding.modrm_offset and i.modrm & 0xC7 == 5:
                field, use = at + i.encoding.disp_offset, 'indirect' if branch else 'lea' if i.id == capstone.x86.X86_INS_LEA else 'read'
            elif branch and i.encoding.imm_offset and i.encoding.imm_size == 4:
                field, use = at + i.encoding.imm_offset, 'call' if i.id == capstone.x86.X86_INS_CALL else 'jump'
            else:
                continue
            to = start + last + struct.unpack_from('<i', code, field)[0]
            if not start <= to < end or use == 'call':
                out[field] = (use, to)
        if last != end - start:
            raise ValueError(f'{start:#x}: the decoder stops at {last}')
        return out

    def destination(self, use, to):
        """('function', start) | ('got', slot) | ('plt', address) | ('data', address); anything else is an error."""
        name = self.section(to)
        if name == '.text':
            if to not in self.ends:
                raise ValueError(f'{to:#x} is inside a function')
            return 'function', to
        if use in ('call', 'jump'):
            if name is None or not name.startswith('.plt'):
                raise ValueError(f'a branch goes to {name}')
            return 'plt', to
        if name == '.got':
            if to not in self.dynamic:
                raise ValueError(f'GOT slot {to:#x} has no dynamic relocation')
            return 'got', to
        if name is None:
            raise ValueError(f'{to:#x} is not allocated')
        return 'data', to


def records(window, cache={}):
    rows = window.get('relocations')
    if not isinstance(rows, dict):
        return rows or []
    path = rows['path']
    if path not in cache:
        cache[path] = json.loads((ROOT / path).read_text())
    value = cache[path]
    for key in rows['pointer']:
        value = value[key]
    return value or []


def source(window, cache={}):
    row = window['source']
    path = row['path']
    if path not in cache:
        raw = (ROOT / path).read_bytes()
        cache[path] = bytes.fromhex(raw.decode('ascii')) if row['encoding'] == 'hex' else raw
    begin = row.get('offset', 0)
    return cache[path][begin:begin + row.get('length', window['end'] - window['start'])]


def check_fields(node, start, rows, operands):
    """Every registered field must be an operand of the type's form. Returns the offsets that TLS fields take."""
    tls = set()
    for row in rows:
        at, kind = row['offset'], row.get('kind', row.get('type'))
        if kind not in KINDS:
            raise ValueError(f'{start:#x}+{at}: relocation type {kind}')
        if kind in (19, 22, 23):
            tls.add(at)
            continue
        # The paired call of a relaxed TLSGD sequence is rewritten with it.
        if at not in operands and any(at - t == 8 for t in tls):
            continue
        if at not in operands:
            raise ValueError(f'{start:#x}+{at}: {KINDS[kind]} is not an operand that leaves the function')
        use, to = operands[at]
        what, _ = node.destination(use, to)
        if kind == 9 and (what != 'got' or use not in ('indirect', 'read')):
            raise ValueError(f'{start:#x}+{at}: GOTPCREL on a {use} of {what}')
        if kind == 4 and (use not in ('call', 'jump', 'lea') or what not in ('function', 'plt')):
            raise ValueError(f'{start:#x}+{at}: PLT32 on a {use} of {what}')
        if kind == 2 and what == 'got' and use != 'lea':
            raise ValueError(f'{start:#x}+{at}: PC32 reads GOT slot {to:#x}')
    return tls


def candidates(window):
    """The registered row and the earlier rows it replaced, newest first."""
    extent = {key: window[key] for key in ('start', 'end')} if window else {}
    while window:
        yield {**extent, **window}  # An earlier row may leave its extent out.
        window = window.get('prior_candidate')


def code_state(node, window, start, end):
    """The state, the number of masked fields, and the outward operands compared as bytes.

    raw: equal without a mask, now and in every earlier row. filled: equal now, but an earlier row of the same function was only equal
    outside its relocation fields, so the bytes of the fields come from #115. placed: equal with outward operands that no registered
    record names, which an unlinked object cannot give. fields: equal outside the fields. differs, extent.
    The counts are those of the equal row with most fields, which is the compiled body before any field was filled.
    """
    target, operands, states = node.body(start, end), node.operands(start, end), []
    for n, row in enumerate(candidates(window)):
        if (row['start'], row['end']) != (start, end) or not row.get('source'):
            continue
        body, fields = source(row), records(row)
        if len(body) != len(target):
            states.append(('extent', []))
            continue
        result = byte_progress.compare(body, target, fields)
        state = 'raw' if result['raw_equal'] else 'fields' if result['relocation_qualified'] else 'differs'
        if n == 0 or state == 'fields':
            check_fields(node, start, fields, operands)
            states.append((state, fields))
    top, fields = states[0]
    if top in ('raw', 'fields'):
        fields = max((f for state, f in states if state in ('raw', 'fields')), key=len)
    state = 'filled' if top == 'raw' and any(s == 'fields' for s, _ in states) else top
    compared = len(set(operands) - {r['offset'] for r in fields})
    return 'placed' if state == 'raw' and compared else state, len(fields), compared


def frame_state(node, start, end):
    """frame: 'code' if the call frame program of #115 is the one that the code gives, else the reason; table: LSDA bytes."""
    record = node.unwind.frame(start)
    tail = record['cfa'][1 + record['cfa'][0]:].rstrip(b'\0')
    made, why = frame.program(node.md, node.body(start, end), [s[:3] for s in record['sites'] or () if s[2]])
    state = why or ('code' if made.rstrip(b'\0') == tail else 'args-size' if b'\x2e\x10' in tail else 'other')
    return dict(frame=state.replace(' ', '-'), table=len(record['lsda'] or b''))


def scope():
    with INVENTORY.open() as stream:
        return {int(r['start'], 16): r['basis'] for r in csv.DictReader(stream, delimiter='\t') if r['counted'] == 'yes'}


def registry():
    return {w['start']: w for w in byte_progress.load_registry(ROOT)['windows'] if w['target'] == 'node115'}


def data_windows():
    spans = []
    for name in ('research/byte-windows.json', 'research/data-windows.json'):
        index = json.loads((ROOT / name).read_text())
        for path in [name] + list(index.get('shards', [])):
            doc = json.loads((ROOT / path).read_text())
            for key in ('windows', 'data_windows'):
                for w in doc.get(key) or [] if isinstance(doc, dict) else []:
                    if w.get('target') == 'node115' and 'address' in w:
                        spans.append((int(w['address']), int(w['address']) + int(w['size']), w['component'], w.get('dependency') or ''))
    spans.sort()
    lows = [s[0] for s in spans]

    def find(va):
        i = bisect.bisect_right(lows, va) - 1
        return spans[i][2:] if i >= 0 and va < spans[i][1] else None
    return find


def own_records():
    return [json.loads(line) for line in OWN.read_text().splitlines()] if OWN.is_file() else []


def filled(layout, row):
    """Why a compiled record does not give the bytes of #115 once its link fields are computed, or None."""
    made = register.from_object(row, layout)
    made = made if isinstance(made, str) else register.lines_for(row['start'], made, None, layout)
    return made if isinstance(made, str) else None


def unwind_states(node, own=True):
    """equal | padding | parts | cfa-and-table | ... by start: the committed ledgers, data windows, then own records.

    parts: a packet compared the compiled exception table with #115 but not the call frame program.
    """
    states = {start: row['result'] for start, row in unwind_registry.import_ledgers(node.unwind).items()}
    with BODIES.open() as stream:
        states.update({int(r['va'], 16): 'equal' for r in csv.DictReader(stream, delimiter='\t') if r['result'] == 'equal'})
    covered = data_windows()
    for start, row in node.unwind.fdes.items():
        # Data windows over unwind sections hold records of builds. One over the FDE, and one over the table if any, settle it.
        if states.get(start) != 'equal' and covered(row['fde']) and (row['lsda'] is None or covered(row['lsda'])):
            states[start] = 'equal'
    for row in json.loads(PARTS.read_text())['records']:
        table = node.unwind.frame(row['start'])['lsda']
        held = bytes.fromhex(row['lsda_hex'])  # The whole section, which ends in padding.
        if held[:len(table)] == table and not any(held[len(table):]) and row['start'] not in states:
            states[row['start']] = 'parts'
    if own:
        for row in other_records():
            if states.get(row['start']) not in ('equal', 'padding'):
                states[row['start']] = other_result(node, row)
        layout = register.Layout(node.unwind)
        for row in own_records():
            why = filled(layout, row)
            if why:
                raise ValueError(f"{row['start']:#x}: {why}")
            states[row['start']] = 'equal'
    return states


def other_records():
    return [json.loads(line) for line in PADDING.read_text().splitlines()] if PADDING.is_file() else []


def other_result(node, row):
    """padding if the stored compiled record equals #115 apart from trailing DW_CFA_nop, else the result of the comparison."""
    record = node.unwind.frame(row['start'])
    same = row['lsda'] == (record['lsda'] or b'').hex()
    program = unwind.trimmed(bytes.fromhex(row['cfa'])) == unwind.trimmed(record['cfa'])
    if same and program:
        return 'padding'
    if row['result'] == 'padding' or row['result'] == 'equal':
        raise ValueError(f"{row['start']:#x}: the record is not equal")
    return row['result']


def keep(node, folders):
    layout, have = register.Layout(node.unwind), {row['start']: row for row in own_records()}
    open_rows = {int(r['start'], 16) for r in load('functions.tsv')}
    settled = {s for s, result in unwind_states(node, own=False).items() if result in ('equal', 'padding')}
    for folder in folders:
        for path in sorted(Path(folder).glob('extract/*.json')):
            doc = json.loads(path.read_text())
            for row in doc['records']:
                if row['start'] in open_rows - settled - set(have) and not filled(layout, row):
                    build = doc['harness'].split('/')[-1].split(' (')[0]
                    have[row['start']] = dict(row, build=build)
    other = {row['start']: row for row in other_records()}
    for folder in folders:
        for path in Path(folder).glob('commands/ledger.disagreements'):
            for line in path.read_text().splitlines():
                row = json.loads(line)
                start = int(row['start'], 16)
                if start in open_rows - settled and other.get(start, {}).get('result') != 'padding' and row['record']:
                    other[start] = dict(start=start, result=row['result'], symbol=row['symbol'], cfa=row['cfa'], lsda=row['lsda'],
                                        build=row['harness'].split('/')[-1].split(' (')[0])
    PADDING.write_text(''.join(json.dumps(other[s], sort_keys=True, separators=(',', ':')) + '\n' for s in sorted(set(other) - set(have))))
    OWN.write_text(''.join(json.dumps(have[s], sort_keys=True, separators=(',', ':')) + '\n' for s in sorted(have)))
    print(len(have), 'equal records kept,', len(set(other) - set(have)), 'other')


def build(node):
    counted, windows, covered, states = scope(), registry(), data_windows(), unwind_states(node)
    rows, callees, data = [], defaultdict(set), defaultdict(set)
    for start in sorted(counted):
        end, w = node.ends[start], windows.get(start)
        if w and w['end'] != end:
            raise ValueError(f'{start:#x}: the window is not the function')
        code, fields, compared = code_state(node, w, start, end) if w else ('none', 0, 0)
        counts = refer(node, start, end, callees, data)
        rows.append(dict(start=hex(start), end=hex(end), basis=counted[start].replace(' ', '-'), owner=name(w), window=w['id'] if w else '-', code=code, fields=fields,
                         **counts, compared_operands=compared, unwind=states.get(start, 'none'), **frame_state(node, start, end)))
    called = [dict(start=hex(a), end=hex(node.ends[a]), callers=len(by), component=name(windows.get(a)), counted=int(a in counted))
              for a, by in sorted(callees.items())]
    read = [dict(address=hex(a), section=node.section(a), functions=len(by), component='/'.join(x for x in covered(a) if x) if covered(a) else '-')
            for a, by in sorted(data.items())]
    return rows, called, read


def name(window):
    return '-' if not window else window['component'] + ('/' + window['dependency'] if window.get('dependency') else '')


def refer(node, start, end, callees=None, data=None):
    counts = Counter(calls=0, got=0, data=0, outward=0)
    for use, to in node.operands(start, end).values():
        what, address = node.destination(use, to)
        counts['outward'] += 1
        counts['calls' if what in ('function', 'plt') else what] += 1
        if what == 'got' and node.dynamic[address][0] == 8:
            what, address = ('function', node.dynamic[address][1]) if node.dynamic[address][1] in node.ends else ('data', node.dynamic[address][1])
        if callees is not None and what == 'function' and address != start:
            callees[address].add(start)
        if data is not None and what == 'data':
            data[address].add(start)
    return counts


def summary(rows, called, read):
    size = {r['start']: int(r['end'], 16) - int(r['start'], 16) for r in rows}
    count = lambda key: {k: [n, sum(size[r['start']] for r in rows if r[key] == k)] for k, n in sorted(Counter(r[key] for r in rows).items())}
    total = lambda key: sum(int(r[key]) for r in rows)
    covered = lambda section: [sum(r['component'] != '-' for r in read if r['section'] == section), sum(r['section'] == section for r in read)]
    crossed = {}
    for r in rows:
        kind = f"unwind {r['unwind']}, {'with' if int(r['table']) else 'without'} table"
        crossed.setdefault(kind, Counter())[r['frame']] += 1
    crossed = {k: dict(sorted(crossed[k].items())) for k in sorted(crossed)}
    return {'target_sha256': unwind.SHA256, 'functions': len(rows), 'bytes': sum(size.values()), 'basis': count('basis'), 'owner': count('owner'), 'code': count('code'),
            'unwind': count('unwind'), 'frame_program': crossed, 'masked_fields': total('fields'),
            'outward_operands': {k: total(k) for k in ('outward', 'calls', 'got', 'data', 'compared_operands')},
            'callees': {'all': len(called), 'counted': sum(int(r['counted']) for r in called), 'without_window': [r['start'] for r in called if r['component'] == '-' and not int(r['counted'])]},
            'data': {s: covered(s) for s in sorted({r['section'] for r in read})},
            'open': [[r['start'], r['code'], r['unwind']] for r in rows if r['code'] not in ('raw', 'filled', 'placed', 'fields')]}


def table(rows, columns=None):
    columns = columns or list(rows[0])
    return '\n'.join('\t'.join(str(r[c]) for c in columns) for r in [dict(zip(columns, columns)), *rows]) + '\n'


def load(path):
    with (HERE / path).open() as stream:
        return list(csv.DictReader(stream, delimiter='\t'))


def check(node, stored):
    """Problems in the columns that only the binary decides."""
    problems, seen = [], set()
    for r in stored:
        start, end = int(r['start'], 16), int(r['end'], 16)
        if node.ends.get(start) != end or start in seen:
            problems.append(f'{start:#x}: not one complete function')
            continue
        seen.add(start)
        for key, value in {**refer(node, start, end), **frame_state(node, start, end)}.items():
            if str(r[key]) != str(value):
                problems.append(f'{start:#x}: {key} {r[key]}, #115 has {value}')
    return problems


def self_test(node):
    stored = load('functions.tsv')
    good = [r for r in stored if r['code'] in ('fields', 'filled')][:40]
    assert not check(node, good)
    row = good[0]
    assert check(node, [dict(row, end=hex(int(row['end'], 16) - 1))]) and check(node, [row, row])
    assert check(node, [dict(row, calls=int(row['calls']) + 1)])
    # A field one byte off, a GOT type on a call, and a branch into the middle of a function are refused.
    windows, tried = registry(), Counter()
    for r in good:
        start, end = int(r['start'], 16), int(r['end'], 16)
        operands = node.operands(start, end)
        fields = [dict(offset=at, type=4 if use in ('call', 'jump') else 9 if node.destination(use, to)[0] == 'got' else 2) for at, (use, to) in operands.items()]
        check_fields(node, start, fields, operands)
        for f in fields:
            for wrong in (dict(f, offset=f['offset'] + 1), dict(f, type=9 if f['type'] != 9 else 4)):
                try:
                    check_fields(node, start, [wrong], operands)
                except ValueError:
                    tried['refused'] += 1
                else:
                    raise AssertionError((r['start'], f, wrong))
        for at, (use, to) in operands.items():
            if use == 'call' and node.section(to) == '.text':
                try:
                    node.destination(use, to + 1)
                except ValueError:
                    tried['call into a body refused'] += 1
        w = next((w for w in candidates(windows.get(start)) if w.get('source') and records(w) and w['end'] == end), None)
        if w:
            target = node.body(start, end)
            if not byte_progress.compare(source(w), target, records(w))['relocation_qualified']:
                continue
            masked = {f['offset'] + i for f in records(w) for i in range(4)}
            body = bytearray(source(w))
            free = next(i for i in range(len(body)) if i not in masked)
            body[free] ^= 1
            assert not byte_progress.compare(bytes(body), target, records(w))['relocation_qualified']
            tried['changed fixed byte seen'] += 1
    # A body with one stack instruction changed gives another frame program.
    for r in good:
        start, end = int(r['start'], 16), int(r['end'], 16)
        code, sites = bytearray(node.body(start, end)), [s[:3] for s in node.unwind.frame(start)['sites'] or () if s[2]]
        push = next((i for i in node.md.disasm(bytes(code), 0) if i.mnemonic == 'push' and i.size == 1), None)
        if r['frame'] == 'code' and push:
            code[push.address] = 0x90
            assert frame.program(node.md, bytes(code), sites) != frame.program(node.md, node.body(start, end), sites)
            tried['changed push seen'] += 1
    # A stored record with one changed byte, or put on another function, does not give the bytes of #115.
    layout, own = register.Layout(node.unwind), own_records()
    for row, other in zip(own, own[1:] + own[:1]):
        assert filled(layout, row) is None
        for key in ('fde', 'lsda'):
            if row[key]:
                blob = bytearray.fromhex(row[key])
                blob[-1 if key == 'fde' else 3] ^= 1
                assert filled(layout, dict(row, **{key: blob.hex()}))
                tried['changed unwind byte refused'] += 1
        if row['fde'][16:] != other['fde'][16:]:  # Bytes 4 to 8 point to the CIE of the object.
            assert filled(layout, dict(row, start=other['start']))
            tried['record on another function refused'] += 1
    # Capstone gives pcmpeqb [rip+d] a displacement size of 2; the operand must still be found.
    assert node.operands(0x1b7b360, node.ends[0x1b7b360])[2763][0] == 'read'
    print('self-test', dict(tried))


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--write', action='store_true')
    ap.add_argument('--self-test', action='store_true')
    ap.add_argument('--keep', nargs='+', metavar='DIR')
    args = ap.parse_args()
    node = Node()
    if args.keep:
        return keep(node, args.keep)
    if args.self_test:
        return self_test(node)
    if args.write:
        rows, called, read = build(node)
        for path, part in (('functions.tsv', rows), ('callees.tsv', called), ('data.tsv', read)):
            (HERE / path).write_text(table(part))
        (HERE / 'summary.json').write_text(json.dumps(summary(rows, called, read), indent=1, sort_keys=True) + '\n')
        print((HERE / 'summary.json').read_text())
        return None
    stored = load('functions.tsv')
    problems = check(node, stored)
    made = json.loads(json.dumps(summary(stored, load('callees.tsv'), load('data.tsv')), sort_keys=True))
    if made != json.loads((HERE / 'summary.json').read_text()):
        problems.append('summary.json is not the sum of the tables')
    print(len(stored), 'functions,', len(problems), 'problems')
    print('\n'.join(problems[:20]))
    rows, called, read = build(node)
    before = {r['start']: r for r in stored}
    moved = Counter()
    for r in rows:
        old = before.pop(r['start'], None)
        moved['new function'] += old is None
        for key in ('code', 'unwind'):
            if old and old[key] != r[key]:
                moved[f"{key} {old[key]} -> {r[key]}"] += 1
    moved['function gone'] += len(before)
    print('since the snapshot:', {k: v for k, v in moved.items() if v} or 'no change', file=sys.stderr)
    return 1 if problems else 0


if __name__ == '__main__':
    sys.exit(main())
