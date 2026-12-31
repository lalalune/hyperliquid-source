"""Closing audit of the vaults functions of node #115 (issue #3925): everything an independent reviewer has to look at.

The set is the 235 functions that RE-001-i3925-vaults-function-inventory assigned to vaults on 2026-12-25. It is not the
current list (RE-001-node115-vaults-binary-inventory); the script prints how far the two agree. The captured binary is read
as data and never run. For every function the script derives from the binary, and joins with the committed registries:

  functions   one FDE = one registered window; equal as raw bytes, or equal outside its relocation fields
  fields      every field that a comparison masks: it must be the rel32 or RIP disp32 operand of a decoded instruction, of
              a kind the relocation type allows, and its #115 value must reach a function start, a resolved GOT slot, the
              import PLT, or data. In a function with masks every PC-relative operand that leaves it must be masked or
              have been placed before.
  calls       distinct direct targets outside the caller, and functions reached through .got
  data        distinct RIP-relative destinations in .rodata, .data.rel.ro, .data and the data window that covers them
  vtables     .data.rel.ro destinations by kind; for vtables: size, alignment and every method slot
  unwind      the .eh_frame record and LSDA verdict that tools/unwind_registry.py imports from the committed ledgers

  audit.py            recompute and compare with the tables of this packet, then run the controls
  audit.py --write    rewrite functions.tsv, fields.tsv, references.tsv, vtables.tsv, summary.json

The tables are a snapshot. A later registry may add comparisons: the check requires every recorded fact from the binary
to be identical and every recorded comparison to be still there (under any window id).
"""
import bisect
import collections
import csv
import hashlib
import json
from pathlib import Path
import struct
import sys

import capstone
from capstone import x86

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
import byte_progress  # noqa: E402
import elf_index  # noqa: E402
import unwind_compare_115  # noqa: E402
import unwind_registry  # noqa: E402

ITEMS = ROOT / 'research/work-items'
INVENTORY = ITEMS / 'RE-001-i3925-vaults-function-inventory/inventory.tsv'
CURRENT = ITEMS / 'RE-001-node115-vaults-binary-inventory/inventory.tsv'
SHA256 = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
# relocation type -> operand kinds. 2 PC32, 4 PLT32, 9 GOTPCREL, 41/42 relaxable GOTPCRELX
KINDS = {2: ('rip', 'branch'), 4: ('branch',), 9: ('rip',), 41: ('rip', 'branch'), 42: ('rip',)}
DATA = ('.rodata', '.data.rel.ro', '.data', '.bss')


def need(ok, message):
    if not ok:
        raise ValueError(message)


class Image:
    def __init__(self):
        self.data = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
        need(hashlib.sha256(self.data).hexdigest() == SHA256, 'target digest')
        every = elf_index.sections(self.data)
        self.secs = [s for s in every if s['flags'] & 2 and s['address']]
        self.rela, names = {}, {}
        dyn = {s['name']: s for s in every}
        sym, text = dyn['.dynsym'], dyn['.dynstr']['offset']
        for i in range(sym['size'] // 24):
            at = text + struct.unpack_from('<I', self.data, sym['offset'] + 24 * i)[0]
            names[i] = self.data[at:self.data.index(b'\0', at)].decode()
        for name in ('.rela.dyn', '.rela.plt'):
            s = dyn.get(name)
            for at in range(s['offset'], s['offset'] + s['size'], 24) if s else ():
                slot, info, addend = struct.unpack_from('<QQq', self.data, at)
                self.rela[slot] = (info & 0xffffffff, addend, names.get(info >> 32, ''))

    def section(self, va):
        return next((s['name'] for s in self.secs if s['address'] <= va < s['address'] + s['size']), '-')

    def read(self, va, n):
        s = next(s for s in self.secs if s['address'] <= va < s['address'] + s['size'])
        if s['type'] == 8:
            return bytes(n)
        return self.data[s['offset'] + va - s['address']:][:n]


def operands(code, start):
    """field offset -> (instruction, kind, destination) of every rel32 branch and RIP disp32 operand."""
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    cs.detail = True
    out, done = {}, 0
    for i in cs.disasm(code, start):
        rel = i.address - start
        done = rel + i.size
        for op in i.operands:
            if op.type == x86.X86_OP_MEM and op.mem.base == x86.X86_REG_RIP:
                need(struct.unpack_from('<i', i.bytes, i.disp_offset)[0] == op.mem.disp, f'displacement at {i.address:#x}')
                out[rel + i.disp_offset] = (i, 'rip', i.address + i.size + op.mem.disp)
        if (i.group(capstone.CS_GRP_JUMP) or i.group(capstone.CS_GRP_CALL)) and i.imm_size == 4 \
                and i.operands and i.operands[0].type == x86.X86_OP_IMM:
            out[rel + i.imm_offset] = (i, 'branch', i.operands[0].imm)
    need(done == len(code), f'{start:#x}: linear decode stops at +{done}')
    return out


def rows_of(window):
    ref = window.get('relocations')
    if not ref:
        return []
    doc = json.loads((ROOT / ref['path']).read_text()) if isinstance(ref, dict) else ref
    for key in ref['pointer'] if isinstance(ref, dict) else ():
        doc = doc[key]
    return doc


def body_of(window):
    src = window['source']
    raw = (ROOT / src['path']).read_bytes()
    if src.get('encoding') == 'hex':
        raw = bytes.fromhex(raw.decode())
    n = window['end'] - window['start']
    raw = raw[src.get('offset', 0):][:n]
    need(hashlib.sha256(raw).hexdigest() == src['body_sha256'], f"{window['id']}: source digest")
    return raw


def load():
    registered = [w for w in byte_progress.load_registry(ROOT)['windows']
                  if w.get('target') == 'node115' and w.get('comparison_mode') != 'extent-mismatch']
    windows = {(w['start'], w['end']): w for w in registered}
    need(len(windows) == len(registered), 'duplicated window extent')
    index = json.loads((ROOT / 'research/data-windows.json').read_text())
    data = list(index['data_windows'])
    for shard in index['shards']:
        data += json.loads((ROOT / shard).read_text())['data_windows']
    data = sorted((w['address'], w['address'] + w['size'], w['id']) for w in data if w.get('target') == 'node115')
    need(len({d[2] for d in data}) == len(data), 'duplicated data window id')
    own = [r for r in csv.DictReader(INVENTORY.open(), delimiter='\t') if r['owner'] == 'vaults']
    extents = [(int(r['start'], 16), int(r['end'], 16)) for r in own]
    need(len(set(extents)) == len(extents), 'duplicated audited function')
    return windows, data, extents


def reach(image, starts, to):
    """What an operand's destination is: (class, final address or import name)."""
    sec = image.section(to)
    if sec == '.got':
        kind, addend, name = image.rela.get(to, (None, 0, ''))
        if kind in (6, 7):
            return 'got-import', name
        need(kind == 8, f'GOT slot {to:#x} has no relocation')
        return ('got-function' if addend in starts else 'got-data'), hex(addend)
    if sec == '.text':
        return ('function' if to in starts else 'inside-text'), hex(to)
    if sec.startswith('.plt'):
        return 'plt', hex(to)
    need(sec in DATA, f'destination {to:#x} in {sec}')
    return sec, hex(to)


def record_kind(image, starts, va):
    """Kind of the .data.rel.ro record at va, and its method slots when it is a vtable."""
    slot = lambda a: image.rela[a][1] if a in image.rela and image.rela[a][0] == 8 else None  # noqa: E731
    first = slot(va)
    size, align = struct.unpack('<QQ', image.read(va + 8, 16))
    if (first is None or first in starts) and slot(va + 24) in starts and slot(va + 8) is None and slot(va + 16) is None \
            and (first is not None or image.read(va, 8) == bytes(8)) and align and align & (align - 1) == 0 and size % align == 0:
        methods, at = [], va + 24
        while slot(at) in starts:
            methods.append(slot(at))
            at += 8
        return 'vtable', dict(size=size, align=align, drop=first, methods=methods)
    if first is not None and image.section(first) == '.rodata':
        text = image.read(first, min(struct.unpack('<Q', image.read(va + 8, 8))[0], 400))
        if text.endswith(b'.rs') and slot(va + 16) is None:
            line, col = struct.unpack('<II', image.read(va + 16, 8))
            return 'location', f'{text.decode()}:{line}:{col}'
        return 'str-record', text[:80].decode('latin-1')
    return 'other', image.read(va, 16).hex()


def derive(image, windows, data, own, target, verdicts):
    starts = target.fdes
    at = {w['start']: w for w in windows.values() if w['start'] in starts and starts[w['start']]['end'] == w['end']}
    lows = [d[0] for d in data]

    def cover(va):
        k = bisect.bisect_right(lows, va) - 1
        return data[k][2] if k >= 0 and va < data[k][1] else ''

    functions, fields, refs = [], [], collections.defaultdict(set)
    for start, end in own:
        w = windows.get((start, end))
        need(w is not None, f'{start:#x}: no window')
        need(starts[start]['end'] == end, f'{start:#x}: not one FDE')
        node, built, rows = image.read(start, end - start), body_of(w), rows_of(w)
        masked = {r['offset'] for r in rows}
        need(len(masked) == len(rows) and all(r.get('width', r.get('size', 4)) == 4 for r in rows), f'{start:#x}: rows')
        free = bytearray(b'\1' * len(node))
        for off in masked:
            free[off:off + 4] = bytes(4)
        need(all(a == b for a, b, f in zip(node, built, free) if f), f'{start:#x}: bytes differ outside the masks')
        found = operands(node, start)
        inside = lambda to: start <= to < end  # noqa: E731
        outer = {o: v for o, v in found.items() if not inside(v[2])}
        for r in sorted(rows, key=lambda r: r['offset']):
            off, kind = r['offset'], r.get('type', r.get('kind'))
            kind = {'PC32': 2, 'PLT32': 4, 'GOTPCREL': 9}.get(kind, kind)
            need(off in found and found[off][1] in KINDS[kind], f'{start:#x}+{off}: type {kind} is not on a matching operand')
            insn, _, to = found[off]
            cls, final = ('self', hex(to)) if inside(to) else reach(image, starts, to)
            need((kind == 9) == cls.startswith('got-'), f'{start:#x}+{off}: type {kind} reaches {cls}')
            need(cls != 'inside-text', f'{start:#x}+{off}: reaches the middle of a function')
            fields.append([hex(start), str(off), str(kind), insn.mnemonic, cls, final])
        placed = sum(1 for o in outer if o not in masked)
        for off, (insn, _, to) in outer.items():
            cls, final = reach(image, starts, to)
            refs[cls, final if cls != 'got-data' else final].add(start)
        v = verdicts.get(start)
        functions.append([hex(start), str(end - start), 'raw-equal' if not rows else 'relocation-only', str(len(rows)),
                          str(placed), v['result'] if v else 'open', str(len(target.frame(start)['lsda'] or b''))])
    references, vtables = [], []
    for (cls, final), users in sorted(refs.items()):
        kind = detail = compared = ''
        if cls in ('function', 'got-function', 'inside-text'):
            compared = at[int(final, 16)]['component'] if int(final, 16) in at else ''
        elif cls in DATA or cls == 'got-data':
            va = int(final, 16)
            compared = cover(va)
            if cls == '.data.rel.ro':
                kind, detail = record_kind(image, starts, va)
                if kind == 'vtable':
                    m = detail['methods'] + ([detail['drop']] if detail['drop'] else [])
                    vtables.append([final, str(detail['size']), str(detail['align']), hex(detail['drop'] or 0),
                                    ' '.join(map(hex, detail['methods'])), str(sum(x in at for x in m)), str(len(m))])
                    detail = ''
        references.append([cls, final, str(len(users)), hex(min(users)), kind, json.dumps(detail)[1:-1], compared])
    return functions, fields, references, vtables


HEAD = {'functions.tsv': 'start bytes state masked_fields other_outer_operands unwind lsda_bytes',
        'fields.tsv': 'function offset type instruction class destination',
        'references.tsv': 'class destination users first_user kind detail compared_as',
        'vtables.tsv': 'address size align drop methods compared_slots slots'}


def summary(functions, fields, references, vtables):
    count = lambda rows, i: dict(sorted(collections.Counter(r[i] for r in rows).items()))  # noqa: E731
    split = collections.defaultdict(lambda: [0, 0])
    for r in references:
        split[r[0]][0] += 1
        split[r[0]][1] += bool(r[6])
    return dict(
        functions=dict(count=len(functions), bytes=sum(int(r[1]) for r in functions), states=count(functions, 2)),
        fields=dict(count=len(fields), functions=len({r[0] for r in fields}), classes=count(fields, 4), types=count(fields, 2)),
        references={k: dict(distinct=a, compared=b) for k, (a, b) in sorted(split.items())},
        records=count([r for r in references if r[0] == '.data.rel.ro'], 4),
        vtables=dict(count=len(vtables), slots=sum(int(r[6]) for r in vtables), compared=sum(int(r[5]) for r in vtables)),
        unwind=dict(verdicts=count(functions, 5), lsda_functions=sum(r[6] != '0' for r in functions),
                    lsda_bytes=sum(int(r[6]) for r in functions)))


def table(name):
    lines = (HERE / name).read_text().splitlines()
    need(lines and lines[0].split('\t') == HEAD[name].split(), f'{name}: header')
    rows = [l.split('\t') for l in lines[1:]]
    need(all(len(r) == len(HEAD[name].split()) for r in rows), f'{name}: row width')
    return rows


def check(image, target, live, kept):
    """kept: the committed tables. Facts from the binary are identical; comparisons may only have been added."""
    (f1, d1, r1, v1), (f0, d0, r0, v0) = live, kept
    need([r[:2] + r[6:] for r in f1] == [r[:2] + r[6:] for r in f0], 'functions differ')
    for new, old in zip(f1, f0):
        need(not (old[2] == 'raw-equal' and new[2] != 'raw-equal'), f'{old[0]}: raw equality lost')
        need(not (old[5] == 'equal' and new[5] != 'equal'), f'{old[0]}: unwind verdict lost')
    kept_fields = {tuple(r) for r in d0}
    need({tuple(r) for r in d1} <= kept_fields, 'a masked field that the table does not list')
    # Placement removes masks from the live registry, not the operands from
    # #115. Verify archived fields that the masked comparison no longer sees.
    placed = kept_fields - {tuple(r) for r in d1}
    gone = {r[0] for r in d0} - {r[0] for r in d1}
    need(all(r[2] == 'raw-equal' for r in f1 if r[0] in gone), 'fields vanished without raw equality')
    sizes = {r[0]: int(r[1]) for r in f1}
    decoded = {}
    for address, offset, kind, op, cls, final in sorted(placed):
        start, size = int(address, 16), sizes[address]
        if address not in decoded:
            decoded[address] = operands(image.read(start, size), start)
        found = decoded[address].get(int(offset))
        need(found and found[1] in KINDS[int(kind)], f'{address}+{offset}: archived operand')
        insn, _, to = found
        dest = ('self', hex(to)) if start <= to < start + size else reach(image, target.fdes, to)
        need(insn.mnemonic == op and dest == (cls, final), f'{address}+{offset}: archived field differs')
    need([r[:6] for r in r1] == [r[:6] for r in r0], 'references differ')
    need(all(new[6] or not old[6] for new, old in zip(r1, r0)), 'a comparison of a destination was lost')
    need([r[:5] + r[6:] for r in v1] == [r[:5] + r[6:] for r in v0], 'vtables differ')


def candidates(window):
    while window:
        yield window
        window = window.get('prior_candidate')


def controls(image, windows, data, own, target, verdicts, kept):
    def rejected(name, action):
        try:
            action()
        except (ValueError, KeyError) as why:
            print(f'CONTROL {name}: rejected ({why})')
            return
        raise SystemExit(f'control accepted: {name}')

    # Every window may be placed by now. Its unplaced body and masks then stand in the row it replaced (prior_candidate).
    archived = collections.defaultdict(set)
    for r in kept[1]:
        archived[int(r[0], 16)].add(int(r[1]))
    masked, w = next((k, c) for k in own if archived[k[0]] for c in candidates(windows[k])
                     if (c['start'], c['end']) == k and archived[k[0]] == {r['offset'] for r in rows_of(c)}
                     and {r.get('type', r.get('kind')) for r in rows_of(c)} & {2, 4})
    rows = rows_of(w)
    state = 'live' if w is windows[masked] else 'replaced'
    functions, fields, _, _ = derive(image, {**windows, masked: w}, data, [masked], target, verdicts)
    need(functions[0][2:4] == ['relocation-only', str(len(rows))], 'the unchanged masks are not accepted')
    need(fields == [r for r in kept[1] if r[0] == hex(masked[0])], 'the unchanged masks are not the archived fields')
    print(f"CONTROL masks of the {state} row {w['id']} at {masked[0]:#x}: {len(rows)} fields accepted unchanged")

    def with_rows(change):
        new = json.loads(json.dumps(rows))
        change(new)
        ws = dict(windows)
        ws[masked] = dict(w, relocations=new)
        return lambda: derive(image, ws, data, [masked], target, verdicts)

    rejected('a mask moved by one byte', with_rows(lambda r: r[0].update(offset=r[0]['offset'] + 1)))
    rejected('a mask removed', with_rows(lambda r: r.pop()))
    rejected('a PC32 or PLT32 field relabelled GOTPCREL', with_rows(
        lambda r: next(x for x in r if x.get('type', x.get('kind')) in (2, 4)).update(type=9, kind=9)))
    short = {(a, b) if (a, b) != masked else (a, b - 1): v for (a, b), v in windows.items()}
    rejected('an extent one byte short', lambda: derive(image, short, data, [(masked[0], masked[1] - 1)], target, verdicts))
    live = derive(image, windows, data, own, target, verdicts)

    def edited(i, j, value):
        out = [[list(r) for r in t] for t in kept]
        out[i][0][j] = value
        return lambda: check(image, target, live, out)

    rejected('a function dropped from the table', lambda: check(image, target, live, (kept[0][1:], *kept[1:])))
    rejected('a call or data destination changed', edited(2, 1, '0x1'))
    rejected('a vtable size changed', edited(3, 1, '9999'))
    rejected('a field destination changed', edited(1, 5, '0x1'))
    rejected('an unwind verdict lost', lambda: check(image, target,
        derive(image, windows, data, own, target, {}), kept))
    rejected('all data windows lost', lambda: check(image, target, derive(image, windows, [], own, target, verdicts), kept))


def main():
    image, target = Image(), unwind_compare_115.load_target()
    windows, data, own = load()
    verdicts = unwind_registry.import_ledgers(target, ROOT)
    live = derive(image, windows, data, own, target, verdicts)
    names = list(HEAD)
    today = {r['start'] for r in csv.DictReader(CURRENT.open(), delimiter='\t') if r['decision'] in ('vaults', 'undecided')
             and r['owner_on_main'] == 'vaults'}
    both = sum(hex(a) in today for a, _ in own)
    print(f'{len(own)} functions audited; {both} are on the current vaults list of {len(today)}, {len(today) - both} of that list are not audited')
    if '--write' in sys.argv[1:]:
        for name, rows in zip(names, live):
            (HERE / name).write_text('\n'.join('\t'.join(r) for r in [HEAD[name].split(), *rows]) + '\n')
        (HERE / 'summary.json').write_text(json.dumps(summary(*live), indent=1) + '\n')
    kept = tuple(table(n) for n in names)
    need(json.loads((HERE / 'summary.json').read_text()) == json.loads(json.dumps(summary(*kept))), 'summary.json does not follow')
    check(image, target, live, kept)
    print(json.dumps(summary(*live), indent=1))
    controls(image, windows, data, own, target, verdicts, kept)
    print('AUDIT PASS')


if __name__ == '__main__':
    main()
