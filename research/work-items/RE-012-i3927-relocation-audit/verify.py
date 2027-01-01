#!/usr/bin/env python3
"""RE-012 #3927: the relocation fields of the first-party node-runtime windows of
node #115, re-derived from its bytes. The binary is read as data and never run.

  verify.py              re-derive every claim from the binary and records.json
  verify.py --snapshot   rebuild records.json from the live byte-window registry
  verify.py --list       also print the windows with a finding

The parser of the image and of the fields is that of the serialization audit
(RE-005-node115-serialization-relocation-audit).
"""
import argparse
import bisect
import importlib.util
import json
import struct
import sys
from collections import Counter, defaultdict
from pathlib import Path

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
RECORDS = PACKET / 'records.json'
sys.path.insert(0, str(ROOT / 'tools'))
sys.dont_write_bytecode = True
_spec = importlib.util.spec_from_file_location(
    'relocation_audit', ROOT / 'research/work-items/RE-005-node115-serialization-relocation-audit/verify.py')
base = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(base)

PC32, PLT32, GOTPCREL, GOTTPOFF, TPOFF32 = 2, 4, 9, 22, 23
# 41 and 42 are GOTPCRELX and REX_GOTPCRELX. GOTTPOFF loads through .got as well.
KINDS = {PLT32: {'branch'}, PC32: {'riprel', 'branch'}, GOTPCREL: {'riprel'},
         41: {'riprel', 'branch'}, 42: {'riprel'}, GOTTPOFF: {'riprel'}}
NAMES = {**base.TYPE_NAMES, 'GOTTPOFF': GOTTPOFF, 'TPOFF32': TPOFF32}
# Lists beside the relocation rows of a window with the fields that its packet has
# already filled in the rebuilt bytes. Some lists have only the offsets.
FILLED = ('placed_relocations', 'placed_fields', 'placed', 'filled', 'sites', 'calls')
# Where packets keep the address that a field reaches.
ADDRESS = ('destination', 'target', 'target_va', 'predicted_va', 'observed_destination', 'target_destination',
           'callee', 'target_callee')


def address(value):
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    try:
        return int(value, 16) if isinstance(value, str) and value.startswith('0x') else None
    except ValueError:
        return None


def row_of(item):
    """[offset, type, addend, symbol, recorded address]; no type for a bare offset."""
    if type(item) is int:
        return [item, None, None, None, None]
    kind = item.get('type', item.get('kind'))
    if isinstance(kind, str):
        kind = NAMES.get(kind.upper().replace('R_X86_64_', ''))
    symbol = item.get('symbol')
    # A section symbol, or one of a compiler-private group, names no object.
    if not isinstance(symbol, str) or symbol == 'section' or symbol.startswith('.') or 'anon.' in symbol:
        symbol = None
    recorded = next((a for a in (address(item.get(key)) for key in ADDRESS) if a is not None), None)
    return [item['offset'], kind, item.get('addend'), symbol, recorded]


def rows_of(parent, value):
    def usable(item):
        return type(item) is int or (isinstance(item, dict) and type(item.get('offset')) is int)

    rows = [row_of(r) for r in value or [] if usable(r)] if isinstance(value, list) else []
    known, filled = {r[0] for r in rows}, 0
    for key in FILLED:
        items = parent.get(key) if isinstance(parent, dict) else None
        for item in items if isinstance(items, list) else []:
            if usable(item) and row_of(item)[0] not in known:
                rows.append(row_of(item))
                known.add(rows[-1][0])
                filled += 1
    return sorted(rows, key=lambda r: r[0]), filled


def load(ref):
    doc = base_json(ref['path'])
    parent = None
    for key in ref['pointer']:
        parent, doc = doc, doc[key]
    return rows_of(parent, doc)


_cache = {}


def base_json(path):
    if path not in _cache:
        _cache[path] = json.loads((ROOT / path).read_bytes())
    return _cache[path]


def tls_size(image):
    """The size of the thread-local segment (PT_TLS)."""
    table, = struct.unpack_from('<Q', image.data, 32)
    step, number = struct.unpack_from('<HH', image.data, 54)
    for at in range(table, table + step * number, step):
        if struct.unpack_from('<I', image.data, at)[0] == 7:
            return struct.unpack_from('<Q', image.data, at + 40)[0]
    raise ValueError('no PT_TLS')


def tls_fields(code, va, rows, size):
    """Offsets of rows that hold a thread-pointer offset: the disp32 or imm32 of an operand.

    The linker turns the load of a GOTTPOFF field into a `mov` of the offset itself."""
    import capstone
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    wanted = {r[0]: r[1] for r in rows if r[1] in (TPOFF32, GOTTPOFF)}
    hits = set()
    for insn in md.disasm(code, va) if wanted else ():
        at = insn.address - va
        for offset, width in ((insn.disp_offset, insn.disp_size), (insn.imm_offset, insn.imm_size)):
            kind = wanted.get(at + offset) if offset and width == 4 else None
            if kind == GOTTPOFF and (insn.mnemonic, insn.size) != ('mov', 7) or kind is None:
                continue
            if -size <= struct.unpack_from('<i', insn.bytes, offset)[0] < 0:
                hits.add(at + offset)
    return hits


def check(image, win):
    """The problems of one window, and what its fields reach."""
    problems, reached, symbols = [], [], defaultdict(set)
    start, end, rows = win['start'], win['end'], win['rows']
    code = image.read(start, end - start)
    if base.sha(code) != win['target_sha256']:
        problems.append('target digest differs')
    if image.fde.get(start) != [end - start]:
        problems.append('extent is not one FDE')
    found, covered = base.decode_fields(code, start)
    if covered != end - start:
        problems.append('linear decode stops at +%d' % covered)
    tls = tls_fields(code, start, rows, image.tls_size)
    for offset, kind, addend, symbol, recorded in rows:
        if offset in tls:
            reached.append([offset, kind, 'thread-local', False, False])
            continue
        if offset not in found:
            problems.append('+%d is no PC-relative field' % offset)
            continue
        insn, form = found[offset]
        if kind is not None and form not in KINDS.get(kind, ()):
            problems.append('type %s on a %s field at +%d' % (kind, form, offset))
        disp = struct.unpack_from('<i', code, offset)[0]
        ea = insn.address + insn.size + disp
        name = start + offset + disp - addend if addend is not None else ea
        section = image.section_of(ea)
        if kind in (GOTPCREL, GOTTPOFF) and section != '.got':
            problems.append('GOT load at +%d reaches %s' % (offset, section))
        if section == '.got' and insn.mnemonic in ('mov', 'call', 'jmp'):
            _, final = base.destination(image, insn, ea)
        else:
            final = ea
        if (insn.mnemonic in ('call', 'jmp') and isinstance(final, int) and image.section_of(final) == '.text'
                and final not in image.fde):
            problems.append('branch at +%d reaches %#x inside a function' % (offset, final))
        if recorded is not None and recorded not in (ea, name, final):
            problems.append('+%d reaches %#x, its packet says %#x' % (offset, ea, recorded))
        # The symbol itself, without the member that the operand selects.
        thing = final if section == '.got' else name
        if symbol and kind != GOTTPOFF:
            symbols[symbol].add(thing)
        reached.append([offset, kind, image.section_of(final) if isinstance(final, int) else 'import',
                        recorded is not None, section == '.got'])
    listed = {r[0] for r in rows}
    for offset, (insn, _) in sorted(found.items()):
        ea = insn.address + insn.size + struct.unpack_from('<i', code, offset)[0]
        if offset not in listed and not start <= ea < end:
            problems.append('+%d reaches %#x and has no row' % (offset, ea))
    for symbol, things in sorted(symbols.items()):
        if len(things) > 1:
            problems.append('symbol %s is at %s' % (symbol, sorted(map(str, things))))
    # A relaxed load has another opcode, up to three bytes before its field.
    shapes = [[r[0], 42 if r[1] == GOTTPOFF else r[1]] for r in rows]
    outside = [i for i in win['different'] if base.fieldof(shapes, i) is None]
    if outside:
        problems.append('%d bytes differ outside the fields, the first at +%d' % (len(outside), outside[0]))
    return problems, reached, symbols


def summary(image, windows):
    count, kinds, sections, findings, symbols = Counter(), Counter(), Counter(), {}, defaultdict(set)
    for win in windows:
        problems, reached, named = check(image, win)
        count['windows'] += 1
        count['bytes'] += win['end'] - win['start']
        count['rows'] += len(win['rows'])
        count['filled rows'] += win['filled']
        count['rebuild equal to the target'] += not win['different']
        count['different bytes in fields'] += len(win['different'])
        count['recorded addresses'] += sum(r[3] for r in reached)
        count['rows without a type'] += sum(r[1] is None for r in win['rows'])
        kinds.update(str(r[1]) for r in win['rows'])
        sections.update(r[2] for r in reached)
        if problems:
            findings[hex(win['start'])] = problems
        else:
            count['windows without a finding'] += 1
        for symbol, things in named.items():
            if base.global_symbol(symbol):
                symbols[symbol] |= {str(t) for t in things}
    split = {s: sorted(v) for s, v in sorted(symbols.items()) if len(v) > 1}
    return {'counts': dict(sorted(count.items())), 'types': dict(sorted(kinds.items())),
            'reached': dict(sorted(sections.items())), 'global symbols': len(symbols),
            'global symbols at two addresses': split, 'findings': findings}


def destinations(image, windows):
    """The functions and data objects that the fields reach, directly or through .got."""
    functions, data = set(), set()
    for win in windows:
        start, end = win['start'], win['end']
        code = image.read(start, end - start)
        for offset, (insn, _) in base.decode_fields(code, start)[0].items():
            ea = insn.address + insn.size + struct.unpack_from('<i', code, offset)[0]
            if start <= ea < end:
                continue
            slot = image.rela.get(ea) if image.section_of(ea) == '.got' else None
            if slot:
                if slot[0] != 8:
                    continue
                ea = slot[2]
            section = image.section_of(ea)
            if section == '.text':
                functions.add(ea)
            elif section in ('.rodata', '.data.rel.ro', '.data'):
                data.add((section, ea))
    return functions, data


def registered(image, windows, every):
    """Which of them the registries have at the time of the snapshot."""
    functions, data = destinations(image, windows)
    known = {w['start'] for w in every}
    index = base_json('research/data-windows.json')
    objects = [w for path in index['shards'] for w in base_json(path)['data_windows']] + index['data_windows']
    objects = sorted((w['address'], w['address'] + w['size']) for w in objects)
    starts = [a for a, _ in objects]
    count, missing = Counter(), defaultdict(list)
    for section, va in sorted(data):
        at = bisect.bisect_right(starts, va) - 1
        covered = at >= 0 and va < objects[at][1]
        count[section + (' with' if covered else ' without') + ' a data window'] += 1
        if not covered:
            missing[section].append(hex(va))
    return {'functions': len(functions), 'data': dict(sorted(count.items())),
            'data without a window': dict(missing),
            'functions without a window': {hex(f): sum(image.fde[f]) for f in sorted(functions - known)}}


def placement_rows(window):
    """Read already linked operands when the registry lacks a relocation pointer."""
    packet = base_json(window['evidence'])
    start = window['start']
    records = packet.get('records', [packet])
    if not isinstance(records, list):
        return []
    matches = [r for r in records if isinstance(r, dict) and
               address(r.get('start', r.get('va'))) == start]
    if not matches:
        return []
    record, = matches
    # The two-await packet stores compiler tuples and destinations in parallel.
    if 'destinations' in record and 'relocations' in record:
        return [row_of(dict(offset=p, kind=k, symbol=s, addend=a, destination=d))
                for (p, k, s, a), d in zip(record['relocations'], record['destinations'], strict=True)]
    if isinstance(record.get('placed'), dict):
        return [row_of(record['placed'])]
    # Only the weighted peer-work candidate has the registered extent and bytes.
    chosen = record.get('weighted', record)
    fields = chosen.get('fields', chosen.get('operands', []))
    bindings = packet.get('bindings', {})
    return [row_of(dict(r, target=r.get('address', bindings.get(r.get('symbol'))))) for r in fields]


def snapshot(image):
    from byte_progress import load_registry
    every = [w for w in load_registry(ROOT)['windows'] if w['target'] == 'node115']
    chosen = [w for w in every if w['component'] == 'node-runtime' and 'dependency' not in w]
    windows, uncompared = [], {}
    for w in sorted(chosen, key=lambda w: w['start']):
        size = w['end'] - w['start']
        rebuilt, target = base.excerpt(w['source'], size), image.read(w['start'], size)
        ref, rows, filled = w.get('relocations') or (w.get('prior_candidate') or {}).get('relocations'), [], 0
        if ref:
            rows, filled = load(ref)
        else:
            record = base.find_record(w['evidence'], w)
            if record is not None:
                rows, filled = rows_of(record, record.get('relocations'))
        if len(rebuilt) != size:
            uncompared[hex(w['start'])] = [size, len(rebuilt), w['evidence'].split('/')[2]]
            continue
        if not rows:
            rows = placement_rows(w)
            filled = len(rows)
        windows.append({'start': w['start'], 'end': w['end'], 'target_sha256': w['target_body_sha256'],
                        'evidence': w['evidence'].split('/')[2], 'rows': rows, 'filled': filled,
                        'different': [i for i in range(size) if rebuilt[i] != target[i]]})
    doc = {'target_sha256': base.SHA256, 'main': base.git('merge-base', 'HEAD', 'origin/main')[:10],
           'registries': registered(image, windows, every), 'rebuilt with another size': uncompared, 'summary': summary(image, windows), 'windows': windows}
    RECORDS.write_text(json.dumps(doc, separators=(',', ':'), sort_keys=True) + '\n')


def controls(image, windows):
    """Changed inputs. Each has to give a finding that the original does not."""
    clean = [w for w in windows if not check(image, w)[0]]

    def changed(win, **new):
        return bool(check(image, {**win, **new})[0])

    def with_row(pick, edit):
        win = next(w for w in clean if any(pick(r) for r in w['rows']))
        at = next(i for i, r in enumerate(win['rows']) if pick(r))
        rows = [list(r) for r in win['rows']]
        edit(rows, at)
        return changed(win, rows=rows)

    def put(rows, at, field, value):
        rows[at][field] = value(rows[at][field])

    # A fully placed registry has no pre-existing mismatch. Inject one into
    # a clean window containing a real branch field in either case.
    win = next(w for w in clean if any(r[1] == PLT32 for r in w['rows']))
    fields = {o + i for o in (r[0] for r in win['rows']) for i in range(-3, 4)}
    fixed = next(i for i in range(win['end'] - win['start']) if i not in fields)
    results = {
        'field moved by a byte': with_row(lambda r: r[1] == PLT32, lambda rows, i: put(rows, i, 0, lambda o: o + 1)),
        'GOT load called a branch': with_row(lambda r: r[1] == GOTPCREL, lambda rows, i: put(rows, i, 1, lambda _: PLT32)),
        'call called a GOT load': with_row(lambda r: r[1] == PLT32, lambda rows, i: put(rows, i, 1, lambda _: GOTPCREL)),
        'recorded address moved': with_row(lambda r: r[4] is not None, lambda rows, i: put(rows, i, 4, lambda a: a + 16)),
        'row left out': with_row(lambda r: r[1] == PLT32, lambda rows, i: rows.pop(i)),
        'end moved by a byte': changed(clean[0], end=clean[0]['end'] - 1),
        'different byte outside the fields': changed(win, different=[*win['different'], fixed]),
    }
    offset = next(r[0] for r in win['rows'] if r[1] == PLT32)
    text = next(s for s in image.secs if s['name'] == '.text')
    data = bytearray(image.data)
    data[text['offset'] + win['start'] - text['address'] + offset] ^= 0x10
    other = base.Image.__new__(base.Image)
    other.__dict__.update(image.__dict__, data=bytes(data))
    code = other.read(win['start'], win['end'] - win['start'])
    # With the digest of the changed bytes, so that only the branch can be wrong.
    results['call to the middle of a function'] = bool(check(other, {**win, 'target_sha256': base.sha(code)})[0])
    return results


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--snapshot', action='store_true')
    parser.add_argument('--list', action='store_true')
    args = parser.parse_args()
    data = base.BINARY.read_bytes()
    if base.sha(data) != base.SHA256:
        raise SystemExit('node #115 digest mismatch')
    image = base.Image(data)
    image.tls_size = tls_size(image)
    if args.snapshot:
        snapshot(image)
    doc = json.loads(RECORDS.read_text())
    found = json.loads(json.dumps(summary(image, doc['windows']), sort_keys=True))
    if found != doc['summary']:
        raise SystemExit('FAIL: the fields differ from records.json')
    missed = [name for name, seen in controls(image, doc['windows']).items() if not seen]
    if missed:
        raise SystemExit('FAIL: not noticed: %s' % ', '.join(missed))
    for key in ('counts', 'types', 'reached'):
        print(key + ': ' + ', '.join('%s %d' % item for item in found[key].items()))
    print('global symbols: %d, at two addresses: %s'
          % (found['global symbols'], found['global symbols at two addresses'] or 'none'))
    seen = doc['registries']
    print('functions reached: %d, without a window at the snapshot: %d (%d B)'
          % (seen['functions'], len(seen['functions without a window']), sum(seen['functions without a window'].values())))
    print('data reached: ' + ', '.join('%s %d' % item for item in seen['data'].items()))
    functions, data = destinations(image, doc['windows'])
    if (len(functions), len(data)) != (seen['functions'], sum(seen['data'].values())):
        raise SystemExit('FAIL: what the fields reach differs from records.json')
    for section, missing in seen.get('data without a window', {}).items():
        if (len(set(missing)) != seen['data'][section + ' without a data window'] or
                any((section, int(va, 16)) not in data for va in missing)):
            raise SystemExit('FAIL: inconsistent uncovered addresses in ' + section)
    print('rebuilt with another size: %d' % len(doc['rebuilt with another size']))
    print('windows with a finding: %d' % len(found['findings']))
    if args.list:
        for start, problems in found['findings'].items():
            print(start, len(problems), '; '.join(problems[:3])[:300])
    print('PASS, 8 of 8 changed inputs noticed')


if __name__ == '__main__':
    main()
