#!/usr/bin/env python3
"""RE-005: re-derive the relocation fields, destinations and FDE extents of the
192 serialization windows on the codec closed list, from node #115 bytes.

Static only: the binary is read as data and never executed.

  verify.py              re-derive every claim from the binary and records.json
  verify.py --snapshot   rebuild records.json from the live byte-window registry
"""
import argparse
import csv
import hashlib
import json
import struct
import subprocess
import sys
from collections import Counter, defaultdict
from pathlib import Path

import capstone
from capstone import x86

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
from elf_index import sections  # noqa: E402

BINARY = ROOT / 'artifacts/node/115/hl-node'
SHA256 = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
INVENTORY = 'research/work-items/RE-005-node115-serialization-codec-closure/inventory.tsv'
RECORDS = PACKET / 'records.json'
RIP = x86.X86_REG_RIP
# Relocation type -> field kinds it may occupy. 4 = R_X86_64_PLT32 (call/jmp/jcc
# rel32), 2 = R_X86_64_PC32 (RIP-relative operand or rel32 branch), 9 =
# R_X86_64_GOTPCREL (a load or call through a .got slot; never relaxed).
TYPE_KINDS = {4: {'branch'}, 2: {'riprel', 'branch'}, 9: {'riprel'}, 41: {'riprel', 'branch'},
              42: {'riprel'}}
TYPE_NAMES = {'PC32': 2, 'PLT32': 4, 'GOTPCREL': 9, 'GOTPCRELX': 41, 'REX_GOTPCRELX': 42}
C_NAMES = {'malloc', 'calloc', 'realloc', 'free', 'memcpy', 'memmove', 'memset', 'memcmp',
           'bcmp', '_Unwind_Resume'}


def sha(data):
    return hashlib.sha256(data).hexdigest()


class Image:
    def __init__(self, data):
        self.data = data
        self.secs = [s for s in sections(data) if s['address'] and s['size']]
        named = {s['name']: s for s in self.secs}
        rela = named['.rela.dyn']
        self.rela = {}
        for off in range(rela['offset'], rela['offset'] + rela['size'], 24):
            slot, info, addend = struct.unpack_from('<QQq', data, off)
            self.rela[slot] = (info & 0xffffffff, info >> 32, addend)
        dynsym, dynstr = named['.dynsym'], named['.dynstr']
        self.dynsym = []
        for off in range(dynsym['offset'], dynsym['offset'] + dynsym['size'], 24):
            name = dynstr['offset'] + struct.unpack_from('<I', data, off)[0]
            self.dynsym.append(data[name:data.index(b'\0', name)].decode())
        self.fde = self._fdes(named['.eh_frame'])

    def section_of(self, va):
        for s in self.secs:
            if s['address'] <= va < s['address'] + s['size']:
                return s['name']
        return None

    def read(self, va, n):
        for s in self.secs:
            if s['type'] != 8 and s['address'] <= va and va + n <= s['address'] + s['size']:
                off = s['offset'] + va - s['address']
                return self.data[off:off + n]
        raise ValueError('unmapped read %#x+%d' % (va, n))

    def _fdes(self, eh):
        """pc_begin -> [pc_range] for every FDE in .eh_frame (CIE augmentation z, R, L, P)."""
        base, data = eh['address'], self.data[eh['offset']:eh['offset'] + eh['size']]

        def uleb(p):
            value = shift = 0
            while True:
                b = data[p]
                p += 1
                value |= (b & 0x7f) << shift
                shift += 7
                if b < 0x80:
                    return value, p

        def encoded(p, enc):
            size = {0x02: 2, 0x03: 4, 0x04: 8, 0x0a: 2, 0x0b: 4, 0x0c: 8}[enc & 0x0f]
            value = int.from_bytes(data[p:p + size], 'little', signed=bool(enc & 0x08))
            if enc & 0x70 == 0x10:
                value += base + p
            elif enc & 0x70:
                raise ValueError('unsupported pointer encoding %#x' % enc)
            return value, p + size

        cies, fdes, pos = {}, {}, 0
        while pos + 4 <= len(data):
            length = struct.unpack_from('<I', data, pos)[0]
            if length == 0:
                break
            if length == 0xffffffff:
                raise ValueError('64-bit .eh_frame entry')
            body = pos + 4
            cie_id = struct.unpack_from('<I', data, body)[0]
            if cie_id == 0:
                p = body + 5
                end = data.index(b'\0', p)
                aug = data[p:end].decode()
                _, p = uleb(end + 1)            # code alignment factor
                while data[p] & 0x80:           # data alignment factor (sleb128)
                    p += 1
                p += 2                          # last sleb byte, return register
                enc = 0
                if aug.startswith('z'):
                    _, p = uleb(p)
                    for ch in aug[1:]:
                        if ch == 'R':
                            enc, p = data[p], p + 1
                        elif ch == 'L':
                            p += 1
                        elif ch == 'P':
                            _, p = encoded(p + 1, data[p] & 0x7f)
                cies[pos] = enc
            else:
                enc = cies[body - cie_id]
                start, p = encoded(body + 4, enc)
                span, _ = encoded(p, enc & 0x0f)
                fdes.setdefault(start, []).append(span)
            pos = body + length
        return fdes


def decode_fields(code, va):
    """Window offset -> (instruction, kind) for every rel32 branch and RIP disp32 field."""
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    found, covered = {}, 0
    for insn in md.disasm(code, va):
        rel = insn.address - va
        covered = rel + insn.size
        for op in insn.operands:
            if op.type == x86.X86_OP_MEM and op.mem.base == RIP:
                # A RIP-relative operand always carries a disp32. Capstone 5.0.7
                # reports disp_size 2 for some SSE forms (shufpd), so the field is
                # located by disp_offset and checked against the decoded value.
                at = insn.disp_offset
                if struct.unpack_from('<i', insn.bytes, at)[0] != op.mem.disp:
                    raise ValueError('RIP displacement not at disp_offset: %#x' % insn.address)
                found[rel + at] = (insn, 'riprel')
        if insn.group(capstone.CS_GRP_JUMP) or insn.group(capstone.CS_GRP_CALL):
            if insn.imm_size == 4 and insn.operands and insn.operands[0].type == x86.X86_OP_IMM:
                found[rel + insn.imm_offset] = (insn, 'branch')
    return found, covered


def global_symbol(sym):
    """A name that denotes one function in every build: C library and allocator
    names, and non-generic paths of the prebuilt sysroot crates core, alloc and std."""
    if not sym:
        return False
    if not sym.startswith(('_R', '_Z')):
        return sym in C_NAMES or sym.startswith(('_rjem_', '__rust_'))
    if sym.startswith('_RI') or sym.startswith('_RNvX') or 'INt' in sym:
        return False
    return any(tag in sym for tag in ('4core', '5alloc', '3std'))


def destination(image, insn, ea):
    """Section of the field's target and, through .got, the function it names."""
    out = {'ea': hex(ea), 'section': image.section_of(ea)}
    final = ea
    if out['section'] == '.got':
        if insn.mnemonic not in ('mov', 'call', 'jmp'):
            raise ValueError('unexpected .got access at %#x' % insn.address)
        rel = image.rela.get(ea)
        if rel and rel[0] == 8:                       # R_X86_64_RELATIVE
            final, out['got'] = rel[2], 'RELATIVE'
        elif rel and rel[0] in (6, 7):                # GLOB_DAT / JUMP_SLOT import
            final, out['got'] = 'import:' + image.dynsym[rel[1]], 'GLOB_DAT'
        else:
            final, out['got'] = struct.unpack('<Q', image.read(ea, 8))[0], 'static'
        out['final'] = final if isinstance(final, str) else hex(final)
    if isinstance(final, int):
        out['final_section'] = image.section_of(final)
        if out['final_section'] == '.text':
            out['fde_start'] = final in image.fde
    return out, final


def check_window(image, win, rows, src=None, registered=None):
    """Re-derive one window. rows: [offset, type, addend, symbol, recorded, extra]."""
    problems = []
    start, end = win['start'], win['end']

    def bad(msg):
        problems.append('%s %s' % (win['id'], msg))

    code = image.read(start, end - start)
    if sha(code) != win['target_sha256']:
        bad('target digest differs')
    spans = image.fde.get(start, [])
    if spans != [end - start]:
        bad('FDE spans %s, window %d' % (spans, end - start))
    found, covered = decode_fields(code, start)
    if covered != end - start:
        bad('linear decode stops at +%d' % covered)
    rowed, unrowed, by_symbol = [], [], defaultdict(set)
    offsets = set()
    for offset, rtype, addend, symbol, recorded, extra in rows:
        offsets.add(offset)
        hit = found.get(offset)
        if not hit:
            bad('offset %d is not a rel32/disp32 field' % offset)
            continue
        insn, kind = hit
        if rtype is not None and kind not in TYPE_KINDS.get(rtype, ()):
            bad('type %s on %s field at %d' % (rtype, kind, offset))
        if rtype == 9 and insn.mnemonic not in ('mov', 'call', 'jmp'):
            bad('GOTPCREL on %s at %d' % (insn.mnemonic, offset))
        if rtype in (41, 42) and insn.mnemonic not in ('mov', 'call', 'jmp', 'lea'):
            bad('GOTPCRELX on %s at %d' % (insn.mnemonic, offset))
        disp = struct.unpack_from('<i', code, offset)[0]
        symval = start + offset + disp - (addend if addend is not None else start + offset - insn.address - insn.size)
        ea = insn.address + insn.size + disp               # address the CPU uses
        dest, final = destination(image, insn, ea)
        if rtype == 9 and dest['section'] != '.got':
            bad('GOTPCREL at %d reaches %s' % (offset, dest['section']))
        if insn.mnemonic in ('call', 'jmp') and dest.get('final_section') == '.text' and not dest['fde_start']:
            bad('call/jmp at %d reaches %#x, not an FDE start' % (offset, final))
        item = {'offset': offset, 'type': rtype, **dest}
        if ea != symval:
            item['symbol_offset'] = ea - symval            # section symbol plus addend
        if recorded is not None:
            value = int(recorded, 16)
            item['recorded'] = value in {symval, ea} | ({final} if isinstance(final, int) else set())
            if not item['recorded']:
                bad('recorded destination %s at %d, re-derived %s' % (recorded, offset, hex(ea)))
        for key, want in (extra or {}).items():
            if key == 'bytes':
                ok = image.read(ea, len(bytes.fromhex(want))) == bytes.fromhex(want)
            elif key == 'callee':
                cs, size = int(want['start'], 16), want['size']
                ok = (cs == final and image.fde.get(cs) == [size]
                      and sha(image.read(cs, size)) == want['sha256'])
            elif key == 'target_size':
                ok = image.fde.get(final) == [want]
            elif key == 'constant_va':
                ok = int(want, 16) in (ea, symval)
            else:
                raise ValueError('unknown extra check ' + key)
            item[key] = ok
            if not ok:
                bad('%s check at %d fails' % (key, offset))
        if registered is not None and dest.get('final_section') == '.text':
            item['registered'] = registered.get(final)
        if symbol:
            by_symbol[symbol].add(final if isinstance(final, str) else hex(final))
        rowed.append(item)
    for offset in sorted(set(found) - offsets):
        insn, kind = found[offset]
        disp = struct.unpack_from('<i', code, offset)[0]
        ea = insn.address + insn.size + disp
        if start <= ea < end:
            continue
        dest, final = destination(image, insn, ea)
        if insn.mnemonic in ('call', 'jmp') and dest.get('final_section') == '.text' and not dest['fde_start']:
            bad('call/jmp without a row at %d reaches %#x, not an FDE start' % (offset, final))
        item = {'offset': offset, 'kind': kind, **dest}
        bad('PC-relative field at %d leaves the window without a relocation row' % offset)
        if src is not None and src[offset:offset + 4] != code[offset:offset + 4]:
            bad('field without a row at %d differs from the rebuild' % offset)
        if registered is not None and dest.get('final_section') == '.text':
            item['registered'] = registered.get(final)
        unrowed.append(item)
    for symbol, finals in by_symbol.items():
        if len(finals) > 1:
            bad('symbol %s reaches %s' % (symbol, sorted(finals)))
    return {'id': win['id'], 'rows': rowed, 'unrowed': unrowed,
            'symbols': {s: sorted(f) for s, f in by_symbol.items()}}, problems


def summarize(windows, results):
    c = Counter()
    funcs, merged = defaultdict(set), []
    glob = defaultdict(set)
    for win, res in zip(windows, results):
        c['basis_' + win['basis']] += 1
        for item in res['rows']:
            c['rows'] += 1
            c['rows_type_%s' % item['type']] += 1
            for key in ('recorded', 'bytes', 'callee', 'target_size', 'constant_va'):
                if key in item:
                    c['%s_checked' % key] += 1
                    c['%s_ok' % key] += bool(item[key])
        c['unrowed'] += len(res['unrowed'])
        c['unrowed_basis_' + win['basis']] += len(res['unrowed'])
        for item in res['rows'] + res['unrowed']:
            c['dest_' + str(item.get('final_section') or item['section'])] += 1
            if 'got' in item:
                c['got_' + item['got']] += 1
            if item.get('final_section') == '.text':
                funcs[item.get('final', item['ea'])].add(win['id'])
        if win.get('changed') is not None:
            c['diffed_windows'] += 1
            c['diffed_bytes'] += len(win['changed'])
            c['diffed_rows_changed'] += len({fieldof(win['rows'], o) for o in win['changed']} - {None})
        reverse = defaultdict(list)
        for symbol, finals in res['symbols'].items():
            for f in finals:
                reverse[f].append(symbol)
            if global_symbol(symbol):
                glob[symbol].update(finals)
        merged += [(win['id'], f, sorted(s)) for f, s in reverse.items() if len(s) > 1]
    return {'windows': len(windows), 'bytes': sum(w['end'] - w['start'] for w in windows),
            'counts': dict(sorted(c.items())), 'function_destinations': len(funcs),
            'sysroot_and_c_symbols': {s: sorted(v) for s, v in sorted(glob.items())},
            'symbols_merged_at_one_address': merged}


def fieldof(rows, offset):
    if isinstance(offset, bool) or offset < 0:
        raise ValueError("fieldof offset must be non-negative")
    """The row whose four-byte field (or named relaxation prefix) holds offset."""
    for r in rows:
        low = r[0] - (3 if r[1] in (41, 42) else 0)
        if low <= offset < r[0] + 4:
            return r[0]
    return None


def git(*args):
    return subprocess.run(['git', *args], cwd=ROOT, capture_output=True, text=True).stdout.strip()


def excerpt(spec, length):
    data = (ROOT / spec['path']).read_bytes()
    if spec.get('encoding') == 'hex':
        data = bytes.fromhex(data.decode())
    begin = spec.get('offset', 0)
    return data[begin:begin + spec.get('length', length)]


def normalize(r):
    extra = {}
    for key in ('data_hex', 'literal_hex', 'literal'):
        if key in r:
            extra['bytes'] = r[key]
    if isinstance(r.get('data'), dict) and 'bytes' in r['data']:
        extra['bytes'] = r['data']['bytes']
    if isinstance(r.get('callee'), dict):
        extra['callee'] = {k: r['callee'][k] for k in ('start', 'size', 'sha256')}
    if 'target_size' in r:
        extra['target_size'] = r['target_size']
    if 'constant_va' in r:
        extra['constant_va'] = r['constant_va']
    callee = r.get('callee') if isinstance(r.get('callee'), str) else None
    recorded = r.get('destination', r.get('target', r.get('target_va', r.get('predicted_va', callee))))
    if isinstance(recorded, int):
        recorded = hex(recorded)
    symbol = r.get('symbol') if r.get('symbol') != 'section' else None
    rtype = r.get('type', r.get('kind'))
    if isinstance(rtype, str):
        rtype = TYPE_NAMES[rtype.upper().replace('R_X86_64_', '')]
    return [r['offset'], rtype, r.get('addend'), symbol, recorded, extra or None]


# Lists beside a window's relocation rows that record the other relocation sites of
# the same rebuilt function, already resolved in its source bytes by the packet.
SITE_LISTS = ('placed_relocations', 'placed', 'sites', 'calls')


def find_record(path, win):
    """The object in a packet's evidence JSON that describes this window, if any."""
    doc = json.loads((ROOT / path).read_bytes())
    want = {win['start'], hex(win['start']), '%#x' % win['start'], win['id']}
    stack = [doc]
    while stack:
        obj = stack.pop()
        if isinstance(obj, dict):
            if (obj.get('start') in want or obj.get('id') == win['id'] or obj.get('va') in want) and \
                    (any(isinstance(obj.get(k), list) for k in ('relocations',) + SITE_LISTS)
                     or type(obj.get('call_offset')) is int):
                return obj
            stack.extend(obj.values())
        elif isinstance(obj, list):
            stack.extend(obj)
    return None


def rows_of(parent, value):
    rows = [normalize(r) for r in (value if isinstance(value, list) else [value] if value else [])
            if isinstance(r, dict) and type(r.get('offset')) is int]
    known = {r[0] for r in rows}
    sites = []
    for key in SITE_LISTS:
        items = parent.get(key) if isinstance(parent, dict) else None
        for r in items if isinstance(items, list) else []:
            if isinstance(r, dict) and type(r.get('offset')) is int and r['offset'] not in known:
                known.add(r['offset'])
                sites.append(normalize(r))
    if isinstance(parent, dict) and type(parent.get('call_offset')) is int and parent['call_offset'] not in known:
        sites.append(normalize({'offset': parent['call_offset'], 'callee': parent.get('callee')}))
    return rows + sites, len(sites)


def load_rows(ref):
    """Relocation rows of the rebuilt object, plus the sites its packet resolved earlier."""
    doc = json.loads((ROOT / ref['path']).read_bytes())
    value, parent = doc, None
    for key in ref['pointer']:
        parent, value = value, value[key]
    return rows_of(parent, value)


def snapshot(image):
    from byte_progress import load_registry
    reg = load_registry(ROOT)
    every = [w for w in reg['windows'] if w.get('target') == 'node115']
    chosen = sorted((w for w in every if w['component'] == 'serialization' and 'dependency' not in w),
                    key=lambda w: w['start'])
    inventory = {(int(r['start'], 16), int(r['end'], 16))
                 for r in csv.DictReader(open(ROOT / INVENTORY), delimiter='\t')
                 if r['owner'] == 'serialization'}
    if {(w['start'], w['end']) for w in chosen} != inventory:
        raise SystemExit('registered first-party serialization windows differ from the closed list')
    registered = {w['start']: w['id'] for w in every}
    windows, results, problems = [], [], []
    for w in chosen:
        size = w['end'] - w['start']
        prior = w.get('prior_candidate') or {}
        rows, from_placed, basis, ref = [], 0, 'none', None
        if w.get('relocations'):
            basis, ref = 'relocations', w['relocations']
        elif prior.get('relocations'):
            basis, ref = 'prior_candidate', prior['relocations']
        if ref:
            rows, from_placed = load_rows(ref)
        else:
            record = find_record(w['evidence'], w)
            if record is not None:
                rows, from_placed = rows_of(record, record.get('relocations'))
                basis, ref = 'evidence_record', {'path': w['evidence']}
        src = excerpt(w['source'], size)
        win = {'id': w['id'], 'start': w['start'], 'end': w['end'], 'target_sha256': w['target_body_sha256'],
               'basis': basis, 'relocation_evidence': ref['path'] if ref else None,
               'rows_from_placed_relocations': from_placed, 'rows': rows,
               'source': {'path': w['source']['path'], 'encoding': w['source'].get('encoding', 'binary'),
                          'offset': w['source'].get('offset', 0), 'length': len(src), 'sha256': sha(src)},
               'source_equals_target': src == image.read(w['start'], size), 'changed': None}
        if basis == 'prior_candidate' and prior.get('source'):
            old = excerpt(prior['source'], size)
            win['prior_source'] = {'path': prior['source']['path'], 'encoding': prior['source'].get('encoding', 'binary'),
                                   'offset': prior['source'].get('offset', 0), 'length': len(old), 'sha256': sha(old)}
            win['changed'] = [i for i, (a, b) in enumerate(zip(old, src)) if a != b] if len(old) == len(src) else None
            if win['changed'] is None:
                problems.append('%s prior source length differs' % w['id'])
        res, bad = check_window(image, win, rows, src, registered)
        bad += check_changes(win)
        windows.append(win)
        results.append(res)
        problems += bad
    summary = summarize(windows, results)
    unregistered = sorted({i.get('final', i['ea']) for r in results for i in r['rows'] + r['unrowed']
                           if i.get('final_section') == '.text' and not i.get('registered')})
    summary['unregistered_function_destinations'] = unregistered
    summary['registered_function_destinations'] = summary['function_destinations'] - len(unregistered)
    summary['unrowed_in_row_windows'] = sorted(
        (w['id'], len(r['unrowed'])) for w, r in zip(windows, results) if w['basis'] != 'none' and r['unrowed'])
    summary['source_equals_target'] = sum(w['source_equals_target'] for w in windows)
    doc = {'target': {'path': 'artifacts/node/115/hl-node', 'sha256': SHA256},
           'snapshot': {'main': git('rev-parse', '--short=10', 'HEAD'),
                        'registry_index_sha256': sha((ROOT / 'research/byte-windows.json').read_bytes()),
                        'selection': 'node115 windows of component serialization without a dependency '
                                     'attribution; equal to the owner=serialization rows of ' + INVENTORY},
           'summary': summary, 'problems': problems, 'windows': windows, 'results': results}
    RECORDS.write_text(json.dumps(doc, separators=(',', ':'), sort_keys=True) + '\n')
    return doc


def check_changes(win):
    """Bytes that differ between the prior and the current rebuild lie inside relocation fields."""
    if win.get('changed') is None:
        return []
    outside = [o for o in win['changed'] if fieldof(win['rows'], o) is None]
    return ['%s %d changed bytes outside relocation fields, first at %d' % (win['id'], len(outside), outside[0])] \
        if outside else []


def reread(win):
    """Re-diff the two rebuild excerpts when both files still have the recorded digests."""
    try:
        cur, old = excerpt(win['source'], win['source']['length']), excerpt(win['prior_source'], win['prior_source']['length'])
    except (OSError, ValueError):
        return None
    if sha(cur) != win['source']['sha256'] or sha(old) != win['prior_source']['sha256']:
        return None
    return [i for i, (a, b) in enumerate(zip(old, cur)) if a != b]


def strip(res):
    """Drop the snapshot-only fields (registry joins, rebuild bytes) before comparing."""
    out = json.loads(json.dumps(res))
    for item in out['rows'] + out['unrowed']:
        item.pop('registered', None)
        item.pop('source_field', None)
    return out


def controls(image, doc):
    """Corrupted inputs that the checks must reject."""
    wins = {w['id']: w for w in doc['windows']}
    rejected = 0

    def rejects(win, rows):
        _, bad = check_window(image, win, rows)
        return bool(bad + check_changes(dict(win, rows=rows)))

    plt = next(w for w in doc['windows'] if any(r[1] == 4 for r in w['rows']))
    got = next(w for w in doc['windows'] if any(r[1] == 9 for r in w['rows']))
    rec = next(w for w in doc['windows'] if any(r[4] for r in w['rows']))
    diffed = next(w for w in doc['windows'] if w.get('changed'))
    cases = []
    i = next(k for k, r in enumerate(plt['rows']) if r[1] == 4)
    rows = [list(r) for r in plt['rows']]
    rows[i][0] += 1                                     # field moved one byte
    cases.append((plt, rows))
    rows = [list(r) for r in got['rows']]
    k = next(k for k, r in enumerate(rows) if r[1] == 9)
    rows[k][1] = 4                                      # GOT load relabelled as PLT32
    cases.append((got, rows))
    rows = [list(r) for r in rec['rows']]
    k = next(k for k, r in enumerate(rows) if r[4])
    rows[k][4] = hex(int(rows[k][4], 16) + 16)          # recorded destination shifted
    cases.append((rec, rows))
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    imm_win, imm = None, None
    for w in doc['windows']:
        for insn in md.disasm(image.read(w['start'], w['end'] - w['start']), w['start']):
            if insn.imm_size == 4 and not (insn.group(capstone.CS_GRP_JUMP) or insn.group(capstone.CS_GRP_CALL)):
                imm_win, imm = w, insn.address - w['start'] + insn.imm_offset
                break
        if imm_win:
            break
    # a relocation row on the imm32 of an ordinary instruction (not a PC-relative field)
    cases.append((imm_win, [list(r) for r in imm_win['rows']] + [[imm, 2, -4, None, None, None]]))
    code = image.read(plt['start'], plt['end'] - plt['start'])
    shifted = dict(plt, end=plt['end'] - 1, target_sha256=sha(code[:-1]))
    cases.append((shifted, plt['rows']))                # extent shortened by one byte
    # a byte changed by the placement outside every relocation field
    outside = next(o for o in range(diffed['end'] - diffed['start']) if fieldof(diffed['rows'], o) is None)
    cases.append((dict(diffed, changed=diffed['changed'] + [outside]), diffed['rows']))
    for win, rows in cases:
        rejected += rejects(win, rows)
    flipped = bytearray(image.data)
    w = wins[plt['id']]
    r = next(r for r in w['rows'] if r[1] == 4)
    text = next(s for s in image.secs if s['name'] == '.text')
    flipped[text['offset'] + w['start'] - text['address'] + r[0]] ^= 0x10
    corrupt = Image.__new__(Image)
    corrupt.__dict__.update(image.__dict__)
    corrupt.data = bytes(flipped)
    _, bad = check_window(corrupt, w, w['rows'])
    rejected += bool(bad)
    return rejected, len(cases) + 1


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--snapshot', action='store_true')
    args = ap.parse_args()
    data = BINARY.read_bytes()
    if sha(data) != SHA256:
        raise SystemExit('node #115 digest mismatch')
    image = Image(data)
    if args.snapshot:
        doc = snapshot(image)
        print('snapshot', doc['snapshot']['main'], 'problems', len(doc['problems']))
        for line in doc['problems'][:40]:
            print('  ', line)
    doc = json.loads(RECORDS.read_text())
    results, problems, reread_ok, reread_total = [], [], 0, 0
    for win in doc['windows']:
        res, bad = check_window(image, win, win['rows'])
        results.append(res)
        problems += bad + check_changes(win)
        if win.get('changed') is not None:
            reread_total += 1
            again = reread(win)
            if again is not None:
                reread_ok += 1
                if again != win['changed']:
                    problems.append('%s re-read rebuild bytes differ from records' % win['id'])
    summary = summarize(doc['windows'], results)
    if problems:
        raise SystemExit('FAIL\n' + '\n'.join(problems[:40]))
    if [strip(r) for r in doc['results']] != json.loads(json.dumps(results)):
        raise SystemExit('FAIL: re-derived fields differ from records.json')
    for key in ('windows', 'bytes', 'counts', 'function_destinations', 'sysroot_and_c_symbols',
                'symbols_merged_at_one_address'):
        if json.loads(json.dumps(summary[key])) != doc['summary'][key]:
            raise SystemExit('FAIL: summary %s differs' % key)
    rejected, total = controls(image, doc)
    if rejected != total:
        raise SystemExit('FAIL: %d of %d corrupted controls rejected' % (rejected, total))
    s, c = doc['summary'], doc['summary']['counts']
    print('windows %d, %d bytes, FDE extents exact; rebuild equals target in %d'
          % (s['windows'], s['bytes'], s['source_equals_target']))
    print('row basis: current relocations %d, prior candidate %d, evidence record %d, none %d'
          % (c.get('basis_relocations', 0), c.get('basis_prior_candidate', 0),
             c.get('basis_evidence_record', 0), c.get('basis_none', 0)))
    print('relocation rows %d on matching fields (PLT32 %d, PC32 %d, GOTPCREL %d, untyped %d)'
          % (c['rows'], c.get('rows_type_4', 0), c.get('rows_type_2', 0), c.get('rows_type_9', 0),
             c.get('rows_type_None', 0)))
    print('prior-to-current rebuild changes: %d windows, %d bytes, %d fields, all inside relocation fields'
          % (c.get('diffed_windows', 0), c.get('diffed_bytes', 0), c.get('diffed_rows_changed', 0)))
    print('PC-relative fields leaving a window without a row: %d' % c['unrowed'])
    print('recorded destinations %d/%d; data %d/%d; callee %d/%d; target_size %d/%d; constant_va %d/%d'
          % tuple(c.get('%s_%s' % (k, x), 0) for k in ('recorded', 'bytes', 'callee', 'target_size',
                                                        'constant_va') for x in ('ok', 'checked')))
    print('function destinations %d, all FDE starts; registered at snapshot %d; unregistered %s'
          % (s['function_destinations'], s['registered_function_destinations'],
             ', '.join(s['unregistered_function_destinations']) or 'none'))
    print('sysroot and C symbols %d, each at one address' % len(s['sysroot_and_c_symbols']))
    print('rebuild excerpts re-read %d of %d diffed windows' % (reread_ok, reread_total))
    print('PASS, %d of %d corrupted controls rejected' % (rejected, total))


if __name__ == '__main__':
    main()
