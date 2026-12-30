#!/usr/bin/env python3
"""RE-002 #11364 elf-layout-data w20: w15 FDE rebuild for registered .text windows that landed after w15.

MIT. The model is unchanged: w14's call-frame program (../RE-002-i11364-elf-layout-data-w14-cfi-synth/cfi.py)
plus w15's _Unwind_Resume LSDA rule, LastInSection padding and LSDA pointers from layout order
(../RE-002-i11364-elf-layout-data-w15-cfi-lsda). This wave only adds functions whose FDE no shard holds,
including w14 and w15: .text windows registered after w15 (e.g. RE-004/RE-006/RE-001 waves of
2026-12-25). 'ptr' rows: w14/w15 LSDA pointers that w15 left open and that layout order now establishes
(through this wave's new FDEs). Every rebuilt byte must equal the node.

  register.py              import: records.tsv, eh_frame.bin, hdr.bin, summary.json, both shards, pins
  register.py --check      rebuild every committed record again and compare with files and node
  register.py --self-test  corruption controls
  register.py --validate   model accuracy on FDEs that other shards (not w14/w15/w20) registered
"""
import argparse
import bisect
from collections import Counter
import importlib.util
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.dont_write_bytecode = True
W14_DIR = HERE.parent / 'RE-002-i11364-elf-layout-data-w14-cfi-synth'
_spec = importlib.util.spec_from_file_location('w14_register', W14_DIR / 'register.py')
w14 = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(w14)
W15_DIR = HERE.parent / 'RE-002-i11364-elf-layout-data-w15-cfi-lsda'
_spec = importlib.util.spec_from_file_location('w15_cfi', W15_DIR / 'cfi.py')
cfi = importlib.util.module_from_spec(_spec)  # w15's cfi.py (w14's module is named cfi too)
_spec.loader.exec_module(cfi)

unwind, sha, read, dump, overlaps = w14.unwind, w14.sha, w14.read, w14.dump, w14.overlaps
PACKET = 'research/work-items/' + HERE.name
SHARD_FDE = 'research/data-windows/elf-layout-data-w20-eh-frame.json'
SHARD_HDR = 'research/data-windows/elf-layout-data-w20-eh-frame-hdr.json'
OWN = (SHARD_FDE, SHARD_HDR)
W14_SHARD_FDE = w14.SHARD_FDE
RECORDS, FDE_BIN, HDR_BIN, SUMMARY = 'records.tsv', 'eh_frame.bin', 'hdr.bin', 'summary.json'
HEADER = 'start\tkind\tfde\tfde_bytes\tlsda\tlsda_table\thdr_slot\towner\ttext_window'
TARGET_SHA = w14.TARGET_SHA
W15_OWN = ('research/data-windows/elf-layout-data-w15-eh-frame.json',
           'research/data-windows/elf-layout-data-w15-eh-frame-hdr.json')
LSDA_FIELD = w14.LSDA_FIELD


class Node(w14.Node):
    def __init__(self):
        super().__init__()
        self.resume = self.plt_stub('_Unwind_Resume')

    def plt_stub(self, name):
        """Address of the .plt stub whose `jmp [rip+X]` reads the JUMP_SLOT of the dynamic symbol `name`."""
        rela, sym, stro = (self.secs[n] for n in ('.rela.plt', '.dynsym', '.dynstr'))
        slots = []
        for i in range(rela['size'] // 24):
            off, info, _ = struct.unpack_from('<QQq', self.data, rela['offset'] + 24 * i)
            unwind.require(info & 0xffffffff == 7, 'non-JUMP_SLOT .rela.plt entry')
            (st_name,) = struct.unpack_from('<I', self.data, sym['offset'] + 24 * (info >> 32))
            at = stro['offset'] + st_name
            if self.data[at:self.data.index(b'\0', at)] == name.encode():
                slots.append(off)
        unwind.require(len(slots) == 1, f'{name}: {len(slots)} JUMP_SLOT relocations')
        plt = self.secs['.plt']
        code = self.bytes('.plt', plt['address'], plt['size'])
        stubs = [plt['address'] + k for k in range(16, len(code), 16)
                 if code[k:k + 2] == b'\xff\x25'
                 and plt['address'] + k + 6 + struct.unpack_from('<i', code, k + 2)[0] == slots[0]]
        unwind.require(len(stubs) == 1, f'{name}: {len(stubs)} .plt stubs')
        return stubs[0]


def assemble(node, start, size, fde, prog, has_lsda, extent):
    """w14's FDE layout, plus the LastInSection padding (4 more zero bytes) when the extent asks for it."""
    rec = bytearray(w14.assemble(node, start, size, fde, prog, has_lsda))
    if extent == len(rec) + 4:
        rec += bytes(4)
        struct.pack_into('<I', rec, 0, len(rec) - 4)
    return bytes(rec)


def rebuild(node, tw, start, code=None, resume=None, extent=None):
    """(fde address, hdr slot, rebuilt FDE with a zero LSDA pointer, has_lsda); raises on refusal."""
    w = tw.get(start)
    unwind.require(w is not None, f'{start:#x} is not a registered .text window start')
    size = w['end'] - w['start']
    unwind.require(start in node.place, f'{start:#x} has no .eh_frame_hdr entry')
    slot, fde = node.place[start]
    if code is None:
        code = node.bytes('.text', start, size)
    prog, has = cfi.synth(code, start, node.rodata, node.resume if resume is None else resume)
    if extent is None:
        extent = len(node.record(fde))
    return fde, slot, assemble(node, start, size, fde, prog, has, extent), has


def pieces(rec, has_lsda, table):
    if not has_lsda or table is not None:
        return [(0, len(rec))]
    return [(0, LSDA_FIELD[0]), (LSDA_FIELD[1], len(rec))]


def equal_to_node(node, fde, rec, has_lsda, table=None):
    target = node.record(fde)
    return len(target) == len(rec) and all(rec[a:b] == target[a:b] for a, b in pieces(rec, has_lsda, table))


def with_table(rec, fde, table):
    out = bytearray(rec)
    struct.pack_into('<i', out, LSDA_FIELD[0], table - (fde + LSDA_FIELD[0]))
    return bytes(out)


def covered(index, a, b):
    """True if registered spans cover [a, b) completely."""
    spans, starts = index
    i = max(bisect.bisect_right(starts, a) - 1, 0)
    cur = a
    while i < len(spans) and spans[i][0] <= cur:
        cur = max(cur, spans[i][1])
        if cur >= b:
            return True
        i += 1
    return cur >= b


def lsda_tables(node, rows):
    """Predict the .gcc_except_table address of each LSDA row from layout order.

    The prediction for F is the 4-byte-aligned end of the table of P, the previous LSDA function in
    .text order. It is made only when registered bytes establish it: every FDE between P and F is
    registered (a row, or wholly in another shard) and has no LSDA; P is a row whose pointer was kept,
    or P's FDE (with its LSDA pointer) is wholly registered in another shard; and a registered
    .gcc_except_table window starts at P's table (its end is the address). ICF-folded functions keep an
    unnamed table in that order, so a prediction can be wrong: it is kept only when the FDE with that
    pointer equals the node, and only kept ones serve as P. Rows are dicts with start, fde, lsda, rec.
    Returns ({start: table address}, number of predictions that differ from the node).
    """
    taken = w14.data_intervals('.eh_frame', skip=OWN)
    spans, _ = w14.data_intervals('.gcc_except_table', skip=OWN)
    ends = {}
    for a, b in spans:
        ends[a] = max(ends.get(a, a), b)
    mine = {r['start']: r for r in rows}
    starts = sorted(st for st in node.img.fdes if st in node.place)
    pos = {st: i for i, st in enumerate(starts)}
    out, wrong = {}, 0

    def status(st):
        """(registered, has LSDA, table address or None) of the FDE at start st."""
        if st in mine:
            r = mine[st]
            return True, r['lsda'], out.get(st)
        fde = node.place[st][1]
        if not covered(taken, fde, fde + len(node.record(fde))):
            return False, None, None
        lsda = node.img.fdes[st]['lsda']
        return True, lsda is not None, lsda

    for r in sorted(rows, key=lambda r: r['start']):
        if not r['lsda']:
            continue
        i = pos[r['start']] - 1
        while i >= 0:
            ok, has, table = status(starts[i])
            if not ok or has:
                break
            i -= 1
        if i < 0 or not ok or table is None or table not in ends:
            continue
        pred = (ends[table] + 3) & ~3
        if with_table(r['rec'], r['fde'], pred) == node.record(r['fde']):
            out[r['start']] = pred
        else:
            wrong += 1
    return out, wrong


def w14_rows():
    """w14 and w15 LSDA FDEs whose 4-byte pointer no shard but this one holds.

    w15 registered the w14 pointers (and those of its own FDEs) that layout order established at its time. FDEs registered later (this
    wave's rows) extend the layout chains, so some of the remaining w14 pointers become predictable.
    """
    taken = w14.data_intervals('.eh_frame', skip=OWN)
    out = []
    for line in (W14_DIR / 'records.tsv').read_text(encoding="utf-8").splitlines()[1:]:
        f = line.split('\t')
        fde = int(f[2], 16)
        if f[4] == '1' and not covered(taken, fde + LSDA_FIELD[0], fde + LSDA_FIELD[1]):
            out.append(int(f[0], 16))
    # w15's new LSDA FDEs whose pointer w15 left open (columns: start kind fde n lsda table ...)
    for line in (W15_DIR / 'records.tsv').read_text(encoding="utf-8").splitlines()[1:]:
        f = line.split('\t')
        fde = int(f[2], 16)
        if f[1] == 'new' and f[4] == '1' and not covered(taken, fde + LSDA_FIELD[0], fde + LSDA_FIELD[1]):
            out.append(int(f[0], 16))
    return sorted(out)


def collect(node, tw):
    fde_taken = w14.data_intervals('.eh_frame', skip=OWN)
    hdr_taken = w14.data_intervals('.eh_frame_hdr', skip=OWN)
    rows, stats = [], Counter()
    for start in sorted(tw):
        w = tw[start]
        if start not in node.place:
            continue
        slot, fde = node.place[start]
        if overlaps(fde_taken, fde, fde + len(node.record(fde))):
            continue
        if node.img.fdes[start]['end'] != w['end']:
            continue
        stats['open FDEs of registered functions'] += 1
        try:
            _, _, rec, has = rebuild(node, tw, start)
        except cfi.Fail as e:
            stats['refused: ' + str(e).split()[0]] += 1
            continue
        if not equal_to_node(node, fde, rec, has):
            stats['rebuilt FDE differs from the node'] += 1
            continue
        hva = node.hdr + 12 + 8 * slot
        entry = w14.hdr_entry(node, start, fde)
        hdr_ok = entry == node.bytes('.eh_frame_hdr', hva, 8) and not overlaps(hdr_taken, hva, hva + 8)
        stats['new: LSDA FDE' if has else 'new: FDE'] += 1
        rows.append({'start': start, 'kind': 'new', 'fde': fde, 'rec': rec, 'lsda': has,
                     'slot': slot if hdr_ok else None, 'owner': w14.owner(w), 'text': w['id'], 'table': None})
    for start in w14_rows():
        _, fde = node.place[start]
        unwind.require(not covered(fde_taken, fde + LSDA_FIELD[0], fde + LSDA_FIELD[1]),
                       f'{start:#x}: w14 LSDA pointer already registered')
        _, _, rec, has = rebuild(node, tw, start)
        unwind.require(has and equal_to_node(node, fde, rec, True), f'{start:#x}: w14 FDE rebuilt differently')
        w = tw[start]
        rows.append({'start': start, 'kind': 'ptr', 'fde': fde, 'rec': rec, 'lsda': True, 'slot': None,
                     'owner': w14.owner(w), 'text': w['id'], 'table': None})
    tables, wrong = lsda_tables(node, rows)
    for r in rows:
        if r['start'] in tables:
            r['table'] = tables[r['start']]
            r['rec'] = with_table(r['rec'], r['fde'], r['table'])
    stats['LSDA pointer from layout order: equal'] = len(tables)
    stats['LSDA pointer from layout order: differs (left open)'] = wrong
    rows = [r for r in rows if r['kind'] == 'new' or r['table'] is not None]
    return rows, stats


def windows(rows, section, kind, blob_path, label_kind):
    pcs = []
    for r in rows:
        if section == '.eh_frame':
            if r['kind'] == 'ptr':
                pcs.append((r['fde'] + LSDA_FIELD[0], r['rec'][LSDA_FIELD[0]:LSDA_FIELD[1]], r['owner'], r['start']))
            else:
                for a, b in pieces(r['rec'], r['lsda'], r['table']):
                    pcs.append((r['fde'] + a, r['rec'][a:b], r['owner'], r['start']))
        elif r['slot'] is not None:
            pcs.append((r['hva'], r['entry'], r['owner'], r['start']))
    pcs.sort()
    merged = []
    for va, data, own, fn in pcs:
        if merged and merged[-1]['end'] == va and merged[-1]['owner'] == own:
            m = merged[-1]
            m['data'] += data
            m['end'] += len(data)
            m['fns'].append(fn)
        else:
            merged.append({'va': va, 'end': va + len(data), 'data': bytearray(data), 'owner': own, 'fns': [fn]})
    blob, out = bytearray(), []
    for m in merged:
        data = bytes(m['data'])
        comp, dep = m['owner']
        w = {'id': f'node115-elf-layout-w20-{kind}-{m["va"]:x}', 'target': 'node115', 'component': comp}
        if dep:
            w['dependency'] = dep
        fns = sorted(set(m['fns']))
        w.update({
            'section': section, 'address': m['va'], 'size': len(data), 'target_body_sha256': sha(data),
            'source_kind': label_kind,
            'label': f'{len(fns)} {"FDE parts" if section == ".eh_frame" else ".eh_frame_hdr entries"} '
                     f'from function {fns[0]:#x}' + ('' if len(fns) == 1 else f' to {fns[-1]:#x}'),
            'boundary_basis': 'Adjacent rebuilt bytes of registered functions with one owner',
            'evidence': f'{PACKET}/{RECORDS}', 'relocations': None,
            'source': {'path': f'{PACKET}/{blob_path}', 'encoding': 'binary', 'offset': len(blob),
                       'length': len(data), 'body_sha256': sha(data)}})
        blob += data
        out.append(w)
    return out, bytes(blob)


def do_import():
    node, tw = Node(), w14.text_windows()
    rows, stats = collect(node, tw)
    for r in rows:
        r['hva'] = node.hdr + 12 + 8 * r['slot'] if r['slot'] is not None else None
        r['entry'] = w14.hdr_entry(node, r['start'], r['fde'])
    fde_w, fde_blob = windows(rows, '.eh_frame', 'fde', FDE_BIN,
                              'FDEs and LSDA pointers rebuilt from registered .text windows (w14 model + w15 rules, w20 catch-up)')
    hdr_w, hdr_blob = windows(rows, '.eh_frame_hdr', 'hdr', HDR_BIN,
                              'Search-table entries of FDEs rebuilt from registered .text windows')
    lines = [HEADER]
    for r in rows:
        comp, dep = r['owner']
        lines.append('\t'.join([f'{r["start"]:x}', r['kind'], f'{r["fde"]:x}', str(len(r['rec'])),
                                str(int(r['lsda'])), '' if r['table'] is None else f'{r["table"]:x}',
                                '' if r['slot'] is None else str(r['slot']), f'{comp}/{dep or "-"}', r['text']]))
    (HERE / RECORDS).write_text('\n'.join(lines) + '\n', encoding="utf-8")
    (HERE / FDE_BIN).write_bytes(fde_blob)
    (HERE / HDR_BIN).write_bytes(hdr_blob)
    (ROOT / SHARD_FDE).write_bytes(dump({'schema_version': 1, 'windows': [], 'data_windows': fde_w}))
    (ROOT / SHARD_HDR).write_bytes(dump({'schema_version': 1, 'windows': [], 'data_windows': hdr_w}))
    new = [r for r in rows if r['kind'] == 'new']
    summary = {
        'target_sha256': TARGET_SHA,
        'new_fdes': len(new), 'new_lsda_fdes': sum(r['lsda'] for r in new),
        'new_fdes_with_lsda_pointer': sum(r['table'] is not None for r in new),
        'w14_lsda_pointers': sum(r['kind'] == 'ptr' for r in rows),
        'fde_windows': len(fde_w), 'fde_bytes': len(fde_blob),
        'hdr_entries': sum(r['slot'] is not None for r in rows), 'hdr_windows': len(hdr_w),
        'hdr_bytes': len(hdr_blob), 'bytes': len(fde_blob) + len(hdr_blob),
        'stats': dict(sorted(stats.items())),
        'owners': dict(Counter('/'.join(x or '-' for x in r['owner']) for r in rows).most_common()),
    }
    (HERE / SUMMARY).write_bytes(dump(summary))
    pins = {f'{PACKET}/{n}': sha((HERE / n).read_bytes()) for n in (RECORDS, FDE_BIN, HDR_BIN)}
    path = ROOT / 'research/data-windows.json'
    index = json.loads(path.read_text(encoding="utf-8"))
    for shard in OWN:
        if shard not in index['shards']:
            index['shards'].append(shard)
    index['evidence_sha256'].update(pins)
    path.write_text(json.dumps(index, indent=2, ensure_ascii=False) + '\n', encoding="utf-8")
    for p in OWN + tuple(f'{PACKET}/{n}' for n in (RECORDS, FDE_BIN, HDR_BIN, SUMMARY)):
        print(sha(read(p)), p)
    print(json.dumps({k: v for k, v in summary.items() if k != 'owners'}, indent=1))


def committed():
    rows = []
    for line in (HERE / RECORDS).read_text(encoding="utf-8").splitlines()[1:]:
        s, kind, fde, n, lsda, table, slot, own, text = line.split('\t')
        rows.append({'start': int(s, 16), 'kind': kind, 'fde': int(fde, 16), 'n': int(n), 'lsda': lsda == '1',
                     'table': int(table, 16) if table else None, 'slot': int(slot) if slot else None})
    return rows


def check_rows(node, tw, rows, code=None, resume=None, table_shift=0, slot_shift=0, ext_drop=False):
    """Rebuild committed rows (with optional corruption); return the first failure text or None."""
    rebuilt = []
    for r in rows:
        c = code.get(r['start']) if code else None
        try:
            fde, slot, rec, has = rebuild(node, tw, r['start'], c, resume, -1 if ext_drop else None)
        except (cfi.Fail, ValueError) as e:
            return f'{r["start"]:#x}: {e}'
        if (fde, len(rec), has) != (r['fde'], r['n'], r['lsda']) and not (code or resume or ext_drop):
            return f'{r["start"]:#x}: record fields differ from records.tsv'
        if not equal_to_node(node, fde, rec, has):
            return f'{r["start"]:#x}: rebuilt FDE differs from the node'
        if r['slot'] is not None:
            s = r['slot'] + slot_shift
            if w14.hdr_entry(node, r['start'], fde) != node.bytes('.eh_frame_hdr', node.hdr + 12 + 8 * s, 8):
                return f'{r["start"]:#x}: search-table entry differs from the node'
        rebuilt.append({'start': r['start'], 'fde': fde, 'lsda': has, 'rec': rec})
    # every w14 LSDA FDE takes part in the layout chain, kept or not
    have = {r['start'] for r in rebuilt}
    for start in w14_rows():
        if start not in have:
            fde, _, rec, has = rebuild(node, tw, start)
            rebuilt.append({'start': start, 'fde': fde, 'lsda': has, 'rec': rec})
    # new FDEs whose LSDA pointer was not kept are rows too (they hold no pointer here)
    tables, _ = lsda_tables(node, rebuilt)
    want = {r['start']: r['table'] + table_shift for r in rows if r['table'] is not None}
    # Every recorded prediction must come out again. Data windows registered later can settle further tables;
    # lsda_tables() returns those only where the finished FDE equals the node.
    bad = sorted(want.items() - tables.items())
    if bad:
        return f'{len(bad)} LSDA table predictions differ from records.tsv, first {bad[0][0]:#x}'
    return None


def do_check():
    node, tw = Node(), w14.text_windows()
    rows = committed()
    err = check_rows(node, tw, rows)
    unwind.require(err is None, err or '')
    unwind.require(all(r['kind'] == 'new' or r['table'] is not None for r in rows), 'ptr row without table')
    for shard, blob_name, section in ((SHARD_FDE, FDE_BIN, '.eh_frame'), (SHARD_HDR, HDR_BIN, '.eh_frame_hdr')):
        blob = (HERE / blob_name).read_bytes()
        for w in json.loads(read(shard))['data_windows']:
            src = w['source']
            body = blob[src['offset']:src['offset'] + src['length']]
            unwind.require(len(body) == w['size'] and sha(body) == w['target_body_sha256'] == src['body_sha256'],
                           f'{w["id"]}: source bytes')
            unwind.require(body == node.bytes(section, w['address'], w['size']), f'{w["id"]}: differs from node')
        index = json.loads(read('research/data-windows.json'))
        unwind.require(shard in index['shards'], f'{shard} not in research/data-windows.json')
        unwind.require(index['evidence_sha256'].get(f'{PACKET}/{blob_name}') == sha(blob), f'{blob_name} pin')
    index = json.loads(read('research/data-windows.json'))
    unwind.require(index['evidence_sha256'].get(f'{PACKET}/{RECORDS}') == sha((HERE / RECORDS).read_bytes()),
                   'records.tsv pin')
    print(f'{len(rows)} committed rows rebuilt again and equal to the node; LSDA table predictions, windows, '
          'blobs and pins verified')


def flip(node, tw, r):
    """The function's code with the push/sub at its first CFA move turned into a nop-sized change."""
    code = bytearray(node.bytes('.text', r['start'], tw[r['start']]['end'] - r['start']))
    for i, b in enumerate(code):
        if 0x50 <= b <= 0x57:  # push r64 -> pop r64 (same length, different CFA)
            code[i] = b + 8
            break
    return bytes(code)


def do_self_test():
    node, tw = Node(), w14.text_windows()
    rows = committed()
    unwind.require(check_rows(node, tw, rows) is None, 'uncorrupted control')
    resume_only = []
    for r in rows:
        if r['kind'] != 'new' or not r['lsda']:
            continue
        code = node.bytes('.text', r['start'], tw[r['start']]['end'] - r['start'])
        if not cfi.w14.synth(code, r['start'], node.rodata)[1]:
            resume_only.append(r)
    padded = [r for r in rows if r['kind'] == 'new' and len(rebuild(node, tw, r['start'], extent=-1)[2]) != r['n']]
    hdr = next(r for r in rows if r['slot'] is not None)
    controls = [
        ('search-table entry in the next slot', dict(rows=[hdr], slot_shift=1)),
        ('function .text window gone', dict(rows=[hdr], tw={})),
        ('first function code byte flipped', dict(rows=rows[:1], code={rows[0]['start']: flip(node, tw, rows[0])})),
    ]
    if resume_only:  # the w15 controls run when this wave has rows that need those rules
        controls.append(('_Unwind_Resume stub address 16 bytes off (LSDA rule only)',
                         dict(rows=resume_only[:1], resume=node.resume + 16)))
    if padded:
        controls.append(('LastInSection padding dropped', dict(rows=padded[:1], ext_drop=True)))
    if any(r['table'] is not None for r in rows):
        controls.append(('LSDA table addresses 4 bytes later', dict(rows=rows, table_shift=4)))
    for text, kw in controls:
        rs = kw.pop('rows')
        table = kw.pop('tw', tw)
        try:
            err = check_rows(node, table, rs, **kw)
        except ValueError as e:
            err = str(e)
        unwind.require(err is not None, f'corruption accepted: {text}')
        print(f'rejected: {text}: {err}')
    print(f'self-test passed: {len(controls)} corruptions rejected, uncorrupted control accepted '
          f'({len(resume_only)} rows rely on the _Unwind_Resume rule, {len(padded)} on LastInSection padding)')


def do_validate():
    """Model accuracy (w14 model + w15 rules, pointer excluded) on FDEs other shards registered."""
    node, tw = Node(), w14.text_windows()
    taken = w14.data_intervals('.eh_frame', skip=OWN + w14.OWN + W15_OWN)
    c = Counter()
    for start in sorted(tw):
        if start not in node.place:
            continue
        _, fde = node.place[start]
        if not overlaps(taken, fde, fde + len(node.record(fde))) or node.img.fdes[start]['end'] != tw[start]['end']:
            continue
        kind = 'lsda' if node.img.fdes[start]['lsda'] is not None else 'plain'
        try:
            _, _, rec, has = rebuild(node, tw, start)
        except cfi.Fail:
            c[f'{kind}: refused'] += 1
            continue
        c[f'{kind}: ' + ('equal' if equal_to_node(node, fde, rec, has) else 'differs')] += 1
    print(json.dumps(dict(sorted(c.items())), indent=1))


def main():
    ap = argparse.ArgumentParser()
    g = ap.add_mutually_exclusive_group()
    g.add_argument('--check', action='store_true')
    g.add_argument('--self-test', action='store_true')
    g.add_argument('--validate', action='store_true')
    a = ap.parse_args()
    if a.check:
        do_check()
    elif a.self_test:
        do_self_test()
    elif a.validate:
        do_validate()
    else:
        do_import()


if __name__ == '__main__':
    main()
