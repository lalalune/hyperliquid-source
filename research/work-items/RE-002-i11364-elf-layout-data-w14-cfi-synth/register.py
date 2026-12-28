#!/usr/bin/env python3
"""RE-002 #11364 elf-layout-data w14: FDEs and .eh_frame_hdr entries rebuilt from registered .text windows.

MIT. For a function whose node115 .text window is registered (a reconstruction equal to the node outside
relocation fields) and whose FDE is not registered yet, cfi.py rebuilds the DWARF call-frame program from
the function's machine code. The FDE is then assembled the way LLVM MC and lld lay it out:

    length(4) | CIE pointer(4) | pc_begin pcrel sdata4 | pc_range udata4 | augmentation length uleb128
    | LSDA pointer pcrel sdata4 (zPLR CIE only) | call-frame program | DW_CFA_nop up to 4-byte alignment

CIE: the zR CIE when cfi.py predicts no landing pads, else the zPLR CIE of rust_eh_personality.
pc_range is the size of the registered .text window. The node is read for placement only: the FDE address
comes from the node's .eh_frame_hdr search-table entry of the function start (as for every placed window),
and the code bytes inside the registered window plus .rodata jump tables are read as linked. The rebuilt
FDE must equal the node bytes; a predicted LSDA FDE must equal them outside its 4-byte LSDA pointer, which
is not derived here and stays unregistered (each such FDE gives two windows around it). The 8-byte
.eh_frame_hdr entry (pc - H, fde - H) of every rebuilt FDE is computed and compared the same way.

  register.py              import: records.tsv, eh_frame.bin, hdr.bin, summary.json, both shards, pins
  register.py --check      rebuild every committed record again and compare with files and node
  register.py --self-test  corruption controls
  register.py --validate   model accuracy on FDEs that other shards already registered
"""
import argparse
import bisect
from collections import Counter
import hashlib
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.dont_write_bytecode = True
sys.path.insert(0, str(ROOT / 'tools'))
sys.path.insert(0, str(HERE))
import unwind_compare_115 as unwind  # noqa: E402
import cfi  # noqa: E402

PACKET = 'research/work-items/' + HERE.name
SHARD_FDE = 'research/data-windows/elf-layout-data-w14-eh-frame.json'
SHARD_HDR = 'research/data-windows/elf-layout-data-w14-eh-frame-hdr.json'
OWN = (SHARD_FDE, SHARD_HDR)
RECORDS, FDE_BIN, HDR_BIN, SUMMARY = 'records.tsv', 'eh_frame.bin', 'hdr.bin', 'summary.json'
HEADER = 'start\tsize\tfde\tfde_bytes\tlsda\thdr_slot\towner\ttext_window'
TARGET_SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
LSDA_FIELD = (17, 21)  # offsets of the LSDA pointer inside a zPLR FDE (augmentation length 4)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def read(path):
    return (ROOT / path).read_bytes()


class Node:
    def __init__(self):
        t = unwind.load_target()
        self.data = t.data
        self.img = unwind.Image(t.data)
        self.secs = self.img.secs
        cies = {v['augmentation'] + (self.img.slots.get(v['personality_slot']) or ''): k
                for k, v in self.img.cies.items()}
        self.cie_zr = next(k for k, v in self.img.cies.items() if v['augmentation'] == 'zR')
        rust = [k for k, v in self.img.cies.items()
                if v['augmentation'] == 'zPLR' and self.img.slots.get(v['personality_slot']) != '__gxx_personality_v0']
        unwind.require(len(rust) == 1 and len(cies) == 3, 'unexpected CIE set')
        self.cie_rust = rust[0]
        h = self.secs['.eh_frame_hdr']
        self.hdr = h['address']
        enc = self.bytes('.eh_frame_hdr', self.hdr, 4)
        unwind.require(tuple(enc) == (1, 0x1b, 0x03, 0x3b), 'unexpected .eh_frame_hdr encodings')
        (count,) = struct.unpack('<I', self.bytes('.eh_frame_hdr', self.hdr + 8, 4))
        table = self.bytes('.eh_frame_hdr', self.hdr + 12, 8 * count)
        self.place = {}
        for i in range(count):
            pc, fde = struct.unpack_from('<ii', table, 8 * i)
            self.place[self.hdr + pc] = (i, self.hdr + fde)

    def bytes(self, section, va, size):
        s = self.secs[section]
        unwind.require(s['address'] <= va and va + size <= s['address'] + s['size'], f'{va:#x} outside {section}')
        at = s['offset'] + va - s['address']
        return self.data[at:at + size]

    def rodata(self, va, size):
        s = self.secs['.rodata']
        if s['address'] <= va and va + size <= s['address'] + s['size']:
            return self.bytes('.rodata', va, size)
        return None

    def record(self, fde):
        (length,) = struct.unpack('<I', self.bytes('.eh_frame', fde, 4))
        return self.bytes('.eh_frame', fde, 4 + length)


def text_windows():
    index = json.loads(read('research/byte-windows.json'))
    rows = list(index.get('windows', []))
    for shard in index.get('shards', []):
        rows += json.loads(read(shard))['windows']
    out = {}
    for w in rows:
        if w['target'] == 'node115':
            out[w['start']] = w
    return out


def data_intervals(section, skip=OWN):
    index = json.loads(read('research/data-windows.json'))
    rows = list(index.get('data_windows', []))
    for shard in index.get('shards', []):
        if shard not in skip:
            rows += json.loads(read(shard)).get('data_windows', [])
    spans = sorted((w['address'], w['address'] + w['size']) for w in rows
                   if w.get('target') == 'node115' and w.get('section') == section)
    return spans, [a for a, _ in spans]


def overlaps(index, a, b):
    spans, starts = index
    i = max(bisect.bisect_right(starts, a) - 1, 0)
    while i < len(spans) and spans[i][0] < b:
        if spans[i][1] > a:
            return True
        i += 1
    return False


def owner(w):
    return w['component'], w.get('dependency')


def assemble(node, start, size, fde, prog, has_lsda):
    cie = node.cie_rust if has_lsda else node.cie_zr
    rec = bytearray(4) + struct.pack('<iiI', fde + 4 - cie, start - (fde + 8), size)
    rec += b'\x04' + bytes(4) if has_lsda else b'\x00'
    rec += prog
    while len(rec) % 4:
        rec.append(0)
    struct.pack_into('<I', rec, 0, len(rec) - 4)
    return bytes(rec)


def pieces(rec, has_lsda):
    """Byte ranges of the FDE that are derived here (the LSDA pointer is left out)."""
    if not has_lsda:
        return [(0, len(rec))]
    return [(0, LSDA_FIELD[0]), (LSDA_FIELD[1], len(rec))]


def rebuild(node, tw, start, code=None):
    """(fde address, hdr slot, rebuilt FDE, has_lsda) for the function at start; raises on refusal."""
    w = tw.get(start)
    unwind.require(w is not None, f'{start:#x} is not a registered .text window start')
    size = w['end'] - w['start']
    unwind.require(start in node.place, f'{start:#x} has no .eh_frame_hdr entry')
    slot, fde = node.place[start]
    if code is None:
        code = node.bytes('.text', start, size)
    prog, has_lsda = cfi.synth(code, start, node.rodata)
    return fde, slot, assemble(node, start, size, fde, prog, has_lsda), has_lsda


def equal_to_node(node, fde, rec, has_lsda):
    target = node.record(fde)
    if len(target) != len(rec):
        return False
    return all(rec[a:b] == target[a:b] for a, b in pieces(rec, has_lsda))


def hdr_entry(node, start, fde):
    return struct.pack('<ii', start - node.hdr, fde - node.hdr)


def collect(node, tw):
    fde_taken = data_intervals('.eh_frame')
    hdr_taken = data_intervals('.eh_frame_hdr')
    rows, stats = [], Counter()
    for start in sorted(tw):
        w = tw[start]
        if start not in node.place:
            continue
        slot, fde = node.place[start]
        target = node.record(fde)
        if overlaps(fde_taken, fde, fde + len(target)):
            continue
        if node.img.fdes[start]['end'] != w['end']:
            stats['window size differs from the FDE range'] += 1
            continue
        stats['open FDEs of registered functions'] += 1
        try:
            fde_, slot_, rec, has_lsda = rebuild(node, tw, start)
        except cfi.Fail as e:
            stats['refused: ' + str(e).split()[0]] += 1
            continue
        if not equal_to_node(node, fde, rec, has_lsda):
            stats['rebuilt FDE differs from the node'] += 1
            continue
        hva = node.hdr + 12 + 8 * slot
        entry = hdr_entry(node, start, fde)
        hdr_ok = entry == node.bytes('.eh_frame_hdr', hva, 8) and not overlaps(hdr_taken, hva, hva + 8)
        stats['rebuilt: LSDA FDE' if has_lsda else 'rebuilt: FDE'] += 1
        rows.append({'start': start, 'size': w['end'] - start, 'fde': fde, 'rec': rec, 'lsda': has_lsda,
                     'slot': slot if hdr_ok else None, 'owner': owner(w), 'text': w['id']})
    return rows, stats


def windows(rows, section, kind, blob_path, label_kind):
    """Merge contiguous pieces with one owner into windows; return (windows, blob)."""
    pcs = []
    for r in rows:
        if section == '.eh_frame':
            for a, b in pieces(r['rec'], r['lsda']):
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
        w = {'id': f'node115-elf-layout-w14-{kind}-{m["va"]:x}', 'target': 'node115', 'component': comp}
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


def outputs(node, rows):
    for r in rows:
        r['hva'] = node.hdr + 12 + 8 * r['slot'] if r['slot'] is not None else None
        r['entry'] = hdr_entry(node, r['start'], r['fde'])
    fde_w, fde_blob = windows(rows, '.eh_frame', 'fde', FDE_BIN,
                              'FDEs rebuilt from the machine code of registered .text windows (cfi.py)')
    hdr_w, hdr_blob = windows(rows, '.eh_frame_hdr', 'hdr', HDR_BIN,
                              'Search-table entries of FDEs rebuilt from registered .text windows')
    lines = [HEADER]
    for r in rows:
        comp, dep = r['owner']
        lines.append('\t'.join([f'{r["start"]:x}', str(r['size']), f'{r["fde"]:x}', str(len(r['rec'])),
                                str(int(r['lsda'])), '' if r['slot'] is None else str(r['slot']),
                                f'{comp}/{dep or "-"}', r['text']]))
    return fde_w, fde_blob, hdr_w, hdr_blob, ('\n'.join(lines) + '\n').encode()


def dump(obj):
    return (json.dumps(obj, indent=1) + '\n').encode()


def write_index(pins):
    path = ROOT / 'research/data-windows.json'
    index = json.loads(path.read_text(encoding="utf-8"))
    for shard in OWN:
        if shard not in index['shards']:
            index['shards'].append(shard)
    index['evidence_sha256'].update(pins)
    path.write_text(json.dumps(index, indent=2) + '\n', encoding="utf-8")


def do_import():
    node, tw = Node(), text_windows()
    rows, stats = collect(node, tw)
    fde_w, fde_blob, hdr_w, hdr_blob, records = outputs(node, rows)
    (HERE / RECORDS).write_bytes(records)
    (HERE / FDE_BIN).write_bytes(fde_blob)
    (HERE / HDR_BIN).write_bytes(hdr_blob)
    (ROOT / SHARD_FDE).write_bytes(dump({'schema_version': 1, 'windows': [], 'data_windows': fde_w}))
    (ROOT / SHARD_HDR).write_bytes(dump({'schema_version': 1, 'windows': [], 'data_windows': hdr_w}))
    owners = Counter('/'.join(x or '-' for x in r['owner']) for r in rows)
    summary = {
        'target_sha256': TARGET_SHA,
        'fdes': len(rows), 'lsda_fdes': sum(r['lsda'] for r in rows),
        'fde_windows': len(fde_w), 'fde_bytes': len(fde_blob),
        'lsda_pointer_bytes_left_open': 4 * sum(r['lsda'] for r in rows),
        'hdr_entries': sum(r['slot'] is not None for r in rows), 'hdr_windows': len(hdr_w),
        'hdr_bytes': len(hdr_blob), 'bytes': len(fde_blob) + len(hdr_blob),
        'stats': dict(sorted(stats.items())), 'owners': dict(owners.most_common()),
    }
    (HERE / SUMMARY).write_bytes(dump(summary))
    pins = {f'{PACKET}/{n}': sha((HERE / n).read_bytes()) for n in (RECORDS, FDE_BIN, HDR_BIN)}
    write_index(pins)
    for p in (SHARD_FDE, SHARD_HDR, f'{PACKET}/{RECORDS}', f'{PACKET}/{FDE_BIN}', f'{PACKET}/{HDR_BIN}',
              f'{PACKET}/{SUMMARY}'):
        print(sha(read(p)), p)
    print(json.dumps({k: v for k, v in summary.items() if k not in ('owners',)}, indent=1))


def committed():
    rows = []
    for line in (HERE / RECORDS).read_text(encoding="utf-8").splitlines()[1:]:
        s, size, fde, n, lsda, slot, own, text = line.split('\t')
        rows.append({'start': int(s, 16), 'size': int(size), 'fde': int(fde, 16), 'n': int(n),
                     'lsda': lsda == '1', 'slot': int(slot) if slot else None, 'text': text})
    return rows


def check_row(node, tw, r, code=None, fde_shift=0, flip_lsda=False, range_delta=0, slot_shift=0):
    """Rebuild one committed record; return the failure text or None."""
    try:
        fde, slot, rec, has = rebuild(node, tw, r['start'], code)
    except (cfi.Fail, ValueError) as e:
        return str(e)
    if flip_lsda:
        has = not has
        prog = rec[(21 if not has else 17):]
        rec = assemble(node, r['start'], r['size'], fde, prog.rstrip(b'\0'), has)
    if range_delta:
        rec = rec[:12] + struct.pack('<I', r['size'] + range_delta) + rec[16:]
    if fde_shift:
        fde += fde_shift
        rec = assemble(node, r['start'], r['size'], fde, rec[21 if has else 17:].rstrip(b'\0'), has)
    if (fde, slot, len(rec), has) != (r['fde'], r['slot'] if r['slot'] is not None else slot, r['n'], r['lsda']) \
            and not (fde_shift or flip_lsda or range_delta):
        return 'record fields differ from records.tsv'
    if not equal_to_node(node, fde, rec, has):
        return 'rebuilt FDE differs from the node'
    if r['slot'] is not None:
        s = r['slot'] + slot_shift
        if hdr_entry(node, r['start'], fde) != node.bytes('.eh_frame_hdr', node.hdr + 12 + 8 * s, 8):
            return 'search-table entry differs from the node'
    return None


def do_check():
    node, tw = Node(), text_windows()
    rows = committed()
    for r in rows:
        err = check_row(node, tw, r)
        unwind.require(err is None, f'{r["start"]:x}: {err}')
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
    # LSDA pointers are never inside a registered window of this packet
    spans = data_intervals('.eh_frame', skip=(SHARD_HDR,) + tuple(s for s in json.loads(
        read('research/data-windows.json'))['shards'] if s != SHARD_FDE))
    for r in rows:
        if r['lsda']:
            unwind.require(not overlaps(spans, r['fde'] + LSDA_FIELD[0], r['fde'] + LSDA_FIELD[1]),
                           f'{r["start"]:x}: LSDA pointer registered')
    print(f'{len(rows)} committed FDEs rebuilt again and equal to the node; windows, blobs and pins verified')


def do_self_test():
    node, tw = Node(), text_windows()
    rows = committed()
    def first_push(r):
        code = node.bytes('.text', r['start'], r['size'])
        return next(((a, sz) for a, sz, m, o in cfi.MD.disasm_lite(code, 0) if m == 'push'), None)
    plain = next(r for r in rows if not r['lsda'] and r['slot'] is not None and first_push(r))
    lsda = next(r for r in rows if r['lsda'] and r['slot'] is not None)
    unwind.require(check_row(node, tw, plain) is None and check_row(node, tw, lsda) is None, 'uncorrupted control')
    at, size = first_push(plain)
    nop = bytearray(node.bytes('.text', plain['start'], plain['size']))
    nop[at:at + size] = b'\x90' * size
    controls = [
        ('a prologue push replaced by a nop in the code', dict(r=plain, code=bytes(nop))),
        ('FDE placed 4 bytes later', dict(r=plain, fde_shift=4)),
        ('LSDA prediction inverted (other CIE)', dict(r=plain, flip_lsda=True)),
        ('LSDA prediction inverted on an LSDA FDE', dict(r=lsda, flip_lsda=True)),
        ('pc_range one byte longer', dict(r=plain, range_delta=1)),
        ('search-table entry in the next slot', dict(r=plain, slot_shift=1)),
        ('function .text window gone', dict(r=plain, tw={})),
    ]
    for text, kw in controls:
        r = kw.pop('r')
        table = kw.pop('tw', tw)
        err = check_row(node, table, r, **kw)
        unwind.require(err is not None, f'corruption accepted: {text}')
        print(f'rejected: {text}: {err}')
    print(f'self-test passed: {len(controls)} corruptions rejected, uncorrupted controls accepted')


def do_validate():
    node, tw = Node(), text_windows()
    taken = data_intervals('.eh_frame', skip=OWN)
    c = Counter()
    for start in sorted(tw):
        if start not in node.place:
            continue
        slot, fde = node.place[start]
        target = node.record(fde)
        if not overlaps(taken, fde, fde + len(target)) or node.img.fdes[start]['end'] != tw[start]['end']:
            continue
        kind = 'lsda' if node.img.fdes[start]['lsda'] is not None else 'plain'
        try:
            _, _, rec, has = rebuild(node, tw, start)
        except cfi.Fail as e:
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
