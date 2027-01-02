#!/usr/bin/env python3
"""RE-005: search every node #115 .text FDE for inline bincode varint code and
check that each function carrying it is on the closed serialization codec list.

Static only: the binary is read as data and never executed.

  verify.py           re-derive everything from the binary and compare with records.json
  verify.py --write   rewrite records.json
"""
import argparse
import bisect
import csv
import hashlib
import json
import re
import struct
import sys
from collections import Counter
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
INVENTORY_SHA256 = '97ac992fda5129f957fbeeca851d9112e9d0271d814f03c681640f917a3149e3'
RECORDS = PACKET / 'records.json'
LEAF = 0x5822b90       # varint usize size encoder: cmp $0xfb at +1, cmp $0x10000 at +0x26
RIP = x86.X86_REG_RIP

# Functions outside the closed list that carry the fingerprint, each with the reason it
# is not a codec. The search fails if this set differs from what the binary gives.
REVIEWED_OUTSIDE = {
    0x44ad030: 'input length gate: cmp $0xfb,%rbx at 0x44ad404 stores status 0x158 at 0x44ad432 when '
               'the length is 251 or more, cmp $0xa at 0x44ad43a stores status 5 below 10; the '
               'cmp $0xffff at 0x44ad0f2 tests a pmovmskb mask. No varint is read or written.',
}

# Byte forms of every cmp that can carry the threshold 0xfa or 0xfb: cmp al imm8, the 0x80
# group (imm8 after ModRM, SIB and up to a 32-bit displacement), 16-bit forms after 0x66, and
# imm32 forms. Every fingerprint hit needs such a cmp; the rest of each candidate is decoded.
PREFILTER = re.compile(rb'\x3c[\xfa\xfb]|\x80[\x00-\xff]{1,6}?[\xfa\xfb]'
                       rb'|\x66[\x40-\x4f]?(?:\x3d|\x81[\x00-\xff]{1,6}?)[\xfa\xfb]\x00'
                       rb'|[\xfa\xfb]\x00\x00\x00', re.S)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def fde_extents(data, eh):
    """pc_begin -> [pc_range] for every FDE in .eh_frame (CIE augmentation z, R, L, P)."""
    base, blob = eh['address'], data[eh['offset']:eh['offset'] + eh['size']]

    def uleb(p):
        value = shift = 0
        while True:
            b = blob[p]
            p += 1
            value |= (b & 0x7f) << shift
            shift += 7
            if b < 0x80:
                return value, p

    def encoded(p, enc):
        size = {0x02: 2, 0x03: 4, 0x04: 8, 0x0a: 2, 0x0b: 4, 0x0c: 8}[enc & 0x0f]
        value = int.from_bytes(blob[p:p + size], 'little', signed=bool(enc & 0x08))
        if enc & 0x70 == 0x10:
            value += base + p
        elif enc & 0x70:
            raise ValueError('unsupported pointer encoding %#x' % enc)
        return value, p + size

    cies, fdes, pos = {}, {}, 0
    while pos + 4 <= len(blob):
        length = struct.unpack_from('<I', blob, pos)[0]
        if length == 0:
            break
        body = pos + 4
        cie_id = struct.unpack_from('<I', blob, body)[0]
        if cie_id == 0:
            p = body + 5
            end = blob.index(b'\0', p)
            aug = blob[p:end].decode()
            _, p = uleb(end + 1)
            while blob[p] & 0x80:
                p += 1
            p += 2
            enc = 0
            if aug.startswith('z'):
                _, p = uleb(p)
                for ch in aug[1:]:
                    if ch == 'R':
                        enc, p = blob[p], p + 1
                    elif ch == 'L':
                        p += 1
                    elif ch == 'P':
                        _, p = encoded(p + 1, blob[p] & 0x7f)
            cies[pos] = enc
        else:
            enc = cies[body - cie_id]
            start, p = encoded(body + 4, enc)
            span, _ = encoded(p, enc & 0x0f)
            fdes.setdefault(start, []).append(span)
        pos = body + length
    return fdes


def features(code, va):
    """Varint-threshold instructions of one function body."""
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    found = Counter()
    for insn in md.disasm(code, va):
        mn = insn.mnemonic
        for op in insn.operands:
            if op.type == x86.X86_OP_IMM:
                low = op.imm & 0xff if op.size == 1 else op.imm
                if mn.startswith('cmp') and low in (0xfa, 0xfb):
                    found['threshold cmp %#x' % low] += 1
                elif mn.startswith('cmp') and op.imm in (0x10000, 0xffff):
                    found['range cmp %#x' % op.imm] += 1
                elif mn.startswith(('add', 'sub')):
                    v = op.imm - (1 << 32) if op.size == 4 and op.imm >= 0x80000000 else op.imm
                    if (mn.startswith('add') and v in (-0xfb, -0xfa)) or (mn.startswith('sub') and v in (0xfb, 0xfa)):
                        found['dispatch %s %d' % (mn, v)] += 1
                elif mn.startswith('mov') and op.imm in (0xfb, 0xfc, 0xfd, 0xfe):
                    found['marker mov %#x' % op.imm] += 1
            elif op.type == x86.X86_OP_MEM and mn == 'lea' and op.mem.base != RIP and op.mem.disp in (-0xfb, -0xfa):
                found['dispatch lea %d' % op.mem.disp] += 1
    return found


def fingerprint(found):
    """A varint threshold plus a decode dispatch (tag - 251) or an encode range test."""
    threshold = any(k.startswith('threshold') for k in found)
    dispatch = any(k.startswith('dispatch') for k in found)
    ranged = any(k.startswith('range') for k in found)
    return threshold and (dispatch or ranged), ('decode' if dispatch else 'encode' if ranged else None)


def any_threshold(found):
    """Broad net: any varint threshold, dispatch or marker immediate at all."""
    return any(k.startswith(('threshold', 'dispatch', 'marker')) for k in found)


class Image:
    def __init__(self, data):
        self.data = data
        secs = {s['name']: s for s in sections(data) if s['address'] and s['size']}
        self.text = secs['.text']
        fdes = fde_extents(data, secs['.eh_frame'])
        lo, hi = self.text['address'], self.text['address'] + self.text['size']
        self.fdes = sorted((s, r[0]) for s, r in fdes.items() if lo <= s < hi and len(r) == 1)
        self.multiple = sum(1 for s, r in fdes.items() if lo <= s < hi and len(r) != 1)
        self.starts = [s for s, _ in self.fdes]

    def body(self, start, size):
        off = self.text['offset'] + start - self.text['address']
        return self.data[off:off + size]

    def containing(self, va):
        i = bisect.bisect_right(self.starts, va) - 1
        if i >= 0 and self.fdes[i][0] <= va < self.fdes[i][0] + self.fdes[i][1]:
            return self.fdes[i]
        return None


def search(image, inventory):
    text = image.text
    blob = image.data[text['offset']:text['offset'] + text['size']]
    candidates = set()
    for m in PREFILTER.finditer(blob):
        hit = image.containing(text['address'] + m.start())
        if hit:
            candidates.add(hit)
    hits, threshold_only = [], 0
    for start, size in sorted(candidates):
        found = features(image.body(start, size), start)
        ok, kind = fingerprint(found)
        threshold_only += not ok and any(k.startswith('threshold') for k in found)
        if ok:
            row = inventory.get(start)
            hits.append({'start': hex(start), 'size': size, 'kind': kind,
                         'features': dict(sorted(found.items())),
                         'closure': None if row is None else {'owner': row['owner'], 'role': row['role'],
                                                             'end': row['end']},
                         'body_sha256': sha(image.body(start, size))})
    broad = []
    for start, row in sorted(inventory.items()):
        size = int(row['end'], 16) - start
        if any_threshold(features(image.body(start, size), start)):
            broad.append(hex(start))
    return {'fdes': len(image.fdes), 'fde_starts_with_several_records': image.multiple,
            'prefilter_candidates': len(candidates), 'threshold_cmp_without_dispatch_or_range': threshold_only,
            'hits': hits, 'closure_functions': len(inventory), 'closure_with_any_threshold': broad}


def check(doc):
    """Problems with a search result, against the closed list and the reviewed exceptions."""
    problems = []
    hit_starts = {h['start'] for h in doc['hits']}
    for h in doc['hits']:
        if h['closure'] is None and int(h['start'], 16) not in REVIEWED_OUTSIDE:
            problems.append('%s carries varint code but is not on the closed list' % h['start'])
        if h['closure'] is not None and int(h['closure']['end'], 16) - int(h['start'], 16) != h['size']:
            problems.append('%s FDE size differs from the closed list' % h['start'])
    outside = {int(h['start'], 16) for h in doc['hits'] if h['closure'] is None}
    for va in sorted(set(REVIEWED_OUTSIDE) - outside):
        problems.append('reviewed exception %#x is no longer a hit' % va)
    for va in doc['closure_with_any_threshold']:
        if va not in hit_starts:
            problems.append('closure function %s has a varint immediate the fingerprint misses' % va)
    return problems


def load_inventory(path):
    rows = list(csv.DictReader(open(path), delimiter='\t'))
    return {int(r['start'], 16): r for r in rows}


def controls(data, inventory, doc):
    """Corrupted inputs that the search must reject."""
    rejected, total = 0, 0
    # 1. the closed list loses one hit
    leaf = LEAF
    total += 1
    rejected += bool(check(dict(doc, hits=[dict(h, closure=None) if int(h['start'], 16) == leaf else h
                                           for h in doc['hits']])))
    # 2. a copy of that encoder's first 48 bytes planted at the start of a function outside the list
    victim = next((s, n) for s, n in Image(data).fdes if s not in inventory and s not in REVIEWED_OUTSIDE
                  and n >= 64 and s > 0x3000000)
    image = Image(data)
    off = image.text['offset'] + victim[0] - image.text['address']
    planted = bytearray(data)
    planted[off:off + 48] = image.body(leaf, 48)
    total += 1
    rejected += bool(check(search(Image(bytes(planted)), inventory)))
    # 3. the encoder's range test changed from 0x10000 to 0x20000: the closed-list recall check
    #    must notice that a function with a varint threshold stopped matching the fingerprint
    at = image.body(leaf, 48).index(b'\x00\x00\x01\x00')
    changed = bytearray(data)
    changed[image.text['offset'] + leaf - image.text['address'] + at + 2] = 0x02
    total += 1
    rejected += bool(check(search(Image(bytes(changed)), inventory)))
    # 4. the reviewed exception removed from the binary's hit list
    total += 1
    rejected += bool(check(dict(doc, hits=[h for h in doc['hits'] if h['closure'] is not None])))
    return rejected, total, {'leaf': hex(leaf), 'planted_into': hex(victim[0])}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--write', action='store_true')
    args = ap.parse_args()
    data = BINARY.read_bytes()
    if sha(data) != SHA256:
        raise SystemExit('node #115 digest mismatch')
    inv_bytes = (ROOT / INVENTORY).read_bytes()
    if sha(inv_bytes) != INVENTORY_SHA256:
        raise SystemExit('closed-list inventory digest differs from %s' % INVENTORY_SHA256)
    inventory = load_inventory(ROOT / INVENTORY)
    doc = search(Image(data), inventory)
    problems = check(doc)
    if problems:
        raise SystemExit('FAIL\n' + '\n'.join(problems))
    rejected, total, where = controls(data, inventory, doc)
    if rejected != total:
        raise SystemExit('FAIL: %d of %d corrupted controls rejected' % (rejected, total))
    owners = Counter(h['closure']['owner'] if h['closure'] else 'outside' for h in doc['hits'])
    kinds = Counter(h['kind'] for h in doc['hits'])
    doc = {'target': {'path': 'artifacts/node/115/hl-node', 'sha256': SHA256},
           'inventory': {'path': INVENTORY, 'sha256': INVENTORY_SHA256},
           'summary': {'fdes_scanned': doc['fdes'], 'prefilter_candidates': doc['prefilter_candidates'],
                       'fde_starts_with_several_records': doc['fde_starts_with_several_records'],
                       'threshold_cmp_without_dispatch_or_range': doc['threshold_cmp_without_dispatch_or_range'],
                       'hits': len(doc['hits']), 'hits_by_owner': dict(sorted(owners.items())),
                       'hits_by_kind': dict(sorted(kinds.items())),
                       'closure_functions': doc['closure_functions'],
                       'closure_with_any_threshold': len(doc['closure_with_any_threshold']),
                       'controls_rejected': rejected, 'controls': total, 'control_sites': where},
           'reviewed_outside': {hex(k): v for k, v in sorted(REVIEWED_OUTSIDE.items())},
           'hits': doc['hits'], 'closure_with_any_threshold': doc['closure_with_any_threshold']}
    text = json.dumps(doc, indent=1, sort_keys=True) + '\n'
    if args.write:
        RECORDS.write_text(text)
    elif RECORDS.read_text() != text:
        raise SystemExit('FAIL: re-derived search differs from records.json')
    s = doc['summary']
    print('FDEs scanned %d, prefilter candidates %d, varint fingerprint hits %d (%s; %s)'
          % (s['fdes_scanned'], s['prefilter_candidates'], s['hits'],
             ', '.join('%s %d' % kv for kv in s['hits_by_owner'].items()),
             ', '.join('%s %d' % kv for kv in s['hits_by_kind'].items())))
    print('candidates with a 0xfa/0xfb cmp but no dispatch or range test (not varint code): %d'
          % s['threshold_cmp_without_dispatch_or_range'])
    print('closed list %d functions, %d carry any varint immediate, all %d are hits'
          % (s['closure_functions'], s['closure_with_any_threshold'], s['closure_with_any_threshold']))
    print('outside the closed list: %s (reviewed: not a codec)' % ', '.join(doc['reviewed_outside']))
    print('PASS, %d of %d corrupted controls rejected' % (rejected, total))


if __name__ == '__main__':
    main()
