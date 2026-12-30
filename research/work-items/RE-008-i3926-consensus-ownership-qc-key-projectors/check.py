#!/usr/bin/env python3
"""Static FDE/CFG/call-binding comparison. Never executes the captured image."""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import sys
import capstone
from capstone import Cs, CS_ARCH_X86, CS_MODE_64, CS_GRP_JUMP, CS_GRP_CALL
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP

ROOT = Path(__file__).resolve().parents[3]
PACKET = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / 'tools'))
from elf_index import sections
from fde_extents import eh_frame_records

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
PROJECTOR = 0x5acc370
TWIN = 0x5b7b900
BUILDER = 0x53492e0
TRACKER = 0x5349140
EXPECTED_BUILDERS = [0x5345700, 0x53458a0, 0x5345da0, 0x53471d0,
                     0x5347960, 0x5347fe0, 0x5348fa0, BUILDER, 0x53499d0]


def require(ok, why):
    if not ok:
        raise ValueError(why)


def digest(data):
    return hashlib.sha256(data).hexdigest()


class Image:
    def __init__(self):
        self.data = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
        require(digest(self.data) == SHA, 'target digest')
        self.sections = sections(self.data)
        _, self.fdes = eh_frame_records(self.data, self.sections)
        self.ends = {}
        for f in self.fdes:
            start, end = f['start'], f['end']
            require(start not in self.ends or self.ends[start] == end, 'conflicting FDE extents')
            self.ends[start] = end
        self.rels = {}
        for s in self.sections:
            if s['type'] == 4:
                for off in range(s['offset'], s['offset'] + s['size'], 24):
                    slot, info, addend = struct.unpack_from('<QQq', self.data, off)
                    self.rels.setdefault(slot, []).append((info & 0xffffffff, info >> 32, addend))
        self.md = Cs(CS_ARCH_X86, CS_MODE_64)
        self.md.detail = True
        self.cache = {}

    def offset(self, address, size=1):
        hits = [s['offset'] + address - s['address'] for s in self.sections
                if s['type'] != 8 and s['address'] <= address
                and address + size <= s['address'] + s['size']]
        require(len(hits) == 1, 'unique file-backed region')
        return hits[0]

    def body(self, start):
        end = self.ends[start]
        off = self.offset(start, end - start)
        return self.data[off:off + end - start]

    def describe(self, start, body=None, rels=None):
        if body is None and rels is None and start in self.cache:
            return self.cache[start]
        original = body is None and rels is None
        body = self.body(start) if body is None else body
        rels = self.rels if rels is None else rels
        end = self.ends[start]
        require(len(body) == end - start, 'FDE length')
        ins = list(self.md.disasm(body, start))
        require(sum(i.size for i in ins) == len(body), 'complete FDE decode')
        boundaries = {i.address for i in ins}
        masked = bytearray(body)
        masks, bindings, cfg = [], [], []
        for i in ins:
            off = i.address - start
            if i.group(CS_GRP_JUMP) or i.group(CS_GRP_CALL):
                if i.operands[0].type == X86_OP_IMM:
                    dest = i.operands[0].imm
                    if start <= dest < end:
                        require(dest in boundaries, 'branch to instruction boundary')
                        cfg.append([off, i.mnemonic, dest - start])
                    else:
                        require(i.mnemonic == 'call' and i.imm_size == 4, 'unexpected external control edge')
                        masks.append([off + i.imm_offset, 4, 'external-call-rel32'])
                        bindings.append([off, 'call', dest])
                else:
                    require(i.mnemonic == 'call', 'unresolved indirect jump')
            for operand in i.operands:
                if operand.type == X86_OP_MEM and operand.mem.base == X86_REG_RIP:
                    slot = i.address + i.size + operand.mem.disp
                    require(i.disp_size == 4, 'RIP displacement size')
                    masks.append([off + i.disp_offset, 4, 'rip-disp32'])
                    rows = rels.get(slot, [])
                    if len(rows) == 1 and rows[0][0] == 8 and rows[0][1] == 0:
                        bindings.append([off, 'RIP', slot, rows[0][2]])
                    else:
                        bindings.append([off, 'RIP-other', slot, rows])
        for off, size, _ in masks:
            masked[off:off+size] = bytes(size)
        result = {'start': start, 'end': end, 'offset': self.offset(start, len(body)),
                  'sha256': digest(body), 'normalized_sha256': digest(masked),
                  'instructions': len(ins), 'masks': masks, 'bindings': bindings, 'cfg': cfg}
        if original:
            self.cache[start] = result
        return result


def equivalent(left, right):
    # Preserve exact external destinations AND slots. Do not substitute roles.
    return (left['end'] - left['start'] == right['end'] - right['start']
            and left['normalized_sha256'] == right['normalized_sha256']
            and left['masks'] == right['masks'] and left['cfg'] == right['cfg']
            and left['bindings'] == right['bindings'])


def incoming(im, targets):
    """Scan E8 candidates, then validate whole owner decode and instruction boundary.

    This is a direct E8 census, not a complete indirect-call/dataflow census.
    """
    import bisect
    starts = sorted(im.ends)
    rows, excluded = [], []
    text = next(s for s in im.sections if s['name'] == '.text')
    data = im.data[text['offset']:text['offset'] + text['size']]
    decoded = {}
    pos = data.find(b'\xe8')
    while pos >= 0 and pos + 5 <= len(data):
        site = text['address'] + pos
        dest = site + 5 + struct.unpack_from('<i', data, pos + 1)[0]
        if dest in targets:
            idx = bisect.bisect_right(starts, site) - 1
            owner = starts[idx] if idx >= 0 else 0
            if not owner or site >= im.ends[owner]:
                excluded.append([site, dest, 'no-FDE'])
            else:
                if owner not in decoded:
                    body = im.body(owner)
                    inst = list(im.md.disasm(body, owner))
                    require(sum(i.size for i in inst) == len(body), 'xref owner incomplete decode')
                    decoded[owner] = {i.address: i for i in inst}
                i = decoded[owner].get(site)
                if i is not None and i.mnemonic == 'call' and i.size == 5 and i.operands[0].type == X86_OP_IMM:
                    rows.append([owner, im.ends[owner], site, dest, digest(im.body(owner))])
                else:
                    excluded.append([site, dest, 'not-E8-instruction-boundary'])
        pos = data.find(b'\xe8', pos + 1)
    address_taken = [[slot, *rel] for slot, rels in im.rels.items()
                     for rel in rels if rel[0] == 8 and rel[2] in targets]
    return sorted(rows), sorted(excluded), sorted(address_taken)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--record', action='store_true', help='write original snapshot inside this new packet')
    args = parser.parse_args()
    im = Image()
    families = {}
    candidates = {}
    rejected_shapes = {}
    for base in (BUILDER, PROJECTOR):
        ref = im.describe(base)
        size = im.ends[base] - base
        candidates[hex(base)] = 0
        hits = []
        for start, end in sorted(im.ends.items()):
            if end - start != size:
                continue
            candidates[hex(base)] += 1
            # Most same-length bodies are unrelated and can have other relocation kinds.
            try:
                row = im.describe(start)
            except ValueError as exc:
                rejected_shapes[str(exc)] = rejected_shapes.get(str(exc), 0) + 1
                continue
            if row['normalized_sha256'] == ref['normalized_sha256'] and row['masks'] == ref['masks']:
                hits.append(start)
        families[hex(base)] = hits
    require(families[hex(BUILDER)] == EXPECTED_BUILDERS, 'builder family changed')
    require(families[hex(PROJECTOR)] == [PROJECTOR, TWIN], 'projector family changed')
    left, right = im.describe(PROJECTOR), im.describe(TWIN)
    require(equivalent(left, right), 'projector binding/CFG equivalence')
    require(im.body(PROJECTOR) != im.body(TWIN), 'raw equality incorrectly assumed')
    natural = [s for s in EXPECTED_BUILDERS if s != BUILDER]
    require(all(not equivalent(im.describe(BUILDER), im.describe(s)) for s in natural),
            'builder with different callees accepted')
    classes = []
    for start in EXPECTED_BUILDERS:
        for group in classes:
            if equivalent(im.describe(start), im.describe(group[0])):
                group.append(start)
                break
        else:
            classes.append([start])
    require(classes == [[0x5345700], [0x53458a0], [0x5345da0],
                        [0x53471d0, 0x5348fa0], [0x5347960, 0x5347fe0],
                        [BUILDER], [0x53499d0]], 'bound helper classes')
    selected = sorted(set(EXPECTED_BUILDERS + [PROJECTOR, TWIN, TRACKER]))
    xrefs, excluded, address_taken = incoming(im, set(selected))
    require(any(site == 0x4e00673 and dest == BUILDER for _, _, site, dest, _ in xrefs), 'QC collector edge')
    require(any(site == 0x534932a and dest == PROJECTOR for _, _, site, dest, _ in xrefs), 'QC builder edge')
    require(any(site == 0x534918a and dest == TWIN for _, _, site, dest, _ in xrefs), 'tracker builder edge')
    controls = []
    # Bypass whole-file hashes here so controls test the comparison, not SHA rejection.
    body = bytearray(im.body(TWIN))
    off = 0x5f  # direct call to tree iterator, imm32 starts at +0x60
    require(body[off] == 0xe8, 'control direct call anchor')
    body[off + 1] ^= 1
    changed = im.describe(TWIN, bytes(body))
    require(left['normalized_sha256'] == changed['normalized_sha256'], 'masked-call control premise')
    require(not equivalent(left, changed), 'call target mutation survived')
    controls.append('masked direct-call displacement: structural match, binding rejection')
    rels = dict(im.rels)
    rels[0x64df480] = [(8, 0, im.rels[0x64df480][0][2] + 1)]
    changed = im.describe(TWIN, rels=rels)
    require(not equivalent(left, changed), 'RELATIVE addend mutation survived')
    controls.append('GOT RELATIVE addend +1: binding rejection')
    body = bytearray(im.body(TWIN))
    require(body[0x1bf:0x1c3] == bytes.fromhex('4883c314'), 'stride anchor')
    body[0x1c2] ^= 1  # add rbx, 0x14 -> 0x15 (20-byte output stride)
    require(not equivalent(left, im.describe(TWIN, bytes(body))), 'nonmasked mutation survived')
    controls.append('unmasked instruction byte: structural rejection')
    try:
        im.describe(TWIN, im.body(TWIN)[:-1])
    except ValueError as exc:
        require(str(exc) == 'FDE length', 'wrong truncation failure')
    else:
        raise ValueError('truncation survived')
    controls.append('end boundary minus one: FDE length rejection')
    controls.append('eight real 415-byte structural matches: all rejected as identical helper bindings')
    output = {'target_sha256': SHA, 'capstone': capstone.__version__,
              'fde_unique_starts': len(im.ends), 'same_length_candidates': candidates,
              'families': families, 'bodies': [im.describe(s) for s in selected],
              'projector_raw_equal_bytes': sum(a == b for a,b in zip(im.body(PROJECTOR), im.body(TWIN))),
              'projector_total_bytes': len(im.body(PROJECTOR)),
              'direct_xrefs': xrefs, 'excluded_E8_candidates': excluded,
              'relative_address_taken': address_taken, 'controls': controls}
    encoded = json.dumps(output, indent=2) + '\n'
    dest = PACKET / 'observations.json'
    if args.record and not dest.exists():
        dest.write_text(encoded, encoding="utf-8")
    else:
        require(dest.read_text(encoding="utf-8") == encoded, 'observation replay differs')
    # Compact original bytes at call sites and field/stride witnesses, replayed too.
    raw = ['kind\tstart_or_site\tend_or_bytes\tmetadata_or_instruction']
    for fde in im.fdes:
        if fde['start'] in selected:
            raw.append('FDE\t0x%x\t0x%x\t%s' % (fde['start'], fde['end'],
                ' '.join('%s=0x%x' % (k, fde[k]) for k in ('fde', 'cie', 'lsda'))))
    sites = {row[2] for row in xrefs}
    offsets = [0x41, 0x4b, 0x5f, 0x6d, 0x74, 0xd1, 0x1bf, 0x200, 0x223, 0x2a9, 0x2b5]
    for base in (PROJECTOR, TWIN):
        sites.update(base + off for off in offsets)
    for site in sorted(sites):
        off = im.offset(site)
        ins = next(im.md.disasm(im.data[off:off+15], site))
        raw.append('INS\t0x%x\t%s\t%s %s' % (site, ins.bytes.hex(), ins.mnemonic, ins.op_str))
    raw_text = '\n'.join(raw) + '\n'
    raw_path = PACKET / 'raw.tsv'
    if args.record and not raw_path.exists():
        raw_path.write_text(raw_text, encoding="utf-8")
    else:
        require(raw_path.read_text(encoding="utf-8") == raw_text, 'raw witness replay differs')
    print('Nonmatching candidate shape exclusions:', rejected_shapes)
    print('PASS seven distinct external-binding classes among nine structural builder matches')
    print('PASS target SHA-256; complete FDE decode/CFG checks for', len(selected), 'selected bodies')
    print('PASS 856-byte projector twin: exact CFG, all nonmasked bytes, all external destinations/slots')
    print('PASS nine 415-byte builder bodies: eight natural negative controls distinguished by callees')
    print('PASS direct E8 xrefs:', len(xrefs), '; rejected candidate offsets:', len(excluded))
    print('PASS mutation/boundary control groups:', len(controls))
    print('observations.json sha256', digest(encoded.encode()))


if __name__ == '__main__':
    main()
