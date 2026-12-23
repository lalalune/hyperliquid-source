#!/usr/bin/env python3
"""#11388, RE-002. Linux #115 caller and qualification audit. MIT, static only."""
import argparse
import bisect
import collections
import csv
import hashlib
import json
import mmap
import re
import struct
import sys
from pathlib import Path

import capstone as cs
from capstone.x86_const import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = Path.cwd()
sys.path.insert(0, str(ROOT / 'tools'))
import byte_progress as bp
from foundation_lsda_call_site import decode_lsda

DIGEST = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
INDEX = 'bb2dc2ed0f9871d854460d4ea04b8b9c8a7512b91e5b5dd5ee319f20ef566447'
HYPER, TLS, FEE = 'hyper-fork', 'hyper-tls-fork', 'reth-rpc-eth-types'
WI = ROOT / 'research/work-items'
OLD = WI / 'RE-002-i3929-zforks-closure-and-license-audit/zforks_audit.json'
PROV = WI / 'RE-002-node115-private-forks-provenance/records.json'
INPUTS = [OLD, PROV, ROOT / 'tools/byte_progress.py', ROOT / 'tools/foundation_lsda_call_site.py']
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
lite = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)


def insist(cond, text):
    if not cond:
        raise ValueError(text)


def sha(b):
    return hashlib.sha256(b).hexdigest()


def decoded(buf, start):
    ins = list(md.disasm(buf, start))
    insist(ins and ins[-1].address + ins[-1].size == start + len(buf), f'decode {start:#x}')
    return ins


def rip(ins):
    for op in ins.operands:
        if op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP:
            return ins.address + ins.size + op.mem.disp
    return None


def target_of(ins):
    if ins.mnemonic in ('call', 'jmp') and ins.operands[0].type == X86_OP_IMM:
        return ins.operands[0].imm
    if ins.mnemonic in ('lea', 'mov', 'call', 'jmp'):
        return rip(ins)
    return None


class Image:
    def __init__(self, b):
        self.b = b
        insist(sha(b) == DIGEST, 'wrong target')
        elf = ELFFile(b)
        self.secs = {s.name: s for s in elf.iter_sections()}
        self.text = self.secs['.text']
        self.lo = self.text['sh_addr']
        self.hi = self.lo + self.text['sh_size']
        self.off = self.lo - self.text['sh_offset']
        self.frames = {}
        path = ROOT / 'work/index/node-115-fde.tsv'
        insist(sha(path.read_bytes()) == INDEX, 'unexpected FDE index, rerun make fde-index')
        with path.open() as f:
            for row in csv.DictReader(f, delimiter='\t'):
                start, end, fde = [int(row[k], 16) for k in ('start_va', 'end_va', 'fde_va')]
                # Actual zR/zPLR CIEs here use a pcrel|sdata4 initial PC and signed range.
                rel, size = struct.unpack_from('<ii', b, fde + 8)
                insist(fde + 8 + rel == start and end == start + size, 'FDE bounds')
                self.frames[start] = (end, fde, int(row['lsda_va'] or '0', 16))
        self.starts = sorted(self.frames)
        self.rels = {}
        self.imports = {}
        for name in ('.rela.dyn', '.rela.plt'):
            for off, typ, add in struct.iter_unpack('<QQq', self.secs[name].data()):
                if typ == 8:
                    self.rels[off] = add
                elif typ >> 32:
                    self.imports[off] = self.secs['.dynsym'].get_symbol(typ >> 32).name

    def data(self, a, n, section):
        sec = self.secs[section]
        delta = a - sec['sh_addr']
        insist(0 <= delta and delta + n <= sec['sh_size'], f'{a:#x} outside {section}')
        pos = sec['sh_offset'] + delta
        return self.b[pos:pos+n]

    def body(self, start):
        return self.data(start, self.frames[start][0] - start, '.text')

    def parent(self, site):
        i = bisect.bisect_right(self.starts, site) - 1
        if i >= 0 and site < self.frames[self.starts[i]][0]:
            return self.starts[i]

    def table(self, slot):
        base = slot - 24
        sec = self.secs['.data.rel.ro']
        if not sec['sh_addr'] <= base < sec['sh_addr'] + sec['sh_size'] - 31:
            return None
        drop = self.rels.get(base, 0)
        raw = self.data(base, 32, '.data.rel.ro')
        d, size, align, _ = struct.unpack('<QQQQ', raw)
        if (drop in self.frames or (not drop and not d)) and align in (1, 2, 4, 8, 16, 32, 64) and size % align == 0:
            return {'base': hex(base), 'drop': hex(drop), 'size': size, 'alignment': align, 'raw': raw.hex()}

    def inbound(self, starts):
        refs = collections.defaultdict(list)
        destinations = {s: (s, 'entry') for s in starts}
        for slot, s in self.rels.items():
            if s in starts:
                row = {'relative_slot': hex(slot)}
                destinations[slot] = s, 'slot'
                table = self.table(slot)
                if table:
                    row['possible_table'] = table
                    destinations[slot - 24] = s, 'table_base'
                refs[s].append(row)
        # Only rel32 CALL/JMP, RIP LEA/MOV or FF /2,/4 with disp32. Candidates
        # have to be real instructions in a linear decode from a verified FDE start.
        hits = collections.defaultdict(list)
        for m in re.compile(rb'[\xe8\xe9]|[\x8d\x8b][\x05\x0d\x15\x1d\x25\x2d\x35\x3d]|\xff[\x15\x25]').finditer(
                self.b, self.lo - self.off, self.hi - self.off - 4):
            addr = m.end() + self.off + 4 + struct.unpack_from('<i', self.b, m.end())[0]
            if addr in destinations:
                hits[self.parent(m.start()+self.off)].append((m.end()+self.off+4, addr))
        refused = []
        for parent, raw in hits.items():
            by_end = {}
            if parent is not None:
                body = self.body(parent)
                by_end = {a+n: a for a, n, _, _ in lite.disasm_lite(body, parent)}
            for end, addr in raw:
                site = by_end.get(end)
                if site is not None:
                    ins = next(md.disasm(self.data(site, end - site, '.text'), site))
                    if target_of(ins) == addr:
                        s, role = destinations[addr]
                        refs[s].append({'parent': hex(parent), 'site': hex(site),
                                        'bytes': ins.bytes.hex(), 'kind': ins.mnemonic,
                                        'operand': ins.op_str, 'to': hex(addr), 'role': role})
                        continue
                refused.append([hex(end), hex(addr)])
        return refs, refused


def question(im):
    old, prov = (bp.loads_evidence(p.read_bytes()) for p in (OLD, PROV))
    insist(old['target']['sha256'] == prov['target']['sha256'] == DIGEST, 'prior digest')
    focus, locations = {}, collections.defaultdict(dict)
    for fork in old['forks']:
        name = fork['fork']
        if name not in (HYPER, TLS, FEE):
            continue
        for u in fork['unmatched_location_fdes']:
            start = int(u['fde_start'], 16)
            insist(im.frames[start][0] == int(u['fde_end'], 16) == start + u['size'], 'span')
            focus[start] = name
        for loc in prov['forks'][name]['locations']:
            address, string = int(loc['loc_va'], 16), int(loc['str_va'], 16)
            raw = im.data(address, 24, '.data.rel.ro')
            length, line, col = struct.unpack_from('<QII', raw, 8)
            insist((length, line, col) == (loc['str_len'], loc['line'], loc['col']), 'Location')
            insist(im.rels.get(address) == string, 'Location pointer')
            path = im.data(string, length, '.rodata').decode()
            insist(path.endswith(f"z_forks/{name}/{loc['file']}"), path)
            for x in loc['xref_sites']:
                s, site = int(x['fde_start'], 16), int(x['site_va'], 16)
                insist(im.frames[s][0] == int(x['fde_end'], 16), 'Location FDE')
                locations[s][site] = (address, f"{loc['file']}:{line}:{col}")
    insist(len(focus) == 66, 'expected the 64+2 issue cohort')
    return focus, locations


def registry(im, locations, helpers):
    index = bp.loads_evidence((ROOT / 'research/byte-windows.json').read_bytes())
    insist(index['targets']['node115']['sha256'] == DIGEST, 'registry target')
    starts, reg, aux = sorted(locations), {}, {}
    for path in [None] + index['shards']:
        shard = bp.loads_evidence((ROOT / path).read_bytes()) if path else index
        for w in shard['windows']:
            a, b = w['start'], w['end']
            if a in helpers and im.frames[a][0] == b:
                aux[a] = w['id']
            i = bisect.bisect_right(starts, a) - 1
            if (i >= 0 and im.frames[starts[i]][0] > a) or (i+1 < len(starts) and starts[i+1] < b):
                insist(a in locations and im.frames[a][0] == b and w['target'] == 'node115', 'partial window')
                insist(a not in reg and 'comparison_mode' not in w, 'duplicate or unequal extent')
                reg[a] = w
    return reg, aux, index['evidence_sha256']


def checked_source(w, pins):
    src, reloc = w['source'], w['relocations']
    def pinned(p):
        data = (ROOT / p).read_bytes()
        insist(sha(data) == pins[p], f'changed evidence {p}')
        return data
    insist(src['encoding'] == 'binary', 'unsupported source type')
    blob = pinned(src['path'])
    body = blob[src['offset']:src['offset']+src['length']]
    insist(len(body) == src['length'] and sha(body) == src['body_sha256'], 'source pin')
    fields = bp.loads_evidence(pinned(reloc['path']))
    for step in reloc['pointer']:
        fields = fields[step]
    return body, fields


def summary(im, s, w, pins):
    source, fields = checked_source(w, pins)
    body = im.body(s)
    if s == w['start']:
        insist(sha(body) == w['target_body_sha256'], 'target pin')
    out = {'window_id': w['id'], 'source_sha256': sha(source), 'evidence': w['evidence'],
           'relocations': w['relocations'], 'source_bytes': len(source)}
    if len(source) != len(body):
        out['result'] = 'different extents'
        return out
    comp = bp.compare(source, body, fields)
    out.update(comp)
    out['result'] = 'qualified' if comp['relocation_qualified'] else 'fixed byte mismatch'
    return out


def inspect(im, s, loc, detail):
    end, fde, lsda = im.frames[s]
    body = im.body(s)
    ins = decoded(body, s)
    starts = {i.address for i in ins}
    data = {'start': hex(s), 'end': hex(end), 'fde': hex(fde), 'bytes': len(body),
            'sha256': sha(body), 'instructions': len(ins), 'locations': [], 'calls': []}
    for i in ins:
        ptr = rip(i)
        if i.address in loc:
            adr, token = loc[i.address]
            insist(ptr == adr, f'Location operand {i.address:#x}')
            data['locations'].append([hex(i.address), i.bytes.hex(), hex(ptr), token])
        transfer = i.mnemonic in ('call', 'jmp')
        if i.group(cs.CS_GRP_JUMP) and i.operands[0].type == X86_OP_IMM:
            dest = i.operands[0].imm
            if s <= dest < end:
                insist(dest in starts, f'branch {i.address:#x}')
                continue
        if not transfer and (not detail or ptr is None):
            continue
        if ptr is not None:
            dest = im.rels.get(ptr)
            kind = 'slot' if transfer else 'data'
        elif i.operands[0].type == X86_OP_IMM:
            dest, kind = i.operands[0].imm, 'direct'
        else:
            dest, kind = None, 'indirect'
        row = {'site': hex(i.address), 'bytes': i.bytes.hex(), 'op': i.mnemonic + ' ' + i.op_str,
               'kind': kind}
        if ptr is not None:
            row['rip'] = hex(ptr)
            if ptr in im.imports:
                row['import'] = im.imports[ptr]
        if dest is not None:
            row['resolved'] = hex(dest)
        if detail:
            data.setdefault('operands', []).append(row)
        if transfer:
            data['calls'].append((i.address, kind, dest))
    insist(len(loc) == len(data['locations']) and loc, 'missing Location site')
    data['transfer_counts'] = dict(collections.Counter(kind for _, kind, _ in data['calls']))
    if lsda:
        sec = im.secs['.gcc_except_table']
        record = decode_lsda(sec.data(), lsda, sec['sh_addr'])
        insist(record['header']['lpstart_value'] is None, 'non-default LPStart')
        linked = {}
        for x in record['call_sites']:
            first = s + x['start_offset']
            limit = first + x['byte_length']
            pad = int(x['landing_pad'], 16)
            insist(first in starts and (limit == end or limit in starts) and
                   (not pad or s + pad in starts), 'bad call-site or pad boundary')
            if pad:
                linked.update({pc: s + pad for pc, _, _ in data['calls'] if first <= pc < limit})
        data['lsda'] = hex(lsda)
        data['exception_sites'] = len(record['call_sites'])
        data['transfers_in_cleanup_ranges'] = len(linked)
        if detail:
            data['call_site_table'] = record
            for x in data['operands']:
                site = int(x['site'], 16)
                if site in linked:
                    x['landing_pad'] = hex(linked[site])
    return data


def tables(im, s, spans):
    code = decoded(im.body(s), s)
    starts = {i.address for i in code}
    out = []
    for base, count in spans:
        use = [i for i in code if i.mnemonic == 'lea' and rip(i) == base]
        insist(len(use) == 1, 'missing table reference')
        raw = im.data(base, count * 4, '.rodata')
        dests = [base + d[0] for d in struct.iter_unpack('<i', raw)]
        insist(all(t in starts for t in dests), 'non-instruction table destination')
        out.append({'lea': hex(use[0].address), 'table': hex(base), 'bytes': raw.hex(),
                    'entries': list(map(hex, dests))})
    return out


def anchors(im, s):
    """Record inputs to the non-RIP calls along the stated caller paths."""
    if s == 0x294f520:
        spans = [(0x5ffe78, 5), (0x5ffe8c, 4), (0x5ffe9c, 5)]
        blocks = [(0x294f391, 0x294f45b), (0x294f54e, 0x294f577), (0x294f624, 0x294f643)]
        slots = {0x6446298: 0x2aa31b0, 0x64462b0: 0x2a64e20, 0x6440d68: 0x29e74c0,
                 0x6440d80: s}
        insist(im.table(0x64462b0)['size'] == 3744 and im.table(0x6440d80)['size'] == 296, 'TLS tables')
    else:
        spans = [(0x601410, 4), (0x601420, 4), (0x601430, 4)]
        blocks = [(0x2a206e0, 0x2a20720), (0x2a212d6, 0x2a21370)]
        slots = {0x6445590: 0x29ead00, 0x64455a8: s, 0x64df4a0: 0x635de30,
                 0x64be990: 0x5bd44c0, 0x64be9a0: 0x144dcd0}
    raw = []
    for a, b in blocks:
        owner = im.parent(a)
        ins = decoded(im.body(owner), owner)
        insist({a, b}.issubset({i.address for i in ins}), 'wrong anchor bounds')
        raw.extend([hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str] for i in ins if a <= i.address < b)
    insist(all(im.rels[a] == t for a, t in slots.items()), 'wrong dynamic slot destination')
    return {'jump_tables': tables(im, s, spans), 'anchors': raw,
            'relative_slots': {hex(a): hex(t) for a, t in slots.items()}}


def controls(im, reg, pins):
    failed = []
    def reject(name, test):
        try:
            test()
        except ValueError:
            failed.append(name)
        else:
            raise ValueError('control unexpectedly accepted: ' + name)
    start = 0x1721bf0
    source, fields = checked_source(reg[start], pins)
    body = im.body(start)
    def compare(candidate, masks):
        insist(bp.compare(source, candidate, masks)['relocation_qualified'], 'mismatch')
    compare(body, fields)
    reject('short by one', lambda: compare(body[:-1], fields))
    reject('shifted start', lambda: compare(im.data(start+1, len(body), '.text'), fields))
    reject('corrupt fixed byte', lambda: compare(bytes([body[0] ^ 1])+body[1:], fields))
    reject('missing field', lambda: compare(body, fields[1:]))
    reject('duplicate field', lambda: compare(body, fields + fields[:1]))
    reject('same-size alternate checkout', lambda: compare(im.body(0x1604e40), fields))
    for s, base in [(0x294f520, 0x5ffe78), (0x2a1fd20, 0x601410)]:
        valid = {i.address for i in decoded(im.body(s), s)}
        offset = struct.unpack('<i', im.data(base, 4, '.rodata'))[0]
        insist(base + offset in valid, 'bad reference')
        reject(f'{s:#x} jump into instruction', lambda: insist(base + offset + 1 in valid, 'mid instruction'))
    for site, dest in [(0x294f43f, 0x6440d68), (0x2a206eb, 0x64df4a0)]:
        old = next(md.disasm(im.data(site, 15, '.text'), site))
        insist(target_of(old) == dest, 'broken reference')
        buf = bytearray(old.bytes)
        buf[old.disp_offset] ^= 1
        new = next(md.disasm(buf, site))
        reject(f'{site:#x} altered operand', lambda: insist(target_of(new) == dest, 'displacement'))
    return failed


def build():
    with open('artifacts/node/115/hl-node', 'rb') as f:
        im = Image(mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ))
    focus, locs = question(im)
    rows = {s: inspect(im, s, locs[s], fork != HYPER) for s, fork in sorted(focus.items())}
    refs, refused = im.inbound(focus)
    helpers = {t for row in rows.values() for _, _, t in row['calls'] if t in im.frames}
    helpers.update(int(r['parent'], 16) for refs_for_s in refs.values() for r in refs_for_s if 'parent' in r)
    reg, aux, pins = registry(im, locs, helpers)
    statuses, sizes = collections.Counter(), collections.Counter()
    tokens = {s: {v[1] for v in loc.values()} for s, loc in locs.items()}
    short = ['start\tbytes\tcaller_or_constructor_sites\tfirst_location\tresult\tevidence']
    for s, row in rows.items():
        row['fork'] = focus[s]
        row['incoming'] = refs[s]
        callers = []
        for item in refs[s]:
            if 'parent' in item:
                parent = int(item['parent'], 16)
                if parent in aux:
                    item['parent_registry_id'] = aux[parent]
                callers.append(item['parent'] + '@' + item['site'] + '/' + item['role'])
        insist(callers, 'no parent')
        calls = row.pop('calls')
        row['outgoing_known_fde_starts'] = len({t for _, _, t in calls if t in im.frames})
        row['outgoing_starts_with_registry_window'] = len({t for _, _, t in calls if t in aux})
        if focus[s] != HYPER:
            row.update(anchors(im, s))
            for op in row['operands']:
                a = int(op.get('resolved', '0'), 16)
                if op['kind'] in ('direct', 'slot') and a in aux:
                    op['callee_registry_id'] = aux[a]
        if s in reg:
            comparison = summary(im, s, reg[s], pins)
            insist(comparison['result'] == 'qualified', 'registered body with a fixed-byte difference')
            result, evidence = 'existing qualified body', reg[s]['id']
            row['registered_comparison'] = comparison
        else:
            siblings = [t for t in reg if tokens[t] == tokens[s]]
            siblings.sort(key=lambda t: (abs(im.frames[t][0] - t - row['bytes']), t))
            # Equal sets of Location strings are only a lead. A length disagreement is enough to
            # reject a candidate, while equal lengths still require a complete field check.
            row['same_location_set'] = [{'start': hex(t), 'bytes': im.frames[t][0] - t, 'id': reg[t]['id']}
                                        for t in siblings]
            if siblings:
                t = siblings[0]
                comparison = summary(im, s, reg[t], pins)
                insist(comparison['result'] != 'qualified', 'new sibling match needs review')
                result = comparison['result']
                evidence = f"{t:#x} {comparison['source_bytes']} B {comparison['window_id']}"
                if 'non_relocation_difference_offsets' in comparison:
                    evidence += ' fixed mismatches ' + str(len(comparison['non_relocation_difference_offsets']))
                row['sibling_comparison'] = comparison
            else:
                result = 'no registered sibling'
                evidence = f'{len(tokens[s])} distinct fork locations, {len(calls)} outgoing transfers'
        row['screen'] = result
        sizes[result] += row['bytes']
        statuses[result] += 1
        short.append('\t'.join((hex(s), str(row['bytes']), ','.join(callers),
                               sorted(tokens[s])[0], result, evidence)))
    totals = {'target_sha256': DIGEST, 'frames': len(rows), 'bytes': sum(sizes.values()),
              'input_hashes': {str(p.relative_to(ROOT)): sha(p.read_bytes()) for p in INPUTS},
              'counts': dict(statuses), 'bytes_by_status': dict(sizes), 'rejected_xref_candidates': refused,
              'all_code_xrefs': sum('site' in r for v in refs.values() for r in v),
              'relative_slots': sum('relative_slot' in r for v in refs.values() for r in v),
              'negative_controls_rejected': controls(im, reg, pins)}
    print(json.dumps(totals, indent=2))
    # Retain all raw comparison offsets. Compact JSON keeps the long offset arrays readable as one value.
    return {'frames.json': json.dumps({'summary': totals, 'frames': list(rows.values())},
                                      separators=(',', ':'))+'\n', 'index.tsv': '\n'.join(short)+'\n'}


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    for name, text in build().items():
        if args.write:
            (HERE / name).write_text(text, encoding='utf-8')
        else:
            insist((HERE / name).read_bytes() == text.encode(), name + ' changed')
    print('Verified all 66 full FDE extents and inbound references.')
