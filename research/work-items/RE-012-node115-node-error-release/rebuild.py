#!/usr/bin/env python3
"""Compare and link the node error release bodies compiled from probe.rs.

compiled.json holds complete compiler functions and their ELF relocations.
Destinations come from symbols, relocation tables, literals and callers. They
are fixed before any compared window is read from the target.
"""
import argparse
import bisect
import collections
import hashlib
import json
from pathlib import Path
import re
import struct
import sys

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
REL = PACKET.relative_to(ROOT).as_posix()
sys.path.insert(0, str(ROOT / 'tools'))
from byte_progress import compare  # noqa: E402
from elf_index import sections  # noqa: E402
from fde_extents import fde_extents  # noqa: E402

TARGET = 'artifacts/node/115/hl-node'
TARGET_SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
REGISTRY = 'research/byte-windows.json'
LEA = re.compile(rb'(?=[\x48\x4c]\x8d[\x05\x0d\x15\x1d\x25\x2d\x35\x3d])')
FUNCTIONS = {'startup': 'non_validator_gossip_error', 'node_error': 'drop_in_place$LT$error..NodeError$GT$',
             'consensus_error': 'drop_in_place$LT$error..ConsensusError$GT$',
             'rows': 'drop_in_place$LT$alloc..vec..Vec$LT$$LP$alloc..boxed..Box$LT$$u5b$u8$u5d$$GT$$C$',
             'rows_poll': 'drop_in_place$LT$core..task..poll..Poll$LT$core..result..Result$LT$alloc..vec..Vec$LT$'}
LABELS = {'startup': 'Non-validator gossip configuration failure, inline release',
          'node_error': 'drop_in_place::<NodeError>',
          'rows': 'drop_in_place::<Vec<(Box<[u8]>, Box<[u8]>)>>',
          'rows_poll': 'drop_in_place::<Poll<Result<Vec<(Box<[u8]>, Box<[u8]>)>, NodeError>>>'}
# No node type occurs in these bodies, so they carry no first-party credit.
DEPENDENCY = {'rows': 'rust-alloc'}
# Registered complete bodies that the compiler symbols name.
EXTERNAL = {'_rjem_sdallocx': ('_rjem_sdallocx', 'got'), 'NodeError Display': ('<NodeError as core::fmt::Display>', 'got'),
            'panic_fmt': ('9panicking9panic_fmt', 'got')}
SOURCE, LINE, COLUMN = b'node/src/startup.rs', 355, 17
# The already registered 73-byte panic calls the glue instead of inlining it.
EARLIER = {'start': 0x2af6530, 'roles': {18: 'NodeError Display', 30: 'literal', 37: 'location',
                                         48: 'panic_fmt', 61: 'node_error glue', 69: '_Unwind_Resume'}}


def sha(data):
    return hashlib.sha256(data).hexdigest()


def require(ok, message):
    if not ok:
        raise ValueError(message)


# --- compiler objects -------------------------------------------------------

def object_functions(path):
    data = path.read_bytes()
    table, count = struct.unpack_from('<Q', data, 40)[0], struct.unpack_from('<H', data, 60)[0]
    heads = [struct.unpack_from('<IIQQQQIIQQ', data, table + 64 * i) for i in range(count)]
    content = lambda h: data[h[4]:h[4] + h[5]]  # noqa: E731
    symtab = next(h for h in heads if h[1] == 2)
    strings = content(heads[symtab[6]])
    sections_text = content(heads[struct.unpack_from('<H', data, 62)[0]])
    symbols = []
    for name, info, _, section, value, size in struct.iter_unpack('<IBBHQQ', content(symtab)):
        text = strings[name:strings.index(b'\0', name)]
        if info & 15 == 3:  # A section symbol is named by its section.
            at = heads[section][0]
            text = sections_text[at:sections_text.index(b'\0', at)]
        symbols.append((text.decode(), info & 15, section, value, size))
    relocations = collections.defaultdict(list)
    for head in heads:
        if head[1] == 4:
            relocations[head[7]] += [(offset, info & 0xffffffff, symbols[info >> 32], addend)
                                     for offset, info, addend in struct.iter_unpack('<QQq', content(head))]
    for name, kind, section, value, size in symbols:
        if kind == 2 and 0 < section < count and size:
            yield name, content(heads[section])[value:value + size], \
                [r for r in relocations[section] if value <= r[0] < value + size], value, section, heads, content, relocations


def role(symbol, heads, content, relocations, section, body_start):
    """Name an operand by its compiler symbol, or by the local data it points at."""
    name, _, where, value, _ = symbol
    if FUNCTIONS['node_error'] in name and not name.startswith('.rodata'):
        return {'role': 'node_error glue'}
    if name == '_rjem_sdallocx' or name == '_Unwind_Resume':
        return {'role': name}
    if 'fmt..Display' in name and 'NodeError' in name:
        return {'role': 'NodeError Display'}
    if 'panic_fmt' in name:
        return {'role': 'panic_fmt'}
    data = content(heads[where])[value:]
    rows = sorted(r for r in relocations[where] if r[0] >= value)
    if rows and rows[0][1] == 2 and rows[0][2][2] == section:
        # PC32 cells: block offset = symbol + addend - cell offset - function start.
        cells = [r[2][3] + r[3] - (r[0] - value) - body_start for r in rows if r[2][2] == section]
        return {'role': 'jump table', 'cells': cells}
    if rows and rows[0][1] == 1:
        return {'role': 'location'}
    require(not rows, 'Unexpected relocated data')
    end = data.index(b'\0') + 1 if b'\0' in data else len(data)
    return {'role': 'literal', 'hex': data[:end].hex()}


def selected(directory):
    for path in sorted(Path(directory).glob('probe.probe.*-cgu.*.rcgu.o')):
        for name, *rest in object_functions(path):
            key = next((k for k, text in FUNCTIONS.items() if text in name), None)
            if key is not None:
                yield key, *rest


def extract(directory):
    found = {}
    for key, body, rows, value, section, heads, content, relocations in selected(directory):
        require(key not in found, 'Duplicate compiler function: ' + key)
        found[key] = {'symbol_contains': FUNCTIONS[key], 'body': body.hex(), 'relocations': [
            {'offset': offset - value, 'kind': kind, 'width': 4, 'addend': addend,
             **role(symbol, heads, content, relocations, section, value)}
            for offset, kind, symbol, addend in sorted(rows, key=lambda r: r[0])]}
    return found


# --- target -----------------------------------------------------------------

class Elf:
    def __init__(self, data):
        self.data = data
        self.sections = {s['name']: s for s in sections(data)}
        self.relative = {slot: addend for slot, info, addend in struct.iter_unpack('<QQq', self.content('.rela.dyn'))
                         if info & 0xffffffff == 8}
        _, self.fdes, _ = fde_extents(data)
        self.starts = [f['start'] for f in self.fdes]

    def content(self, name):
        s = self.sections[name]
        return self.data[s['offset']:s['offset'] + s['size']]

    def read(self, va, size):
        for s in self.sections.values():
            if s['flags'] & 2 and s['type'] != 8 and s['address'] <= va and va + size <= s['address'] + s['size']:
                at = s['offset'] + va - s['address']
                return self.data[at:at + size]
        raise ValueError(f'Unmapped range {va:#x}')

    def got(self, destination):
        s = self.sections['.got']
        slots = [a for a, d in self.relative.items() if d == destination and s['address'] <= a < s['address'] + s['size']]
        require(len(slots) == 1, f'Expected one GOT slot for {destination:#x}')
        return slots[0]

    def plt(self, symbol):
        names, symbols = self.content('.dynstr'), self.content('.dynsym')
        slots = []
        for slot, info, _ in struct.iter_unpack('<QQq', self.content('.rela.plt')):
            at = struct.unpack_from('<I', symbols, 24 * (info >> 32))[0]
            if names[at:names.index(b'\0', at)] == symbol.encode():
                slots.append(slot)
        require(len(slots) == 1, 'Expected one PLT slot')
        base, code = self.sections['.plt']['address'], self.content('.plt')
        stubs = [base + at for at in range(0, len(code), 16) if code[at:at + 2] == b'\xff\x25'
                 and base + at + 6 + struct.unpack_from('<i', code, at + 2)[0] == slots[0]]
        require(len(stubs) == 1, 'Expected one PLT stub')
        return stubs[0]

    def callers(self, destination):
        base, code, found = self.sections['.text']['address'], self.content('.text'), set()
        at = code.find(b'\xe8')
        while 0 <= at <= len(code) - 5:
            if base + at + 5 + struct.unpack_from('<i', code, at + 1)[0] == destination:
                i = bisect.bisect_right(self.starts, base + at) - 1
                if base + at < self.fdes[i]['end']:
                    found.add((self.fdes[i]['start'], self.fdes[i]['end']))
            at = code.find(b'\xe8', at + 1)
        return sorted(found)

    def locations(self):
        """VA of each startup.rs panic Location: (line, column)."""
        rows, s = {}, self.sections['.data.rel.ro']
        for slot, pointer in self.relative.items():
            if s['address'] <= slot < s['address'] + s['size'] - 23:
                length, line, column = struct.unpack('<QII', self.read(slot + 8, 16))
                if length == len(SOURCE) and self.read(pointer, length) == SOURCE:
                    rows[slot] = line, column
        return rows

    def location(self, function):
        """The duplicate directly after a Location loaded by the function's only caller."""
        rows, callers = self.locations(), self.callers(function)
        require(len(callers) == 1, f'Expected one caller of {function:#x}')
        start, end = callers[0]
        code = self.read(start, end - start)
        loaded = {start + m.start() + 7 + struct.unpack_from('<i', code, m.start() + 3)[0] for m in LEA.finditer(code)
                  if m.start() + 7 <= len(code)}
        hits = [a for a, value in rows.items() if value == (LINE, COLUMN) and a - 24 in loaded and a - 24 in rows]
        require(len(hits) == 1, 'Ambiguous panic Location')
        return hits[0]

    def literal(self, value):
        data = self.content('.rodata')
        at = data.find(value)
        require(at >= 0 and data.find(value, at + 1) < 0, 'Expected one literal')
        return self.sections['.rodata']['address'] + at

    def jump_table(self, function, cells):
        """Unique .rodata position whose PC32 cells select the compiler's blocks."""
        data, base = self.content('.rodata'), self.sections['.rodata']['address']
        first, found = cells[0], []
        # The first cell fixes value = block - table, so search by position.
        for at in range(0, len(data) - 4 * len(cells) + 1, 4):
            if struct.unpack_from('<i', data, at)[0] == function + first - base - at \
                    and all(v == function + c - base - at for c, v in
                            zip(cells, struct.unpack_from(f'<{len(cells)}i', data, at))):
                found.append(base + at)
        require(len(found) == 1, f'Expected one jump table for {function:#x}, found {len(found)}')
        return found[0]


def masked_matches(elf, function):
    """Every target FDE of this size that agrees outside the compiler's fields."""
    body, rows = bytes.fromhex(function['body']), function['relocations']
    hits = []
    for fde in elf.fdes:
        if fde['end'] - fde['start'] == len(body):
            if compare(body, elf.read(fde['start'], len(body)), rows)['relocation_qualified']:
                hits.append(fde['start'])
    return sorted(hits)


def destinations(elf, start, rows, external):
    result = {}
    for row in rows:
        name = row['role']
        if name == 'jump table':
            result[row['offset']] = elf.jump_table(start, row['cells'])
        elif name == 'location':
            result[row['offset']] = elf.location(start)
        elif name == 'literal':
            result[row['offset']] = elf.literal(bytes.fromhex(row['hex']))
        elif name == 'node_error glue':
            # Assumed to be the copy in the caller's own unit, the nearest one.
            result[row['offset']] = min(external[name], key=lambda glue: abs(glue - start))
        else:
            result[row['offset']] = external[name]
    return result


def link(body, start, rows, placed):
    out = bytearray(body)
    for row in rows:
        struct.pack_into('<i', out, row['offset'], placed[row['offset']] + row['addend'] - start - row['offset'])
    return bytes(out)


def candidate(registry, start):
    window = next(w for w in registry['windows'] if w['start'] == start)
    return window['prior_candidate'] if window['evidence'] == f'{REL}/records.json' else window


def build(compiled):
    data = (ROOT / TARGET).read_bytes()
    require(sha(data) == TARGET_SHA, 'Target SHA-256 mismatch')
    elf, registry = Elf(data), json.loads((ROOT / REGISTRY).read_bytes())
    external = {'_Unwind_Resume': elf.plt('_Unwind_Resume')}
    for name, (text, _) in EXTERNAL.items():
        starts = [w['start'] for w in registry['windows'] if text in w['label'] and w['start'] in set(elf.relative.values())]
        require(len(starts) == 1, 'Expected one registered body for ' + name)
        external[name] = elf.got(starts[0])

    matches = {key: masked_matches(elf, function) for key, function in compiled.items()}
    external['node_error glue'] = matches['node_error']
    jobs = [(key, start, bytes.fromhex(compiled[key]['body']), compiled[key]['relocations'])
            for key in LABELS for start in matches[key]]
    prior = candidate(registry, EARLIER['start'])
    earlier_rows = json.loads((ROOT / prior['relocations']['path']).read_bytes())
    for key in prior['relocations']['pointer']:
        earlier_rows = earlier_rows[key]
    startup = {r['role']: r for r in compiled['startup']['relocations']}
    earlier = [{**startup.get(EARLIER['roles'][r['offset']], {}), **r, 'role': EARLIER['roles'][r['offset']]}
               for r in earlier_rows]
    source = bytes.fromhex((ROOT / prior['source']['path']).read_text())
    at, size = prior['source'].get('offset', 0), prior['end'] - prior['start']
    require(sha(source[at:at + size]) == prior['source']['body_sha256'], 'Earlier body changed')
    jobs.append(('earlier_startup', EARLIER['start'], source[at:at + size], earlier))

    plans = [(key, start, body, rows, destinations(elf, start, rows, external)) for key, start, body, rows in jobs]
    linked, records, controls = bytearray(), [], collections.Counter()
    for key, start, body, rows, placed in plans:
        native, output = elf.read(start, len(body)), link(body, start, rows, placed)
        require(compare(output, native, [])['raw_equal'], f'Prediction contradicted at {start:#x}')
        for row in rows:
            for other in set(placed.values()) - {placed[row['offset']]}:
                require(link(body, start, [row], {row['offset']: other})[row['offset']:row['offset'] + 4]
                        != native[row['offset']:row['offset'] + 4], 'Swapped destination matched')
                controls['swapped_destinations_rejected'] += 1
        masked = {row['offset'] + i for row in rows for i in range(4)}
        for i in set(range(len(body))) - masked:
            changed = bytearray(body)
            changed[i] ^= 1
            require(not compare(bytes(changed), native, rows)['relocation_qualified'], 'Changed code matched')
            controls['changed_code_bytes_rejected'] += 1
        records.append({'function': key, 'start': start, 'end': start + len(body), 'bytes': len(body),
                        'offset': len(linked), 'compiler_body_sha256': sha(body), 'linked_body_sha256': sha(output),
                        'raw_equal_before_linking': compare(body, native, rows)['raw_equal_bytes'],
                        'operands': [{'offset': r['offset'], 'kind': r['kind'], 'addend': r['addend'], 'role': r['role'],
                                      'destination': hex(placed[r['offset']])} for r in rows]})
        linked += output
    new = [r for r in records if r['function'] != 'earlier_startup']
    first = [r for r in new if r['function'] not in DEPENDENCY]
    summary = {'new_windows': len(new), 'new_bytes': sum(r['bytes'] for r in new),
               'new_first_party_windows': len(first), 'new_first_party_bytes': sum(r['bytes'] for r in first),
               'upgraded_windows': len(records) - len(new), 'linked_raw_equal_windows': len(records),
               'linked_operands': sum(len(r['operands']) for r in records),
               'unregistered_consensus_matches': len(matches['consensus_error']), **controls}
    return bytes(linked), {'schema_version': 1, 'component': 'node-runtime', 'issue': 3927,
                           'target': {'path': TARGET, 'sha256': TARGET_SHA}, 'summary': summary, 'records': records,
                           'consensus_error_matches': [hex(s) for s in matches['consensus_error']]}


def register(document):
    path = ROOT / REGISTRY
    registry = json.loads(path.read_bytes())
    prior = candidate(registry, EARLIER['start'])
    kept = [w for w in registry['windows'] if w['evidence'] != f'{REL}/records.json' or w['start'] == EARLIER['start']]
    earlier_at = next(i for i, w in enumerate(kept) if w['start'] == EARLIER['start'])
    for record in document['records']:
        body = {'source': {'path': f'{REL}/linked.bin', 'encoding': 'binary', 'offset': record['offset'],
                           'body_sha256': record['linked_body_sha256']},
                'source_kind': 'first-party clean-room rebuild',
                'boundary_basis': 'Complete FDE equal to the linked compiler function',
                'evidence': f'{REL}/records.json', 'relocations': None}
        common = {'component': 'node-runtime', 'target': 'node115', 'start': record['start'], 'end': record['end'],
                  'target_body_sha256': record['linked_body_sha256']}
        if record['function'] == 'earlier_startup':
            kept[earlier_at] = {'id': prior['id'], 'label': prior['label'], **common, **body, 'prior_candidate': prior}
        else:
            prefix = 'node115' if record['function'] in DEPENDENCY else 'node115-fp'
            kept.append({'id': f"{prefix}-node-error-release-{record['start']:x}",
                         'label': f"{LABELS[record['function']]} ({record['start']:#x})", **common, **body,
                         **({'dependency': DEPENDENCY[record['function']], 'source_kind': 'sysroot-crate rebuild'}
                            if record['function'] in DEPENDENCY else {})})
    # The Wave 20 verifier requires its rows to follow all others.
    registry['windows'] = sorted(kept, key=lambda w: w['id'].startswith('node115-w20-'))
    for name in ('linked.bin', 'records.json'):
        registry['evidence_sha256'][f'{REL}/{name}'] = sha((PACKET / name).read_bytes())
    path.write_text(json.dumps(registry, separators=(',', ':'), ensure_ascii=False) + '\n')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--objects', type=Path, help='fresh build.sh output to compare with compiled.json')
    action = parser.add_mutually_exclusive_group(required=True)
    for name in ('check', 'write', 'register'):
        action.add_argument('--' + name, action='store_true')
    args = parser.parse_args()
    encode = lambda value: (json.dumps(value, indent=1) + '\n').encode()  # noqa: E731
    if args.objects:
        fresh = encode(extract(args.objects / 'units16'))
        if args.write:
            (PACKET / 'compiled.json').write_bytes(fresh)
        require((PACKET / 'compiled.json').read_bytes() == fresh, 'Fresh compiler functions differ')
        print('bytes with one codegen unit:',
              {key: len(body) for key, body, *_ in sorted(selected(args.objects / 'units1'), key=lambda r: r[0])})
    linked, document = build(json.loads((PACKET / 'compiled.json').read_bytes()))
    if args.write:
        (PACKET / 'linked.bin').write_bytes(linked)
        (PACKET / 'records.json').write_bytes(encode(document))
    require((PACKET / 'linked.bin').read_bytes() == linked
            and (PACKET / 'records.json').read_bytes() == encode(document), 'Committed evidence differs')
    if args.register:
        register(document)
    print(json.dumps(document['summary'], sort_keys=True))


if __name__ == '__main__':
    main()
