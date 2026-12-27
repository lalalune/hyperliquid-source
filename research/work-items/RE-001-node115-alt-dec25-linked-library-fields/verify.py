#!/usr/bin/env python3
"""Link named library operands of compiled foundation windows of node #115. Static only; nothing is executed.

  verify.py               recompute every destination from ELF metadata, place it, then compare with the node
  verify.py --self-test   the same, plus the negative controls
  verify.py --sources     also hash the compiled bodies in the packets they come from (they may have been regenerated)
  verify.py --write       write placed.bin and records.json from candidates.json (first build only)
"""
import argparse
import collections
import hashlib
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = next(p for p in HERE.parents if (p / 'tools/byte_progress.py').exists())
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'research/work-items/RE-001-node115-exact-copy-registration')]
from byte_progress import compare  # noqa: E402
import equiv  # noqa: E402

GLOB_DAT, JUMP_SLOT, RELATIVE = 6, 7, 8
CALL, GOT = 4, (9, 41, 42)
# The node allocates with jemalloc, so a harness that names the C allocator has another allocator than the node.
C_ALLOCATOR = {'malloc', 'free', 'calloc', 'realloc', 'posix_memalign', 'aligned_alloc'}


class Failed(Exception):
    pass


def need(ok, why):
    if not ok:
        raise Failed(why)


def sha(data):
    return hashlib.sha256(data).hexdigest()


class Metadata:
    """The GOT and the PLT as the dynamic relocations describe them. Holds no section contents of the node."""
    def __init__(self, path):
        from elftools.elf.elffile import ELFFile
        with open(path, 'rb') as f:
            elf = ELFFile(f)
            got = elf.get_section_by_name('.got')
            low, high = got['sh_addr'], got['sh_addr'] + got['sh_size']
            imports, functions = collections.defaultdict(set), collections.defaultdict(set)
            for section in elf.iter_sections():
                if section['sh_type'] != 'SHT_RELA':
                    continue
                symbols = elf.get_section(section['sh_link'])
                for r in section.iter_relocations():
                    if not low <= r['r_offset'] < high:
                        continue
                    if r['r_info_type'] == GLOB_DAT:
                        imports[symbols.get_symbol(r['r_info_sym']).name].add(r['r_offset'])
                    elif r['r_info_type'] == RELATIVE:
                        functions[r['r_addend']].add(r['r_offset'])
            # Entry 0 of the PLT is the resolver; entry i + 1 belongs to relocation i of .rela.plt.
            plt, jumps = elf.get_section_by_name('.plt'), elf.get_section_by_name('.rela.plt')
            need(plt['sh_size'] == 16 * (jumps.num_relocations() + 1), 'PLT layout')
            self.stubs = {}
            for i, r in enumerate(jumps.iter_relocations()):
                need(r['r_info_type'] == JUMP_SLOT, 'PLT relocation')
                name = elf.get_section(jumps['sh_link']).get_symbol(r['r_info_sym']).name
                need(name not in self.stubs, 'two PLT entries for ' + name)
                if name not in C_ALLOCATOR:
                    self.stubs[name] = plt['sh_addr'] + 16 * (i + 1), r['r_offset']
        self.imports = {k: v for k, v in imports.items() if k and k not in C_ALLOCATOR}
        self.functions = functions

    def destination(self, kind, symbol, libraries):
        """The address that the operand must reach: a function or PLT entry for a direct call, else its one GOT slot."""
        if kind == CALL and symbol in self.stubs:
            return self.stubs[symbol][0]
        if symbol in self.imports:
            need(kind in GOT, 'import %s with kind %d' % (symbol, kind))
            slots = self.imports[symbol]
        else:
            need(symbol in libraries, 'no matched body for ' + symbol)
            if kind == CALL:
                return libraries[symbol]['start']
            need(kind in GOT, 'kind %d' % kind)
            slots = self.functions.get(libraries[symbol]['start'], ())
        need(len(slots) == 1, '%d GOT slots for %s' % (len(slots), symbol))
        return next(iter(slots))


def link(meta, libraries, site, body):
    """Place the named fields of one compiled body. Returns the body and the offsets that changed."""
    out, changed = bytearray(body), []
    rows = {r['offset']: r for r in site['relocations']}
    for offset, kind, symbol in site['named']:
        row = rows[offset]
        need(row.get('kind', row.get('type')) == kind and row.get('width', 4) == 4 and 'relaxation' not in row, 'field form')
        value = struct.pack('<i', meta.destination(kind, symbol, libraries) + row['addend'] - site['start'] - offset)
        if out[offset:offset + 4] != value:
            out[offset:offset + 4] = value
            changed.append(offset)
    return bytes(out), changed


def body_of(source, length):
    data = (ROOT / source['path']).read_bytes()
    data = bytes.fromhex(data.decode()) if source['encoding'] == 'hex' else data
    at = source.get('offset', 0)
    return data[at:at + length]


def libraries_hold(image, libraries):
    """Each library function is a complete function whose code, without operands, occurs once in the node."""
    sizes = collections.defaultdict(list)
    for start, end in image.frames.items():
        sizes[end - start].append(start)
    for symbol, row in libraries.items():
        start, end = row['start'], row['end']
        need(image.frames.get(start) == end and sha(image.read(start, end - start)) == row['target_body_sha256'], symbol)
        code = image.refs(start)[0]
        need([s for s in sizes[end - start] if image.refs(s)[0] == code] == [start], 'copies of ' + symbol)


def stubs_hold(image, meta, records):
    """Each PLT entry used here starts with a jump through the slot of its own import."""
    for symbol in {s for r in records for _, kind, s in r['named'] if kind == CALL and s in meta.stubs}:
        entry, slot = meta.stubs[symbol]
        need(image.read(entry, 6) == b'\xff\x25' + struct.pack('<i', slot - entry - 6), 'PLT entry of ' + symbol)


def build(meta, data, bodies):
    """Prediction only: returns the linked bodies. The node's text is not available here."""
    placed = []
    for site, body in zip(data['sites'], bodies):
        need(len(body) == site['end'] - site['start'], site['id'])
        placed.append(link(meta, data['libraries'], site, body))
    return placed


def judge(image, site, prior, linked, changed):
    native = image.read(site['start'], site['end'] - site['start'])
    before, after = (compare(b, native, site['relocations']) for b in (prior, linked))
    need(before['relocation_qualified'] and after['relocation_qualified'], site['id'] + ': code')
    wrong = [o for o, _, _ in site['named'] if linked[o:o + 4] != native[o:o + 4]]
    need(not wrong, '%s: wrong destination at %s' % (site['id'], wrong))
    return native, before['raw_equal_bytes'], after['raw_equal_bytes'], after['raw_equal']


def first_build(meta, image):
    data = json.loads((HERE / 'candidates.json').read_text())
    bodies = [body_of(s['source'], s['end'] - s['start']) for s in data['sites']]
    for site, body in zip(data['sites'], bodies):
        need(sha(body) == site['source']['body_sha256'], site['id'] + ': compiled body')
    placed = build(meta, data, bodies)
    frozen = sha(b''.join(b for b, _ in placed))
    blob, records = b'', []
    for site, prior, (linked, changed) in zip(data['sites'], bodies, placed):
        native, before, after, whole = judge(image, site, prior, linked, changed)
        if not changed:
            continue
        records.append({**site, 'component': 'foundation', 'target_body_sha256': sha(native), 'placed': changed,
                        'prior_fields': [prior[o:o + 4].hex() for o in changed], 'old_raw_equal_bytes': before,
                        'new_raw_equal_bytes': after, 'raw_equal': whole, 'source_offset': len(blob),
                        'source_body_sha256': sha(linked)})
        blob += linked
    used = {f[2] for r in records for f in r['named']}
    document = {'target_sha256': equiv.SHA, 'registry_revision': data['registry_revision'], 'all_predictions_sha256': frozen,
                'libraries': {k: v for k, v in sorted(data['libraries'].items()) if k in used}, 'records': records}
    (HERE / 'placed.bin').write_bytes(blob)
    (HERE / 'records.json').write_text(json.dumps(document, separators=(',', ':')) + '\n')


def restore(record, linked):
    prior = bytearray(linked)
    for offset, value in zip(record['placed'], record['prior_fields']):
        prior[offset:offset + 4] = bytes.fromhex(value)
    return bytes(prior)


def controls(meta, image, document, linked):
    """Each corrupted input must be rejected."""
    count = collections.Counter()

    def rejected(kind, action):
        try:
            action()
        except (Failed, ValueError):
            count[kind] += 1
            return
        raise Failed('control accepted: ' + kind)
    for record, body in zip(document['records'], linked):
        prior = restore(record, body)
        for offset in record['placed']:
            bad = bytearray(body)
            struct.pack_into('<i', bad, offset, struct.unpack_from('<i', body, offset)[0] + 8)
            rejected('destination moved by 8 bytes', lambda: judge(image, record, prior, bytes(bad), record['placed']))
        fields = {i for r in record['relocations'] for i in range(r['offset'] - 4, r['offset'] + 12)}
        at = next((i for i in range(len(body)) if i not in fields), None)
        if at is not None:
            bad = body[:at] + bytes([body[at] ^ 1]) + body[at + 1:]
            rejected('changed code byte', lambda: judge(image, record, prior, bad, record['placed']))
        rejected('window moved by 16 bytes', lambda: judge(
            image, dict(record, start=record['start'] + 16, end=record['end'] + 16), prior, body, record['placed']))
    first = document['records'][0]
    row = dict(first, named=[[first['named'][0][0], first['named'][0][1], 'malloc']])
    rejected('C allocator name', lambda: link(meta, document['libraries'], row, linked[0]))
    rejected('unknown symbol', lambda: meta.destination(9, 'not_a_symbol', document['libraries']))
    return count


def verify(self_test=False, sources=False):
    node = ROOT / 'artifacts/node/115/hl-node'
    document, blob = json.loads((HERE / 'records.json').read_text()), (HERE / 'placed.bin').read_bytes()
    need(document['target_sha256'] == equiv.SHA, 'target')
    meta, records = Metadata(node), document['records']
    linked = [blob[r['source_offset']:r['source_offset'] + r['end'] - r['start']] for r in records]
    need(sum(map(len, linked)) == len(blob), 'placed.bin length')
    priors = [restore(r, b) for r, b in zip(records, linked)]
    for r, prior in zip(records, priors):
        need(sha(prior) == r['source']['body_sha256'], r['id'] + ': compiled body')
    predicted = build(meta, dict(sites=records, libraries=document['libraries']), priors)
    need([b for b, _ in predicted] == linked and [c for _, c in predicted] == [r['placed'] for r in records], 'prediction')
    image = equiv.Image()  # the text of the node, from here on
    libraries_hold(image, document['libraries'])
    stubs_hold(image, meta, records)
    result = collections.Counter()
    for r, prior, body in zip(records, priors, linked):
        native, before, after, whole = judge(image, r, prior, body, r['placed'])
        need((sha(native), before, after, whole, sha(body)) == (r['target_body_sha256'], r['old_raw_equal_bytes'],
             r['new_raw_equal_bytes'], r['raw_equal'], r['source_body_sha256']), r['id'])
        result.update(windows=1, bytes=len(body), fields=len(r['placed']), gain=after - before, before=before, whole=whole)
    if sources:
        for r in records:
            path = ROOT / r['source']['path']
            same = path.exists() and sha(body_of(r['source'], r['end'] - r['start'])) == r['source']['body_sha256']
            result['sources present' if same else 'sources regenerated since'] += 1
    return result, controls(meta, image, document, linked) if self_test else None


EXPECTED_OFFLINE_LOG_EXACT = ['1493 windows, 1270630 bytes, 7190 fields placed, 0 wrong destinations', 'raw-equal bytes 1183060 -> 1210732 (+27672), 148 windows now raw-equal', 'compiled bodies present in their packets: 1493, regenerated since: 0', 'rejected: C allocator name (1)', 'rejected: changed code byte (1493)', 'rejected: destination moved by 8 bytes (7190)', 'rejected: unknown symbol (1)', 'rejected: window moved by 16 bytes (1493)']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'


def main():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
        raise AssertionError('offline.log exact mismatch')
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    for name in ('self-test', 'sources', 'write'):
        parser.add_argument('--' + name, action='store_true')
    args = parser.parse_args()
    if args.write:
        first_build(Metadata(ROOT / 'artifacts/node/115/hl-node'), equiv.Image())
    result, rejected = verify(args.self_test, args.sources)
    print('%(windows)d windows, %(bytes)d bytes, %(fields)d fields placed, 0 wrong destinations' % result)
    print('raw-equal bytes %d -> %d (+%d), %d windows now raw-equal' % (
        result['before'], result['before'] + result['gain'], result['gain'], result['whole']))
    if args.sources:
        print('compiled bodies present in their packets: %d, regenerated since: %d' % (
            result['sources present'], result['sources regenerated since']))
    for kind, number in sorted((rejected or {}).items()):
        print('rejected: %s (%d)' % (kind, number))


if __name__ == '__main__':
    try:
        main()
    except Failed as error:
        sys.exit('FAILED: %s' % error)
