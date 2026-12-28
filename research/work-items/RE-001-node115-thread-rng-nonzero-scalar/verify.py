#!/usr/bin/env python3
"""RE-001 (#3906): relocation-qualified rustc 1.95.0 rebuild of the #115 scalar draw at 0x273fe80.

Default: re-derive the target body, every relocation binding, the caller and the controls from the pinned
binary and compare them with rebuilt.bin and records.json. With --objects OUT (a build.sh output
directory): also extract the rebuilt function from the post-ThinLTO objects and require the committed
bytes, relocations and build facts; --write regenerates rebuilt.bin and records.json from OUT after
review. With --objects OUT --variant: compare a build-control rebuild (validation.txt) without requiring
records.json.
"""
import argparse
import collections
import importlib.util
import json
import struct
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
PACKET = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / 'tools'))
import x86_115 as x  # noqa: E402
from byte_progress import compare, digest, load_registry, require  # noqa: E402

START, END = 0x273fe80, 0x27400ae
SYMBOL = 'NonZeroScalar$LT$C$GT$6random17h'
CALLER = (0x2e22690, 0x2e226b7)   # FDE and direct call of the only reference (site census scan)
# Marker in the object's relocation symbol -> (ELF relocation type, number of fields, #115 destination of
# the field, function held by that RELATIVE slot, registry window that names the function).
EXPECTED = {
    '26RESEEDING_RNG_FORK_COUNTER': (2, 1, 0x64fff30, None, None),
    '11rand_chacha4guts11refill_wide': (9, 1, 0x64e0980, 0x5bba800, 'node115-vendor-5bba800'),
    '19reseed_and_generate': (9, 1, 0x64e0988, 0x5bb9850, 'node115-zforks-w3-vendored-crates-5bb9850'),
    'memcpy': (9, 1, 0x64df508, None, None),
    '6subtle9black_box': (9, 3, 0x64e0bb0, 0x168be60, 'node115-choice-168be60'),
    '16slice_index_fail': (9, 2, 0x64df570, 0x16817e0, 'node115-std-16817e0'),
    'anon.': (2, 2, None, None, None),
}
IMPORT = (0x64df508, 'memcpy')   # GLOB_DAT slot and the dynamic symbol it imports
# Panic Location of each fill_via_chunks slice check -> its #115 record.
LOCATIONS = {
    ('rand_core-0.6.4/src/impls.rs', 92, 64): 0x64bd830,
    ('rand_core-0.6.4/src/impls.rs', 92, 79): 0x64bd818,
}


def h(value):
    return '%#x' % value


def crate_path(path):
    """Keep a vendored rand_core path from its crate root (the node and cargo use different prefixes)."""
    require('/rand_core-0.6.4/' in path, 'rand_core 0.6.4 path: %s' % path)
    return path[path.rindex('/rand_core-0.6.4/') + 1:]


# --- ELF relocatable objects (post-ThinLTO save-temps output) ------------------------------------

class Object:
    def __init__(self, blob):
        self.blob = blob
        shoff, = struct.unpack_from('<Q', blob, 0x28)
        size, count, names = struct.unpack_from('<HHH', blob, 0x3a)
        self.sections = [struct.unpack_from('<IIQQQQIIQQ', blob, shoff + i * size) for i in range(count)]
        base = self.sections[names][4]
        self.names = [self.cstr(base + s[0]) for s in self.sections]
        table = [i for i, s in enumerate(self.sections) if s[1] == 2]
        require(len(table) == 1, 'one symbol table')
        symtab = self.sections[table[0]]
        strings = self.sections[symtab[6]][4]
        self.symbols = []
        for k in range(symtab[5] // 24):
            name, info, _, index, value, length = struct.unpack_from('<IBBHQQ', blob, symtab[4] + 24 * k)
            label = self.names[index] if info & 15 == 3 else self.cstr(strings + name)
            self.symbols.append((label, info, index, value, length))

    def cstr(self, at):
        return self.blob[at:self.blob.index(b'\0', at)].decode()

    def data(self, index):
        header = self.sections[index]
        return self.blob[header[4]:header[4] + header[5]]

    def relocations(self, index):
        """(offset, type, addend, symbol row) for every RELA entry that patches section `index`."""
        rela = [s for s in self.sections if s[1] == 4 and s[7] == index]
        require(len(rela) <= 1, 'one RELA section')
        rows = []
        for header in rela:
            for k in range(header[5] // 24):
                offset, info, addend = struct.unpack_from('<QQq', self.blob, header[4] + 24 * k)
                rows.append((offset, info & 0xffffffff, addend, self.symbols[info >> 32]))
        return rows


def objects(directory):
    found = []
    for path in sorted(Path(directory).glob('park.*.rcgu.o')):
        found.append((path.name, Object(path.read_bytes())))
    require(found, 'no post-ThinLTO objects in %s' % directory)
    return found


def definition(found, label):
    """The one defined symbol called `label` across the objects: (object, symbol row)."""
    hits = [(obj, row) for _, obj in found for row in obj.symbols if row[0] == label and row[2] != 0]
    require(len(hits) == 1, 'one definition of %s' % label)
    return hits[0]


def location_record(found, label):
    """Decode the 24-byte panic Location object `label`: (crate path, line, column)."""
    owner, (_, info, where, value, size) = definition(found, label)
    require(info & 15 == 1 and size == 24, 'Location %s is a 24-byte object' % label)
    pointer = [r for r in owner.relocations(where) if r[0] == value]
    require(len(pointer) == 1 and pointer[0][1] == 1, 'Location file pointer')
    _, _, addend, (text, _, section, base, _) = pointer[0]
    if section == 0:
        owner, (_, _, section, base, _) = definition(found, text)
    length, line, column = struct.unpack_from('<QII', owner.data(where), value + 8)
    path = owner.data(section)[base + addend:base + addend + length].decode()
    return [crate_path(path), line, column]


def extract(directory):
    """The rebuilt function body, its relocation rows and the definitions its symbols resolve to."""
    found = objects(directory)
    hits = [(name, obj, row) for name, obj in found for row in obj.symbols
            if SYMBOL in row[0] and row[1] & 15 == 2 and row[2] != 0]
    require(len(hits) == 1, 'one rebuilt NonZeroScalar::random')
    name, obj, (label, _, index, value, length) = hits[0]
    body = obj.data(index)
    require(value == 0 and length == len(body) and obj.names[index] == '.text.' + label, 'whole section symbol')
    rows = [(offset, kind, addend, symbol[0]) for offset, kind, addend, symbol in obj.relocations(index)]
    require(not any(k == 23 for _, k, _, _ in rows), 'no TLS field')
    counter = sorted({s for _, _, _, s in rows if '26RESEEDING_RNG_FORK_COUNTER' in s})
    require(len(counter) == 1, 'one fork counter symbol')
    facts = {'object': name, 'symbol': label}
    owner, (_, info, where, offset, size) = definition(found, counter[0])
    facts['counter_definition'] = [owner.names[where], info & 15, offset, size]
    facts['locations'] = {s: location_record(found, s) for s in sorted({s for _, _, _, s in rows if 'anon.' in s})}
    return body, rows, facts


# --- #115 side ------------------------------------------------------------------------------------

def windows(root):
    return {w['id']: w for w in load_registry(root)['windows']}


def imported(image, slot):
    """Name of the undefined dynamic symbol whose GLOB_DAT relocation fills `slot`."""
    rows = [(kind, addend, index) for at, kind, addend, index in image.relocations() if at == slot]
    require(len(rows) == 1 and rows[0][:2] == (6, 0), 'one GLOB_DAT relocation at %#x' % slot)
    dynsym, dynstr = image.named['.dynsym'], image.named['.dynstr']
    name, info, _, shndx, _, _ = struct.unpack_from('<IBBHQQ', image.blob, dynsym['offset'] + 24 * rows[0][2])
    require(shndx == 0 and info == 0x12, 'undefined global function symbol')
    start = dynstr['offset'] + name
    return bytes(image.blob[start:image.blob.index(b'\0', start)]).decode()


def bind(image, registry, target, rows, locations):
    """Resolve each relocation field in the #115 bytes and check it against EXPECTED."""
    relative, bss = image.relative(), image.named['.bss']
    used, bindings, fields = collections.Counter(), [], []
    for offset, kind, addend, label in rows:
        markers = [m for m in EXPECTED if m in label]
        require(len(markers) == 1, 'one expected binding for %s' % label)
        marker = markers[0]
        want, _, destination, function, window = EXPECTED[marker]
        require(kind == want, 'relocation type for %s' % marker)
        disp, = struct.unpack_from('<i', target, offset)
        field = {'offset': offset, 'width': 4, 'kind': kind, 'addend': addend, 'symbol': label}
        row = {'offset': offset, 'marker': marker}
        resolved = disp + START + offset - addend
        if marker == 'anon.':
            # Each bounds check names its own record: the rebuilt Location fixes the #115 destination.
            require(label in locations, 'rebuilt Location for %s' % label)
            rebuilt = tuple(locations[label])
            require(rebuilt in LOCATIONS, 'known Location %s' % (rebuilt,))
            destination = LOCATIONS[rebuilt]
        require(resolved == destination, '%s resolves to %#x' % (marker, resolved))
        row['destination'] = h(resolved)
        if marker == 'anon.':
            path, line, column = image.location(resolved, relative)
            row['location'] = [crate_path(path), line, column]
            require(tuple(row['location']) == rebuilt, 'Location at %#x' % resolved)
        if marker == 'memcpy':
            row['import'] = imported(image, resolved)
            require(row['import'] == IMPORT[1], 'import at %#x' % resolved)
        elif kind == 9:
            require(relative.get(resolved) == function, 'slot %#x holds %#x' % (resolved, function))
            row['function'] = h(function)
        if marker == '26RESEEDING_RNG_FORK_COUNTER':
            require(bss['address'] <= resolved and resolved + 8 <= bss['address'] + bss['size']
                    and not any(s in relative for s in range(resolved - 7, resolved + 8)), 'zero .bss word')
        if window is not None:
            entry = registry[window]
            require(entry['start'] <= function < entry['end'], 'window %s covers %#x' % (window, function))
            row['window'] = [window, entry['label']]
        used[marker] += 1
        bindings.append(row)
        fields.append(field)
    require(used == {m: v[1] for m, v in EXPECTED.items()}, 'every expected binding used: %s' % dict(used))
    return fields, bindings


def reach(image):
    """Slots holding START and every decoded RIP-relative reference to START or those slots, using the
    reference scan of the sibling site-census packet."""
    path = PACKET.parent / 'RE-001-node115-thread-rng-site-census' / 'verify.py'
    spec = importlib.util.spec_from_file_location('site_census', path)
    census = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(census)
    code = census.Code(image)
    slots = census.relative_slots(image, {START}).get(START, [])
    refs, _ = census.references(image, code, {START} | set(slots))
    found = {
        'slots': [h(v) for v in slots],
        'references': {h(k): v for k, v in sorted(refs.items())},
        'raw_pointers': [[a, h(b), h(c)] for a, b, c in census.raw_pointers(image, {START})],
    }
    calls = [(int(r['fde'], 16), int(r['insn'], 16)) for v in refs.values() for r in v]
    require(not slots and not found['raw_pointers'] and calls == [CALLER], 'one direct caller %s' % calls)
    return found


def target_body(image):
    require(tuple(image.fde(START)) == (START, END), 'complete FDE')
    return bytes(image.blob[image.offset(START):image.offset(END)])


def judge(image, registry, rebuilt, target, rows, locations):
    require(len(rebuilt) == len(target), 'rebuilt extent %d bytes, target %d' % (len(rebuilt), len(target)))
    fields, bindings = bind(image, registry, target, rows, locations)
    metrics = compare(rebuilt, target, fields)
    require(metrics['relocation_qualified'], 'non-relocation bytes differ')
    return fields, bindings, metrics


def controls(image, registry, rebuilt, target, rows, locations):
    """Single changes to the #115 bytes, the bindings or the rebuild that the check must reject."""
    def patched(offset, data, source=False):
        body = bytearray(rebuilt if source else target)
        body[offset:offset + len(data)] = data
        return bytes(body)

    def field(offset, value):
        return struct.pack('<i', struct.unpack_from('<i', target, offset)[0] + value)

    def run(body, source, kept=rows):
        return lambda: judge(image, registry, source, body, kept, locations)

    require(target[0x43:0x47] == bytes.fromhex('4983fc40'), 'cmp r12, 0x40 at +0x43')
    require(target[0x79:0x7e] == bytes.fromhex('be06000000'), 'mov esi, 6 at +0x79')
    require(target[0x13b:0x145] == bytes.fromhex('48b9bfbec92f73a12d40'), 'movabs rcx, -n[0] at +0x13b')
    require(rebuilt[0x79:0x7e] == bytes.fromhex('be06000000'), 'rebuilt mov esi, 6 at +0x79')
    cases = [
        ('target 0x273fec3 cmp r12, 0x40 -> 0x3f (refill when the cursor reaches 63)',
         run(patched(0x46, b'\x3f'), rebuilt)),
        ('target 0x273fef9 mov esi, 6 -> 4 (ChaCha12 double rounds -> ChaCha8)',
         run(patched(0x7a, b'\x04'), rebuilt)),
        ('target 0x273ffbb movabs low limb of -n 0x402da1732fc9bebf -> 0x402da1732fc9bec0',
         run(patched(0x13d, b'\xc0'), rebuilt)),
        ('target fork counter field +0x4c -> 0x64fff38',
         run(patched(0x4c, field(0x4c, 8)), rebuilt)),
        ('target memcpy call +0xfd -> slot 0x64df510',
         run(patched(0xfd, field(0xfd, 8)), rebuilt)),
        ('target first black_box call +0x1a3 -> slot 0x64e0bb8',
         run(patched(0x1a3, field(0x1a3, 8)), rebuilt)),
        ('target first Location field +0x20a -> 0x64bd818 (the impls.rs:92:79 record)',
         run(patched(0x20a, field(0x20a, -0x18)), rebuilt)),
        ('rebuilt mov esi, 6 -> 7',
         run(target, patched(0x7a, b'\x07', True))),
        ('relocation list without the memcpy field +0xfd',
         run(target, rebuilt, [r for r in rows if r[0] != 0xfd])),
    ]
    out = []
    for name, case in cases:
        try:
            case()
        except ValueError as error:
            out.append([name, 'rejected: %s' % str(error).split(' (')[0]])
        else:
            raise SystemExit('control accepted: %s' % name)
    return out


def toolchain():
    try:
        text = subprocess.run(['rustc', '+1.95.0', '-vV'], capture_output=True, text=True, check=True).stdout
    except (OSError, subprocess.CalledProcessError):
        return None
    return [line for line in text.splitlines() if line.split(':')[0] in ('release', 'commit-hash', 'LLVM version')]


EXPECTED_README_MD_SHA256 = 'bdc022c5ce2ed7b16841797c5f7aca0761a88974808d146d12372ead6e118a47'

def readme_md_exact_mismatch(value):
    import hashlib
    return None if hashlib.sha256(value).hexdigest() == EXPECTED_README_MD_SHA256 else 'README.md'


def main():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if readme_md_exact_mismatch(open(_exact_dir / 'README.md', 'rb').read()):
        raise AssertionError('README.md exact mismatch')
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument('--objects', help='build.sh output directory to extract and compare')
    parser.add_argument('--write', action='store_true', help='regenerate rebuilt.bin and records.json')
    parser.add_argument('--variant', action='store_true',
                        help='build control: compare the --objects rebuild without requiring records.json')
    args = parser.parse_args()
    require(not args.variant or (args.objects and not args.write), '--variant needs --objects and no --write')
    image = x.load_image()
    registry = windows(ROOT)
    target = target_body(image)
    if args.objects:
        body, rows, facts = extract(args.objects)
        require(facts['counter_definition'][0].startswith('.bss.') and facts['counter_definition'][1:] == [1, 0, 8],
                'fork counter is an 8-byte .bss object')
        require(sorted(tuple(v) for v in facts['locations'].values()) == sorted(LOCATIONS), 'rebuilt Locations')
    else:
        recorded = json.loads((PACKET / 'records.json').read_text())
        body = (PACKET / 'rebuilt.bin').read_bytes()
        rows = [(r['offset'], r['kind'], r['addend'], r['symbol']) for r in recorded['records'][0]['relocations']]
        facts = recorded['build']
    fields, bindings, metrics = judge(image, registry, body, target, rows, facts['locations'])
    document = {
        'binary': {'path': 'artifacts/node/115/hl-node', 'sha256': x.SHA256},
        'build': dict(facts),
        'records': [{
            'start': START, 'end': END, 'symbol': facts['symbol'], 'source_offset': 0,
            'source_body_sha256': digest(body), 'target_body_sha256': digest(target),
            'target_hex': target.hex(), 'relocations': fields, 'bindings': bindings, 'comparison': metrics,
        }],
        'controls': controls(image, registry, body, target, rows, facts['locations']),
        'reach': reach(image),
    }
    summary = '%d bytes, %d raw equal, %d relocation bytes in %d fields, relocation-qualified %s; %d/%d controls ' \
              'rejected' % (metrics['bytes'], metrics['raw_equal_bytes'], metrics['relocation_bytes'], len(fields),
                            metrics['relocation_qualified'], len(document['controls']), len(document['controls']))
    if args.variant:
        print('variant %s: %s' % (facts['symbol'], summary))
        return
    if args.write:
        require(args.objects is not None, '--write needs --objects')
        document['build']['toolchain'] = toolchain()
        (PACKET / 'rebuilt.bin').write_bytes(body)
        (PACKET / 'records.json').write_text(json.dumps(document, indent=1, sort_keys=True) + '\n')
    recorded = json.loads((PACKET / 'records.json').read_text())
    require((PACKET / 'rebuilt.bin').read_bytes() == body, 'rebuilt.bin differs from the extracted body')
    for key in ('records', 'controls', 'binary', 'reach'):
        require(recorded[key] == json.loads(json.dumps(document[key])), 'records.json %s differs' % key)
    if args.objects:
        live = {k: v for k, v in recorded['build'].items() if k != 'toolchain'}
        require(live == json.loads(json.dumps({k: v for k, v in facts.items() if k != 'toolchain'})),
                'records.json build facts differ')
    print('0x273fe80 NonZeroScalar::random: %s' % summary)


if __name__ == '__main__':
    main()
