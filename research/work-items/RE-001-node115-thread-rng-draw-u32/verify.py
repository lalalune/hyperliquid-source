#!/usr/bin/env python3
"""RE-001 (#3906): relocation-qualified rustc 1.95.0 rebuild of the #115 thread_rng u32 draw at 0x5a70e20.

Default: re-derive the target body, every relocation binding and the controls from the pinned binary
and compare them with rebuilt.bin and records.json. With --objects OUT (a build.sh output directory):
also extract the rebuilt function from the post-ThinLTO objects and require the committed bytes and
relocations; --write regenerates rebuilt.bin and records.json from OUT after review.
"""
import argparse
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
from capstone import CS_ARCH_X86, CS_MODE_64, Cs  # noqa: E402

START, END = 0x5a70e20, 0x5a70f2d
SYMBOL = '4draw10random_u3217h'
TLS_SLOT = -0x4a8           # fs:0-0x4a8, the 16-byte THREAD_RNG_KEY slot (site census packet)
# Marker in the object's relocation symbol -> (ELF relocation type, #115 destination of the field,
# function held by that RELATIVE slot, registry window that names the function or destination).
EXPECTED = {
    '14THREAD_RNG_KEY': (23, None, None, None),
    '26RESEEDING_RNG_FORK_COUNTER': (2, 0x64fff30, None, None),
    '11rand_chacha4guts11refill_wide': (9, 0x64e0980, 0x5bba800, 'node115-vendor-5bba800'),
    '19reseed_and_generate': (9, 0x64e0988, 0x5bb9850, 'node115-zforks-w3-vendored-crates-5bb9850'),
    'Rc$LT$T$C$A$GT$9drop_slow': (9, 0x64e09a0, 0x5bb99c0, 'node115-rand-5bb99c0'),
    '16get_or_init_slow': (4, 0x5bb9340, None, 'node115-w2-thinlto-5bb9340'),
    '18panic_access_error': (9, 0x64e09a8, 0x5c9d1c0, 'node115-held-identity-5c9d1c0'),
    '_Unwind_Resume': (4, 0x63f0a50, None, None),
    '16panic_in_cleanup': (9, 0x64df4c0, 0x1680cab, 'node115-std-1680cab'),
    'anon.': (2, 0x64bd6e0, None, None),
}
LOCATION = ['library/std/src/thread/local.rs', 479, 25]


def h(value):
    return '%#x' % value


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


def normal(path):
    """Keep a std path from its library/ root, as x86_115.Image.location does."""
    return path[path.rindex('/library/') + 1:] if '/library/' in path else path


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


def extract(directory):
    """The rebuilt function body, its relocation rows and the definitions its symbols resolve to."""
    found = objects(directory)
    hits = [(name, obj, row) for name, obj in found for row in obj.symbols
            if SYMBOL in row[0] and row[1] & 15 == 2]
    require(len(hits) == 1, 'one rebuilt random_u32')
    name, obj, (label, _, index, value, length) = hits[0]
    body = obj.data(index)
    require(value == 0 and length == len(body) and obj.names[index] == '.text.' + label, 'whole section symbol')
    rows = [(offset, kind, addend, symbol[0]) for offset, kind, addend, symbol in obj.relocations(index)]
    tls = sorted({s for _, k, _, s in rows if k == 23})
    counter = sorted({s for _, _, _, s in rows if '26RESEEDING_RNG_FORK_COUNTER' in s})
    anon = sorted({s for _, _, _, s in rows if s.startswith('anon.')})
    require(len(tls) == len(counter) == len(anon) == 1, 'one TLS, counter and location symbol')
    facts = {'object': name, 'symbol': label}
    owner, (_, info, where, offset, size) = definition(found, tls[0])
    facts['tls_definition'] = [owner.names[where], info & 15, offset, size]
    owner, (_, info, where, offset, size) = definition(found, counter[0])
    facts['counter_definition'] = [owner.names[where], info & 15, offset, size]
    owner, (_, _, where, offset, size) = definition(found, anon[0])
    record = owner.data(where)[offset:offset + size]
    pointer = [r for r in owner.relocations(where) if r[0] == offset]
    require(size == 24 and len(pointer) == 1 and pointer[0][1] == 1, 'Location record')
    _, _, addend, (_, _, section, base, _) = pointer[0]
    length, line, column = struct.unpack_from('<QII', record, 8)
    path = owner.data(section)[base + addend:base + addend + length].decode()
    facts['location'] = [normal(path), line, column]
    return body, rows, facts


# --- #115 side ------------------------------------------------------------------------------------

def plt_import(image, address):
    """Dynamic symbol behind a .plt stub: jmp [rip + slot] with a JUMP_SLOT relocation on the slot."""
    plt = image.named['.plt']
    require(plt['address'] <= address < plt['address'] + plt['size'], '.plt stub')
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    stub = next(md.disasm(bytes(image.blob[image.offset(address):image.offset(address) + 16]), address))
    require(stub.mnemonic == 'jmp' and stub.bytes[:2] == b'\xff\x25', 'jmp through a slot')
    slot = address + stub.size + struct.unpack_from('<i', stub.bytes, 2)[0]
    dyn, strs, rela = image.named['.dynsym'], image.named['.dynstr'], image.named['.rela.plt']
    for at in range(rela['offset'], rela['offset'] + rela['size'], 24):
        where, info, _ = struct.unpack_from('<QQq', image.blob, at)
        if where == slot and info & 0xffffffff == 7:
            name, = struct.unpack_from('<I', image.blob, dyn['offset'] + 24 * (info >> 32))
            return image.blob[strs['offset'] + name:image.blob.index(b'\0', strs['offset'] + name)].decode()
    raise ValueError('no JUMP_SLOT for %#x' % slot)


def windows(root):
    return {w['id']: w for w in load_registry(root)['windows']}


def bind(image, registry, target, rows):
    """Resolve each relocation field in the #115 bytes and check it against EXPECTED."""
    relative, bss = image.relative(), image.named['.bss']
    used, bindings, fields = set(), [], []
    for offset, kind, addend, label in rows:
        markers = [m for m in EXPECTED if m in label and (m != 'anon.' or label.startswith(m))]
        require(len(markers) == 1, 'one expected binding for %s' % label)
        marker = markers[0]
        want, destination, function, window = EXPECTED[marker]
        require(kind == want, 'relocation type for %s' % marker)
        disp, = struct.unpack_from('<i', target, offset)
        field = {'offset': offset, 'width': 4, 'kind': kind, 'addend': addend, 'symbol': label}
        row = {'offset': offset, 'marker': marker}
        if kind == 23:
            require(disp == TLS_SLOT + addend and addend in (0, 8), 'TLS slot field')
            field['tls_offset'] = TLS_SLOT
            row['tls'] = h(disp & ((1 << 64) - 1))
        else:
            resolved = disp + START + offset - addend
            require(resolved == destination, '%s resolves to %#x' % (marker, resolved))
            row['destination'] = h(resolved)
            if kind == 9:
                require(relative.get(resolved) == function, 'slot %#x holds %#x' % (resolved, function))
                row['function'] = h(function)
            if marker == '_Unwind_Resume':
                row['import'] = plt_import(image, resolved)
                require(row['import'] == '_Unwind_Resume', 'PLT import')
            if marker == 'anon.':
                row['location'] = list(image.location(resolved, relative))
                require(row['location'] == LOCATION, 'Location')
            if marker == '26RESEEDING_RNG_FORK_COUNTER':
                require(bss['address'] <= resolved and resolved + 8 <= bss['address'] + bss['size']
                        and not any(s in relative for s in range(resolved - 7, resolved + 8)), 'zero .bss word')
        if window is not None:
            entry = registry[window]
            covered = function if function is not None else destination
            require(entry['start'] <= covered < entry['end'], 'window %s covers %#x' % (window, covered))
            row['window'] = [window, entry['label']]
        used.add(marker)
        bindings.append(row)
        fields.append(field)
    require(used == set(EXPECTED), 'every expected binding used')
    return fields, bindings


def reach(image):
    """Slots holding START and every decoded RIP-relative reference to START or those slots, using the
    reference scan of the sibling site-census packet; plus byte counts of the two TLS base encodings."""
    path = PACKET.parent / 'RE-001-node115-thread-rng-site-census' / 'verify.py'
    spec = importlib.util.spec_from_file_location('site_census', path)
    census = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(census)
    code = census.Code(image)
    slots = census.relative_slots(image, {START}).get(START, [])
    refs, _ = census.references(image, code, {START} | set(slots))
    _, text = image.text_bytes()
    plain = b'\x64\x48\x8b\x04\x25' + bytes(4)
    return {
        'slots': [h(v) for v in slots],
        'references': {h(k): v for k, v in sorted(refs.items())},
        'raw_pointers': [[a, h(b), h(c)] for a, b, c in census.raw_pointers(image, {START})],
        'text_byte_counts': {'mov rax, fs:[0] (64 48 8b 04 25 00000000)': text.count(plain),
                             'padded local-dynamic form (66 66 66 + the same)': text.count(b'\x66\x66\x66' + plain)},
    }


def target_body(image):
    require(tuple(image.fde(START)) == (START, END), 'complete FDE')
    return bytes(image.blob[image.offset(START):image.offset(END)])


def judge(image, registry, rebuilt, target, rows):
    fields, bindings = bind(image, registry, target, rows)
    metrics = compare(rebuilt, target, fields)
    require(metrics['relocation_qualified'], 'non-relocation bytes differ')
    return fields, bindings, metrics


def controls(image, registry, rebuilt, target, rows):
    """Single changes to the #115 bytes, the bindings or the rebuild that the check must reject."""
    def patched(offset, data, source=False):
        body = bytearray(rebuilt if source else target)
        body[offset:offset + len(data)] = data
        return bytes(body)

    def field(offset, value):
        return struct.pack('<i', struct.unpack_from('<i', target, offset)[0] + value)

    cases = [
        ('target 0x5a70e96 mov esi, 6 -> 7', lambda: judge(image, registry, rebuilt, patched(0x76, b'\x07'), rows)),
        ('target TLS field +31 slot -0x4a8 -> -0x4b0',
         lambda: judge(image, registry, rebuilt, patched(31, field(31, -8)), rows)),
        ('target fork counter field +78 -> 0x64fff38',
         lambda: judge(image, registry, rebuilt, patched(78, field(78, 8)), rows)),
        ('target refill call +127 -> reseed slot 0x64e0988',
         lambda: judge(image, registry, rebuilt, patched(127, field(127, 8)), rows)),
        ('target lazy-init call +206 -> 0x5bb933f',
         lambda: judge(image, registry, rebuilt, patched(206, field(206, -1)), rows)),
        ('target Location field +222 -> 0x64bd6f8',
         lambda: judge(image, registry, rebuilt, patched(222, field(222, 24)), rows)),
        ('rebuilt cursor test cmp rax, 0x40 -> 0x3f',
         lambda: judge(image, registry, patched(0x3d, b'\x3f', True), target, rows)),
        ('relocation list without the reseed slot field',
         lambda: judge(image, registry, rebuilt, target, [r for r in rows if r[0] != 138])),
    ]
    out = []
    for name, run in cases:
        try:
            run()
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


EXPECTED_VALIDATION_TXT_EXACT = ['commit-hash: 59807616e1fa2540724bfbac14d7976d7e4a3860', 'release: 1.95.0', 'LLVM version: 22.1.2', 'deps: cargo +1.95.0 build --release --locked --offline -j2 --manifest-path research/work-items/RE-001-node115-foundation-registration-retry/Cargo.toml', 'build a (draw.rs, draw codegen-units 1, relocation-model pie): 269 bytes', '0x5a70e20 thread_rng u32 draw: 269 bytes, 227 raw equal, 52 relocation bytes in 13 fields, relocation-qualified True; 8/8 controls rejected', 'build b (draw.rs, draw codegen-units 1, relocation-model pie): 269 bytes', '0x5a70e20 thread_rng u32 draw: 269 bytes, 227 raw equal, 52 relocation bytes in 13 fields, relocation-qualified True; 8/8 controls rejected', 'variant draw.rs, draw codegen-units 16, relocation-model pie: 272 bytes', 'ValueError: 26RESEEDING_RNG_FORK_COUNTER resolves to -0x6bcda88b', 'variant draw.rs, draw codegen-units 1, relocation-model pic: 260 bytes', 'ValueError: one TLS, counter and location symbol', 'variant variant_random.rs, draw codegen-units 1, relocation-model pie: 269 bytes', '0x5a70e20 thread_rng u32 draw: 269 bytes, 227 raw equal, 52 relocation bytes in 13 fields, relocation-qualified True; 8/8 controls rejected', 'variant variant_named.rs, draw codegen-units 1, relocation-model pie: 269 bytes', '0x5a70e20 thread_rng u32 draw: 269 bytes, 227 raw equal, 52 relocation bytes in 13 fields, relocation-qualified True; 8/8 controls rejected', 'variant variant_drop.rs, draw codegen-units 1, relocation-model pie: 274 bytes', 'ValueError: TLS slot field']

def validation_txt_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_VALIDATION_TXT_EXACT else 'validation.txt'

EXPECTED_VARIANT_RANDOM_RS_EXACT = ['// Same draw through rand::random::<u32>(); expected to give the same bytes as draw.rs.', '#[inline(never)]', 'pub fn random_u32() -> u32 {', '    rand::random()', '}']

def variant_random_rs_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_VARIANT_RANDOM_RS_EXACT else 'variant_random.rs'


def main():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if validation_txt_exact_mismatch(open(_exact_dir / 'validation.txt').read().splitlines()):
        raise AssertionError('validation.txt exact mismatch')
    if variant_random_rs_exact_mismatch(open(_exact_dir / 'variant_random.rs').read().splitlines()):
        raise AssertionError('variant_random.rs exact mismatch')
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument('--objects', help='build.sh output directory to extract and compare')
    parser.add_argument('--write', action='store_true', help='regenerate rebuilt.bin and records.json')
    args = parser.parse_args()
    image = x.load_image()
    registry = windows(ROOT)
    target = target_body(image)
    if args.objects:
        body, rows, facts = extract(args.objects)
        require(facts['tls_definition'][0].startswith('.tbss.') and facts['tls_definition'][1:] == [6, 0, 16],
                'THREAD_RNG_KEY is a 16-byte TLS object')
        require(facts['counter_definition'][0].startswith('.bss.') and facts['counter_definition'][1:] == [1, 0, 8],
                'fork counter is an 8-byte .bss object')
        require(facts['location'] == LOCATION, 'rebuilt Location')
    else:
        recorded = json.loads((PACKET / 'records.json').read_text())
        body = (PACKET / 'rebuilt.bin').read_bytes()
        rows = [(r['offset'], r['kind'], r['addend'], r['symbol']) for r in recorded['records'][0]['relocations']]
        facts = recorded['build']
    fields, bindings, metrics = judge(image, registry, body, target, rows)
    document = {
        'binary': {'path': 'artifacts/node/115/hl-node', 'sha256': x.SHA256},
        'build': dict(facts),
        'records': [{
            'start': START, 'end': END, 'symbol': facts['symbol'], 'source_offset': 0,
            'source_body_sha256': digest(body), 'target_body_sha256': digest(target),
            'target_hex': target.hex(), 'relocations': fields, 'bindings': bindings, 'comparison': metrics,
        }],
        'controls': controls(image, registry, body, target, rows),
        'reach': reach(image),
    }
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
    print('0x5a70e20 thread_rng u32 draw: %d bytes, %d raw equal, %d relocation bytes in %d fields, '
          'relocation-qualified %s; %d/%d controls rejected' % (
              metrics['bytes'], metrics['raw_equal_bytes'], metrics['relocation_bytes'], len(fields),
              metrics['relocation_qualified'], len(document['controls']), len(document['controls'])))


if __name__ == '__main__':
    main()
