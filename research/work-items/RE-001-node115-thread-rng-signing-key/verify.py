#!/usr/bin/env python3
"""RE-001 (#3906): relocation-qualified rustc 1.95.0 rebuild of the #115 signing-key draw at 0x2e22690.

Default: re-derive the target body, every code and data relocation binding, the references and the
controls from the pinned binary and compare them with rebuilt.bin and records.json. With --objects OUT
(a build.sh output directory): also extract the rebuilt function and the constants it loads from the
post-ThinLTO objects and require the committed bytes, relocations and constants; --write regenerates
rebuilt.bin and records.json from OUT after review. With --objects OUT --variant: compare a
build-control rebuild (validation.txt) without requiring records.json.
"""
import argparse
import collections
import importlib.util
import json
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
PACKET = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / 'tools'))
import x86_115 as x  # noqa: E402
from byte_progress import compare, digest, load_registry, require  # noqa: E402


def sibling(name, module):
    spec = importlib.util.spec_from_file_location(module, PACKET.parent / name / 'verify.py')
    loaded = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(loaded)
    return loaded


# ELF object parsing and GLOB_DAT import naming are shared with the draw this function calls.
draw = sibling('RE-001-node115-thread-rng-nonzero-scalar', 'nonzero_scalar')

START, END = 0x2e22690, 0x2e22d60
SYMBOL = '5ecdsa7signing19SigningKey$LT$C$GT$6random17h'
# FDE and direct call of every reference (site-census scan): two of the census's large thread_rng users.
CALLERS = [(0x2ae41e0, 0x2ae55c1), (0x2cde430, 0x2cdf6c7)]
# Code fields: marker in the object's relocation symbol -> (ELF relocation type, number of fields, #115
# destination, function at the destination or held by the RELATIVE slot, registry window that covers the
# function, text that window's label must contain).
CALLS = {
    'NonZeroScalar$LT$C$GT$6random': (4, 1, 0x273fe80, 0x273fe80, 'node115-rand-thread-rng-nonzero-scalar-273fe80',
                                      'NonZeroScalar::<k256::Secp256k1>::random'),
    'memcpy': (9, 1, 0x64df508, None, None, None),
    '3mul7lincomb': (9, 1, 0x64e1550, 0x2f27c80, 'node115-thinlto-2f27c80', '3mul7lincomb'),
    '12FieldElement6invert': (9, 1, 0x64e10d8, 0x2f1f670, 'node115-ovf-vendor-2f1f670', '12FieldElement6invert'),
    '18to_affine_internal': (9, 1, 0x64e10e0, 0x2f2c880, 'node115-ovf-vendor-2f2c880', '18to_affine_internal'),
    '18conditional_select': (9, 1, 0x64e10e8, 0x2f340b0, 'node115-ovf-vendor-2f340b0',
                             'AffinePoint$u20$as$u20$subtle..ConditionallySelectable$GT$18conditional_select'),
}
IMPORT = (0x64df508, 'memcpy')
# Data fields: constants loaded RIP-relative. Each is bound by its bytes: every field naming one rebuilt
# constant must resolve to one #115 address that holds the same bytes.
DATA = ('.rodata..Lanon.', 'anon.')
CONSTANTS = 3
P = 2 ** 256 - 2 ** 32 - 977
G = (0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798,
     0x483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8)


def h(value):
    return '%#x' % value


def field_elements(blob):
    """Read 40-byte k256 FieldElement5x52 values (five 52-bit limbs, least significant first)."""
    out = []
    for at in range(0, len(blob) - len(blob) % 40, 40):
        limbs = struct.unpack_from('<5Q', blob, at)
        out.append(sum(limb << (52 * i) for i, limb in enumerate(limbs)) if max(limbs) < 2 ** 52 else None)
    return out


def describe(blob):
    """Name a constant when its field elements spell a known secp256k1 point."""
    values = field_elements(blob)
    if len(blob) == 0x78 and values == [G[0], G[1], 1]:
        return 'secp256k1 generator G as ProjectivePoint (x, y, z = 1)'
    if len(blob) == 0x78 and values == [0, 1, 0]:
        return 'ProjectivePoint identity (x = 0, y = 1, z = 0)'
    if len(blob) == 0x58 and values == [0, 0] and blob[0x50:] == bytes([1]) + bytes(7):
        return 'AffinePoint identity (x = 0, y = 0, infinity = 1)'
    return None


# --- rebuilt side ---------------------------------------------------------------------------------

def constant(found, obj, label):
    """Bytes of the rebuilt constant `label` (a section symbol of `obj` or a symbol defined anywhere)."""
    sections = [i for i, name in enumerate(obj.names) if name == label]
    if sections:
        owner, index, value, size = obj, sections[0], 0, obj.sections[sections[0]][5]
    else:
        owner, (_, info, index, value, size) = draw.definition(found, label)
        require(info & 15 == 1, 'constant %s is an object' % label)
    require(not owner.relocations(index), 'constant %s has no relocations' % label)
    return owner.data(index)[value:value + size]


def extract(directory):
    found = draw.objects(directory)
    hits = [(name, obj, row) for name, obj in found for row in obj.symbols
            if SYMBOL in row[0] and row[1] & 15 == 2 and row[2] != 0]
    require(len(hits) == 1, 'one rebuilt SigningKey::random')
    name, obj, (label, _, index, value, length) = hits[0]
    body = obj.data(index)
    require(value == 0 and length == len(body) and obj.names[index] == '.text.' + label, 'whole section symbol')
    rows = [(offset, kind, addend, symbol[0]) for offset, kind, addend, symbol in obj.relocations(index)]
    require(any('NonZeroScalar$LT$C$GT$6random' in s for _, _, _, s in rows), 'the draw is called out of line')
    data = sorted({s for _, _, _, s in rows if s.startswith(DATA)})
    facts = {'object': name, 'symbol': label,
             'constants': {s: constant(found, obj, s).hex() for s in data}}
    return body, rows, facts


# --- #115 side ------------------------------------------------------------------------------------

def windows(root):
    return {w['id']: w for w in load_registry(root)['windows']}


def bind(image, registry, target, rows, constants, read):
    """Resolve each relocation field in the #115 bytes and check it against CALLS or the constants."""
    relative = image.relative()
    used, bindings, fields, bases = collections.Counter(), [], [], {}
    for offset, kind, addend, label in rows:
        disp, = struct.unpack_from('<i', target, offset)
        resolved = disp + START + offset - addend
        field = {'offset': offset, 'width': 4, 'kind': kind, 'addend': addend, 'symbol': label}
        if label.startswith(DATA):
            require(kind == 2 and label in constants, 'data field %s' % label)
            base = bases.setdefault(label, resolved)
            require(base == resolved, 'fields of %s resolve to one constant' % label)
            used['data'] += 1
            bindings.append({'offset': offset, 'marker': 'data', 'constant': h(resolved)})
            fields.append(field)
            continue
        markers = [m for m in CALLS if m in label]
        require(len(markers) == 1, 'one expected binding for %s' % label)
        marker = markers[0]
        want, _, destination, function, window, named = CALLS[marker]
        require(kind == want, 'relocation type for %s' % marker)
        require(resolved == destination, '%s resolves to %#x' % (marker, resolved))
        row = {'offset': offset, 'marker': marker, 'destination': h(resolved)}
        if marker == 'memcpy':
            row['import'] = draw.imported(image, resolved)
            require(row['import'] == IMPORT[1], 'import at %#x' % resolved)
        elif kind == 9:
            require(relative.get(resolved) == function, 'slot %#x holds %#x' % (resolved, function))
            row['function'] = h(function)
        if window is not None:
            entry = registry[window]
            require(entry['start'] <= function < entry['end'] and named in entry['label'],
                    'window %s covers %#x and names %s' % (window, function, named))
            row['window'] = [window, entry['label']]
        used[marker] += 1
        bindings.append(row)
        fields.append(field)
    want = {m: v[1] for m, v in CALLS.items()}
    want['data'] = used['data']
    require(used == want and len(bases) == len(constants) == CONSTANTS, 'every expected binding used: %s' % dict(used))
    data = []
    for label, base in sorted(bases.items(), key=lambda item: item[1]):
        blob = bytes.fromhex(constants[label])
        require(read(base, len(blob)) == blob, 'constant %s at %#x differs' % (label, base))
        data.append({'symbol': label, 'address': h(base), 'bytes': len(blob), 'sha256': digest(blob),
                     'meaning': describe(blob)})
    return fields, bindings, data


def reach(image):
    """Slots holding START and every decoded RIP-relative reference to START or those slots (site-census scan)."""
    census = sibling('RE-001-node115-thread-rng-site-census', 'site_census')
    code = census.Code(image)
    slots = census.relative_slots(image, {START}).get(START, [])
    refs, _ = census.references(image, code, {START} | set(slots))
    found = {
        'slots': [h(v) for v in slots],
        'references': {h(k): v for k, v in sorted(refs.items())},
        'raw_pointers': [[a, h(b), h(c)] for a, b, c in census.raw_pointers(image, {START})],
    }
    calls = sorted((int(r['fde'], 16), int(r['insn'], 16)) for v in refs.values() for r in v)
    require(not slots and not found['raw_pointers'] and calls == CALLERS, 'direct callers %s' % calls)
    return found


def target_body(image):
    require(tuple(image.fde(START)) == (START, END), 'complete FDE')
    return bytes(image.blob[image.offset(START):image.offset(END)])


def judge(image, registry, rebuilt, target, rows, constants, read=None):
    if read is None:
        def read(address, count):
            return bytes(image.blob[image.offset(address):image.offset(address) + count])
    require(len(rebuilt) == len(target), 'rebuilt extent %d bytes, target %d' % (len(rebuilt), len(target)))
    fields, bindings, data = bind(image, registry, target, rows, constants, read)
    metrics = compare(rebuilt, target, fields)
    require(metrics['relocation_qualified'], 'non-relocation bytes differ')
    return fields, bindings, data, metrics


def controls(image, registry, rebuilt, target, rows, constants, data):
    """Single changes to the #115 bytes, the bindings or the rebuild that the check must reject."""
    def patched(offset, blob, source=False):
        body = bytearray(rebuilt if source else target)
        body[offset:offset + len(blob)] = blob
        return bytes(body)

    def field(offset, value):
        return struct.pack('<i', struct.unpack_from('<i', target, offset)[0] + value)

    def run(body, source, kept=rows, read=None):
        return lambda: judge(image, registry, source, body, kept, constants, read)

    generator = int(data[[d['meaning'] for d in data].index(
        'secp256k1 generator G as ProjectivePoint (x, y, z = 1)')]['address'], 16)

    def flipped(address, count):
        blob = bytearray(image.blob[image.offset(address):image.offset(address) + count])
        if address <= generator < address + count:
            blob[generator - address] ^= 1
        return bytes(blob)

    require(target[0xd2:0xd7] == bytes.fromhex('ba98000000'), 'mov edx, 0x98 at +0xd2')
    require(rebuilt[0x525:0x52a] == bytes.fromhex('bac0030000'), 'rebuilt mov edx, 0x3c0 at +0x525')
    cases = [
        ('target 0x2e22762 mov edx, 0x98 -> 0x90 (length of the (point, scalar) pair)',
         run(patched(0xd3, b'\x90'), rebuilt)),
        ('target data: low bit of the first generator byte flipped', run(target, rebuilt, read=flipped)),
        ('target draw call +0x28 -> 0x273fe90', run(patched(0x28, field(0x28, 0x10)), rebuilt)),
        ('target lincomb call +0x5a7 -> slot 0x64e1558', run(patched(0x5a7, field(0x5a7, 8)), rebuilt)),
        ('target conditional_select call +0x6a7 -> the to_affine_internal slot 0x64e10e0',
         run(patched(0x6a7, field(0x6a7, -8)), rebuilt)),
        ('target first generator load +0x2f moved by 0x10', run(patched(0x2f, field(0x2f, 0x10)), rebuilt)),
        ('rebuilt mov edx, 0x3c0 -> 0x3c8', run(target, patched(0x526, b'\xc8', True))),
        ('relocation list without the lincomb field +0x5a7',
         run(target, rebuilt, [r for r in rows if r[0] != 0x5a7])),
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


EXPECTED_README_MD_SHA256 = '0bd28873bbb1ecac9b40317e9f64a34a01b98fc141309d3aa9f2ab08e66623aa'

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
    else:
        recorded = json.loads((PACKET / 'records.json').read_text())
        body = (PACKET / 'rebuilt.bin').read_bytes()
        rows = [(r['offset'], r['kind'], r['addend'], r['symbol']) for r in recorded['records'][0]['relocations']]
        facts = recorded['build']
    fields, bindings, data, metrics = judge(image, registry, body, target, rows, facts['constants'])
    document = {
        'binary': {'path': 'artifacts/node/115/hl-node', 'sha256': x.SHA256},
        'build': dict(facts),
        'records': [{
            'start': START, 'end': END, 'symbol': facts['symbol'], 'source_offset': 0,
            'source_body_sha256': digest(body), 'target_body_sha256': digest(target),
            'target_hex': target.hex(), 'relocations': fields, 'bindings': bindings, 'constants': data,
            'comparison': metrics,
        }],
        'controls': controls(image, registry, body, target, rows, facts['constants'], data),
        'reach': reach(image),
    }
    summary = '%d bytes, %d raw equal, %d relocation bytes in %d fields (%d data fields over %d equal constants), ' \
              'relocation-qualified %s; %d/%d controls rejected' % (
                  metrics['bytes'], metrics['raw_equal_bytes'], metrics['relocation_bytes'], len(fields),
                  sum(1 for b in bindings if b['marker'] == 'data'), len(data), metrics['relocation_qualified'],
                  len(document['controls']), len(document['controls']))
    if args.variant:
        print('variant %s: %s' % (facts['symbol'], summary))
        return
    if args.write:
        require(args.objects is not None, '--write needs --objects')
        document['build']['toolchain'] = draw.toolchain()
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
    print('0x2e22690 SigningKey::random: %s' % summary)


if __name__ == '__main__':
    main()
