'''Relocation-qualified comparison of node 115 0x176ed40 (wire authorization list -> EIP-7702 SignedAuthorization list, Vec from_iter)
against the post-ThinLTO objects of harness/ (offline, cargo +1.95.0, -Csave-temps).
Static only. Extract the body and its relocation records from the object, mask only the relocation fields,
compare every other byte with the authenticated target. Each exact object symbol must decode to exactly
one target destination and distinct symbols to distinct destinations. For a relocation to a sized data
object, the referenced object bytes must equal the target bytes at the decoded address.
Writes object.json with --write; --rebuild requires the rebuilt objects to equal object.json.
'''
import argparse
import hashlib
import importlib.util
import json
import re
import struct
import tempfile
from pathlib import Path

PACKET = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location("evm_auth_node_176ed40_verify", PACKET / "verify.py")
verify = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(verify)

CRATE = verify.CRATE
OUT = PACKET / 'object.json'
SUPPORTED = {2: 'R_X86_64_PC32', 4: 'R_X86_64_PLT32', 9: 'R_X86_64_GOTPCREL', 41: 'R_X86_64_GOTPCRELX',
             42: 'R_X86_64_REX_GOTPCRELX'}
GOT = (9, 41, 42)


def object_function(data, needle):
    shoff = struct.unpack_from('<Q', data, 40)[0]
    entsize, count, shstrndx = struct.unpack_from('<HHH', data, 58)
    heads = [struct.unpack_from('<IIQQQQIIQQ', data, shoff + i * entsize) for i in range(count)]

    def body(i):
        return data[heads[i][4]:heads[i][4] + heads[i][5]]
    symtab = next((i for i, h in enumerate(heads) if h[1] == 2), None)
    if symtab is None:
        return None
    strings = body(heads[symtab][6])

    def name(at, table=strings):
        return table[at:table.index(b'\0', at)].decode()

    def raw(symbol):
        return name(symbol[0]) if symbol[1] & 15 != 3 else name(heads[symbol[3]][0], body(shstrndx))
    symbols = [struct.unpack_from('<IBBHQQ', body(symtab), at) for at in range(0, heads[symtab][5], 24)]
    hits = [s for s in symbols if s[1] & 15 == 2 and s[5] and needle in name(s[0])]
    if not hits:
        return None
    verify.require(len(hits) == 1, 'Ambiguous symbol for ' + needle)
    _, _, _, index, value, size = hits[0]
    relocations = []
    for i, head in enumerate(heads):
        if head[1] != 4 or head[7] != index:
            continue
        rows = body(i)
        for at in range(0, len(rows), 24):
            offset, info, addend = struct.unpack_from('<QQq', rows, at)
            if not value <= offset < value + size:
                continue
            sym = symbols[info >> 32]
            exact = raw(sym)
            item = {'offset': offset - value, 'width': 4, 'kind': info & 0xffffffff, 'addend': addend,
                    'object_symbol': exact}
            shndx = sym[3]
            if (info & 0xffffffff) not in GOT and 0 < shndx < count and not heads[shndx][2] & 4 and sym[5]:
                start = sym[4] + addend + 4
                if 0 <= start - sym[4] < sym[5]:
                    item['data'] = body(shndx)[start:sym[4] + sym[5]].hex()
            elif ((info & 0xffffffff) not in GOT and sym[1] & 15 == 3 and 0 < shndx < count
                  and not heads[shndx][2] & 4 and heads[shndx][1] != 8 and 0 <= addend + 4 < heads[shndx][5]):
                item['data'] = body(shndx)[addend + 4:].hex()
            relocations.append(item)
    relocations.sort(key=lambda r: r['offset'])
    return {'hex': body(index)[value:value + size].hex(), 'relocations': relocations}


def data_symbols(data):
    '''Defined sized symbols in non-executable PROGBITS sections of one object: name -> bytes.'''
    shoff = struct.unpack_from('<Q', data, 40)[0]
    entsize, count, _ = struct.unpack_from('<HHH', data, 58)
    heads = [struct.unpack_from('<IIQQQQIIQQ', data, shoff + i * entsize) for i in range(count)]
    symtab = next((i for i, h in enumerate(heads) if h[1] == 2), None)
    if symtab is None:
        return {}
    tab = data[heads[symtab][4]:heads[symtab][4] + heads[symtab][5]]
    link = heads[heads[symtab][6]]
    strs = data[link[4]:link[4] + link[5]]
    out = {}
    for at in range(0, len(tab), 24):
        name, info, _, shndx, value, size = struct.unpack_from('<IBBHQQ', tab, at)
        if info & 15 == 1 and size and 0 < shndx < count and heads[shndx][1] == 1 and not heads[shndx][2] & 4:
            off = heads[shndx][4] + value
            out[strs[name:strs.index(bytes(1), name)].decode()] = data[off:off + size]
    return out


def build(remap=True):
    with tempfile.TemporaryDirectory(prefix='evm-176ed40-') as tmp:
        verify.cargo('rustc', tmp, ['--bin', CRATE, '--', '-Csave-temps'], remap=remap)
        found = {}
        defined = {}
        for path in sorted((Path(tmp) / 'release/deps').glob(CRATE + '-*.o')):
            data = path.read_bytes()
            defined.update(data_symbols(data))
            for key, unit in verify.UNITS.items():
                item = object_function(data, unit['needle'])
                if item:
                    verify.require(key not in found or found[key] == item, 'Two bodies for ' + key)
                    found[key] = item
        verify.require(set(found) == set(verify.UNITS), 'body missing from post-LTO objects')
        for item in found.values():
            for r in item['relocations']:
                blob = defined.get(r['object_symbol'])
                if 'data' not in r and r['kind'] not in GOT and blob is not None and 0 <= r['addend'] + 4 < len(blob):
                    r['data'] = blob[r['addend'] + 4:].hex()
        return found


def compare(image, start, obj):
    ext = image.extent(start)
    size = ext['end'] - ext['start']
    target = image.read(start, size)
    built = bytes.fromhex(obj['hex'])
    verify.require(len(built) == size, 'length differs at %x' % start)
    mask = set()
    mapping = {}
    literal_checked = literal_unequal = 0
    literals = []
    for r in obj['relocations']:
        verify.require(r['kind'] in SUPPORTED, 'unsupported relocation kind %d' % r['kind'])
        mask.update(range(r['offset'], r['offset'] + 4))
        field = struct.unpack_from('<i', target, r['offset'])[0]
        place = start + r['offset']
        dest = place + field - r['addend']
        mapping.setdefault(r['object_symbol'], set()).add(dest)
        if 'data' in r:
            want = bytes.fromhex(r['data'])
            literal_checked += 1
            literals.append([hex(place + 4 + field), r['data']])
            if image.read(place + 4 + field, len(want)) != want:
                literal_unequal += 1
    unequal = [i for i in range(size) if i not in mask and built[i] != target[i]]
    dests = [next(iter(v)) for v in mapping.values()]
    return {
        'target': {'start': hex(start), 'size': size, 'sha256': hashlib.sha256(target).hexdigest()},
        'built_sha256': hashlib.sha256(built).hexdigest(),
        'raw_equal_bytes': sum(1 for i in range(size) if built[i] == target[i]),
        'masked_bytes': len(mask),
        'unmasked_unequal_offsets': unequal,
        'relocations': len(obj['relocations']),
        'data_literals_checked': literal_checked,
        'data_literals_unequal': literal_unequal,
        'data_literals': literals,
        'symbol_to_target': {k: [hex(x) for x in sorted(v)] for k, v in sorted(mapping.items())},
        'each_symbol_one_destination': all(len(v) == 1 for v in mapping.values()),
        'distinct_symbols_distinct_destinations': len(set(dests)) == len(dests),
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--write', action='store_true', help='rebuild and write object.json')
    ap.add_argument('--rebuild', action='store_true', help='rebuild and require equality with object.json')
    ap.add_argument('--no-remap', action='store_true',
                    help='negative control: rebuild without the alloy-eip7702 path remap (prints only)')
    args = ap.parse_args()
    image = verify.Image(verify.TARGET.read_bytes())
    if args.no_remap:
        obj = build(remap=False)
        for key, unit in verify.UNITS.items():
            r = compare(image, unit['start'], obj[key])
            print('no-remap %s raw_equal_bytes=%d unmasked_unequal=%d data_literals_unequal=%d' % (
                key, r['raw_equal_bytes'], len(r['unmasked_unequal_offsets']), r['data_literals_unequal']))
        return
    if args.write or args.rebuild:
        obj = build()
        if args.rebuild:
            verify.require(obj == json.loads(OUT.read_text())['object'], 'rebuilt objects differ from object.json')
    else:
        obj = json.loads(OUT.read_text())['object']
    result = {key: compare(image, unit['start'], obj[key]) for key, unit in verify.UNITS.items()}
    if args.write:
        OUT.write_text(json.dumps({'object': obj, 'comparison': result}, indent=1) + '\n')
        for key in verify.UNITS:
            (PACKET / ('object-%s.bin' % key)).write_bytes(bytes.fromhex(obj[key]['hex']))
    for key in verify.UNITS:
        verify.require((PACKET / ('object-%s.bin' % key)).read_bytes() == bytes.fromhex(obj[key]['hex']),
                       'object-%s.bin differs from object.json' % key)
    print(json.dumps(result, indent=1))


if __name__ == '__main__':
    main()
