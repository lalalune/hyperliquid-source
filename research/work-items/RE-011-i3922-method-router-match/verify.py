"""RE-011 #3922. Compare the unlinked Rust method router constructor with node #115 at 0x2e375a0. MIT."""
import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
from byte_progress import compare
from elf_index import sections
from fde_extents import eh_frame_records

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START, END, LSDA = 0x2e375a0, 0x2e3863e, 0x289374
CALLERS = (0x2aed56e, 0x2cb8b8e)
SECTION = '.text._ZN12router_probe13method_router6Router6router17'
DROP = 'drop_in_place$LT$'
# Slot, symbol text, resolved destination (None for the memcpy import).
GOT = {
    0x64e22a8: ('6limits6Limits3new', 0x175ceb0),
    0x64e88b0: ('7Methods18verify_method_name', 0x2f1bf50),
    0x64e88b8: ('7Methods13mut_callbacks', 0x2f1bb50),
    0x64df480: ('_rjem_malloc', 0x6355830),
    0x64df4a0: ('_rjem_sdallocx', 0x635de30),
    0x64df490: ('handle_alloc_error', 0x141e251),
    0x64df4c0: ('panic_in_cleanup', 0x1680cab),
    0x64df508: ('memcpy', None),
    0x64df6a0: ('unwrap_failed', 0x1680c30),
    0x64df9f0: ('5futexNtB5_4Once4call', 0x5c87d50),
    0x64e6ea8: ('9drop_slow', 0x5a8c0f0),
    0x64e6eb0: ('9drop_slow', 0x5a8c0f0),
    0x64e6eb8: ('9drop_slow', 0x5a8d150),
    0x64e6f18: ('9drop_slow', 0x5a8e4c0),
    0x64e86c0: ('9drop_slow', 0x5a8b480),
    0x64e86c8: ('9drop_slow', 0x5a8c0f0),
}
DIRECT = {
    0x2502450: '6limits13Lock$LT$T$GT$3new',
    0x2a05f60: '12EthApiServer8into_rpc',
    0x2d0e980: 'RpcModule$LT$Context$GT$3new',
    0x2d0e8b0: 'RpcModule$LT$Context$GT$3new',
    0x2cff400: 'RpcModule$LT$Context$GT$15register_method',
    0x2cff5c0: 'RpcModule$LT$Context$GT$15register_method',
    0x2a32130: 'HashMap$LT$K$C$V$C$S$C$A$GT$6insert',
    0x2a02ed0: 'RawDrain$LT$T$C$A$GT$',
    0x2d4adf0: 'MethodRouter$LT$S$C$B$C$E$GT$11on_endpoint',
    0x29e1450: 'rpc_module..RpcModule$LT$router_probe..identity..Net$',
    0x29e14e0: 'rpc_module..RpcModule$LT$router_probe..identity..Web3$',
    0x2ddeb60: DROP + 'alloc..sync..ArcInner$LT$limits..Lock$',
    0x2ddf700: DROP + 'router_probe..evm_rpc..Config$',
    0x2df56f0: DROP + 'router_probe..method_router..assemble..$u7b$$u7b$closure$',
    0x2dfdda0: DROP + 'axum..routing..method_routing..MethodRouter$',
    0x2dfdf20: DROP + 'jsonrpsee_core..server..rpc_module..Methods$',
    0x2dff930: DROP + 'limits..Limits$',
    0x2e06480: DROP + 'core..option..Option$LT$jsonrpsee_core..server..rpc_module..MethodCallback$',
    0x63f0a50: '_Unwind_Resume',
}
HANDLER = 0x2dd6ae0
TEXT = {
    0x6025cf: 'net_version',
    0x6025da: 'web3_clientVersion',
    0x616ec2: 'called `Result::unwrap()` on an `Err` value',
}
# Read-only and writable objects: size and the offsets of their pointers.
DATA = {
    0x6441bc8: (32, [0]),
    0x63fe250: (40, [24, 32]),
    0x63fe278: (24, [0]),
    0x6450488: (48, [0, 24, 32, 40]),
    0x6451398: (48, [24, 32, 40]),
    0x6451a40: (32, [0, 24]),
    0x64f01c0: (32, [0]),
}
LOCATIONS = {0x6452dc0: [58, 33], 0x6452dd8: [68, 55], 0x6452df0: [70, 56], 0x6452e08: [73, 43]}
SOURCE = 'evm_rpc/src/method_router.rs'


def _strict_object_pairs_222_0134(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def check(condition, message):
    if not condition:
        raise ValueError(message)


def digest(blob):
    return hashlib.sha256(blob).hexdigest()


def rela(elf, section):
    table = elf.get_section_by_name('.rela' + section.name)
    if not table:
        return
    symbols = elf.get_section(table['sh_link'])
    for row in table.iter_relocations():
        sym = symbols.get_symbol(row['r_info_sym'])
        yield row, sym, sym.name or elf.get_section(sym['st_shndx']).name


def frame(blob, offset):
    """Return the augmentation length and call frame program of the FDE at offset."""
    size = struct.unpack_from('<I', blob, offset)[0]
    aug = blob[offset + 16]
    check(aug < 128, 'augmentation length')
    program = blob[offset + 17 + aug:offset + 4 + size]
    return dict(augmentation=aug, program=program.rstrip(b'\0').hex())


def build(harness, target):
    from elftools.elf.elffile import ELFFile
    subprocess.run(['cargo', '+1.95.0', 'rustc', '--release', '--offline', '--locked', '-q', '-j4', '--bin', 'app',
                    '--', '-Csave-temps', '-Awarnings'], cwd=harness, check=True,
                   env=dict(os.environ, CARGO_TARGET_DIR=str(target), CARGO_INCREMENTAL='0'))
    elves, result = [], []
    for path in sorted((target / 'release/deps').glob('app-*.rcgu.o')):
        blob = path.read_bytes()
        if blob.startswith(b'\x7fELF'):
            elves.append(ELFFile(io.BytesIO(blob)))
    for elf in elves:
        for sec in elf.iter_sections():
            if sec.name.startswith(SECTION):
                result.append((elf, sec))
    check(len(result) == 1, 'one compiled body')
    return extract(elves, *result[0])


def define(elves, name):
    """Find the object file, section and value of a symbol that another unit defines."""
    found = []
    for elf in elves:
        for sym in elf.get_section_by_name('.symtab').iter_symbols():
            if sym.name == name and isinstance(sym['st_shndx'], int):
                found.append((elf, elf.get_section(sym['st_shndx']), sym['st_value'], sym['st_size']))
    check(len(found) == 1, f'one definition of {name}')
    return found[0]


def resolve(elves, elf, sym, name):
    if sym['st_shndx'] == 'SHN_UNDEF':
        return define(elves, name)
    sec = elf.get_section(sym['st_shndx'])
    return elf, sec, sym['st_value'], sym['st_size'] or len(sec.data()) - sym['st_value']


def extract(elves, elf, section):
    fields, data = [], {}
    for row, sym, name in rela(elf, section):
        fields.append(dict(offset=row['r_offset'], type=row['r_info_type'], width=4,
                           addend=row['r_addend'], symbol=name))
        if row['r_info_type'] != 2 or name in data or name.startswith('.text.'):
            continue
        owner, sec, value, size = resolve(elves, elf, sym, name)
        slots = []
        for item, ptr, label in rela(owner, sec):
            at = item['r_offset'] - value
            if not 0 <= at < size:
                continue
            check(item['r_info_type'] == 1, 'pointer relocation')
            slot = dict(offset=at, symbol=label)
            if '.rodata' in label or label.startswith('anon.'):
                _, text, base, _ = resolve(elves, owner, ptr, label)
                slot['bytes'] = text.data()[base + item['r_addend']:][:128].hex()
            slots.append(slot)
        body = bytes(size) if sec['sh_type'] == 'SHT_NOBITS' else sec.data()[value:value + size]
        data[name] = dict(bytes=body.hex(), slots=sorted(slots, key=lambda s: s['offset']))
    table = elf.get_section_by_name('.gcc_except_table' + section.name[5:])
    check(not elf.get_section_by_name('.rela' + table.name), 'LSDA relocation')
    unwind = elf.get_section_by_name('.eh_frame')
    site, = [r['r_offset'] for r, s, n in rela(elf, unwind) if r['r_info_type'] == 2 and n == section.name]
    return section.data(), dict(fields=fields, objects=data, lsda=table.data().hex(),
                                frame=frame(unwind.data(), site - 8))


def target():
    image = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
    check(digest(image) == SHA, 'target digest')
    secs = sections(image)

    def raw(va, length):
        s = next(s for s in secs if s['address'] and s['address'] <= va
                 and va + length <= s['address'] + s['size'])
        i = va - s['address'] + s['offset']
        return image[i:i+length]

    fde, = [f for f in eh_frame_records(image, secs)[1] if f['start'] == START]
    rd = next(s for s in secs if s['name'] == '.rela.dyn')
    dyn = {a: b for a, t, b in struct.iter_unpack('<QQq', raw(rd['address'], rd['size'])) if t == 8}
    # The index row of the binary search table leads to the raw FDE.
    hdr = next(s for s in secs if s['name'] == '.eh_frame_hdr')
    rows = struct.iter_unpack('<ii', raw(hdr['address'] + 12, hdr['size'] - 12))
    at, = [hdr['address'] + f for pc, f in rows if hdr['address'] + pc == START]
    unwind = frame(raw(at, 4 + struct.unpack('<I', raw(at, 4))[0]), 0)
    return raw, fde, dyn, unwind


def same_data(obj, dest, image):
    """Compare an object outside its pointers, and the text behind pointers to constants."""
    raw, _, dyn, _ = image
    body = bytes.fromhex(obj['bytes'])
    size, slots = DATA[dest]
    check(len(body) == size and [s['offset'] for s in obj['slots']] == slots, f'object shape {dest:#x}')
    check([a - dest for a in sorted(dyn) if dest <= a < dest + size] == slots, f'node pointers {dest:#x}')
    node = raw(dest, size)
    pointers = {i for s in slots for i in range(s, s + 8)}
    check(all(i in pointers or a == b for i, (a, b) in enumerate(zip(body, node))), f'object bytes {dest:#x}')
    result = []
    for slot in obj['slots']:
        va = dyn[dest + slot['offset']]
        result.append(dict(offset=slot['offset'], node=hex(va), symbol=slot['symbol']))
        if dest == 0x6441bc8:
            check(bytes.fromhex(slot['bytes'])[:16] == raw(va, 16) == b'\xff' * 16, 'empty map control bytes')
        if dest == 0x63fe278:
            length = struct.unpack_from('<Q', body, 8)[0]
            check(bytes.fromhex(slot['bytes'])[:length] == raw(va, length), 'library path')
    return result


def validate(source, image):
    raw, fde, dyn, unwind = image
    code, meta = source
    body = raw(START, END - START)
    check(fde['end'] == END and len(code) == END - START, 'FDE extent')
    lsda = bytes.fromhex(meta['lsda'])
    check(fde['lsda'] == LSDA and raw(LSDA, len(lsda)) == lsda, 'LSDA')
    check(meta['frame'] == unwind, 'call frame program')
    for site in CALLERS:
        check(raw(site, 5) == b'\xe8' + struct.pack('<i', START - site - 5), 'caller')
    fields = meta['fields']
    stats = compare(code, body, fields)
    check(stats['relocation_qualified'], 'difference outside relocations')
    forward, reverse, mapping, pointers, places = {}, {}, [], {}, {}
    for field in fields:
        off, sym, kind, addend = (field[k] for k in ('offset', 'symbol', 'type', 'addend'))
        check(field['width'] == 4 and code[off:off+4] == bytes(4), 'unlinked field')
        dest = START + off + struct.unpack_from('<i', body, off)[0] - addend
        check(forward.setdefault(sym, dest) == dest and reverse.setdefault(dest, sym) == sym, 'bijection')
        mapping.append(dict(offset=off, destination=hex(dest)))
        # The two larger addends read inside an object: the empty map after its pointer, the state of the static.
        check(addend == -4 or (dest, addend) in ((0x6441bc8, 12), (0x64f01c0, 20)), 'addend')
        if dest in GOT:
            label, resolved = GOT[dest]
            check(kind == 9 and label in sym and dyn.get(dest) == resolved, 'GOT binding')
        elif dest in DIRECT:
            check(kind == 4 and DIRECT[dest] in sym, 'direct binding')
        elif dest == HANDLER:
            check(kind == 2 and 'FnOnce9call_once' in sym, 'handler conversion')
        elif dest in TEXT:
            text = TEXT[dest].encode()
            check(kind == 2 and bytes.fromhex(meta['objects'][sym]['bytes']) == text == raw(dest, len(text)), 'text')
        elif dest in DATA:
            check(kind == 2, 'data kind')
            pointers[hex(dest)] = same_data(meta['objects'][sym], dest, image)
        else:
            check(kind == 2 and dest in LOCATIONS, 'unknown operand')
            obj = meta['objects'][sym]
            (slot,), blob = obj['slots'], bytes.fromhex(obj['bytes'])
            check(len(blob) == 24 and slot['offset'] == 0, 'Location object')
            sides = []
            for data, text in ((blob, lambda n: bytes.fromhex(slot['bytes'])[:n]),
                               (raw(dest, 24), lambda n: raw(dyn[dest], n))):
                length, line, column = struct.unpack_from('<QII', data, 8)
                sides.append([text(length).decode(), line, column])
            check(sides[1] == [SOURCE] + LOCATIONS[dest] and sides[0][0].endswith('src/method_router.rs'),
                  'Location')
            places[hex(dest)] = dict(harness=sides[0], node=sides[1], equal=False)
    expected = set(GOT) | set(DIRECT) | set(TEXT) | set(DATA) | set(LOCATIONS) | {HANDLER}
    check(set(reverse) == expected, 'destination set')
    print(f'{START:#x}..{END:#x}: {len(code)} B, {stats["raw_equal_bytes"]} raw equal, {len(fields)} fields, '
          f'{len(reverse)} bindings, {len(DATA)} data objects, {len(lsda)} B LSDA, call frame program equal, '
          '0 non-relocation diffs')
    return dict(name='router', start=START, end=END, callers=[hex(c) for c in CALLERS], lsda_va=hex(LSDA),
                source_body_sha256=digest(code), target_body_sha256=digest(body),
                raw_equal_bytes=stats['raw_equal_bytes'], raw_difference_offsets=stats['raw_difference_offsets'],
                relocation_qualified=True, relocation_map=mapping, data_pointers=pointers, locations=places,
                compiler=meta)


def measure(source):
    return source[0], dict(packet=HERE.name, component='evm-rpc', target='node115', target_sha256=SHA,
                           windows=[validate(source, target())])


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--rebuild', action='store_true')
    parser.add_argument('--write', action='store_true', help='rebuild and replace the committed records')
    args = parser.parse_args()
    if args.rebuild or args.write:
        with tempfile.TemporaryDirectory() as td:
            source = build(HERE / 'harness', Path(td))
    else:
        source = ((HERE / 'body.bin').read_bytes(),
                  json.loads((HERE / 'records.json').read_text())['windows'][0]['compiler'])
    body, records = measure(source)
    if args.write:
        (HERE / 'body.bin').write_bytes(body)
        (HERE / 'records.json').write_text(json.dumps(records, separators=(',', ':')) + '\n')
        return
    check((body, records) == ((HERE / 'body.bin').read_bytes(), json.loads((HERE / 'records.json').read_text(), object_pairs_hook=_strict_object_pairs_222_0134)),
          'committed evidence differs')
    print('PASS', 'offline rebuild' if args.rebuild else 'committed evidence', SHA)


if __name__ == '__main__':
    main()
