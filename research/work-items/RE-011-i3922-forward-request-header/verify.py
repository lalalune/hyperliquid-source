"""RE-011 #3922. Static comparison of the node #115 write forwarder's HTTP field builder."""
import argparse
from bisect import bisect_left
from copy import deepcopy
import importlib.util
from pathlib import Path
import struct

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sibling = HERE.parent / 'RE-011-i3922-rpc-forwarder-and-limiter' / 'verify.py'
spec = importlib.util.spec_from_file_location('rpc_response_proof', sibling)
proof = importlib.util.module_from_spec(spec)
spec.loader.exec_module(proof)
Image, elf, encode = proof.Image, proof.elf, proof.encode
require, sha = proof.require, proof.sha
SHARD = ROOT / 'research/byte-windows/evm-rpc-forward-request-header.json'
START, SIZE = 0x1750060, 2344
SYMBOL = '7Builder6headerRe'
FORWARD = 0x17480e0
# Object offset, ELF relocation type, target field destination, resolved role.
# Code and data use VAs. Imported functions use their dynamic names.
FIELDS = (
    (76, 9, 0x64df508, 'memcpy'), (114, 9, 0x64df508, 'memcpy'),
    (148, 9, 0x64e0358, 0x2e51370), (176, 4, 0x174de10, 0x174de10),
    (328, 2, 0x6403fc0, 0x6403fc0), (341, 9, 0x64df480, 0x6355830),
    (368, 9, 0x64df508, 'memcpy'), (388, 9, 0x64df8c0, 0x64040e8),
    (397, 9, 0x64df8c8, 0x64040c0), (516, 4, 0x17279c0, 0x17279c0),
    (595, 4, 0x1727700, 0x1727700), (918, 9, 0x64df9f8, 'bcmp'),
    (1087, 9, 0x64e2298, 0x5d014a0), (1311, 4, 0x174ff20, 0x174ff20),
    (1402, 9, 0x64df508, 'memcpy'), (1527, 4, 0x174ff20, 0x174ff20),
    (1546, 4, 0x174de10, 0x174de10), (1589, 9, 0x64df508, 'memcpy'),
    (1886, 9, 0x64e2298, 0x5d014a0), (2021, 2, 0x640ec30, 0x640ec30),
    (2057, 9, 0x64df620, 0x1680cbf), (2066, 2, 0x640ec60, 0x640ec60),
    (2072, 9, 0x64df520, 0x1681da0), (2088, 9, 0x64df498, 0x141e264),
    (2097, 2, 0x640ec48, 0x640ec48), (2106, 9, 0x64df620, 0x1680cbf),
    (2115, 2, 0x640ec18, 0x640ec18), (2124, 9, 0x64df620, 0x1680cbf),
    (2160, 9, 0x64df4c0, 0x1680cab), (2194, 9, 0x64df4c0, 0x1680cab),
    (2320, 4, 0x174de10, 0x174de10), (2328, 4, 0x63f0a50, 0x63f0a50),
    (2334, 9, 0x64df4c0, 0x1680cab), (2340, 9, 0x64df4c0, 0x1680cab),
)
ROLES = {
    0x2e51370: 'HeaderName10from_bytes', 0x174de10: '7request5Parts',
    0x6355830: '_rjem_malloc', 0x17279c0: '15try_reserve_one', 0x1727700: '15hash_elem_using',
    0x5d014a0: '8grow_one', 0x174ff20: '16try_insert_entry', 0x1680cbf: 'panic_bounds_check',
    0x1681da0: 'panic_const_add_overflow', 0x141e264: '12handle_error', 0x1680cab: 'panic_in_cleanup',
}
LOCATIONS = {0x640ec30: (1422, 12), 0x640ec60: (2206, 13), 0x640ec48: (1434, 17), 0x640ec18: (2230, 18)}
TABLES = {
    0x6403fc0: ('static', (0x161bd20, 0x161be20, 0x161bd80, 0x161beb0, 0x161bce0)),
    0x64040e8: ('promotable_even', (0x161c620, 0x161c960, 0x161c820, 0x161c5b0, 0x161c4c0)),
    0x64040c0: ('promotable_odd', (0x161c5d0, 0x161c7b0, 0x161c670, 0x161c5b0, 0x161c3f0)),
}
METHODS = ('clone', 'to_vec', 'to_mut', 'is_unique', 'drop')


def frame(im, pc):
    """As in Image.frame, but the type-table offset here spans two ULEB128 bytes."""
    require(proof.extent(im, pc) == SIZE, 'FDE extent')
    head, eh = im.section('.eh_frame_hdr'), im.section('.eh_frame')
    base, addr = im.sec['.eh_frame_hdr']['addr'], im.sec['.eh_frame']['addr']
    count, = struct.unpack_from('<I', head, 8)
    index = bisect_left(range(count), pc,
                        key=lambda i: base + struct.unpack_from('<i', head, 12 + 8*i)[0])
    entry, ptr = struct.unpack_from('<ii', head, 12 + 8*index)
    require(base + entry == pc, 'frame table lookup')
    pos = base + ptr - addr
    length, delta = struct.unpack_from('<II', eh, pos)
    cie = elf.lsda.parse_cie(eh, pos + 12 - delta, addr)
    fde, insn = elf.lsda.parse_fde(eh, pos + 8, cie, addr)
    require(fde['entry'] == pc and fde['lsda'], 'FDE and LSDA')
    fde['cfi'] = eh[insn:pos+length+4].hex()
    fde['bytes'] = eh[pos:pos+length+4].hex()
    va = fde['lsda']['value']
    table = im.section('.gcc_except_table')
    address = im.sec['.gcc_except_table']['addr']
    sites = elf.lsda.decode_lsda(table, va, address)
    h = sites['header']
    offset, end = elf.lsda.read_uleb(table, va-address+2)
    require(h['lpstart_encoding'] == 255 and offset == h['ttype_offset'], 'type table base')
    sites['bytes'] = table[va-address:end+offset].hex()
    fde['sites'] = sites
    return fde


def location(im, pc, target):
    length, line, column = struct.unpack('<QII', im.read(pc+8, 16))
    path = im.read(im.slots[pc], length).decode()
    suffix = 'http-0.2.12/src/header/map.rs'
    require(path.endswith('/'+suffix) and (line, column) == LOCATIONS[target], 'map coordinate')
    return dict(suffix=suffix, line=line, column=column)


def plt(im, pc):
    jump = im.read(pc, 6)
    require(jump[:2] == b'\xff\x25', 'PLT opcode')
    slot = pc+6+struct.unpack_from('<i', jump, 2)[0]
    require(im.slots[slot] == '_Unwind_Resume', 'PLT import')
    return slot


def function(im, pc, name):
    symbols = [(n, z) for n, k, _, a, z in im.syms if k == 2 and a == pc and z and name in n]
    require(len(symbols) == 1, ('linked function', name, pc))
    return dict(symbol=symbols[0][0], size=symbols[0][1])


def table(im, pc, target, native):
    prefix, expected = TABLES[target]
    rows = []
    for i, (method, dest) in enumerate(zip(METHODS, expected, strict=True)):
        role = ('promotable' if method == 'is_unique' and prefix.startswith('promotable') else prefix)
        role += '_' + method
        actual = im.slots[pc + i*8]
        row = dict(role=role, address=actual)
        if native:
            require(actual == dest, 'Bytes table slot')
            row['size'] = proof.extent(im, actual)
        else:
            row.update(function(im, actual, role))
        rows.append(row)
    return rows


def callers(native):
    require(proof.extent(native, FORWARD) == 15486, 'poll FDE')
    edges, literals = [], []
    for pc, dest in [(0x1748b23, 0x16f5050), (0x17497a5, START),
                     (0x1749866, 0x16f52a0), (0x17498aa, START)]:
        ins = native.read(pc, 5)
        require(ins[0] == 0xe8 and pc+5+struct.unpack_from('<i', ins, 1)[0] == dest, 'direct call')
        edges.append(dict(pc=pc, destination=dest))
    for pc, op, expected in [(0x1748b05, '488d35', 'Content-Type'), (0x1748b0c, '488d0d', 'application/json'),
                             (0x174977c, '488d15', 'content-type'), (0x1749783, '4c8d05', 'application/json')]:
        ins = native.read(pc, 7)
        dest = pc+7+struct.unpack_from('<i', ins, 3)[0]
        require(ins[:3].hex() == op and native.read(dest, len(expected)) == expected.encode(), 'field literal')
        literals.append(dict(pc=pc, address=dest, text=expected))
    require(native.read(0x1748b18, 11).hex() == 'ba0c00000041b810000000' and
            native.read(0x174979a, 11).hex() == 'b90c00000041b910000000', 'key/value lengths')
    # BTreeMap IntoIter: index * 16, key at +0, value at +11 * 16, each a pointer and length.
    require(native.read(0x1749880, 29).hex() ==
            '48c1e604488b1430488b4c30084c8b8430b00000004c8b8c30b8000000', 'iterator field loads')
    return dict(calls=edges, literals=literals)


def capture(directory):
    link, control = Image(directory / 'request'), Image(directory / 'control')
    name, pc, linked, post = link.function(SYMBOL)
    code, rel, symbols, info = proof.obj_function(directory, name, SIZE)
    refs = []
    for row, sym, r, (off, k, _, dest) in zip(rel, symbols, post, FIELDS, strict=True):
        require((off, k) == (r['offset'], r['kind']) == (row['offset'], row['kind']), 'link fields')
        slot, address = link.edge(pc, row)
        ref = dict(operand=slot, address=address, object_reference=sym, linked_addend=r['addend'])
        if dest in LOCATIONS:
            ref['location'] = location(link, address, dest)
        elif dest in TABLES:
            ref['table'] = table(link, address, dest, False)
        elif dest in ROLES:
            ref.update(function(link, address, ROLES[dest]))
        elif dest == 0x63f0a50:
            ref['plt_slot'] = plt(link, address)
        else:
            require(address == dest, 'dynamic import')
        refs.append(ref)
    neg_name, _, short, _ = control.function(SYMBOL)
    require(len(short) == 2345, 'control without POST and URI')
    return dict(symbol=name, address=pc, linked_hex=linked.hex(), source_hex=code.hex(),
                link_sha256=sha(link.blob), file=info, fde=frame(link, pc), relocations=rel, refs=refs,
                control=dict(symbol=neg_name, size=len(short), body_sha256=sha(short), link_sha256=sha(control.blob)))


def evaluate(native, saved):
    source = bytes.fromhex(saved['source_hex'])
    linked = bytes.fromhex(saved['linked_hex'])
    rel = saved['relocations']
    nf, sf = frame(native, START), saved['fde']
    require(nf['range'] == sf['range'] == len(source) == len(linked) == SIZE, 'function extent')
    require(nf['cfi'] == sf['cfi'] and nf['sites'] == sf['sites'], 'CFI and LSDA')
    require(SYMBOL in saved['symbol'] and sf['entry'] == saved['address'] and
            saved['control']['size'] == 2345, 'selected STT_FUNC')
    target = native.read(START, SIZE)
    score = elf.bp.compare(source, target, rel)
    require(score['relocation_qualified'] and elf.bp.compare(source, linked, rel)['relocation_qualified'],
            'unplaced function comparison')
    bindings, seen = [], {}
    for row, src, (off, k, slot, dest) in zip(rel, saved['refs'], FIELDS, strict=True):
        require(row == dict(offset=off, kind=k, addend=-4) and source[off:off+4] == bytes(4),
                'object relocation')
        require(native.edge(START, row) == (slot, dest), 'node destination')
        operand = saved['address'] + off + 4 + struct.unpack_from('<i', linked, off)[0]
        require(src['operand'] == operand and (k == 9 or src['address'] == operand), 'link destination')
        require(seen.setdefault(dest, src['address']) == src['address'], 'repeated helper')
        ref = dict(target_operand=slot, target=dest, source=src)
        sym = src['object_reference']
        if dest in LOCATIONS:
            ref['location'] = location(native, dest, dest)
            require(src['location'] == ref['location'] and '.data.rel.ro.' in sym, 'source coordinate')
        elif dest in TABLES:
            prefix, _ = TABLES[dest]
            require(('anon.' if prefix == 'static' else prefix.upper() + '_VTABLE') in sym, 'table role')
            ref['table'] = table(native, dest, dest, True)
            for s, n in zip(src['table'], ref['table'], strict=True):
                require(s['role'] == n['role'] and s['role'] in s['symbol'] and s['size'] == n['size'],
                        'vtable method')
                require(seen.setdefault(n['address'], s['address']) == s['address'], 'vtable sharing')
        elif dest in ROLES:
            role = ROLES[dest]
            require(role in sym and role in src['symbol'], 'linked code role')
            if dest == 0x5d014a0:
                require('10ExtraValue' in sym and '11HeaderValue' in sym, 'growth element')
            if dest == 0x174de10:
                require('drop_in_place' in sym, 'parts destructor')
            ref['target_size'] = proof.extent(native, dest)
        elif dest == 0x63f0a50:
            ref['plt_slot'] = plt(native, dest)
            require(sym == '_Unwind_Resume' and src['plt_slot'] > 0, 'PLT role')
        else:
            require(dest == src['address'] == sym, 'imported symbol')
        bindings.append(ref)
    require(len(seen) == len(set(seen.values())), 'referent bijection')
    return dict(start=START, end=START+SIZE, source_offset=0, source_body_sha256=sha(source),
                target_body_sha256=sha(target), target_fde=nf, relocations=rel, bindings=bindings,
                comparison=score, callers=callers(native))


def outputs(native, saved):
    record = evaluate(native, saved)
    packet = HERE.relative_to(ROOT).as_posix()
    evidence = packet + '/records.json'
    window = dict(id='node115-i3922-forward-request-header-1750060', component='evm-rpc', target='node115',
                  label='http 0.2.12 request::Builder::header::<&str, &str> in the RPC forwarder (0x1750060)',
                  dependency='vendored-crates', dependency_identity='vendored-crates:http',
                  start=START, end=START+SIZE, target_body_sha256=record['target_body_sha256'],
                  source=dict(path=packet+'/object.bin', encoding='binary', offset=0, length=SIZE,
                              body_sha256=record['source_body_sha256']),
                  source_kind='published-crate rebuild', evidence=evidence,
                  boundary_basis='Complete node #115 FDE and whole unplaced STT_FUNC. Equal CFI and LSDA.',
                  relocations=dict(path=evidence, pointer=['records', 0, 'relocations']))
    score = record['comparison']
    lsda = record['target_fde']['sites']
    print(f'{START:#x} {SIZE} bytes, {score["raw_equal_bytes"]} raw, '
          f'{score["equal_non_relocation_bytes"]} equal outside {len(FIELDS)} fields, CFI equal, '
          f'{len(lsda["call_sites"])} LSDA sites, {len(bytes.fromhex(lsda["bytes"]))} LSDA bytes equal')
    return {HERE / 'object.bin': bytes.fromhex(saved['source_hex']),
            HERE / 'records.json': encode(dict(target_sha256=elf.SHA256, records=[record])),
            SHARD: encode(dict(schema_version=1, windows=[window]))}


def controls(native, saved):
    def reject(label, probe):
        try:
            evaluate(native, probe)
        except ValueError:
            print('rejected', label)
            return
        raise ValueError('accepted ' + label)

    for key, off in [('source_hex', 0x102), ('linked_hex', 516)]:
        probe = deepcopy(saved)
        code = bytearray.fromhex(probe[key])
        code[off] ^= 1
        probe[key] = code.hex()
        reject('validation byte' if key == 'source_hex' else 'reserve destination', probe)
    probe = deepcopy(saved)
    probe['source_hex'] = saved['source_hex'][:-2]
    reject('short extent', probe)
    probe = deepcopy(saved)
    probe['refs'][19]['location']['line'] += 1
    reject('map coordinate', probe)
    probe = deepcopy(saved)
    probe['refs'][7]['table'] = deepcopy(probe['refs'][8]['table'])
    reject('even and odd table swap', probe)
    probe = deepcopy(saved)
    probe['relocations'][0]['kind'] = 4
    reject('GOT to direct', probe)
    probe = deepcopy(saved)
    probe['fde']['sites']['call_sites'][0]['start_offset'] += 1
    reject('LSDA range', probe)
def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--builds', type=Path, nargs=2)
    parser.add_argument('--write', action='store_true')
    parser.add_argument('--self-test', action='store_true')
    args = parser.parse_args()
    print('RE-011 #3922', elf.SHA256)
    native = Image(elf.NODE, True)
    file = HERE / 'compiler.json'
    if args.builds:
        first, second = args.builds
        saved = capture(first)
        require(first.resolve() != second.resolve() and encode(saved) == encode(capture(second)),
                'two independent compiles')
        print('two identical links', saved['link_sha256'], 'fields-only control', saved['control']['size'])
    else:
        saved = elf.bp.loads_evidence(file.read_text())
    result = outputs(native, saved)
    if args.self_test:
        controls(native, saved)
    for path, blob in {file: encode(saved), **result}.items():
        if args.write:
            path.write_bytes(blob)
        else:
            require(path.read_bytes() == blob, 'changed ' + path.name)
        print(sha(blob), path.name)


if __name__ == '__main__':
    main()
