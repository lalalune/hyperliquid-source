"""RE-005 #3912. Rebuild the compact JSON FinalizeEvmContract arm."""
import argparse
import io
import json
from pathlib import Path
import runpy
import struct

from elftools.elf.elffile import ELFFile

if not __debug__:
    raise SystemExit("assertions required")
HERE = Path(__file__).resolve().parent
PACKETS = Path('research/work-items')
C = runpy.run_path(str(PACKETS/'RE-005-i3912-pretty-vote-variants/census.py'))
R = C['R']
compare = C['compare']
im = R.Image(R.NODE.read_bytes())
A, P, TABLE = 0x50d61a0, 0x4d89700, 0x914b04
LITERALS = {15: "FinalizeEvmContractAction", 104: "token", 220: "input",
            347: "firstStorageSlot", 419: "create", 531: "nonce",
            667: "customStorageSlot", 1180: "internal error: entered unreachable code"}
CALLS = {36: (0x5115e30, "serialize_struct"), 119: (0x5079ee0, "serialize_entry"),
         549: (0x508c8e0, "serialize_entry"),
         **dict.fromkeys((233, 432, 680), (0x50a3510, "format_escaped_str_contents")),
         **dict.fromkeys((*range(801, 1165, 33), 1222, 1255, 1288), (0x5963a10, "do_reserve_and_handle"))}
GOT = {775: (0x64e0b08, 0x5c54800, 'syntax'), 1198: (0x64df730, 0x1680e60, 'panic')}


def caller(fs, child):
    (sym, code, fields), = [(s, b, refs) for s, (_, b, refs) in fs.items()
                            if any(w == ('symbol', child) for _, w in refs)]
    assert '..Action$GT$9serialize' in sym
    assert im.operand(P, 25) == TABLE
    arm = TABLE + int.from_bytes(im.at(TABLE + 67*4, 4), "little", signed=True)
    assert arm == P+2566 and im.operand(P, 2662) == A
    call, = [f['offset'] for f, w in fields if w == ('symbol', child)]
    base = call-96
    target, section = im.at(arm, 100), code[base:call+4]
    keys = {2573: 'Action', 2593: 'FinalizeEvmContract', 2614: 'type', 2635: 'finalizeEvmContract'}
    mask = set()
    for f, w in fields:
        off = f['offset']-base+2566
        if not 2566 <= off < 2666:
            continue
        if off == 2662:
            assert f['kind'] == 4 and w == ('symbol', child) and target[95] == 0xe8
        else:
            assert f['kind'] == 2 and w == ('bytes', keys[off].encode().hex())
            assert R.refers(im, P, off, w)
        mask.update(range(off-2566, off-2562))
    assert len(mask) == 20 and len(section) == 100
    assert all(x == y or i in mask for i, (x, y) in enumerate(zip(target, section)))
    print('arm 67', hex(arm), 'call', hex(P+2661), 'call field', call, 'caller', len(code), 'vs', len(im.body(P)))
    return dict(symbol=R.short(sym), size=len(code), field=call, source_block=section.hex(), target_block=target.hex())


def location(path, name, relative):
    # The scratch copy adds four lines above the RawValue arm.
    with path.open('rb') as src:
        elf = ELFFile(src)
        tab = elf.get_section_by_name('.symtab')
        fn, = tab.get_symbol_by_name(name)
        sec = elf.get_section(fn['st_shndx'])
        ref, = [r for r in elf.get_section_by_name('.rela'+sec.name).iter_relocations()
                if r['r_offset'] == fn['st_value']+1187]
        sym = tab.get_symbol(ref['r_info_sym'])
        data = elf.get_section(sym['st_shndx'])
        assert sym['st_value'] == 0 and ref['r_addend'] == -4
        _, size, line, col = struct.unpack('<QQII', data.data())
        rel, = elf.get_section_by_name('.rela'+data.name).iter_relocations()
        text = tab.get_symbol(rel['r_info_sym'])
        offset = text['st_value']+rel['r_addend']
        raw = elf.get_section(text['st_shndx']).data()
        assert rel['r_offset'] == 0 and rel['r_info_type'] == 1
        assert raw[offset:offset+size].endswith(b'/json/src/ser.rs')
    addr = im.operand(A, 1187)
    _, size, original, column = struct.unpack('<QQII', im.at(addr, 24))
    assert addr == 0x64a1fb0 and im.at(relative[addr], size).endswith(b'/serde_json/src/ser.rs')
    assert (original, column) == (768, 42) and (line, col) == (original+4, column)
    print('RawValue location target', original, column, 'scratch', line, col)
    return dict(target_line=original, source_line=line, column=col, path_va=relative[addr])


def alternate(dest):
    folder, index = {0x5115e30: ('RE-005-node115-tagged-serializer-struct', 0),
                     0x5079ee0: ('RE-008-node115-consensus-bundle-fields', 3)}[dest]
    path = PACKETS/folder
    row = json.loads((path/'records.json').read_bytes())['records'][index]
    assert row['start'] == dest and row['end'] == im.ends[dest]
    target = im.body(dest)
    code = (path/'bodies.bin').read_bytes()[row['source_offset']:][:len(target)]
    assert R.digest(code) == row['source_body_sha256'] and R.digest(target) == row['target_body_sha256']
    assert compare(code, target, row['relocations'])['relocation_qualified']
    return folder


def measure(folder):
    exe, linked, fs = C['load'](folder/'build')
    relative = C['dynamics'](im)
    child, = [s for s, (_, b, _) in fs.items()
              if 'FinalizeEvmContractAction$GT$9serialize' in s and len(b) == 1301]
    obj, code, fields = fs[child]
    route = caller(fs, child)
    addr, size = linked[child]
    assert size == len(code) == len(im.body(A))
    off, = ELFFile(io.BytesIO(exe)).address_offsets(addr, size)
    frame = C['link'].frame(exe, C['frames'](exe)[addr], size)
    assert frame == C['link'].frame(im.data, C['frames'](im.data)[A], size)
    records, blob = R.records(im, {A: ((child, code, fields), "literals")}, b"")
    assert blob == code
    print(R.SHA, R.measure(im, records, blob))
    rec, = records
    rels = rec['relocations']
    target = im.body(A)
    raw = compare(code, target, rels)
    linked_result = compare(exe[off:off+size], target, rels)
    assert raw['relocation_qualified'] and linked_result['relocation_qualified']
    assert len(fields) == 32 and {r['offset'] for r, w in fields} == CALLS.keys() | GOT.keys() | LITERALS.keys() | {1187}
    edges = []
    for r, (kind, value) in fields:
        pos = r['offset']
        dest = im.operand(A, pos)
        edge = dict(offset=pos, destination=dest)
        edges.append(edge)
        assert r['addend'] == -4 and r['width'] == 4 and code[pos:pos+4] == bytes(4)
        if pos in LITERALS:
            assert kind == 'bytes' and r['kind'] == 2 and bytes.fromhex(value).decode() == LITERALS[pos]
            assert not R.refers(im, A, pos, ('bytes', '00'+value[2:]))
            continue
        if pos == 1187:
            assert kind == 'data' and r['kind'] == 2
            edge['location'] = location(obj, child, relative)
            continue
        if pos in GOT:
            slot, pointee, label = GOT[pos]
            assert r['kind'] == 9 and slot == dest and relative[dest] == pointee
            dest = edge['pointee'] = pointee
        else:
            expected, label = CALLS[pos]
            assert r['kind'] == 4 and code[pos-1] == 0xe8 and dest == expected
        assert kind == 'symbol' and label in value
        fn = fs[value]
        edge.update(source=R.digest(fn[1]), size=len(fn[1]), target=R.digest(im.body(dest)),
                    target_size=len(im.body(dest)), qualified=C['qualified'](fn, im.body(dest)))
        if not edge['qualified']:
            edge['separate'] = alternate(dest)
            print(hex(dest), 'extent mismatch', len(fn[1]), len(im.body(dest)), edge['separate'])
        if pos == 119:
            assert any(k == 'symbol' and 'ContractToken' in s for _, (k, s) in fn[2])
            peers = [s for s, row in fs.items() if 'serialize_entry' in s and C['qualified'](row, im.body(dest))]
            assert len(peers) == 2 and value not in peers
            print("Two other map entries match the token body, neither is the called symbol")
    mask = {r['offset']+j for r in rels for j in range(4)}
    def valid(b):
        return (len(b) == size and all(i in mask or b[i] == code[i] for i in range(size))
                and all(A+e['offset']+4+struct.unpack_from('<i', b, e['offset'])[0] == e['destination']
                        for e in edges))
    assert valid(target) and not valid(target[:-1]) and not valid(target+b'\x00')
    for i in range(size):
        assert not valid(target[:i]+bytes([target[i]^1])+target[i+1:])
    print(hex(A), hex(im.ends[A]), 'raw', raw['raw_equal_bytes'], 'fixed', raw['equal_non_relocation_bytes'],
          'linked raw', linked_result['raw_equal_bytes'], 'all flips and both bounds rejected')
    return dict(target_sha256=R.SHA, records=records, caller=route, frame=frame, operands=edges,
                comparison=raw, linked=linked_result), blob


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('build', type=Path)
    ap.add_argument('repeat', type=Path)
    ap.add_argument('control', type=Path)
    ap.add_argument('--write', action='store_true')
    ap.add_argument('--register', action='store_true')
    args = ap.parse_args()
    doc, code = measure(args.build)
    repeat, again = measure(args.repeat)
    assert again == code and repeat['records'] == doc['records']
    assert repeat['frame'] == doc['frame'] and repeat['comparison'] == doc['comparison']
    assert repeat['caller']['source_block'] == doc['caller']['source_block']
    doc['repeat'] = {key: repeat[key] for key in ('caller', 'linked', 'operands')}
    _, _, control = C['load'](args.control/'build')
    bad, = [b for n, (_, b, _) in control.items() if 'FinalizeEvmContractAction$GT$9serialize' in n and len(b) == 1292]
    assert code[118] == bad[118] == 0xe8 and code[123:128].hex() == '4885c00f85'
    assert bad[123:128] == code[132:137] and len(code)-len(bad) == 9
    print('Inline control', len(bad), 'missing test and branch after token entry')
    doc['control'] = bad.hex()
    proof, source = HERE/'comparison.json', HERE/'bodies.bin'
    if args.write:
        proof.write_text(json.dumps(doc, separators=(',', ':'), sort_keys=True)+'\n')
        source.write_bytes(code)
    assert json.loads(proof.read_bytes()) == doc and source.read_bytes() == code
    if args.register:
        R.REL = HERE.relative_to(R.ROOT).as_posix()
        assert R.register(im, doc['records']) == (1, 1301)
        pins = json.loads(Path('research/byte-windows.json').read_bytes())['evidence_sha256']
        for path in (proof, source):
            pins[R.REL+'/'+path.name] = R.digest(path.read_bytes())
        C['replace_windows'](R.ROOT, {}, pins)


if __name__ == '__main__':
    main()
