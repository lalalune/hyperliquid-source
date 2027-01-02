"""Follow checkpoint list and str Debug edges into the same ThinLTO core object."""
from pathlib import Path
import json
import sys

here = Path(__file__).resolve().parent
sys.path.insert(0, str(here.parent / 'integrated-vectors'))
from check import Object, SHA256, at, compare, im, require, sha, slots

pad = 0x64078f8
jump = 0x46d6cc
escape = 0x167d1f0
specs = {
    0x167e150: ('DebugList5entry', {58: 0x46e7bb, 125: 0x46e7c7, 199: pad, 239: 0x46e7c2}),
    0x1686bd0: ('PadAdapterNtB7_5Write9write_str', {574: 0x45a128}),
    0x1686b70: ('PadAdapterNtB7_5Write10write_char', {31: 0x45a128}),
    0x168aa10: ('PadAdapterNtB6_5Write9write_fmt', {9: pad, 15: 0x64df6f0}),
    0x1689750: ('fmteNtB5_5Debug3fmt', {372: escape, 900: 0x64080f0, 919: 0x64df670,
                                       926: 0x6408108, 938: 0x64df670}),
    escape: ('escape_debug_ext', {21: jump, 86: 0x64e1ea0, 142: 0x455d40,
                                   357: 0x64e1ea8, 419: 0x455d40}),
    0x16806c0: ('16slice_error_fail', {6: 0x64e1f00}),
}
calls = {0x64df6f0: ('fmt5write', 0x1680500), 0x64df670: ('16slice_error_fail', 0x16806c0),
         0x64e1ea0: ('grapheme_extend', 0x1682bf0), 0x64e1ea8: ('is_printable', 0x1681aa0),
         0x64e1f00: ('slice_error_fail_rt', 0x16806d0)}
literals = {0x46e7bb: b', ', 0x46e7c7: b'\n', 0x46e7c2: b',\n', 0x45a128: b'    ',
            0x455d40: b'0123456789abcdef'}


def data_edge(obj, sec, pos, dest, names):
    data = obj.data[sec]
    if dest in literals:
        lit = literals[dest]
        require(data[pos:pos+len(lit)] == at(im, dest, len(lit)) == lit, 'literal')
        print(hex(dest), lit.hex(), 'symbol offset', pos)
        return
    require(pos == 0, 'table start')
    if dest == jump:
        require(len(data) == 160 and not any(data), 'jump placeholders')
        placed = bytearray()
        for i, (off, kind, add, (_, key, bias)) in enumerate(obj.edges(sec)):
            require((off, kind, key, bias) == (4*i, 2, names[escape], 0), 'jump edge')
            target = escape + add - off
            require(escape <= target < im.exact_fde(escape)[1], 'internal case')
            placed.extend((target-jump).to_bytes(4, 'little', signed=True))
            print('case', i, 'addend', add, hex(target))
        verify_bytes(placed, at(im, jump, 160))
        print("jump table", hex(jump), at(im, jump, 160).hex())
        return
    require(data == at(im, dest, len(data)), 'table bytes')
    print(hex(dest), data.hex())
    if dest == pad:
        for (off, k, add, (_, key, bias)), (n, va) in zip(
                obj.edges(sec), [(24, 0x1686bd0), (32, 0x1686b70), (40, 0x168aa10)], strict=True):
            require((off, k, add, key, bias) == (n, 1, 0, names[va], 0)
                    and slots[dest+n] == va, 'writer method')
            print('slot', hex(dest+n), hex(va))
    else:
        (off, k, add, (_, key, bias)), = obj.edges(sec)
        require((off, k, bias) == (0, 1, 0) and slots[dest] == 0x4459e5, 'location')
        length = int.from_bytes(data[8:16], 'little')
        path = obj.data[key][add:add+length]
        require(path == at(im, slots[dest], length) and path.endswith(b'/core/src/fmt/mod.rs'), 'path')
        print(path.decode(), int.from_bytes(data[16:20], 'little'), int.from_bytes(data[20:], 'little'))


def verify_bytes(placed, target):
    require(placed == target and placed != target[:-1], 'placed bytes and extent')
    for i in range(len(target)):
        changed = bytearray(target)
        changed[i] ^= 1
        require(placed != changed, 'mutation')
    print('mutations rejected', len(target), 'truncation rejected')


def build(folder):
    path, = sorted(folder.glob('main.core-*.o'))
    obj = Object(path.read_bytes())
    names = {}
    for va, (fragment, _) in specs.items():
        names[va], = [s for s, (name, _, _) in obj.functions.items() if fragment in name]
    for parent in json.loads((here.parent/'integrated-vectors/records.json').read_text()):
        field, = [f for f in parent['fields'] if f['kind'] == 9]
        va = slots[int(field['reference'], 16)]
        require(field['symbol'] == obj.functions[names[va]][0], 'parent symbol')
    raw = b''
    records = []
    for va, key in names.items():
        label, body, _ = obj.functions[key]
        size = len(body)
        require(im.exact_fde(va) == (va, va+size), 'body bounds')
        target = at(im, va, size)
        placed = bytearray(body)
        fields = []
        for off, k, add, (sym, sec, pos) in obj.edges(key):
            dest = specs[va][1][off]
            require(add == -4 and body[off:off+4] == bytes(4), 'operand')
            if dest in calls:
                fragment, addr = calls[dest]
                require(k == 9 and fragment in sym and not pos and slots[dest] == addr, 'GOT')
                print(sym, hex(dest), hex(addr))
            elif dest == escape:
                require(k == 4 and sec == names[escape] and not pos, 'escape call')
            else:
                require(k == 2, 'data PC32')
                data_edge(obj, sec, pos, dest, names)
            placed[off:off+4] = (dest + add - va - off).to_bytes(4, 'little', signed=True)
            fields.append(dict(offset=off, width=4, kind=k, addend=add, symbol=sym,
                               symbol_offset=pos, reference=hex(dest)))
        require([f['offset'] for f in fields] == list(specs[va][1]), 'operand set')
        result = compare(body, target, fields)
        require(result['relocation_qualified'], 'non-operand bytes')
        verify_bytes(placed, target)
        print(hex(va), label, result)
        records.append(dict(target_sha256=SHA256, address=hex(va), size=size, label=label,
                            dependency='rust-core', source='compiler.hex', offset=len(raw),
                            source_sha256=sha(body), source_length=size, raw_match=body == target,
                            target_hex=target.hex(), target_body_sha256=sha(target),
                            placed_sha256=sha(placed), fields=fields, comparison=result))
        raw += body
    return records, raw


w = Path(sys.argv[1])
records, raw = build(w/'first')
require((records, raw) == build(w/'second'), 'second build')
for file, text in [('compiler.hex', raw.hex()), ('records.json', json.dumps(records, indent=2))]:
    if '--record' in sys.argv:
        (here/file).write_text(text+'\n')
    require((here/file).read_text() == text+'\n', 'drift')
