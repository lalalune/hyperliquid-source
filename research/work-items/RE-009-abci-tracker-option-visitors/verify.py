"""Static RE-009 tracker visitor comparison. Run from the repository root. MIT."""
import argparse
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-009-node115-abci-state-writer-copies'))
from record import Target, compare, functions, operands, require, resolve, sha
import unwind_compare_115 as unwind

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
# Parent, option call displacement offset, payload creation and visit slots, destinations.
PATHS = {
    0x532e3b0: (0x534b8a0, 0x8e, 0x64e0b98, 0x64e0ba0, 0x150d990, 0x150d9a0),
    0x532e4f0: (0x534ba80, 0x8e, 0x64e4dc8, 0x64e4dd0, 0x41d45f0, 0x41d4600),
    0x532e630: (0x534b990, 0x8d, 0x64e69c8, 0x64e69d0, 0x47194f0, 0x4719570),
}
HITS = {'digest': [0x532e3b0, 0x532e4f0], 'value': [0x532e630],
        'unit': [0x430b920, 0x45a8d00, 0x4d3f7f0, 0x4ff2800, 0x586a160]}


def build(change=None):
    with tempfile.TemporaryDirectory(dir='work') as tmp:
        text = (HERE / 'visitor.rs').read_text(encoding="utf-8")
        if change:
            require(text.count(change[0]) == 1, change)
            text = text.replace(*change)
        src = Path(tmp) / 'visitor.rs'
        src.write_text(text, encoding="utf-8")
        path = src.with_suffix('.o')
        cmd = ['rustc', '+1.95.0', '--edition=2024', '--target', 'x86_64-unknown-linux-gnu',
               '-O', '-Coverflow-checks=yes', '--crate-type=lib', '--emit=obj', '-o', str(path), str(src)]
        print('+', ' '.join(cmd).replace(tmp, 'work/<temp>'))
        subprocess.run(cmd, check=True)
        obj = unwind.Object(path.read_bytes())
        frames = {name: obj.frame(sec, off) for names, sec, off, _ in obj.functions() for name in names}
        return {name: (code, fields, frames[name]) for name, code, fields in functions([path], '')}


def links(t):
    refs = []
    for va, size, align, visit, create in [
            (0x649c970, 72, 8, 0x534b8a0, 0x534b850),
            (0x649c8a8, 72, 8, 0x534ba80, 0x534b850),
            (0x649cad8, 272, 8, 0x534b990, 0x534b800),
            (0x649cab0, 0, 1, 0x4d3f7f0, 0x1419df0),
            (0x649c858, 240, 8, 0x4719570, 0x47194f0),
            (0x649a6f0, 8, 8, 0x14199b0, 0x14196d0)]:
        require(struct.unpack('<QQ', t.read(va+8, 16)) == (size, align) and
                (t.relative[va+24], t.relative[va+32]) == (visit, create), hex(va))
        refs.append(dict(descriptor=hex(va), size=size, alignment=align,
                         visit=hex(visit), create=hex(create)))
    for a, (parent, off, _, _, ctor, visit) in PATHS.items():
        b = t.body(parent)
        prefix = bytes.fromhex('4889df' if a == 0x532e630 else '488d7b20') + bytes.fromhex('4c89f6e8')
        require(b[:off].endswith(prefix) and operands(t.disassemble(parent, b),
                parent, parent+len(b))[off][1] == a, hex(parent))
        refs.append(dict(parent=hex(parent), call=hex(parent+off-1), visitor=hex(a),
                         bytes=b[off-len(prefix):off+4].hex()))
        if a != 0x532e630:
            for thunk, slot, dest in [(ctor, 0x64df4f8, 0x141a020), (visit, 0x64df5e0, 0x141bb50)]:
                body = t.body(thunk)
                require(body == b'\xff\x25' + struct.pack('<i', slot-thunk-6)
                        and t.relative[slot] == dest, hex(thunk))
                refs.append(dict(thunk=hex(thunk), bytes=body.hex(), slot=hex(slot), target=hex(dest)))
    return refs


def measure(t):
    obj = build()
    require(obj == build() and set(obj) == set(HITS), 'two complete builds')
    image = unwind.Image(t.data)
    doc = dict(target_sha256=SHA, edges=links(t), records=[])
    bodies = b''
    for name, hits in HITS.items():
        code, fields, frame = obj[name]
        rows = [r for r, _ in fields]
        symbols = [s for _, s in fields]
        expected = [] if name == 'unit' else [
            'create_index', 'create_'+name, 'visit_'+name, 'create_index', 'visit_index']
        require(symbols == expected, symbols)
        for r in rows:
            off = r['offset']
            require((r['kind'], r['width'], r['addend']) == (9, 4, -4)
                    and code[off-2:off+4] == b'\xff\x15' + bytes(4), r)
        candidates = sorted(a for a, f in t.fdes.items() if 0x4303b90 <= a < 0x6400000
                            and f['end'] - a == len(code))
        actual = [a for a in candidates if compare(code, t.body(a), rows)['relocation_qualified']]
        require(actual == hits, actual)
        print(name, len(candidates), 'same-length FDEs, matches', *map(hex, actual))
        for a in hits:
            native = t.body(a)
            result = compare(code, native, rows)
            slots, targets = [], []
            if name != 'unit':
                _, _, new, write, ctor, visit = PATHS[a]
                slots = [0x64df560, new, write, 0x64df560, 0x64df538]
                targets = [0x14196d0, ctor, visit, 0x14196d0, 0x14199b0]
            bindings = resolve(t, a, native, fields)
            require([int(x['effective_va'], 16) for x in bindings] == slots and
                    [int(x['destination'], 16) for x in bindings] == targets, hex(a))
            linked = bytearray(code)
            for r, slot in zip(rows, slots, strict=True):
                off = r['offset']
                struct.pack_into('<i', linked, off, slot+r['addend']-a-off)
                bad = bytearray(native)
                bad[off] ^= 1
                require(compare(code, bad, rows)['relocation_qualified'] and
                        a+off+4+struct.unpack_from('<i', bad, off)[0] != slot, 'wrong GOT operand')
            require(linked == native, 'placement')
            for off in range(len(code)):
                if any(r['offset'] <= off < r['offset']+4 for r in rows):
                    continue
                bad = bytearray(native)
                bad[off] ^= 1
                require(not compare(code, bad, rows)['relocation_qualified'], ('flip', off))
            target = image.frame(a)
            status = unwind.cause(frame, target)
            require(status in ('equal', 'padding') and frame['lsda'] is target['lsda'] is None, status)
            print(hex(a), 'raw', result['raw_equal_bytes'], '/', len(code), 'outside fields',
                  result['equal_non_relocation_bytes'], 'bound', len(fields), 'unwind', status,
                  'all single-byte controls passed')
            doc['records'].append(dict(start=a, end=a+len(native), fde=t.fdes[a], symbol=name,
                target_body_sha256=sha(native), source_offset=len(bodies), source_body_sha256=sha(code),
                relocations=rows, bindings=bindings, comparison=result, source_frame=frame,
                target_frame=target, unwind_status=status))
        bodies += code
    for name, old, new in [('digest', 'd.tag != 1', 'd.tag != 2'),
                           ('value', 'd.tag != 0x86', 'd.tag != 0x85'),
                           ('value', 'get_mut(0)', 'get_mut(2)'),
                           ('unit', 'Err(Error::ExpectedLeaf)', 'Err(Error::Missing)')]:
        wrong, _, _ = build((old, new))[name]
        code, fields, _ = obj[name]
        require(len(wrong) != len(code) or not compare(wrong, code, [r for r, _ in fields])
                ['relocation_qualified'], old)
        print('rejected', name, old, '->', new, 'size', len(wrong))
    return bodies, doc


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    t = Target()
    require(sha(t.data) == SHA, 'wrong target')
    print('RE-009 #3923', SHA, flush=True)
    subprocess.run(['rustc', '+1.95.0', '-Vv'], check=True)
    code, doc = measure(t)
    raw = (json.dumps(doc, indent=2, default=bytes.hex) + '\n').encode()
    for filename, data in [('bodies.bin', code), ('census.json', raw)]:
        dest = HERE / filename
        if args.write:
            dest.write_bytes(data)
        require(dest.read_bytes() == data, filename)
        print(filename, sha(data))
