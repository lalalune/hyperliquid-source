"""RE-010 #3912. Connect the #3914 pretty writer to the named TT setting, then verify placement."""
import importlib.util
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent

MANIFEST_EXTERNAL = frozenset()


def manifest_entries(text, external=frozenset()):
    """Parse MANIFEST.sha256 lines into {name: digest}, refusing a
    duplicate name, a malformed line, or a name escaping the packet
    other than an explicitly pinned external entry."""
    entries = {}
    for line in text.splitlines():
        if not line.strip() or line.strip().startswith('#'):
            continue
        digest, sep, name = line.partition('  ')
        if not sep or len(digest) != 64 or not name:
            raise ValueError(f'malformed MANIFEST line: {line!r}')
        if (name.startswith('/') or '..' in name.split('/')) and name not in external:
            raise ValueError(f'MANIFEST name escapes the packet: {name!r}')
        if name in entries:
            raise ValueError(f'duplicate MANIFEST entry: {name!r}')
        entries[name] = digest
    return entries


def check_manifest():
    from hashlib import sha256
    entries = manifest_entries((HERE / 'MANIFEST.sha256').read_text(),
                               MANIFEST_EXTERNAL)
    files = {p.relative_to(HERE).as_posix() for p in HERE.rglob('*')
             if p.is_file() and p.name != 'MANIFEST.sha256'
             and '__pycache__' not in p.parts}
    if set(entries) - MANIFEST_EXTERNAL != files:
        raise ValueError('manifest packet files')
    if set(entries) & MANIFEST_EXTERNAL != MANIFEST_EXTERNAL:
        raise ValueError('manifest external files')
    for name, digest in entries.items():
        if sha256((HERE / name).resolve().read_bytes()).hexdigest() != digest:
            raise ValueError(f'manifest hash {name}')

UP = HERE.parent / 'RE-001-i3914-oracle-pretty-46b4230'
sys.path.insert(0, str(HERE.parent / 'RE-010-i3912-action-wire-unwind-records'))
import records as frames
from records import close, unwind
from byte_progress import compare, digest, require

START, END = 0x46b4230, 0x46b45b3
spec = importlib.util.spec_from_file_location('oracle_pretty', UP / 'verify.py')
model = importlib.util.module_from_spec(spec)
spec.loader.exec_module(model)


def identify(node):
    # Field keys are materialized by LEA in the two writers, with different literal pools.
    def key(pc, opcode, value):
        require(node.body(pc, pc + 3) == bytes.fromhex(opcode), hex(pc))
        dest = pc + 7 + int.from_bytes(node.body(pc + 3, pc + 7), 'little', signed=True)
        require(node.body(dest, dest + len(value)) == value, hex(dest))
        return dest

    def ins(pc, code):
        raw = bytes.fromhex(code)
        require(node.body(pc, pc + len(raw)) == raw, hex(pc))

    require(node.ends[0x28e1150] == 0x28e1373 and node.ends[START] == END, 'extents')
    ins(0x28e115b, '4989f6')  # r14 = rsi
    ins(0x46b424b, '4889fb')  # rbx = rdi
    key(0x28e1183, '488d05', b'UnvalidatedReferenceOracleConfigChange')
    ins(0x28e118f, '48c744242005000000 48c744244026000000')  # 5 keys, 38 bytes
    for field, offset, name, pretty, arg1, raw1, arg2, raw2 in [
        ('m', 42, 0x28e11a5, 0x46b4284, 0x28e11a1, '4d8d462a', 0x46b42a5, '488d7b2a'),
        ('n', 0, 0x28e11d5, 0x46b4325, 0x28e11eb, '4d89f0', 0x46b431e, '488b0b 4c8b4308'),
        ('r', 16, 0x28e1202, 0x46b4346, 0x28e11fe, '4d8d4610', 0x46b4397, '483b4310'),
        ('k', 40, 0x28e1228, 0x46b4419, 0x28e1224, '4d8d4628', 0x46b4415, '488d4b28'),
        ('c', 41, 0x28e124e, 0x46b443a, 0x28e124a, '4983c629', 0x46b4436, '4883c329'),
    ]:
        a = key(name, '488d15', field.encode())
        b = key(pretty, '488d35', field.encode())
        ins(arg1, raw1)
        ins(arg2, raw2)
        print(f'{field} +{offset:#x} keys {a:#x} {b:#x}, uses {arg1:#x} {arg2:#x}')
    ins(0x46b43c5, '488b7318 488b5320')
    ins(0x28e1264, '4d89f0')
    ins(0x46b444e, '4889d9')


def place(body, fields):
    result = bytearray(body)
    for f in fields:
        at = f['offset']
        require(f['kind'] in (2, 4, 9) and f['width'] == 4 and result[at:at+4] == bytes(4), 'field')
        struct.pack_into('<i', result, at, f['target_destination'] + f['addend'] - (START + at))
    return bytes(result)


def main():
    check_manifest()
    node = close.Node()
    identify(node)
    census = json.loads((UP / 'census.json').read_text())
    require(census['node_sha256'] == unwind.SHA256, 'target')
    print(unwind.SHA256)
    row, = census['records']
    obj = unwind.Object(model.build())
    (_, section, offset, size), = [r for r in obj.functions() if row['symbol'] in r[0]]
    body = obj.body(section, offset, size)[0]
    require(size == END - START and body == (UP / 'bodies.bin').read_bytes(), 'rebuild')
    fields = row['relocations']
    edges = node.operands(START, END)
    require(len(edges) == len(fields) == 26, 'operand count')
    close.check_fields(node, START, fields, edges)
    actual = frames.relocations(obj, section, offset, offset + size)
    for f, (at, kind, sym, add) in zip(fields, actual, strict=True):
        require([f['offset'], f['kind'], f['addend']] == [at, kind, add], 'RELA')
        require(f['symbol'] in (sym, '.text.' + sym, '.data.' + sym), sym)
        require(edges[at][1] == f['target_destination'], 'destination')
        print(f'+{at:#05x} kind={kind} addend={add} {sym} -> {edges[at][1]:#x}')
    target = node.body(START, END)
    score = compare(body, target, fields)
    require(score['non_relocation_bytes'] == 795 and score['relocation_qualified'], 'fixed bytes')
    result = unwind.cause(obj.frame(section, offset), node.unwind.frame(START))
    frame = frames.record(obj, row['symbol'], section, offset, START, 795, result, HERE.name)
    require(result == frames.verdict(node, frame) == 'equal', 'resolved frame')
    placed = place(body, fields)
    require(placed == target, 'placement')
    for i, f in enumerate(fields):
        bad = fields.copy()
        bad[i] = dict(f, addend=f['addend'] + 1)
        require(place(body, bad) != target, 'undetected addend')
    print('raw', digest(body), 'placed', digest(placed))
    print('795 fixed bytes, 26 fields, 899 placed bytes, equal unwind, 26 addend changes detected')
    if '--write' in sys.argv:
        (HERE / 'placed.bin').write_bytes(placed)
        (HERE / 'frame.json').write_text(json.dumps(frame, indent=1) + '\n')
    require((HERE / 'placed.bin').read_bytes() == placed, 'stored placement')
    require(json.loads((HERE / 'frame.json').read_text()) == frame, 'stored frame')


if __name__ == '__main__':
    main()
