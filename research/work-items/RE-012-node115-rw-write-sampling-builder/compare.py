'''Compare the write-sampling builder 0x567bb70 of node 115 with two independent probe links.'''
import argparse
import importlib.util
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
spec = importlib.util.spec_from_file_location('lock_drop', HERE.parent / 'RE-012-i3911-lock-drop/compare_drop.py')
cd = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cd)
require, elf = cd.require, cd.elf

BUILDER, CONVERT, STATE = 0x567bb70, 0x4784750, 0x5628d20
LABEL = 'ProfiledRwLock::without_write_sampling, write profile converted in place'
cd.TARGETS.clear()
cd.TARGETS[BUILDER] = (208, 'rw_tracking4Lock22without_write_sampling')
cd.ROLES[CONVERT] = 'boundary7Profile16without_sampling'
cd.ROLES[cd.OBSERVER] = 'drop_in_place$LT$boundary..Profile$GT$'
cd.EDGES[BUILDER] = ['memcpy', CONVERT, 'memcpy', STATE, cd.FREE, cd.GUARD, cd.OBSERVER,
                     cd.OPTIONAL, 0x63f0a50, 0x1680cab]


def accepts(rec, data):
    code = bytes.fromhex(rec['source_bytes'])
    if len(data) != len(code) or not elf.bp.compare(code, data, rec['relocations'])['relocation_qualified']:
        return False
    for edge in rec['bindings']:
        at = edge['offset']
        if BUILDER + at + 4 + struct.unpack_from('<i', data, at)[0] != edge['target_operand']:
            return False
    return True


def run(native, directory):
    known = {}
    rec = cd.compare(native, cd.Image(directory / 'regular'), BUILDER, known)
    rec.update(source_offset=0, function='builder', component='transport')
    other = cd.Image(directory / 'opaque')
    name, va, neg, _ = other.function(cd.TARGETS[BUILDER][1])
    return dict(target_sha256=elf.SHA256, records=[rec],
                opaque=dict(name=name, va=va, size=len(neg), body=neg.hex(),
                            accepted=accepts(rec, neg)))


def controls(rec):
    target = bytes.fromhex(rec['target_bytes'])
    require(accepts(rec, target), 'original')
    for i in range(len(target)):
        require(not accepts(rec, target[:i] + bytes([target[i] ^ 1]) + target[i+1:]), i)
    for bad in (target[1:], target + bytes(1), target[1:] + target[:1]):
        require(not accepts(rec, bad), 'extent control')
    return bytes.fromhex(rec['source_bytes'])


def register(doc):
    spec = importlib.util.spec_from_file_location(
        'forwarders', HERE.parent / 'RE-012-node115-channel-forwarder-workers/rebuild.py')
    reg = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(reg)
    reg.PACKET = reg.LINK.PACKET = HERE
    reg.LINK.REL = HERE.relative_to(ROOT).as_posix()
    reg.LINK.ID = 'transport-rw-write-sampling-builder'
    reg.LINK.FUNCTIONS = {'builder': (BUILDER, LABEL)}
    reg.SHARD = ROOT / 'research/byte-windows/fp-transport.json'
    pretty = reg.SHARD.read_text(encoding="utf-8").startswith('{\n  "schema_version"')
    reg.register(doc)
    if pretty:
        reg.SHARD.write_text(json.dumps(json.loads(reg.SHARD.read_text(encoding="utf-8")), indent=2) + '\n', encoding="utf-8")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('first', type=Path, nargs='?')
    parser.add_argument('second', type=Path, nargs='?')
    parser.add_argument('--write', action='store_true')
    parser.add_argument('--register', action='store_true')
    args = parser.parse_args()
    native = cd.Image(elf.NODE, True)
    if args.first is None:
        doc = json.loads((HERE/'records.json').read_text(encoding="utf-8"))
        rec, = doc['records']
        require(native.read(BUILDER, 208) == bytes.fromhex(rec['target_bytes']), 'node bytes')
        require(cd.sha(bytes.fromhex(rec['target_bytes'])) == rec['target_body_sha256'], 'target digest')
        require(controls(rec) == (HERE/'rebuilt.bin').read_bytes(), 'rebuilt.bin')
        require(not accepts(rec, bytes.fromhex(doc['opaque']['body'])), 'opaque profile control')
        c = rec['comparison']
        print('replay', hex(rec['start']), c['bytes'], 'raw', c['raw_equal_bytes'], 'outside',
              c['equal_non_relocation_bytes'], '/', c['non_relocation_bytes'], 'controls rejected')
        return
    require(not (args.first/'regular').samefile(args.second/'regular'), 'distinct builds')
    doc = run(native, args.first)
    require(doc == run(native, args.second), 'build drift')
    require(not doc['opaque']['accepted'], 'opaque profile control')
    rec, = doc['records']
    code = controls(rec)
    for name, raw in [('records.json', (json.dumps(doc, indent=2)+'\n').encode()), ('rebuilt.bin', code)]:
        if args.write:
            (HERE/name).write_bytes(raw)
        require((HERE/name).read_bytes() == raw, name)
    if args.register:
        register(doc)
    print(HERE.name, elf.SHA256, 'two builds agree')
    c = rec['comparison']
    print(hex(rec['start']), c['bytes'], 'raw', c['raw_equal_bytes'], 'fields', len(rec['bindings']),
          'outside', c['equal_non_relocation_bytes'], '/', c['non_relocation_bytes'],
          'LSDA ranges', len(rec['target_fde'].get('sites', {}).get('call_sites', [])))
    for b in rec['bindings']:
        print('  +%#x' % b['offset'], b['target'] if isinstance(b['target'], str) else hex(b['target']), b['source_symbol'][:90])
    print('Opaque profile control', doc['opaque']['size'], 'bytes rejected')
    print('Rejected %d single-bit changes, short, long and shifted bodies' % c['bytes'])


if __name__ == '__main__':
    main()
