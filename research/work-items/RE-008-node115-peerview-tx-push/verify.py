"""RE-008 #3926. Rebuild tokio list::Tx<PeerView>::push with the unchanged batch-15 sources and compare #115 0x581aeb0."""
import importlib.util
import json
import re
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
SOURCE = HERE.parent / 'RE-008-node115-consensus-identity-batch-15'
spec = importlib.util.spec_from_file_location('counted_ends', SOURCE / 'verify.py')
ends = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ends)
from verify import Target, SHA, ROOT, check, sha

PLT32, PC32, GOTPCREL = 4, 2, 9
START, SIZE = 0x581aeb0, 517
GOT = {0x64df480: '_rjem_malloc', 0x64df568: 'memcpy', 0x64df490: 'handle_alloc_error',
       0x64df520: 'panic_const_add_overflow', 0x64df4c0: 'panic_in_cleanup'}
LOCATION = 0x64b68e0
EDGES = [('_rjem_malloc', GOTPCREL, 0x64df480), ('memcpy', GOTPCREL, 0x64df568),
         ('handle_alloc_error', GOTPCREL, 0x64df490), ('anon.', PC32, LOCATION),
         ('panic_const_add_overflow', GOTPCREL, 0x64df520),
         ('drop_in_place$LT$messages..PeerView$GT$', PLT32, 0x57e3bb0),
         ('_Unwind_Resume', PLT32, 0x63f0a50), ('panic_in_cleanup', GOTPCREL, 0x64df4c0)]
PATTERN = re.escape('list11Tx$LT$T$GT$4push17h')
USERS = [0x4dff6aa]


def main():
    (ROOT / 'work').mkdir(exist_ok=True)
    target = Target()
    check(target.ends.get(START) == START+SIZE, 'whole FDE')
    check(0x57e3bb0 in target.ends, 'drop PeerView starts an FDE')
    length, line, column = struct.unpack('<QII', target.read('.data.rel.ro', LOCATION+8, 16))
    text = (ROOT / 'src/net-utils/vendor/tokio-1.53.1/src/sync/mpsc/block.rs').read_text().splitlines()[line-1]
    check((length, line, column) == (66, 361, 36) and text[column-1:].startswith('self.header.start_index + BLOCK_CAP'),
          'panic Location is tokio block.rs grow overflow')
    got = {hex(s): hex(target.relative[s]) for s in GOT if s in target.relative}
    def once():
        objects = {name: [ends.Object(data) for data in files] for name, files in ends.build().items()}
        record, body = ends.analyze(target, objects['receivers'], 'tokio list::Tx<PeerView>::push', PATTERN, START, SIZE, EDGES)
        return record, body
    record, body = once()
    check((record, body) == once(), 'two fresh builds')
    for at in USERS:
        rel = int.from_bytes(target.read('.text', at+1, 4), 'little', signed=True)
        check(target.read('.text', at, 1) == b'\xe8' and at+5+rel == START, ('caller', hex(at)))
    record |= dict(build='receivers', source_offset=0, component='consensus', dependency='vendored-crates',
                   label='Consensus channels: tokio 1.53.1 list::Tx<PeerView>::push (0x581aeb0)')
    result = dict(target_sha256=SHA, source=str(SOURCE.relative_to(ROOT)), build=ends.CHANNELS['receivers'],
                  source_sha256={p.name: sha(p.read_bytes()) for p in sorted((SOURCE / 'source').iterdir())},
                  got=got, panic_location=dict(va=hex(LOCATION), file_bytes=length, line=line, column=column, source='tokio-1.53.1/src/sync/mpsc/block.rs'), direct_calls=[hex(u) for u in USERS], records=[record])
    for name, data in (('records.json', (json.dumps(result, indent=1, sort_keys=True)+'\n').encode()), ('bodies.bin', body)):
        if sys.argv[1:] == ['--write']:
            (HERE / name).write_bytes(data)
        check((HERE / name).read_bytes() == data, name)
    c = record['comparison']
    print(hex(START), record['role'], SIZE, 'bytes,', c['raw_equal_bytes'], 'raw,', len(record['relocations']), 'edges')
    print(f'PASS 1 windows, {SIZE} B')


if __name__ == '__main__':
    main()
