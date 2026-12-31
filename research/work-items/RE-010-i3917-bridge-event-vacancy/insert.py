"""RE-010 #3917. Track vacant event insertion through the linked Rust deposit path."""
import argparse
import io
import json
from pathlib import Path
import sys
import tempfile

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent/'RE-010-i3917-bridge-linked-decisions'))
from linked import (ROOT, Image, build, calls, destination, digest, pc_rela, reject, relocs,
                    require, resume, v, validate)
from replay import checked
from vaults_registry_i3925 import load, upsert_windows

TRACKER, ENTRY, VACANT, RECURSE = 0x368d380, 0x3f164a0, 0x370d730, 0x34c8cd0
DROP_A, DROP_B, PAIR = 0x34a6100, 0x36d4a60, 0x34a6e70
RESUME, FREE, CLEANUP = 0x63f0a50, 0x64df4a0, 0x64df4c0
GOT = {
    FREE: ('_rjem_sdallocx', 0x635de30), CLEANUP: ('panic_in_cleanup', 0x1680cab),
    0x64df480: ('_rjem_malloc', 0x6355830), 0x64df490: ('handle_alloc_error', 0x141e251),
    0x64df730: ('panicking5panic', 0x1680e60), 0x64df770: ('expect_failed', 0x1680bd0),
    0x64df570: ('slice_index_fail', 0x16817e0), 0x64df830: ('unwrap_failed', 0x1680c10),
    0x64df568: ('memmove', None), 0x64df508: ('memcpy', None),
}
MESSAGES = {
    0x7c624d: b'Out of bounds access', 0x4585c0: b'assertion failed: idx < CAPACITY',
    0x797e1d: b'assertion failed: edge.height == self.node.height - 1',
    0x797df5: b'assertion failed: src.len() == dst.len()',
    0x797d67: b'assertion failed: edge.height == self.height - 1',
}
DIRECT = {
    0x454b6a0: 'insert_mut', VACANT: 'insert_entry', RECURSE: 'insert_recursing',
    DROP_A: 'drop_in_place', DROP_B: 'drop_in_place', PAIR: 'drop_in_place',
    0x458c6e0: 'vec_deque', 0x393a200: 'IntoIter',
}
DROP = [0x458c6e0, FREE, 0x393a200, FREE, RESUME]
# The recursive function has separate split, parent propagation and unwind paths.
MOVE, COPY, ALLOC = 0x64df568, 0x64df508, 0x64df480
PANIC, FAIL, OOM, UNWRAP = 0x64df730, 0x64df570, 0x64df490, 0x64df830
EDGES = {
    ENTRY: [0x454b6a0, VACANT, 0x7c624d, 0x647dc88, 0x64df770],
    VACANT: [RECURSE, ALLOC, OOM, 0x4585c0, 0x6465080, PANIC, DROP_A, CLEANUP,
             DROP_B, RESUME, CLEANUP],
    RECURSE: [MOVE, MOVE, ALLOC, COPY, MOVE, MOVE, MOVE, MOVE, ALLOC, COPY, COPY, MOVE,
              MOVE, MOVE, ALLOC, 0x797e1d, 0x6465158, PANIC, 0x6465128, FAIL, 0x6465140,
              FAIL, OOM, 0x797df5, 0x6465110, PANIC, 0x6465128, FAIL, OOM, 0x6465068,
              UNWRAP, OOM, 0x64650c8, UNWRAP, 0x6465098, 0x797d67, 0x64650b0, 0x4585c0,
              PANIC, FREE, DROP_A, CLEANUP, DROP_A, CLEANUP, DROP_A, FREE, DROP_A,
              CLEANUP, CLEANUP, DROP_A, CLEANUP, PAIR, FREE, DROP_A, RESUME, CLEANUP, CLEANUP],
    DROP_A: DROP, DROP_B: DROP, PAIR: DROP,
}


def location(im, addr):
    return v.meaning(im.data, im.sections, im.dynamic, im.symbols, 2, addr)


def field(node, probe, text, syms, mapping, pc, t, a):
    kind, add, idx = text[pc]
    name = syms.get_symbol(idx).name
    require(mapping.setdefault(t, a) == a, 'split link')
    row = dict(type=kind, addend=add, symbol=name, target_va=t, probe_va=a, width=4)
    if t in GOT:
        role, fn = GOT[t]
        require((kind, add) == (9, -4) and name.endswith(role), 'GOT relocation')
        if fn is None:
            require(node.dynamic[t] == probe.dynamic[a] == role == name, 'import')
        else:
            require(node.dynamic[t] == hex(fn) and fn in node.frames
                    and int(probe.dynamic[a], 16) == syms.get_symbol(idx)['st_value'], 'GOT function')
            row.update(function=fn)
    elif t == RESUME:
        require((kind, add, name) == (4, -4, '_Unwind_Resume'), 'PLT32')
        row.update(target_slot=resume(ELFFile(io.BytesIO(node.data)), node.read, t),
                   probe_slot=resume(ELFFile(io.BytesIO(probe.data)), probe.read, a))
    elif t in DIRECT:
        pc_rela(text, syms, pc, a-pc-4, 4)
        symbol, size = probe.symbols[a]
        require(DIRECT[t] in symbol and size == probe.frames[a]['end']-a, 'callee')
        if t in (DROP_A, DROP_B, PAIR):
            require('Record$LT$node115_error_drop..Payload$C$base..Digest$C$base..Address' in symbol
                    and ('EventKey' in symbol) == (t == PAIR), 'drop type')
        row.update(helper=symbol, node_size=node.frames[t]['end']-t, probe_size=size)
    else:
        pc_rela(text, syms, pc, a-pc-4, 2)
        if t in MESSAGES:
            b = MESSAGES[t]
            require(node.read(t, len(b)) == probe.read(a, len(b)) == b, 'literal')
            row.update(message=b.decode())
        else:
            left, right = location(node, t), location(probe, a)
            if t == 0x647dc88:
                require((left, right) == ('base/src/l1_map/entry.rs:64:17', 'base.rs:175:63'),
                        'caller location gap')
            else:
                require(left == right and '/library/alloc/src/collections/btree/' in left,
                        'Rust location')
            row.update(node_location=left, probe_location=right)
    return row


def examine(node, data):
    probe = Image(data, False)
    text, syms = relocs(ELFFile(io.BytesIO(data)), 'text')
    c, = [a for a, (s, _) in probe.symbols.items() if s == 'a368d380']
    # First or_default after entry of the event key. The second is for the payload.
    targets = sorted((q, a) for a, (s, _) in probe.symbols.items() if s.endswith('10or_default')
                     for q in calls(probe, c, a))
    require(len(targets) == 2 and calls(node, TRACKER, ENTRY) == [0x368dc91], 'tracker calls')
    q, a = targets[0]
    pc_rela(text, syms, q+1, a-q-5, 4)
    mapping = {ENTRY: a}
    rows = []
    for t, refs in EDGES.items():
        a = mapping[t]
        size = node.frames[t]['end'] - t
        require(size == probe.symbols[a][1] == probe.frames[a]['end']-a, 'extent')
        x, y = node.read(t, size), probe.read(a, size)
        offsets = sorted(k-a for k in text if a <= k < a+size)
        fields = []
        for o, dst in zip(offsets, refs, strict=True):
            require(destination(x, t, o) == dst, 'node edge')
            info = field(node, probe, text, syms, mapping, a+o, dst, destination(y, a, o))
            fields.append(dict(offset=o, **info))
        metrics = validate(y, x, a, t, fields)
        left, right = node.extract(t, size, fields), probe.extract(a, size, fields)
        for key in ['frame', 'common'] + (['table'] if left['lsda'] else []):
            u, w = [checked(r, key, bytes.fromhex(r[key])) for r in (left, right)]
            require(u == w, 'CFI or LSDA')
        reject(validate, y[:-1], x, a, t, fields)
        for j, r in enumerate(fields):
            reject(validate, y, x, a, t, fields[:j]+fields[j+1:])
            for side in ('target_va', 'probe_va'):
                bad = fields.copy()
                bad[j] = dict(r, **{side: r[side]+1})
                reject(validate, y, x, a, t, bad)
        if t == VACANT:
            require(size == 523 and calls(node, ENTRY, VACANT) == [0x3f16619], 'vacancy')
            for i in range(size):
                bad = bytearray(y)
                bad[i] ^= 1
                reject(validate, bad, x, a, t, fields)
            body = y
        rows.append(dict(node=left, probe=right, symbol=probe.symbols[a][0],
                         start=t, end=t+size, source_offset=0 if t == VACANT else None,
                         target_sha256=digest(x), source_body_sha256=digest(y),
                         source=y.hex(), relocations=fields, comparison=metrics))
    require(mapping[DROP_A] != mapping[DROP_B], 'cleanup twins')
    return body, dict(target_sha256=v.SHA, tracker=TRACKER, site=0x368dc91, probe=c,
                      probe_site=q, probe_extent=probe.symbols[c][1], records=rows)


def register(record, body):
    rel = HERE.relative_to(ROOT)
    doc, binary = str(rel/'records.json'), str(rel/'vacancy.bin')
    r = record['records'][1]
    require(r['node']['start'] == VACANT and digest(body) == r['source_body_sha256'], 'index')
    window = dict(id='node115-i3917-bridge-event-vacancy-370d730', component='bridge',
                  target='node115', dependency='rust-alloc', start=VACANT, end=0x370d93b,
                  target_body_sha256=r['target_sha256'],
                  label='BTreeMap vacant event insertion in deposit tracker (0x370d730)',
                  evidence=doc, source_kind='rustc 1.95.0 linked ThinLTO bridge tracker probe',
                  source=dict(path=binary, encoding='binary', length=len(body), offset=0,
                              body_sha256=digest(body)),
                  boundary_basis='Complete #115 FDE, LSDA, direct call from Entry::or_default and linked Rust symbol',
                  relocations=dict(path=doc, pointer=['records', 1, 'relocations']))
    hits = [w for w in load()['windows'] if w['target'] == 'node115'
            and w['start'] < window['end'] and VACANT < w['end']]
    require(not hits or hits == [window], 'overlap')
    upsert_windows([window], shard='research/byte-windows/dep-rust-alloc-02.json',
                   evidence={doc: digest((ROOT/doc).read_bytes()), binary: digest(body)})


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--write', action='store_true')
    parser.add_argument('--register', action='store_true')
    args = parser.parse_args()
    data = (ROOT/'artifacts/node/115/hl-node').read_bytes()
    require(digest(data) == v.SHA, 'target')
    node = Image(data, True)
    with tempfile.TemporaryDirectory(dir=ROOT/'work') as d:
        body, record = examine(node, build(Path(d)/'first'))
        require((body, record) == examine(node, build(Path(d)/'second')), 'build drift')
    raw = json.dumps(record, indent=1, sort_keys=True)+'\n'
    doc, source = HERE/'records.json', HERE/'vacancy.bin'
    if args.write:
        doc.write_text(raw)
        source.write_bytes(body)
    require(doc.read_text() == raw and source.read_bytes() == body, 'record drift')
    if args.register:
        register(record, body)
    print('RE-010 #3917 Linux x86-64 hl-node #115', v.SHA)
    print('Two linked builds, first or_default at', hex(record['site']), hex(record['probe_site']))
    for row in record['records']:
        r = row['comparison']
        print(hex(row['node']['start']), hex(row['node']['end']), r['raw_equal_bytes'], '/',
              r['bytes'], 'raw equal,', r['equal_non_relocation_bytes'], 'equal outside',
              len(row['relocations']), 'RELA fields')
    print('Rejected 523 insertion flips, six truncations, each omitted field and both redirected ends.')


if __name__ == '__main__':
    main()
