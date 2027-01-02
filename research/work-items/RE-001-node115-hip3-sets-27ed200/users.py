"""RE-001 #3906. Compare the set-valued sequence readers without executing the node."""
import argparse
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-001-node115-spot-pmr-27dc7f0'))
from sets import JSON, RESUME, SLOTS, bindings, c, check_helpers, edge, fde_extents, imports, lea, sha, unwind
from levels import BYTE

NEXT, DROP = 0x2447f90, 0x246e3a0
HIP = 'map_rows::Hip3DeployAction'
CASES = {
    0x27ed200: (807, 0x2d1c6e0, 0x2d1c7d1, 0x1dd76e0, JSON, 0x27ed377, 0x27ed3f6),
    0x2811220: (959, 0x1b56d40, 0x1b57238, 0x2651c90, BYTE, 0x2811477, 0x2811503),
}


def anchors(t):
    edge(t, 0x1af49d0, 0x1af500e, 0x1b56d40)
    edge(t, 0x1f69af0, 0x1f6a2b6, 0x2d1c6e0)
    fields = b'sub_deployersstruct Hip3Schema with 7 elements'
    if not (t.read(lea(t, 0x1af73ff), len(fields)) == fields):
        raise AssertionError()
    if not (t.read(lea(t, 0x1f6b4d9)+15, len(fields)) == fields):
        raise AssertionError()
    if not (t.read(0x2811241, 6) == bytes.fromhex('483d') + struct.pack('<I', (1<<20)//32)):
        raise AssertionError()
    if not (t.read(0x27ed2ad, 2) == bytes.fromhex('3c18')):
        raise AssertionError()
    if not (t.read(0x642e2b8+8, 16) == struct.pack('<QII', 64, 1096, 17)):
        raise AssertionError()
    if not (t.read(t.rel[0x642e2b8], 64).endswith(b'serde_core/src/de/value.rs')):
        raise AssertionError()
    for chain in [
        (0x1dd76e0, 0x1dd78c2, 0x1e33050, 0x1e333e6, NEXT),
        (0x1dd76e0, 0x1dd77ef, 0x2cec1a0, 0x2cec21c, 0x1e238b0, 0x1e23979, 0x2ba5930),
        (0x2cec1a0, 0x2cec27a, 0x1dec2e0, 0x1dec38f, 0x2ba5930),
        (0x2cec1a0, 0x2cec419, 0x2bc6c60, 0x2bc6cdc, 0x1e200c0, 0x1e20189, 0x2ba4030),
        (0x2bc6c60, 0x2bc6d3a, 0x1df03f0, 0x1df049f, 0x2ba4030),
    ]:
        for i in range(0, len(chain)-1, 2):
            edge(t, *chain[i:i+3])
        print('chain', *map(hex, chain))


def names(t, deps):
    targets = {0x2ba5930: (HIP, 0x2ba5c34, 17), 0x2ba4030: ('map_rows::StarAction', 0x2ba4176, 8)}
    t.bylen.clear()
    for a in targets:
        t.bylen[t.fde[a]-a].append(a)
    found = c.candidates(t, deps, 'map_rows')
    for a, (key, site, count) in targets.items():
        [(obj, fn)] = found[a]
        if not (key in c.demangle([fn[0]])[0] and 'visit_str' in fn[0]):
            raise AssertionError()
        body = fn[1]
        result = c.byte_progress.compare(body, t.read(a, len(body)), c.rows_for(fn))
        counts, bad, _ = c.operand_check(t, obj, fn, a)
        if not (not bad and result['relocation_qualified'] and counts['jump-table'] == 1):
            raise AssertionError()
        table = lea(t, site)
        [(sym, add)] = [(sym, add) for off, _, sym, add in fn[2] if a+off == site+3]
        section, base, size = obj.referent(sym, add + 4)
        if not (size == count * 16):
            raise AssertionError()
        variants = []
        for i in range(count):
            offset = base + 16*i
            kind, text, bias = obj.relocs[section][offset]
            if not (kind == 1):
                raise AssertionError()
            sec, start, _ = obj.referent(text, bias)
            length, = struct.unpack_from('<Q', obj.bytes(section), offset+8)
            slot = table + 16*i
            if not (struct.pack('<Q', length) == t.read(slot+8, 8)):
                raise AssertionError()
            name = t.read(t.rel[slot], length)
            if not (obj.bytes(sec)[start:start+length] == name):
                raise AssertionError()
            variants.append(name.decode())
        print('names', hex(table), *variants)
        print('visit_str', hex(a), len(body), sha(body), 'raw', result['raw_equal_bytes'],
              'non-reloc', result['equal_non_relocation_bytes'], 'fields', len(fn[2]))
    for pc, label in [(0x2ba59ee, b'setDeployerFees'), (0x2ba5acb, b'setFeeScale')]:
        if not (t.read(pc+2, 8) == label[:8] and t.read(pc+15, 8) == label[-8:]):
            raise AssertionError()
    if not (t.read(0x2ba5a09, 1) == b'\xe9'):
        raise AssertionError()
    if not (0x2ba5a0e + struct.unpack('<i', t.read(0x2ba5a0a, 4))[0] == 0x2ba5ae6):
        raise AssertionError()
    if not (t.read(0x2ba5ae6, 13) == bytes.fromhex('4809cf0f8544010000c6400109')):
        raise AssertionError()


def run(args, packet, cases, key, grow, build, vector, anchors):
    item = 'alt_state_decode::User'
    pair = key + ', alloc::collections::btree::set::BTreeSet<' + item + '>'
    SLOTS[grow] = 0x43bbe20
    t = c.Target()
    print('node115', c.SHA)
    imports(t)
    anchors(t)
    edge(t, DROP, 0x246e416, NEXT)
    if not (t.read(0x2447fd0, 7) == bytes.fromhex('0fb78fe6000000')):
        raise AssertionError()
    if not (t.read(0x244808a, 5) == bytes.fromhex('be48010000')):
        raise AssertionError()
    if not (t.read(0x5f7454, 13) == b'duplicate key'):
        raise AssertionError()
    frames = {f['start']: f for f in fde_extents.eh_frame_records(t.raw)[1]}
    objects = [c.Obj(p) for p in c.objects(args.deps, 'map_rows')]
    pool, rows, symbols = bytearray(), [], {}
    for a, (size, caller, site, reader, access, tree, step) in cases.items():
        edge(t, caller, site, a)
        [(obj, fn)] = [(obj, fn) for obj in objects for fn in obj.funcs
                       if 'MapVisitor' in fn[0] and 'visit_seq' in fn[0] and len(fn[1]) == size]
        name = c.demangle([fn[0]])[0]
        if not (name.startswith(f'<small_map::de::MapVisitor<{pair}>') and access in name):
            raise AssertionError()
        if not (frames[a]['end'] == t.fde[a] == a + size):
            raise AssertionError()
        counts, bad, literals = c.operand_check(t, obj, fn, a)
        if not (not bad and b'duplicate key' in literals):
            raise AssertionError()
        target, body = t.read(a, size), fn[1]
        free, panic = 0x64df4a0, 0x64df4c0
        if access == BYTE:
            want = [0x64df480, 0x64df498, reader, grow, build, NEXT, free, 0x5f7454, 0x18bdb30,
                    0x642e2b8, 0x64df520, DROP, panic, vector, panic, DROP, free, RESUME, panic]
        else:
            want = [grow, reader, NEXT, free, build, 0x5f7454, 0x2e322d0, DROP, panic,
                    vector, panic, DROP, RESUME, free, RESUME, panic]
        rel = bindings(t, obj, fn, a, target, want)
        for r, dst in zip(rel, want, strict=True):
            if dst in (reader, grow, build, NEXT, DROP, vector):
                symbol = r['symbol']
                if not ((item if dst in (NEXT, DROP) else pair) in symbol):
                    raise AssertionError()
                if not (symbols.setdefault(dst, symbol) == symbol):
                    raise AssertionError()
        comp = c.byte_progress.compare(body, target, rel)
        if not (comp['relocation_qualified']):
            raise AssertionError()
        if not (t.read(tree, 5) in (bytes.fromhex('488b4c0308'), bytes.fromhex('488b4c0508'))):
            raise AssertionError()
        if not (t.read(step, 4) == bytes.fromhex('4983c620')):
            raise AssertionError()
        for off in [0, tree+4-a, step+3-a] + ([0x23] if access == BYTE else []):
            changed = bytearray(target)
            changed[off] ^= 1
            if not (not c.byte_progress.compare(body, changed, rel)['relocation_qualified']):
                raise AssertionError()
        changed = bytearray(target)
        changed[rel[want.index(build)]['offset']] ^= 1
        if not (c.byte_progress.compare(body, changed, rel)['relocation_qualified']):
            raise AssertionError()
        try:
            bindings(t, obj, fn, a, changed, want)
        except AssertionError:
            pass
        else:
            raise AssertionError('redirected builder accepted')
        eh = unwind(t, obj, fn, frames[a])
        rows.append(dict(start=a, end=t.fde[a], caller=hex(caller), call_site=hex(site),
                         component='foundation', dependency=None, rust_symbol=name,
                         symbol=f'SmallMap<{pair}>::visit_seq layout probe ({access})',
                         body_sha256=sha(body), target_body_sha256=sha(target), offset=len(pool),
                         raw_equal_bytes=comp['raw_equal_bytes'], comparison=comp,
                         operands=dict(counts), relocations=rel, unwind=eh))
        print(hex(a), hex(t.fde[a]), hex(site), access, size, 'raw', comp['raw_equal_bytes'],
              'non-reloc', comp['equal_non_relocation_bytes'], 'fields', len(rel),
              'LSDA', len(eh['lsda_hex'])//2)
        pool.extend(body)
    required = [NEXT, DROP, vector, SLOTS[grow]]
    if key == HIP:
        required.extend([0x1dd76e0, 0x2651c90])
        names(t, args.deps)
    check_helpers(t, objects, symbols, item, required)
    doc = dict(target_sha256=c.SHA, crate='map_rows', windows_total=len(rows),
               bytes_total=len(pool), raw_equal_bytes=sum(w['raw_equal_bytes'] for w in rows),
               unique_bodies=len({w['body_sha256'] for w in rows}), windows=rows)
    print('total', len(pool), 'raw', doc['raw_equal_bytes'], 'pool sha256', sha(pool))
    print('CFI, LSDA, opcode, value offset, stride and builder controls passed')
    for filename, data in [('bodies.bin', pool), ('census.json', (json.dumps(doc, indent=2)+'\n').encode())]:
        if args.write:
            (packet / filename).write_bytes(data)
        else:
            if not ((packet / filename).read_bytes() == data):
                raise AssertionError(filename)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('deps', type=Path)
    parser.add_argument('--write', action='store_true')
    run(parser.parse_args(), HERE, CASES, HIP, 0x64e6700, 0x2da2f60, 0x2779c40, anchors)
