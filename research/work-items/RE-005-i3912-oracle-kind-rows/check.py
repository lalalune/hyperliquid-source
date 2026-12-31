"""RE-005 #3912. The buffered readers of Vec<SetGlobalOracleKindMap> at 0x2682720 and 0x2685030.

check.py                        replay comparison.json and bodies.bin against the target
check.py --build A B [--write]  read two builds (they must agree), compare, then replay
check.py --control DIR          list how the readers of another build differ
check.py --register             write the windows to the action-wire shard

Object reading, helper collection and registration come from ../RE-005-i3912-buffered-dex-vote-match/check.py.
"""
import collections
import importlib.util
import json
from pathlib import Path
import struct

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('buffered_readers', HERE.parent / 'RE-005-i3912-buffered-dex-vote-match/check.py')
M = importlib.util.module_from_spec(spec)
spec.loader.exec_module(M)
R, U = M.R, M.U
M.HERE, M.REL, M.PREFIX = HERE, HERE.relative_to(R.ROOT).as_posix(), 'node115-aw-oracle-kind-rows-'
# start: (type name passed to deserialize_newtype_struct, error type, name of the caller, address of the caller)
M.READERS = READERS = {
    0x2682720: ('SetGlobalOracleKindMap', 'rmp_serde', 'deserialize_seq', 0x1fed6f0),
    0x2685030: ('SetGlobalOracleKindMap', 'serde_json', 'deserialize_seq', 0x1fe94a0),
}
ERRORS = {'rmp_serde': ('rmp_serde..decode', 847), 'serde_json': ('serde_json..error', 812)}
GROW = 0x43bc3d0


def pick(build, start):
    """The visit_seq instance that passes the type name to the newtype reader of this error type."""
    name, error = READERS[start][:2]
    rows = []
    for row in build.functions:
        if 'VecVisitor' not in row[0] or not row[0].split('17h')[-2].endswith('visit_seq'):
            continue
        if not any(k == 'bytes' and v == name.encode().hex() for _, (k, v) in row[2]):
            continue
        reader, = {v for _, (k, v) in row[2] if k == 'symbol' and 'deserialize_newtype_struct' in v}
        # Both readers have the same source; the error type shows in what the newtype reader calls.
        if body_error(build, build.named[reader][0]) == error:
            rows.append(row)
    assert len(rows) == 1, (hex(start), [(r[0], len(r[1])) for r in rows])
    return rows[0]


def body_error(build, row, depth=4):
    """The error type named by the first callee below a function that names one."""
    level = [row]
    for _ in range(depth):
        names = {v for r in level for _, (k, v) in r[2] if k == 'symbol'}
        found = {e for e, (path, _) in ERRORS.items() for n in names if path in n}
        if found:
            assert len(found) == 1
            return found.pop()
        level = [build.named[n][0] for n in sorted(names) if n in build.named]
    raise AssertionError(row[0])


M.pick = pick


def check(document, blob):
    image, frames = R.Image(R.NODE.read_bytes()), U.Frames(M.D.read_target(R.NODE.read_bytes()))
    stored = R.unpack(document)
    assert [r['start'] for r in stored] == sorted(READERS)
    print('node #115', R.SHA)
    print('totals', json.dumps(R.measure(image, stored, blob), sort_keys=True))
    names = collections.defaultdict(set)
    for r in stored:
        start, size = r['start'], r['end'] - r['start']
        name, error, _, caller = READERS[start]
        body, target, fields = blob[r['source_offset']:][:size], image.body(start), r['relocations']
        meta, frame = document['unwind'][hex(start)], frames.get(start)
        assert frame['size'] == size == ERRORS[error][1]
        assert U.compare(frame, frames.read, *(bytes.fromhex(meta[k]) for k in ('cie', 'cfi', 'lsda'))) == 0
        result = R.compare(body, target, fields)
        assert result['relocation_qualified'] and M.masked_equal(body, target, fields)
        texts = [w[1] for w in r['refers'] if w[0] == 'bytes']
        assert texts == [name.encode().hex()]
        for f, w in zip(fields, r['refers'], strict=True):
            assert f['addend'] == -4 and f['width'] == 4 and body[f['offset']:f['offset'] + 4] == bytes(4)
            assert R.refers(image, start, f['offset'], w) is not False
            if w[0] == 'symbol':
                where = image.operand(start, f['offset'])
                names[w[1]].add(image.pointers.get(where, 'import') if f['kind'] == R.GOTPCREL else where)
                if 'grow_one' in w[1]:
                    assert f['kind'] == R.GOTPCREL and image.pointers[where] == GROW
        code = image.body(caller)
        sites = [i for i in range(len(code) - 4) if code[i] == 0xe8 and image.operand(caller, i + 1) == start]
        assert len(sites) == 1
        for off, (raw, links) in meta['constants'].items():
            at = image.operand(start, int(off))
            assert raw == 'location'
            length, line, column = struct.unpack('<QII', image.at(at + 8, 16))
            assert [line, column] == links[1:] and image.at(image.pointers[at], length).decode().endswith('/' + links[0])
        for i in range(size):
            changed = body[:i] + bytes([body[i] ^ 1]) + body[i + 1:]
            assert M.masked_equal(changed, target, fields) == any(f['offset'] <= i < f['offset'] + 4 for f in fields)
        assert not R.compare(body, target, fields[1:])['relocation_qualified']
        assert not M.masked_equal(body, image.at(start + 1, size), fields)
        assert not M.masked_equal(body, image.at(start, size + 1), fields)
        print(f"{start:#x}..{r['end']:#x} {name} {error} call {caller + sites[0]:#x} FDE {frame['fde']:#x} LSDA {frame['lsda']:#x} "
              f"target {R.digest(target)} body {R.digest(body)} raw {result['raw_equal_bytes']} "
              f"fixed {result['equal_non_relocation_bytes']}/{size - 4 * len(fields)} fields {len(fields)}")
    # No target address may stand for two different names.
    by_address = {}
    for name, where in names.items():
        for a in where - {'import'}:
            assert by_address.setdefault(a, name) == name, (a, name)
    equal = 0
    for address, h in sorted(document['helpers'].items()):
        a, body = int(address, 16), bytes.fromhex(h['body'])
        target = image.body(a)
        if M.masked_equal(body, target, h['relocations']) and all(
                R.refers(image, a, f['offset'], w) is not False for f, w in zip(h['relocations'], h['refers'])):
            equal += 1
        else:
            print('helper differs in this build', address, h['symbol'][-60:], len(body), len(target))
    print('helpers equal outside relocations', equal, 'of', len(document['helpers']))


plain = M.register


def register(document):
    plain(document)
    # rebuild.py knows a type only from an expectation string. Here the literal is the newtype name.
    rows = {}
    for w in json.loads(R.SHARD.read_text())['windows']:
        if w['id'].startswith(M.PREFIX):
            name, error, _, caller = READERS[w['start']]
            w['component'] = 'action-wire'
            w['label'] = f'Vec<{name}> visitor of the buffered reader for {error} errors, called at {caller:#x}'
            rows[w['id']] = w
    M.replace_windows(R.ROOT, rows)


M.check, M.register = check, register

if __name__ == '__main__':
    M.main()
