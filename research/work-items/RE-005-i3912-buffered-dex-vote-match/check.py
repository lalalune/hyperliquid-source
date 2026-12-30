"""RE-005 #3912. Compare the buffered VoteGlobalAction readers of a build with node #115.

check.py                      replay comparison.json and bodies.bin against the target
check.py --build A B [--write]  read two builds (they must agree), compare, then replay
check.py --control DIR        list how the readers of another build differ
check.py --register           write the windows to the action-wire shard
"""
import argparse
import collections
import importlib.util
import io
import json
import re
import runpy
import struct
from pathlib import Path

from elftools.elf.elffile import ELFFile

if not __debug__:
    raise SystemExit('assertions required')
HERE = Path(__file__).resolve().parent
PACKETS = Path('research/work-items')
spec = importlib.util.spec_from_file_location('decoders', PACKETS / 'RE-010-alt-action-deserializers/rebuild.py')
R = importlib.util.module_from_spec(spec)
spec.loader.exec_module(R)
from byte_windows_io import replace_windows  # noqa: E402  (rebuild.py puts tools/ on the path)
unwind = runpy.run_path(str(PACKETS / 'RE-010-node115-error-drop-copies/verify.py'))
U, D, OBJ = unwind['u'], unwind['d'], unwind['last']
REL = HERE.relative_to(R.ROOT).as_posix()
PREFIX = 'node115-aw-buffered-dex-vote-'
VOTE = 'struct variant VoteGlobalAction::SetPerpDex%s with %d elements'
READERS = {
    0x3adbc20: ('TransferLimits', 3, 'rmp_serde'), 0x3b1cc30: ('TransferLimits', 3, 'serde_json'),
    0x3b23030: ('OpenInterestSzCapPerPerp', 2, 'rmp_serde'), 0x3b019d0: ('OpenInterestSzCapPerPerp', 2, 'serde_json'),
    0x3b26da0: ('OpenInterestCap', 2, 'rmp_serde'), 0x3ac23f0: ('OpenInterestCap', 2, 'serde_json'),
    0x3aeef40: ('DailyPxRange', 2, 'rmp_serde'), 0x3afb0b0: ('DailyPxRange', 2, 'serde_json'),
    0x3ad8650: ('MaxNUsersWithPositions', 2, 'rmp_serde'), 0x3b179b0: ('MaxNUsersWithPositions', 2, 'serde_json'),
}
# The two dispatchers named by RE-005-i3912-dex-vote-readers: one per error type.
CALLERS = {'rmp_serde': 0x4689590, 'serde_json': 0x4684ce0}


class Build:
    """Functions of the ELF objects in one directory, with constants resolved across objects."""

    def __init__(self, folder):
        shared, rows = {}, []
        for path in sorted(folder.glob('*.o')):
            if path.read_bytes()[:4] == b'\x7fELF':
                found, data = R.read_object(path)
                shared.update(data)
                rows += [(name, body, ops, path) for name, body, ops in found]
        self.functions = [(n, b, [(f, shared[w[1]](f['addend']) if w[0] == 'symbol' and f['kind'] == R.PC32 and w[1] in shared
                                   else w) for f, w in ops], p) for n, b, ops, p in rows]
        self.named = collections.defaultdict(list)
        for row in self.functions:
            self.named[row[0]].append(row)


def expectation(start):
    name, count, _ = READERS[start]
    return (VOTE % (name, count)).encode().hex()


def pick(build, start):
    """The build's reader with this expectation string and error type, whatever its size."""
    text, error = expectation(start), READERS[start][2]
    # The error type shows in the calls to its own serde Error methods. Drop glue shared by both types does not count.
    method = {'rmp_serde': 'rmp_serde..decode', 'serde_json': 'serde_json..error'}[error] + '..Error$u20$as$u20$serde_core'
    rows = []
    for row in build.functions:
        texts = [t for _, (k, v) in row[2] if k == 'strings' for t in v]
        calls = ' '.join(v for _, (k, v) in row[2] if k == 'symbol')
        if text in texts and 'VariantDeserializer' in row[0] and method in calls:
            rows.append(row)
    assert len(rows) == 1, (hex(start), [r[0] for r in rows])
    return rows[0]


def defined(folder, name):
    """The object that defines a constant ThinLTO shared between units."""
    found = []
    for path in sorted(folder.glob('*.o')):
        raw = path.read_bytes()
        if raw[:4] == b'\x7fELF' and name.encode() in raw:
            elf = ELFFile(io.BytesIO(raw))
            table = elf.get_section_by_name('.symtab')
            found += [(elf, table, s) for s in table.get_symbol_by_name(name) or () if isinstance(s['st_shndx'], int)]
    assert len(found) == 1, name
    return found[0]


def constants(row):
    """Vtables and panic locations: raw bytes and what their pointers name, read from the object."""
    name, _, ops, path = row
    unit = ELFFile(io.BytesIO(path.read_bytes()))
    names = unit.get_section_by_name('.symtab')
    sym, = [s for s in names.iter_symbols() if s.name == name and s['st_shndx'] != 'SHN_UNDEF']
    relocs = {r['r_offset'] - sym['st_value']: r for r in
              unit.get_section_by_name('.rela' + unit.get_section(sym['st_shndx']).name).iter_relocations()}
    out = {}
    for field, (kind, _) in ops:
        if kind != 'data':
            continue
        rel = relocs[field['offset']]
        elf, table, obj = unit, names, names.get_symbol(rel['r_info_sym'])
        assert rel['r_addend'] == -4
        if obj['st_shndx'] == 'SHN_UNDEF':
            elf, table, obj = defined(path.parent, obj.name)
        assert isinstance(obj['st_shndx'], int)
        section = elf.get_section(obj['st_shndx'])
        size = obj['st_size'] or section.data_size - obj['st_value']
        raw, links = section.data()[obj['st_value']:obj['st_value'] + size], {}
        for r in elf.get_section_by_name('.rela' + section.name).iter_relocations():
            at = r['r_offset'] - obj['st_value']
            if 0 <= at < size:
                to = table.get_symbol(r['r_info_sym'])
                assert r['r_info_type'] == R.ABS64
                if to['st_info']['type'] == 'STT_FUNC' or not isinstance(to['st_shndx'], int):
                    links[str(at)] = ['function', to.name]
                else:
                    text = elf.get_section(to['st_shndx']).data()[to['st_value'] + r['r_addend']:]
                    links[str(at)] = ['bytes', text[:struct.unpack_from('<Q', raw, at + 8)[0]].hex()]
        if size == 24 and links.get('0', [''])[0] == 'bytes':
            # A panic location. The directory depends on the checkout and #115 has no version in the crate directory,
            # so keep crate, file, line and column.
            source = re.sub(r'^([\w-]+?)-[\d.]+/', r'\1/', bytes.fromhex(links['0'][1]).decode().rsplit('/vendor/', 1)[1])
            out[str(field['offset'])] = ['location', [source, *struct.unpack_from('<II', raw, 16)]]
        else:
            out[str(field['offset'])] = [raw.hex(), links]
    return out


def collect(folder):
    build, image = Build(folder), R.Image(R.NODE.read_bytes())
    rows = {start: pick(build, start) for start in READERS}
    records, blob = R.records(image, {a: (r[:3], 'literals') for a, r in rows.items()}, b'')
    document, helpers, meta = R.pack(records), {}, {}

    def helper(address, symbol, path):
        options = build.named[symbol]
        mine = [r for r in options if r[3] == path] or options
        assert all((r[1], r[2]) == (mine[0][1], mine[0][2]) for r in mine), symbol
        body, ops = mine[0][1:3]
        entry = dict(symbol=R.short(symbol), body=body.hex(), relocations=[f for f, _ in ops],
                     refers=[[k, R.short(v) if k == 'symbol' else v] for _, (k, v) in ops])
        assert helpers.setdefault(hex(address), entry) == entry, hex(address)

    for start, row in sorted(rows.items()):
        name, body, ops, path = row
        frame, = [f for f in U.object_frames(OBJ.Object(path.read_bytes()), {len(body)}) if f[0] == name]
        assert frame[1] == body and frame[5]
        data = constants(row)
        for off, (raw, links) in data.items():
            for at, link in links.items() if raw != 'location' else ():
                if link[0] == 'function':
                    where = image.pointers[image.operand(start, int(off)) + int(at)]
                    helper(where, link[1], path)
                    link[1] = R.short(link[1])
        meta[hex(start)] = dict(cie=frame[3].hex(), cfi=frame[4].hex(), lsda=frame[5].hex(), constants=data)
        for field, (kind, value) in ops:
            if kind == 'symbol' and value in build.named:
                where = image.operand(start, field['offset'])
                helper(image.pointers[where] if field['kind'] == R.GOTPCREL else where, value, path)
    return dict(document, helpers=helpers, unwind=meta), blob


def masked_equal(a, b, fields):
    skip = {f['offset'] + k for f in fields for k in range(4)}
    return len(a) == len(b) and all(x == y for i, (x, y) in enumerate(zip(a, b)) if i not in skip)


def check(document, blob):
    image, frames = R.Image(R.NODE.read_bytes()), U.Frames(D.read_target(R.NODE.read_bytes()))
    stored = R.unpack(document)
    assert [r['start'] for r in stored] == sorted(READERS)
    assert len({r['source_body_sha256'] for r in stored}) == len(READERS)
    print('node #115', R.SHA)
    print('totals', json.dumps(R.measure(image, stored, blob)))
    fixed_total = fields_total = 0
    names = collections.defaultdict(set)
    for r in stored:
        start, size = r['start'], r['end'] - r['start']
        body, target, fields = blob[r['source_offset']:][:size], image.body(start), r['relocations']
        meta, frame = document['unwind'][hex(start)], frames.get(start)
        assert frame['size'] == size
        assert U.compare(frame, frames.read, *(bytes.fromhex(meta[k]) for k in ('cie', 'cfi', 'lsda'))) == 0
        result = R.compare(body, target, fields)
        assert result['relocation_qualified'] and masked_equal(body, target, fields)
        texts = {v: [f['offset'] for f, w in zip(fields, r['refers']) if w == ['strings', [v]]] for v in map(expectation, READERS)}
        assert [v for v, hits in texts.items() if hits] == [expectation(start)]
        # Exactly one direct call in the dispatcher for this error type.
        caller = CALLERS[READERS[start][2]]
        code = image.body(caller)
        sites = [i for i in range(len(code) - 4) if code[i] == 0xe8 and image.operand(caller, i + 1) == start]
        assert len(sites) == 1
        for off, (raw, links) in meta['constants'].items():
            at = image.operand(start, int(off))
            if raw == 'location':
                length, line, column = struct.unpack('<QII', image.at(at + 8, 16))
                assert [line, column] == links[1:]
                assert image.at(image.pointers[at], length).decode().endswith('/z_vendor/' + links[0])
                continue
            raw = bytes.fromhex(raw)
            skip = {int(k) + i for k in links for i in range(8)}
            there = image.at(at, len(raw))
            assert all(x == y for i, (x, y) in enumerate(zip(raw, there, strict=True)) if i not in skip)
            for k, (kind, value) in links.items():
                to = image.pointers[at + int(k)]
                if kind == 'bytes':
                    assert image.at(to, len(value) // 2).hex() == value
                else:
                    names[value].add(to)
        for f, (kind, value) in zip(fields, r['refers']):
            # Jump tables sit inside a merged read-only section; R.measure has compared their entries one by one.
            assert f['addend'] == -4 or kind == 'table'
            assert f['width'] == 4 and body[f['offset']:f['offset'] + 4] == bytes(4)
            if kind == 'symbol':
                where = image.operand(start, f['offset'])
                names[value].add(image.pointers.get(where, 'import') if f['kind'] == R.GOTPCREL else where)
        # Controls: every single-byte change outside the fields, a missing field, and the neighbouring extents fail.
        for i in range(size):
            changed = body[:i] + bytes([body[i] ^ 1]) + body[i + 1:]
            assert masked_equal(changed, target, fields) == any(f['offset'] <= i < f['offset'] + 4 for f in fields)
        assert not R.compare(body, target, fields[1:])['relocation_qualified']
        assert not masked_equal(body, image.at(start + 1, size), fields)
        assert not masked_equal(body, image.at(start, size + 1), fields)
        fixed = result['equal_non_relocation_bytes']
        fixed_total, fields_total = fixed_total + fixed, fields_total + len(fields)
        print(f"{start:#x}..{r['end']:#x} {READERS[start][0]} {READERS[start][2]} call {caller + sites[0]:#x} "
              f"FDE {frame['fde']:#x} LSDA {frame['lsda']:#x} target {R.digest(target)} body {R.digest(body)} "
              f"raw {result['raw_equal_bytes']} fixed {fixed}/{size - 4 * len(fields)} fields {len(fields)}")
    print('fixed', fixed_total, 'fields', fields_total)
    # No target address may stand for two different names.
    by_address = {}
    for name, where in names.items():
        for a in where:
            if a != 'import':
                assert by_address.setdefault(a, name) == name, (a, name)
    print('names with several instances', {n[-70:]: sorted(map(hex, w)) for n, w in names.items() if len(w) > 1})
    equal, open_ = [], {}
    for address, h in sorted(document['helpers'].items()):
        a, body = int(address, 16), bytes.fromhex(h['body'])
        target = image.body(a)
        if masked_equal(body, target, h['relocations']) and all(
                R.refers(image, a, f['offset'], w) is not False for f, w in zip(h['relocations'], h['refers'])):
            equal.append(address)
        else:
            open_[address] = (h['symbol'][-60:], len(body), len(target))
    print('helpers equal outside relocations', len(equal), 'of', len(document['helpers']))
    for address, row in open_.items():
        print('helper differs in this build', address, *row)


def control(folder):
    image, build = R.Image(R.NODE.read_bytes()), Build(folder)
    for start in sorted(READERS):
        _, body, ops, _ = pick(build, start)
        target = image.body(start)
        print(f'{start:#x} {READERS[start][0]} {READERS[start][2]} compiled {len(body)} target {len(target)}',
              'equal outside relocations' if masked_equal(body, target, [f for f, _ in ops]) else 'differs')


def register(document):
    image = R.Image(R.NODE.read_bytes())
    R.REL, R.PREFIX, R.HERE = REL, PREFIX, HERE
    print('registered', *R.register(image, R.unpack(document)))
    pins = json.loads((R.ROOT / 'research/byte-windows.json').read_text(encoding="utf-8"))['evidence_sha256']
    for name in ('comparison.json', 'bodies.bin'):
        pins[f'{REL}/{name}'] = R.digest((HERE / name).read_bytes())
    replace_windows(R.ROOT, {}, pins)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--build', type=Path, nargs=2)
    ap.add_argument('--control', type=Path)
    ap.add_argument('--write', action='store_true')
    ap.add_argument('--register', action='store_true')
    args = ap.parse_args()
    js, binary = HERE / 'comparison.json', HERE / 'bodies.bin'
    if args.control:
        return control(args.control)
    if args.build:
        first, second = map(collect, args.build)
        assert first == second, 'the two builds differ'
        text = json.dumps(first[0], separators=(',', ':')) + '\n'
        if args.write:
            js.write_text(text, encoding="utf-8")
            binary.write_bytes(first[1])
        assert js.read_text(encoding="utf-8") == text and binary.read_bytes() == first[1]
    document = json.loads(js.read_text(encoding="utf-8"))
    check(document, binary.read_bytes())
    if args.register:
        register(document)


if __name__ == '__main__':
    main()
