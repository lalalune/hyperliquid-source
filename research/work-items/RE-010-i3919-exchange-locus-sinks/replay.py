"""RE-010 #3919: serializers of Locus u and nested omission tests, node #115."""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import sys

from capstone import Cs, CS_ARCH_X86, CS_MODE_64

HERE = Path(__file__).resolve().parent
ROOT = Path.cwd()
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'research/work-items/RE-008-alt-state-decoders')]
import census
import unwind_compare_115 as unwind

require = unwind.require
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
# Caller chain from Locus down to the row, then the nested writer and helper bindings.
CHAINS = [
    (0x27610b0, 0x2830040, 0x2231770, 0x2bb3ef0, 0x2756a80),
    (0x3699a90, 0x37bcd90, 0x4159f90, 0x36920c0, 0x420c850),
    (0x5674790, 0x5677e30, 0x52ce4c0, 0x548e200, 0x5184f50),
]
HELPERS = [
    (0x25e7540, 0x25e7c10, 0x231e050, 0x2245c90, 0x25e9f10, 0x226cf70),
    (0x3d4f9a0, 0x3d50540, 0x43bd910, 0x417ea10, 0x3d51450, 0x419a5c0),
    (0x57cdfd0, 0x57cee80, 0x5963a10, 0x52c85f0, 0x57cfd20, 0x52f9680),
]
MAP, ARRAY, RESERVE = 'write_map_len', 'write_array_len', 'do_reserve_and_handle'
ROLES = {
    'Tracker': [MAP, ARRAY, 'Stamp', 'collect_seq'] + [RESERVE]*4,
    'Stamp': [MAP, ARRAY, 'write_uint', 'Time', 'serialize_newtype_struct'] + [RESERVE]*4,
}


BORROW = {
    'BorrowedClock': [
        (0x27568f0, 0x2bb3ca0, [0x25e7670, 0x25e7940, 0x5f66ce, 0x25e8750, 0x25e9c70, 0x5f6edc, 0x25e8750, 0x227e960]),
        (0x5184a30, 0x548dce0, [0x57ce100, 0x57ceba0, 0x91e53f, 0x57cf860, 0x57d00b0, 0x91e568, 0x57cf860, 0x5307510]),
    ],
    'BorrowedNewtype': [
        (0x420c6c0, 0x36923b0, [0x3d4f6d0, 0x3d50270, 0x7c89f4, 0x41c6110, 0x3d517e0, 0x7c842e, 0x41c6110,
                               0x459f78, 0x41a0380]),
    ],
}
KEYS = [MAP, ARRAY, 'n', 'write_str', 'write_uint', 't', 'write_str']
ROLES['BorrowedClock'] = KEYS + ['collect_str']
ROLES['BorrowedNewtype'] = KEYS + ['Time', 'serialize_newtype_struct']
PATTERNS = dict(Tracker='take.take*.rcgu.o', Stamp='stamp/driver.driver*.rcgu.o',
                BorrowedClock='borrow/8/borrow.borrow*.rcgu.o', BorrowedNewtype='borrow/4/borrow.borrow*.rcgu.o')


def sha(b):
    return hashlib.sha256(b).hexdigest()


def extract(directory, kind):
    pattern = PATTERNS[kind]
    found = []
    for path in sorted(directory.glob(pattern)):
        obj = census.Obj(path)
        for name, body, fields, section, pos in obj.funcs:
            record = 'Stamp' if kind in BORROW else kind
            if f'..{record}$GT$9serialize17h' not in name or 'impl' not in name:
                continue
            rows = []
            for role, (x, typ, sym, add) in zip(ROLES[kind], fields, strict=True):
                symbol = sym.name or obj.sections[sym['st_shndx']].name
                require(add == -4 and body[x:x+4] == bytes(4), 'operand')
                if role in ('n', 't', 'Time'):
                    j, offset, size = obj.referent(sym, add+4)
                    require(typ == 2 and obj.bytes(j)[offset:offset+(size or len(obj.bytes(j)))] == role.encode(),
                            'data constant')
                else:
                    require(typ == 4 and role in symbol and body[x-1] == 0xe8, 'call role ' + role)
                rows.append(dict(offset=x, type=typ, addend=add, role=role, symbol=symbol))
            frame = unwind.Object(path.read_bytes()).frame(section, pos)
            require(frame and frame['range'] == len(body) and frame['lsda'] is None, 'source frame')
            found.append((name, body, rows, frame))
    require(len(found) == 1, f'{kind} candidates {len(found)}')
    return found[0]


def edges(image, chain):
    result = []
    for a, b in zip(chain, chain[1:]):
        code = image.body(a, image.frame(a)['range'])
        calls = [pc for pc, _, op, arg in Cs(CS_ARCH_X86, CS_MODE_64).disasm_lite(code, a)
                 if op == 'call' and arg == hex(b)]
        require(len(calls) == 1, f'edge {a:#x} -> {b:#x}')
        result.append([a, calls[0], b])
    return result


def expected(kind, i):
    if kind in BORROW:
        return BORROW[kind][i][2]
    m, a, reserve, seq, uint, newtype = HELPERS[i]
    pair = [CHAINS[i][-1], seq] if kind == 'Tracker' else [uint, 0x459f78, newtype]
    return [m, a, *pair] + [reserve]*4


def compare(image, compiled, kind, offset):
    name, body, fields, frame = compiled
    masks = [{k: row[k] for k in ('offset', 'type', 'addend')} for row in fields]
    masked = {row['offset']+j for row in fields for j in range(4)}
    matches = []
    for start, fde in image.fdes.items():
        if fde['end'] - start != len(body):
            continue
        raw = image.body(start, len(body))
        if all(x == y or j in masked for j, (x, y) in enumerate(zip(body, raw))):
            matches.append(start)
    column = 3 if kind == 'Tracker' else 4
    want = [r[0] for r in BORROW[kind]] if kind in BORROW else [c[column] for c in CHAINS]
    require(sorted(matches) == want, f'{kind} matches {matches}')
    observations = []
    for i, start in enumerate(sorted(matches)):
        target = image.body(start, len(body))
        actual = image.frame(start)
        status = unwind.cause(frame, actual)
        require(status in ('equal', 'padding'), 'unwind mismatch')
        baseline = census.byte_progress.compare(body, target, masks)
        require(baseline['relocation_qualified'], 'comparison')
        placed = bytearray(body)
        bindings = []
        for field, dest in zip(fields, expected(kind, i), strict=True):
            x = field['offset']
            if field['role'] in ('n', 't', 'Time'):
                data = field['role'].encode()
                at = image._offset('.rodata', dest)
                require(image.data[at:at+len(data)] == data, 'wrong name')
                end = dest + len(data)
            else:
                end = image.fdes[dest]['end']
            delta = dest - (start + x + 4)
            struct.pack_into('<i', placed, x, delta)
            require(struct.pack('<i', delta+1) != target[x:x+4], 'shifted reference')
            bindings.append([x, dest, end])
        require(placed == target, 'binding mismatch')
        for j in range(len(placed)):
            placed[j] ^= 1
            require(placed != target, 'single-byte control')
            placed[j] ^= 1
        require(placed[:-1] != target and placed + b'\0' != target, 'extent control')
        observations.append(dict(start=start, target_body_sha256=sha(target), bindings=bindings, unwind=status, target_cfa=actual["cfa"].hex(),
                                 raw_equal_bytes=baseline['raw_equal_bytes'], fde_va=actual['fde'],
                                 cie_va=actual['cie_va'], fde=image._record_bytes(actual['fde']).hex()))
        print(kind, hex(start), len(body), 'raw', baseline['raw_equal_bytes'], 'outside operands',
              len(body)-len(masked), 'frame', status, 'bindings', [hex(v) for v in expected(kind, i)])
    primary = observations[0]
    sink = 'borrowed' if kind in BORROW else 'owned'
    return dict(start=primary['start'], end=primary['start']+len(body), offset=offset,
                component='exchange', dependency=None, body_sha256=sha(body),
                target_body_sha256=primary['target_body_sha256'], raw_equal_bytes=primary['raw_equal_bytes'],
                symbol=f'Locus u {kind} Serialize with {sink} MessagePack sink', compiled=name,
                operands=fields, relocations=masks, copies=observations,
                cie=frame['cie'].hex(), cfa=frame['cfa'].hex())


def dependencies(image, directory, kind, fields):
    """Check the actual symbol bodies from each probe separately, before any sibling substitution."""
    pattern = PATTERNS[kind]
    funcs = {}
    for path in sorted(directory.glob(pattern)):
        for fn in census.Obj(path).funcs:
            funcs[fn[0]] = fn
    out = {}
    for field, va in zip(fields, expected(kind, 0), strict=True):
        role = field['role']
        if role in ('n', 't', 'Time') or role in out:
            continue
        fn = funcs[field['symbol'].removeprefix('.text.')]
        code = fn[1]
        length = image.fdes[va]['end'] - va
        raw = image.body(va, length)
        skip = [(x, 4) for x, *_ in fn[2]]
        equal = unwind.same_code(code, skip, raw)
        out[role] = dict(target=va, source_bytes=len(code), target_bytes=length,
                         source_sha256=sha(code), target_sha256=sha(raw),
                         equal_outside_fields=equal, fields=census.rows_for(fn))
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('builds', type=Path, nargs=2)
    ap.add_argument('--write', action='store_true')
    ap.add_argument('--register', action='store_true')
    args = ap.parse_args()
    require(args.builds[0].resolve() != args.builds[1].resolve(), 'distinct build directories')
    image = unwind.load_target()
    require(sha(image.data) == SHA, 'digest')
    print(HERE.name, SHA)
    calls = [edges(image, c) for c in CHAINS]
    pool, windows = bytearray(), []
    for values in BORROW.values():
        for dest, parent, _ in values:
            calls.append(edges(image, (parent, dest)))
    for kind in ('BorrowedClock', 'Stamp', 'Tracker', 'BorrowedNewtype'):
        a, b = [extract(d, kind) for d in args.builds]
        require(a == b, 'unstable compilation')
        windows.append(compare(image, a, kind, len(pool)))
        first, second = [dependencies(image, d, kind, a[2]) for d in args.builds]
        require(first == second, 'helper drift')
        windows[-1]['probe_helpers'] = first
        for role, helper in first.items():
            print(role, hex(helper['target']), helper['source_bytes'], helper['target_bytes'],
                  'equal outside fields', helper['equal_outside_fields'])
        pool += a[1]
    doc = dict(target_sha256=SHA, windows=windows, windows_total=len(windows), bytes_total=len(pool),
               raw_equal_bytes=sum(w['raw_equal_bytes'] for w in windows), calls=calls)
    for file, data in [('census.json', (json.dumps(doc, indent=1)+'\n').encode()), ('bodies.bin', pool)]:
        if args.write:
            (HERE / file).write_bytes(data)
        require((HERE / file).read_bytes() == data, 'drift ' + file)
    print('two builds agree, four representatives', len(pool), 'raw', doc['raw_equal_bytes'],
          'single-byte controls', sum(len(w['copies'])*(w['end']-w['start']) for w in windows),
          'five unregistered copies')
    census.HERE = HERE
    census.verify()
    if args.register:
        census.register()


if __name__ == '__main__':
    main()
