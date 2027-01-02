"""Node #115 backstop mode. Read both Rust ELFs and the capture as data only."""
import argparse
import importlib.util
import json
from pathlib import Path
import struct

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
SPEC = importlib.util.spec_from_file_location('wire_modify', HERE.parent /
    'RE-005-node115-wire-low-modify/verify.py')
V = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(V)
require, operand, digest = V.require, V.operand, V.digest

MODE = 'Hip3BackstopLiquidatorMode$GT$..deserialize..__Visitor'
FORMAT = 0x26a1760
DROP = 0x21d8eb0
TABLE = 0x644d230
VTABLE = 0x6427908
# size, four jump offsets, offsets by role, seed, invalid_type, seed string references
CASES = {
    0x2b959b0: (326, (44, 200, 121, 187),
        {'seed': (19,), 'jump': (31,), 'drop': (108, 177, 256),
         'unit': (302,), 'invalid': (317,)}, 0x1fa3be0, 0x21df140, (128, 228, 521, 721)),
    0x2b95cd0: (495, (47, 215, 125, 196),
        {'seed': (22,), 'jump': (34,), 'drop': (111, 185, 279),
         'unit': (325, 385, 445), 'invalid': (345, 405, 465)},
        0x1fa11f0, 0x21df0a0, (253, 450)),
}
CALLS = {'seed': 'EnumAccess$GT$12variant_seed', 'invalid': '12invalid_type',
         'drop': 'drop_in_place$LT$serde_core..private..content..Content$GT$'}


def unit(image, vt):
    require(image.read('.data.rel.ro', vt, 24) == struct.pack('<3Q', 0, 0, 1),
            'unit Expected vtable')
    fmt = image.relative[vt+24]
    code = image.body(fmt)
    require(len(code) == 25, 'formatter extent')
    V.check_field(code, 14, 2)
    require(image.read('.rodata', operand(code, fmt, 14), 4) == b'unit', 'formatter text')
    return fmt


def names(image, seed, offsets):
    if len(set(offsets)) != len(offsets):
        raise ValueError("duplicate variant-table offset")
    code = image.body(seed)
    addresses = set()
    for off in offsets:
        V.check_field(code, off, 2)
        addresses.add(operand(code, seed, off))
    require(len(addresses) == 1, 'inconsistent variant table')
    base = addresses.pop()
    for i, key in enumerate((b'e', b'x', b'd')):
        slot = base + 16*i
        require(image.read('.data.rel.ro', slot+8, 8) == struct.pack('<Q', 1)
                and image.read('.rodata', image.relative[slot], 1) == key, 'variant name')
    return base


def destinations(image, addr, body, va, target):
    size, jumps, groups, seed, invalid, refs = CASES[va]
    require(len(body) == size, 'visitor size')
    dests = {}
    for role, offsets in groups.items():
        seen = set()
        for o in offsets:
            kind = 4 if role in CALLS else 2
            V.check_field(body, o, kind)
            dst = operand(body, addr, o)
            seen.add(dst)
            dests[o] = role, kind, dst
        require(len(seen) == 1, 'different destinations for repeated role')
        dst = seen.pop()
        if target:
            expected = dict(seed=seed, invalid=invalid, drop=DROP, unit=VTABLE,
                            jump=0x607630 if size == 326 else 0x607640)
            require(dst == expected[role], 'wrong #115 destination')
        if role == 'jump':
            offsets = struct.unpack('<4i', image.read('.rodata', dst, 16))
            require(tuple(dst+delta-addr for delta in offsets) == jumps, 'jump targets')
        elif role == 'unit':
            fmt = unit(image, dst)
            require(not target or fmt == FORMAT, 'unit formatter')
        elif role == 'seed':
            table = names(image, dst, refs)
            require(not target or table == TABLE, 'variant table')
    return dests


def match_helper(elf, relas, node, source, target):
    left, right = elf.body(source), node.body(target)
    fields = [dict(offset=a-source, width=4, kind=i & 0xffffffff, addend=h)
              for a, i, h in relas if source <= a < source+len(left)]
    require(len(left) == len(right) and V.compare(left, right, fields)['relocation_qualified'],
            'different helper')
    return dict(linked=hex(source), target=hex(target), size=len(left),
                target_sha256=digest(right), linked_sha256=digest(left))


def linked_edges(start, body, va, elf, fields, right):
    left = destinations(elf, start, body, va, False)
    require(fields.keys() == left.keys(), 'RELA set')
    rows, edges = [], []
    for off, (kind, (symbol, value, _, _), add) in sorted(fields.items()):
        role, expected, src = left[off]
        require(kind == expected and src == value+add+4, 'RELA kind or addend')
        if role in CALLS:
            V.check_call(elf, body, start, off, fields[off], CALLS[role])
        rows.append(dict(offset=off, width=4, kind=kind, addend=add))
        edges.append(dict(role=role, offset=off, symbol=symbol or '.rodata',
                          linked=hex(src), target=hex(right[off][2])))
    return rows, edges


def build(node, path):
    elf = V.Image(path)
    syms, relas = elf.symbols(), list(elf.rows('.rela.text'))
    archive = bytearray()
    records = []
    for va, (size, jumps, groups, seed, invalid, refs) in CASES.items():
        symbol, start, body, fields = V.linked_function(elf, relas, syms, MODE, size)
        require('10visit_enum' in symbol and elf.cfi(start) == node.cfi(va), 'visitor or CFI')
        target = node.body(va)
        right = destinations(node, va, target, va, True)
        rows, edges = linked_edges(start, body, va, elf, fields, right)
        result = V.compare(body, target, rows)
        require(result['relocation_qualified'], 'visitor code')
        helpers = {}
        for edge in edges:
            role = edge['role']
            if role in helpers or role == 'jump':
                continue
            src, dst = int(edge['linked'], 16), int(edge['target'], 16)
            if role == 'unit':
                src, dst = unit(elf, src), FORMAT
                require(any(s[1] == src and 'Expected$GT$3fmt' in s[0] and s[3] == 2
                            for s in syms), 'Expected::fmt')
            helpers[role] = match_helper(elf, relas, node, src, dst)
        for off, field in fields.items():
            for kind_change in (False, True):
                changed, bad = bytearray(body), fields.copy()
                if kind_change:
                    k, sym, add = field
                    bad[off] = (2 if k == 4 else 4, sym, add)
                else:
                    changed[off] ^= 1
                try:
                    linked_edges(start, changed, va, elf, bad, right)
                except (KeyError, ValueError):
                    continue
                raise ValueError('accepted modified linked operand')
        records.append(dict(start=va, end=va+size, symbol=symbol, linked_start=start,
            archive_offset=len(archive), linked_sha256=digest(body), target_body_sha256=digest(target),
            comparison=result, relocations=rows, bindings=edges, helpers=helpers,
            fde_after_pc=node.cfi(va).hex(), jump_offsets=list(jumps)))
        archive.extend(body)
    return bytes(archive), dict(component='action-wire', issue=3912, target_sha256=V.SHA,
        elf_sha256=digest(elf.data), driver_sha256=digest((HERE/'driver.rs').read_bytes()),
        visitors=records)


def replay(node, archive, record):
    require(record['target_sha256'] == V.SHA and
            record['driver_sha256'] == digest((HERE/'driver.rs').read_bytes()), 'provenance')
    cursor = 0
    for va, row in zip(CASES, record['visitors'], strict=True):
        size, jumps, groups, seed, invalid, refs = CASES[va]
        require((row['start'], row['end'], row['archive_offset']) ==
                (va, va+size, cursor), 'extent')
        body = archive[cursor:cursor+size]
        cursor += size
        target = node.body(va)
        require(digest(body) == row['linked_sha256'] and
                digest(target) == row['target_body_sha256'], 'digest')
        require(row['fde_after_pc'] == node.cfi(va).hex() and row['jump_offsets'] == list(jumps),
                'unwind or dispatch')
        right = destinations(node, va, target, va, True)
        mask = set()
        for o, rel, edge in zip(sorted(right), row['relocations'], row['bindings'], strict=True):
            role, kind, dst = right[o]
            require((rel['offset'], rel['kind'], rel['width']) == (o, kind, 4), 'relocation')
            V.check_field(body, o, kind)
            require((edge['offset'], edge['role'], edge['target'], edge['linked']) ==
                    (o, role, hex(dst), hex(operand(body, row['linked_start'], o))), 'binding')
            mask.update(range(o, o+4))
            if role != 'jump':
                helper = row['helpers'][role]
                addr = FORMAT if role == 'unit' else dst
                require(helper['target'] == hex(addr) and digest(node.body(addr)) ==
                        helper['target_sha256'], 'helper')
            changed = bytearray(target)
            changed[o] ^= 1
            try:
                destinations(node, va, changed, va, True)
            except ValueError:
                continue
            raise ValueError('accepted changed node operand')
        c = V.compare(body, target, row['relocations'])
        require(c['relocation_qualified'] and c == row['comparison'], 'comparison')
        for o in set(range(size)) - mask:
            changed = bytearray(body)
            changed[o] ^= 1
            require(not V.compare(changed, target, row['relocations'])['relocation_qualified'],
                    'instruction flip')
        print(hex(va), 'raw', c['raw_equal_bytes'], '/', size, 'non-relocation',
              c['equal_non_relocation_bytes'], '/', c['non_relocation_bytes'])
    require(cursor == len(archive), 'archive extent')


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--build', type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    node = V.Image(ROOT/'artifacts/node/115/hl-node', True)
    archive, path = HERE/'rebuilt.bin', HERE/'records.json'
    print(HERE.name, V.SHA)
    if args.build:
        data, doc = build(node, args.build/'1/wire')
        require((data, doc) == build(node, args.build/'2/wire'), 'two builds differ')
        print('Two identical ELFs', doc['elf_sha256'])
        print('Rejected all 18 changed kinds and 18 changed linked operands per build')
        if args.write:
            archive.write_bytes(data)
            path.write_text(json.dumps(doc, indent=2)+'\n')
        require(data == archive.read_bytes() and doc == json.loads(path.read_text()), 'rebuild drift')
    replay(node, archive.read_bytes(), json.loads(path.read_text()))
    print('PASS two FDEs, 18 node operand mutations and 749 instruction mutations')


if __name__ == '__main__':
    main()
