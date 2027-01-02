"""Static #115 Grouping into GroupingSerde comparison, including the PriorityRate call."""
import argparse
import importlib.util
import json
from pathlib import Path
import struct

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
SPEC = importlib.util.spec_from_file_location('modify', HERE.parent /
    'RE-005-node115-wire-low-modify/verify.py')
V = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(V)
require, operand, digest = V.require, V.operand, V.digest

# Grouping VA -> (parent OrderAction, direct call field offset, table).
CASES = {0x241bba0: (0x2d43980, 158, 0x5eca44),
         0x241bca0: (0x2d43420, 176, 0x5eca54)}
GROUP = 'wire..grouping..Grouping$GT$9serialize'
HELPER = 0x250dbf0
LITERALS = {34: b'GroupingSerde', 53: b'na', 83: b'GroupingSerde', 102: b'positionTpsl',
            151: b'GroupingSerde', 158: b'p', 211: b'GroupingSerde', 230: b'normalTpsl'}
OFFSETS = sorted([8, 185, *LITERALS])
JUMPS = [21, 198, 70, 119]


def bindings(image, start, body, table, helper):
    require(len(body) == 247, 'extent')
    resolved = {}
    for off in OFFSETS:
        V.check_field(body, off, 4 if off == 185 else 2)
        dst = operand(body, start, off)
        if off == 8:
            require(dst == table, 'table base')
            jumps = struct.unpack('<4i', image.read('.rodata', table, 16))
            require([table+d-start for d in jumps] == JUMPS, 'jump destinations')
        elif off == 185:
            require(dst == helper, 'priority call')
        else:
            literal = LITERALS[off]
            require(image.read('.rodata', dst, len(literal)) == literal, 'wrong literal')
        resolved[str(off)] = hex(dst)
    return resolved


def priority(image, addr):
    if isinstance(addr, bool) or addr < 0:
        raise ValueError("priority address must be non-negative")
    body = image.body(addr)
    require(len(body) == 287, 'priority extent')
    V.check_field(body, 97, 2)
    dst = operand(body, addr, 97)
    require(image.read('.rodata', dst, 12) == b'PriorityRate', 'priority literal')
    return body


def compare_helper(elf, relas, symbols, start, node):
    body, target = priority(elf, start), priority(node, HELPER)
    rows = []
    for addr, info, add in relas:
        if start <= addr < start+287:
            off, kind = addr-start, info & 0xffffffff
            symbol, value, _, _ = symbols[info >> 32]
            V.check_field(body, off, kind)
            V.check_field(target, off, kind)
            left, right = operand(body, start, off), operand(target, HELPER, off)
            if kind == 9:
                name, slot, dest = {
                    48: ('_rjem_malloc', 0x64df480, 0x6355830),
                    124: ('_rjem_malloc', 0x64df480, 0x6355830),
                    219: ('handle_alloc_error', 0x64df490, 0x141e251),
                    237: ('handle_alloc_error', 0x64df490, 0x141e251),
                    258: ('panic_in_cleanup', 0x64df4c0, 0x1680cab),
                    283: ('panic_in_cleanup', 0x64df4c0, 0x1680cab),
                }[off]
                require(name in symbol and add == -4 and elf.relative[left] == value
                        and right == slot and node.relative[right] == dest, 'helper GOT')
            elif off == 97:
                require(kind == 2 and left == value+add+4, 'priority PC32')
            elif off == 277:
                require(kind == 4 and symbol == '_Unwind_Resume' and add == -4
                        and right == 0x63f0a50, 'resume')
            else:
                require(off in (250, 269) and kind == 4 and 'content..Content$GT$' in symbol
                        and left == value and add == -4 and right == 0x25f9e80, 'content drop')
            rows.append(dict(offset=off, kind=kind, width=4, addend=add))
    result = V.compare(body, target, rows)
    require(len(rows) == 10 and result['relocation_qualified'], 'priority body')
    return dict(linked=hex(start), target=hex(HELPER), linked_sha256=digest(body),
                target_sha256=digest(target), comparison=result)


def check_linked(elf, start, body, fields):
    require(sorted(fields) == OFFSETS, 'RELA set')
    rows = []
    for off, (kind, (name, value, _, _), add) in sorted(fields.items()):
        require(kind == (4 if off == 185 else 2), 'wrong kind')
        V.check_field(body, off, kind)
        require(operand(body, start, off) == value+add+4, 'operand or addend')
        if off == 185:
            require('ContentSerializer' in name, 'serializer')
            helper = V.check_call(elf, body, start, off, fields[off], '25serialize_newtype_variant')
        rows.append(dict(offset=off, kind=kind, width=4, addend=add))
    table = operand(body, start, 8)
    return rows, bindings(elf, start, body, table, helper)


def build(node, path):
    elf = V.Image(path)
    symbols, relas = elf.symbols(), list(elf.rows('.rela.text'))
    candidates = sorted((a, n) for n, a, size, typ in symbols if GROUP in n and typ == 2 and size == 247)
    archive, records = bytearray(), []
    for (start, name), va in zip(candidates, CASES, strict=True):
        _, _, body, fields = V.linked_function(elf, relas, symbols, name, 247)
        require(elf.cfi(start) == node.cfi(va), 'FDE program')
        rows, left = check_linked(elf, start, body, fields)
        proof = compare_helper(elf, relas, symbols, int(left['185'], 16), node)
        for o, (kind, sym, add) in fields.items():
            for mutation in ('kind', 'operand', 'addend'):
                bad, code = fields.copy(), bytearray(body)
                if mutation == 'kind':
                    bad[o] = (6-kind, sym, add)
                elif mutation == 'addend':
                    bad[o] = (kind, sym, add+1)
                else:
                    code[o] ^= 1
                try:
                    check_linked(elf, start, code, bad)
                except ValueError:
                    continue
                raise ValueError('linked corruption accepted')
        records.append(dict(symbol=name, linked_start=start, archive_offset=len(archive),
                            linked_sha256=digest(body), linked=left, helper=proof, relocations=rows,
                            fde_after_pc=elf.cfi(start).hex(), **measure(node, va, body, rows)))
        archive.extend(body)
    return bytes(archive), dict(windows=records, elf_sha256=digest(elf.data))


def measure(node, va, body, rows):
    parent, field, table = CASES[va]
    caller, target = node.body(parent), node.body(va)
    V.check_field(caller, field, 4)
    require(operand(caller, parent, field) == va, 'parent call')
    right = bindings(node, va, target, table, HELPER)
    require([(r['offset'], r['kind'], r['width']) for r in rows] ==
            [(o, 4 if o == 185 else 2, 4) for o in OFFSETS], 'RELA shape')
    result = V.compare(body, target, rows)
    require(result['relocation_qualified'], 'code difference')
    return dict(start=va, end=va+247, target_body_sha256=digest(target), target=right,
                comparison=result, parent=hex(parent), parent_sha256=digest(caller), jumps=JUMPS)


def replay(node, archive, doc):
    require(len(archive) == 494 and doc['target_sha256'] == V.SHA and
            doc['driver_sha256'] == digest((HERE/'driver.rs').read_bytes()), 'provenance')
    mask = {o+i for o in OFFSETS for i in range(4)}
    for index, (va, row) in enumerate(zip(CASES, doc['windows'], strict=True)):
        start = 247*index
        body = archive[start:start+247]
        require(row['archive_offset'] == start and digest(body) == row['linked_sha256'], 'archive')
        result = measure(node, va, body, row['relocations'])
        require(all(row[k] == v for k, v in result.items()), 'target drift')
        require(row['fde_after_pc'] == node.cfi(va).hex(), 'unwind drift')
        require(row['helper']['target_sha256'] == digest(priority(node, HELPER)), 'priority drift')
        for o in OFFSETS:
            V.check_field(body, o, 4 if o == 185 else 2)
            require(row['linked'][str(o)] == hex(operand(body, row['linked_start'], o)), 'linked drift')
            bad = bytearray(node.body(va))
            bad[o] ^= 1
            try:
                bindings(node, va, bad, CASES[va][2], HELPER)
            except ValueError:
                continue
            raise ValueError('target corruption accepted')
        for o in set(range(247))-mask:
            bad = bytearray(body)
            bad[o] ^= 1
            require(not V.compare(bad, node.body(va), row['relocations'])['relocation_qualified'],
                    'instruction corruption')
        print(hex(va), result['comparison']['raw_equal_bytes'], '/ 247 raw, 207/207 outside RELA')


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--build', type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    node = V.Image(ROOT/'artifacts/node/115/hl-node', True)
    print(HERE.name, V.SHA)
    archive, path = HERE/'rebuilt.bin', HERE/'records.json'
    if args.build:
        body, doc = build(node, args.build/'1/wire')
        require((body, doc) == build(node, args.build/'2/wire'), 'two builds differ')
        control = V.Image(args.build/'1/direct')
        sizes = sorted(size for n, _, size, typ in control.symbols()
                       if 'grouping..GroupingSerde$GT$9serialize' in n and typ == 2)
        require(sizes == [234, 234], 'direct control changed')
        doc.update(component='action-wire', issue=3912, target_sha256=V.SHA,
                   driver_sha256=digest((HERE/'driver.rs').read_bytes()), direct_sizes=sizes)
        print('Two identical ELFs', doc['elf_sha256'], 'direct control sizes', sizes)
        print('Rejected 20 linked kinds, 20 addends and 20 displacements per ELF')
        if args.write:
            archive.write_bytes(body)
            path.write_text(json.dumps(doc, indent=2)+'\n')
        require(body == archive.read_bytes() and doc == json.loads(path.read_text()), 'rebuild drift')
    replay(node, archive.read_bytes(), json.loads(path.read_text()))
    print('PASS 20 target operand shifts and 414 instruction mutations')


if __name__ == '__main__':
    main()
