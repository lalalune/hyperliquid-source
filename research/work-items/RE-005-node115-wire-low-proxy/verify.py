"""Static comparison of the four HIP-3 proxy cleanup paths on Linux node #115."""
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

# Target drop, enclosing operation drop and relative jump table, in ELF VAs.
CASES = {
    0x21da710: (0x21da430, 0x5e4db4),
    0x2c9f730: (0x2c9e7f0, 0x60b944),
    0x36ded40: (0x36de320, 0x79c148),
    0x3b63e90: (0x3b63c10, 0x7ae400),
}
KINDS = {44: 2, 107: 9, 186: 9}
JUMPS = [57, 57, 57, 65, 153, 84]
PROXY = 'drop_in_place$LT$wire..Hip3StarProxyOperation$GT$'
OUTER = 'drop_in_place$LT$wire..Hip3StarOperation$GT$'
GOT, SDALLOCX = 0x64df4a0, 0x635de30


def inspect(image, start, code, parent, table, slot, free):
    require(len(code) == 190 and len(image.body(start)) == 190, 'drop extent')
    outer = image.body(parent)
    require(len(outer) == 141 and outer[52] == 0xe9 and
            operand(outer, parent, 53) == start, 'enclosing tail jump')
    require(code[41:44] == b'\x48\x8d\x15' and operand(code, start, 44) == table,
            'table PC32')
    entries = struct.unpack('<6i', image.read('.rodata', table, 24))
    offsets = [table + delta - start for delta in entries]
    require(offsets == JUMPS, 'jump destinations')
    for off, opcode in ((107, b'\xff\x15'), (186, b'\xff\x25')):
        require(code[off-2:off] == opcode and operand(code, start, off) == slot,
                'sdallocx GOTPCREL')
    image.read('.got', slot, 8)
    require(image.relative.get(slot) == free, 'sdallocx RELATIVE')
    return dict(parent=hex(parent), parent_sha256=digest(outer), table=hex(table),
                jumps=offsets, got=hex(slot), sdallocx=hex(free))


def kinds(rows):
    require([(r['offset'], r['kind'], r['width']) for r in rows] ==
            [(i, k, 4) for i, k in KINDS.items()], 'relocation kind or range')
    require(all(r['addend'] == -4 for r in rows[1:]), 'GOT addend')


def linked(elf, start, body, parent, fields):
    require(sorted(fields) == list(KINDS), 'RELA set')
    rows = [dict(offset=o, width=4, kind=k, addend=add)
            for o, (k, _, add) in sorted(fields.items())]
    kinds(rows)
    _, (_, base, _, typ), add = fields[44]
    require(typ == 3 and base == elf.sec['.rodata']['address'], 'rodata section')
    table = base + add + 4
    slot = operand(elf.body(parent), parent, 95)
    require(fields[107] == fields[186], 'different allocator calls')
    _, (sym, free, size, typ), _ = fields[107]
    require(sym == '_rjem_sdallocx' and typ == 2 and size > 0, 'allocator symbol')
    return rows, inspect(elf, start, body, parent, table, slot, free)


def reject(fn, *args):
    try:
        fn(*args)
    except ValueError:
        return
    raise ValueError('mutation accepted')


def build(path):
    elf = V.Image(path)
    relas, symbols = list(elf.rows('.rela.text')), elf.symbols()
    name, start, body, fields = V.linked_function(elf, relas, symbols, PROXY, 190)
    _, parent, outer, edges = V.linked_function(elf, relas, symbols, OUTER, 141)
    k, (_, value, _, _), add = edges[53]
    require(k == 4 and value+add+4 == start and edges[95] == fields[107], 'parent RELA')
    rows, binding = linked(elf, start, body, parent, fields)
    table = int(binding['table'], 16)
    jumps = [(a, info, add) for a, info, add in elf.rows('.rela.rodata')
             if table <= a < table+24]
    for index, ((addr, info, addend), delta) in enumerate(zip(jumps, JUMPS, strict=True)):
        _, base, _, typ = symbols[info >> 32]
        require(addr == table+4*index and info & 0xffffffff == 2 and typ == 3 and
                base == elf.sec['.text']['address'] and base+addend-4*index == start+delta,
                'table entry RELA')
    for off, (kind, symbol, add) in fields.items():
        bad = fields.copy()
        bad[off] = (4, symbol, add)
        reject(linked, elf, start, body, parent, bad)
        bad[off] = (kind, symbol, add+1)
        reject(linked, elf, start, body, parent, bad)
        changed = bytearray(body)
        changed[off] ^= 8
        reject(linked, elf, start, changed, parent, fields)
    return body, dict(symbol=name, linked_start=start, elf_sha256=digest(elf.data),
                      linked_sha256=digest(body), fde_after_pc=elf.cfi(start).hex(),
                      relocations=rows, linked=binding)


def measure(node, body, record):
    require(digest(body) == record['linked_sha256'] and len(body) == 190, 'linked excerpt')
    rows = record['relocations']
    kinds(rows)
    source = record['linked']
    for off in KINDS:
        addr = source['table' if off == 44 else 'got']
        require(operand(body, record['linked_start'], off) == int(addr, 16), 'linked binding')
    require(source['jumps'] == JUMPS and PROXY in record['symbol'], 'source identity')
    results = []
    mask = {o+i for o in KINDS for i in range(4)}
    for start, (parent, table) in CASES.items():
        target = node.body(start)
        binding = inspect(node, start, target, parent, table, GOT, SDALLOCX)
        require(node.cfi(start).hex() == record['fde_after_pc'], 'FDE program')
        comparison = V.compare(body, target, rows)
        require(comparison['relocation_qualified'], 'code difference')
        for off in KINDS:
            bad = bytearray(target)
            bad[off] ^= 8
            reject(inspect, node, start, bad, parent, table, GOT, SDALLOCX)
        for i in set(range(190)) - mask:
            bad = bytearray(body)
            bad[i] ^= 1
            require(not V.compare(bad, target, rows)['relocation_qualified'], 'byte flip')
        results.append(dict(start=start, end=start+190, target_body_sha256=digest(target),
                            comparison=comparison, target=binding))
        print(hex(start), 'raw', comparison['raw_equal_bytes'], '/ 190, 178/178 outside RELA',
              'parent', hex(parent), 'table', hex(table), 'GOT', hex(GOT), '->', hex(SDALLOCX))
    return results


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--build', type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    node = V.Image(ROOT/'artifacts/node/115/hl-node', True)
    print(HERE.name, V.SHA)
    archive, path = HERE/'rebuilt.bin', HERE/'records.json'
    identity = dict(component='action-wire', issue=3912, target_sha256=V.SHA,
                    driver_sha256=digest((HERE/'driver.rs').read_bytes()))
    if args.build:
        body, doc = build(args.build/'1/wire')
        require((body, doc) == build(args.build/'2/wire'), 'two builds differ')
        control = V.Image(args.build/'1/required')
        _, _, negative, _ = V.linked_function(control, list(control.rows('.rela.text')),
                                              control.symbols(), PROXY, 185)
        doc.update(identity, required_list_size=len(negative), required_sha256=digest(negative))
        print('Two identical ELFs', doc['elf_sha256'])
        print('Required list control rejected, 185 bytes. Three kinds, addends and operands rejected per ELF.')
        doc['windows'] = measure(node, body, doc)
        if args.write:
            archive.write_bytes(body)
            path.write_text(json.dumps(doc, indent=2, sort_keys=True)+'\n')
        require(doc == json.loads(path.read_text()) and archive.read_bytes() == body, 'build drift')
    else:
        doc = json.loads(path.read_text())
        require(all(doc[k] == v for k, v in identity.items()), 'provenance')
        require(doc['windows'] == measure(node, archive.read_bytes(), doc), 'record drift')
    print('PASS 4 FDEs, 24 jump entries, 12 target operand mutations and 712 instruction mutations')


if __name__ == '__main__':
    main()
