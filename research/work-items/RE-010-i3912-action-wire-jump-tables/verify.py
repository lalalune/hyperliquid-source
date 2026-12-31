"""RE-010 #3912. Place compiler jump-table entries at thirty-one action-wire references."""
from argparse import ArgumentParser
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = next(d for d in HERE.parents if (d / 'tools/byte_progress.py').exists())
ITEMS = ROOT / 'research/work-items'
sys.path[:0] = [str(ITEMS / 'RE-010-i3912-action-wire-closing-table'), str(ROOT / 'tools')]
import close
import deploy
from byte_progress import compare, digest, require

# Target array, user, displacement field, original compiler evidence, original user if a twin.
CASES = (
    (0x5dc224, 0x2026bb0, 378, 'action-order-2026bb0', None),
    (0x5df3c4, 0x20c8420, 372, 'action-order-2026bb0', None),
    (0x5ec7f0, 0x2407a90, 276, 'gov-propose-2407a90', None),
    (0x5ec840, 0x240dc20, 292, 'user-abstraction-240dc20', None),
    (0x5eca14, 0x241b1e0, 17, 'grouping-outcomes-50d8800', 0x50d8490),
    (0x5fc344, 0x28dc570, 7, 'i3912-vote-mode', 0x53a6710),
    (0x5fc354, 0x28dc6d0, 15, 'i3912-vote-mode-compact', 0x53a6400),
    (0x5fd3f8, 0x290f3d0, 63, 'i3912-vote-token', None),
    (0x5fd44c, 0x2911730, 57, 'i3912-alt-serializers-layouts', None),
    (0x5fd468, 0x2912000, 57, 'i3912-alt-serializers-layouts', None),
    (0x5fd4a0, 0x2912e50, 63, 'i3912-vote-token', None),
    (0x7a527c, 0x399d740, 372, 'action-order-2026bb0', 0x20c8420),
    (0x7a68ac, 0x39dca30, 378, 'action-order-2026bb0', 0x2026bb0),
    (0x7a7128, 0x39fa4c0, 469, 'i3912-buffered-actions', None),
    (0x7a7cb8, 0x3a1f060, 423, 'i3912-decoders-unit-layouts', None),
    (0x7a8654, 0x3a3e650, 441, 'i3912-buffered-actions', None),
    (0x7bfa28, 0x3fd7b40, 420, 'i3912-json-delayed-action', None),
    (0x7c77bc, 0x4220590, 17, 'grouping-outcomes-50d8800', 0x50d8490),
    (0x9136b8, 0x4d3f940, 200, 'boxed-action-4d3f940', None),
    (0x92f0d0, 0x571e250, 372, 'action-order-2026bb0', 0x20c8420),
)


def compiled(name, origin, offset):
    packet = ITEMS / ('RE-005-' + name)
    path, = [packet / f for f in ('census.json', 'comparison.json') if (packet / f).exists()]
    doc = json.loads(path.read_bytes())
    require(doc['target_sha256'] == close.unwind.SHA256, 'compiler evidence digest')
    row, = [r for r in doc['records'] if r['start'] == origin]
    src = doc['sources'][row['source']] if 'sources' in doc else row
    fields = src['relocations']
    i, = [i for i, f in enumerate(fields) if f['offset'] == offset]
    field = fields[i]
    require((field['kind'], field['width'], field['addend']) == (2, 4, -4), 'not PC32')
    if 'refers' in src:
        tag, entries = src['refers'][i]
        require(tag == 'table', 'compiler referent')
    elif 'operands' in src:
        operand, = [op for op in src['operands'] if op['offset'] == offset]
        require(operand['kind'] == 'table', 'boxed Action switch')
        entries = operand['entries']
    elif 'edges' in src:
        edge, = [e for e in src['edges'] if e['offset'] == offset]
        entries = edge.get('entries', edge.get('relative_entries'))
    else:
        require(field['symbol'] == '.rodata.' + src['symbol'], 'local table section')
        entries = field['const']
    start, length = src['source_offset'], row['end'] - origin
    raw = (packet / 'bodies.bin').read_bytes()[start:start+length]
    require(digest(raw) == src['source_body_sha256'], 'unlinked object')
    return raw, fields, entries, str(path.relative_to(ROOT))


def multisig():
    path = ITEMS / 'RE-010-node115-multisig-payload-20f00b0' / 'records.json'
    doc = json.loads(path.read_bytes())
    require(doc['target_sha256'] == close.unwind.SHA256, 'multisig build digest')
    row, = doc['records']
    body = path.with_name('bodies.bin').read_bytes()
    require((row['start'], row['end'] - row['start'], row['source_offset']) == (0x20f00b0, len(body), 0)
            and digest(body) == row['source_body_sha256'] == doc['bodies_sha256'], 'multisig object')
    fields = row['relocations']
    table, = [r for r in fields if 'jump_table_arms' in r]
    require((table['kind'], table['width'], table['addend'], table['offset']) == (2, 4, -4, 423)
            and table['symbol'] == '.rodata.' + row['symbol'], 'multisig PC32')
    return 0x5dff48, row['start'], table['offset'], None, body, fields, table['jump_table_arms'], str(path.relative_to(ROOT))


def place(node, address, user, offset, body, fields, entries):
    end = node.ends[user]
    target = node.body(user, end)
    require(compare(body, target, fields)['relocation_qualified'], 'fixed code')
    operands = node.operands(user, end)
    require(operands.get(offset) == ('lea', address), 'PC32 target')
    require(node.section(address) == '.rodata', 'array section')
    instructions = {ins.address: ins for ins in node.md.disasm(target, 0)}
    lea, = [ins for ins in instructions.values() if ins.address + ins.disp_offset == offset and ins.mnemonic == 'lea']
    # All these readers and writers use 32-bit signed offsets relative to the start of the table.
    load = instructions[lea.address + lea.size]
    add = instructions[load.address + load.size]
    jump = instructions[add.address + add.size]
    if (user, offset) == (0x21a3cc0, 1238):
        require(jump.mnemonic == 'movabs' and jump.reg_name(jump.operands[0].reg) == 'r12', 'intervening move')
        jump = instructions[jump.address + jump.size]
    require((load.mnemonic, add.mnemonic, jump.mnemonic) == ('movsxd', 'add', 'jmp'), 'switch sequence')
    base, result = lea.operands[0].reg, load.operands[0].reg
    memory = load.operands[1].mem
    index = {(0x216e6a0, 662): 'rbp', (0x2176c40, 687): 'r13'}.get((user, offset), load.reg_name(result))
    require(load.operands[1].size == 4 and (memory.base, load.reg_name(memory.index), memory.scale, memory.disp)
            == (base, index, 4, 0), 'table indexing')
    require((add.operands[0].reg, add.operands[1].reg, jump.operands[0].reg)
            == (result, base, result), 'relative dispatch')
    require(len(entries) in (4, 5, 6, 7, 11, 12, 15, 92) and all(x in instructions for x in entries), 'instruction boundary')
    return b''.join(struct.pack('<i', user + x - address) for x in entries)


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument('--write', action='store_true')
    parser.add_argument('--objects', type=Path)
    parser.add_argument('--requests', type=Path)
    args = parser.parse_args()
    node = close.Node()
    rows, blob, tests = [], bytearray(), 0
    print('Linux x86-64 #115', close.unwind.SHA256)
    inputs = [(addr, user, at, twin, *compiled(name, twin or user, at)) for addr, user, at, name, twin in CASES]
    inputs.extend(deploy.read(close.unwind.SHA256, args.objects, args.write))
    inputs.extend(deploy.read(close.unwind.SHA256, args.requests, args.write, requests=True))
    for address, user, offset, twin, body, fields, entries, path in [*sorted(inputs), multisig()]:
        if twin:
            original = node.body(twin, node.ends[twin])
            require(compare(body, original, fields)['relocation_qualified'], 'twin')
        data = place(node, address, user, offset, body, fields, entries)
        expected = node.body(address, address + len(data))
        require(data == expected, 'array bytes')
        rows.append(dict(address=address, user=user, operand=offset, origin=twin or user,
                         evidence=path, body_sha256=digest(body), entries=entries,
                         offset=len(blob), size=len(data), sha256=digest(data)))
        blob.extend(data)
        print(f'{address:#x} <- {user:#x}+{offset}, {len(body)} code bytes, {len(entries)} entries {entries}')
        for changed, values in ((body, entries[::-1]), (body, entries[:-1]),
                                (body, [len(body)] + entries[1:]), (bytes([body[0] ^ 1]) + body[1:], entries)):
            try:
                altered = place(node, address, user, offset, changed, fields, values)
            except ValueError:
                pass
            else:
                require(altered != expected, 'control accepted')
            tests += 1
    text = json.dumps(dict(target_sha256=close.unwind.SHA256, tables=rows), indent=1, sort_keys=True) + '\n'
    index, binary = HERE / 'tables.json', HERE / 'tables.bin'
    if args.write:
        index.write_text(text)
        binary.write_bytes(blob)
    require(index.read_text() == text and binary.read_bytes() == blob, 'stored evidence')
    print(len(rows), 'arrays,', len(blob), 'bytes,', tests, 'controls rejected')


if __name__ == '__main__':
    main()
