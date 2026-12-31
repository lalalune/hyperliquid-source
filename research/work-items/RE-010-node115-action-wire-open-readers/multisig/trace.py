"""RE-010 #3912. Explain the 70 fixed differences in the MultiSigPayload reader.
Diagnostic only. No placement, no generated target code and no window registration.
"""
import argparse
from collections import Counter
import json
from pathlib import Path
import sys

import capstone as cs

HERE = Path(__file__).resolve().parent
ITEMS = HERE.parents[1]
sys.path[:0] = [str(HERE.parent), str(ITEMS / 'RE-010-alt-action-deserializers'),
                str(ITEMS / 'RE-010-i3912-action-wire-closing-table')]
import compare
import rebuild
import close
from unwind_compare_115 import parse_lsda, require

START, END = 0x20f00b0, 0x20f128a
USER, SIGNER = 0x21224d0, 0x2122e30


def position(at):
    """Offset of the corresponding instruction or operand in the node."""
    if 4418 <= at < 4452:
        return at + 46
    if 4452 <= at < 4498:
        return at - 34
    return at


def instructions(md, body):
    rows = {i.address: i for i in md.disasm(body, 0)}
    require(sum(i.size for i in rows.values()) == len(body) == END - START, 'incomplete decode')
    return rows


def flow(node, code, target, fields, table):
    src, dst = (instructions(node.md, b) for b in (code, target))
    require({position(at) for at in src} == set(dst) and len(src) == len(dst), 'instruction map')
    operands = node.operands(START, END, target)
    mapped = [dict(offset=position(at), kind=k) for at, k, *_ in fields]
    require(len(mapped) == len(operands) and {f['offset'] for f in mapped} == set(operands), 'operands')
    close.check_fields(node, START, mapped, operands)
    mask = {at + j for at, *_ in fields for j in range(4)}
    jumps, calls, indirect = [], [], []
    for at, i in src.items():
        j = dst[position(at)]
        require((i.size, i.id) == (j.size, j.id), f'instruction at {at}')
        skip = {k for k in range(i.size) if at + k in mask}
        if i.group(cs.CS_GRP_JUMP):
            if i.operands[0].type == cs.CS_OP_IMM:
                to = i.operands[0].imm
                require(to in src and j.operands[0].imm == position(to), f'branch at {at}')
                require(i.imm_size == j.imm_size and i.imm_offset == j.imm_offset, 'branch encoding')
                skip.update(range(i.imm_offset, i.imm_offset + i.imm_size))
                jumps.append(at)
            else:
                indirect.append(at)
        if i.group(cs.CS_GRP_CALL):
            calls.append(at)
            require(len(skip) == 4, f'call field at {at}')
        require(all(x == y or k in skip for k, (x, y) in enumerate(zip(i.bytes, j.bytes))), f'bytes at {at}')
        # Only one call touches a permuted boundary. panic_in_cleanup cannot return.
        if at == 4446:
            use, slot = operands[position(at + 2)]
            require(i.mnemonic == 'call' and use == 'indirect' and node.dynamic[slot] == (8, 0x1680cab), 'panic')
        elif i.mnemonic not in ('ret', 'jmp', 'ud2') and at + i.size < len(code):
            require(position(at + i.size) == j.address + j.size, f'fallthrough at {at}')
    require(indirect == [434] and src[434].op_str == 'rax', 'indirect branch')
    require(bool(table) and all(t in src and position(t) == t for t in table), 'switch destinations')
    print(f'{len(src)} instructions, {len(jumps)} direct branches, {len(table)} switch entries, {len(calls)} calls')
    return calls


def exceptions(frame, node_frame, calls):
    require([k for k in frame if frame[k] != node_frame[k]] == ['lsda'], 'unexpected frame difference')

    def parse(text):
        data = bytes.fromhex(text)
        parsed = parse_lsda(data, 0, len(data), lambda at, raw: raw)
        require(parsed['raw'] == data, 'LSDA extent')
        return parsed

    a, b = (parse(f['lsda']) for f in (frame, node_frame))
    require(a['filters'] == b['filters'] and a['types'] == b['types'], 'LSDA filters')
    require(len(a['sites']) == len(b['sites']) == 33, 'site count')
    for row, actual in zip(a['sites'], b['sites']):
        start, size, pad, action = row
        require((position(start), size, position(pad), action) == actual, 'LSDA row')
        if row != actual:
            print(f'LSDA {row} -> {actual}')

    def handlers(sites, at):
        return [(pad, action) for start, size, pad, action in sites if start <= at < start + size]

    for at in calls:
        expected = [(position(pad), action) for pad, action in handlers(a['sites'], at)]
        require(handlers(b['sites'], position(at)) == expected, f'handler at {at}')


def extract(directory, image, case, code):
    """Follow the actual ELF symbol identities *before* dropping build-specific hashes."""
    built, body = compare.extract(image, 'multisig', directory)
    require(body == code and built['frame'] == case['frame'], 'reader bytes or frame')
    require([f[:3] for f in built['fields']] == [f[:3] for f in case['fields']], 'relocations')
    functions, constants = {}, {}
    for path in sorted(directory.glob('*.rcgu.o')):
        if path.read_bytes()[:4] != b'\x7fELF':
            continue
        rows, data = rebuild.read_object(path)
        constants.update(data)
        for name, raw, fields in rows:
            functions[name] = raw, fields, path
    root, = [name for name, (raw, _, _) in functions.items() if raw == code]
    raw_helpers = bytearray()
    helpers, refs, ids = {}, {}, {}

    def helper(name):
        if name in ids:
            return ids[name]
        key = str(len(ids))
        ids[name] = key
        raw, fields, path = functions[name]
        rec = dict(offset=len(raw_helpers), size=len(raw), fields=[(f['offset'], f['kind'], f['addend']) for f, _ in fields])
        helpers[key] = rec
        raw_helpers.extend(raw)
        if 'deserialize_newtype_struct' in name or 'deserialize_str17h' in name:
            obj = compare.Object(path.read_bytes())
            _, sec, at, _ = next(row for row in obj.functions() if name in row[0])
            rec['frame'] = compare.frame(obj.frame(sec, at))
            if 'deserialize_newtype_struct' in name:
                rec['children'] = {str(f['offset']): helper(v) for f, (k, v) in fields if k == 'symbol' and v in functions}
        return key

    for field, (kind, value) in functions[root][1]:
        if kind == 'symbol' and field['kind'] == 2 and value in constants:
            kind, value = constants[value](field['addend'])
        if kind == 'symbol' and value in functions:
            kind, value = 'helper', helper(value)
        refs[str(field['offset'])] = [kind, value]
    return dict(refs=refs, helpers=helpers), bytes(raw_helpers)


def compare_helper(node, img, record, blob, address):
    offset, n = record['offset'], record['size']
    raw, target = blob[offset:offset + n], img.body(address)
    require(len(raw) == n, 'short helper')
    fields = [dict(offset=x, kind=k, addend=a) for x, k, a in record['fields']]
    if len(raw) != len(target):
        return f'length {len(raw)} vs {len(target)}'
    result = rebuild.compare(raw, target, fields)
    require(result['relocation_qualified'], f'helper bytes at {address:#x}')
    if 'frame' in record:
        require(record['frame'] == compare.frame(node.unwind.frame(address)), f'frame at {address:#x}')
        operands = node.operands(address, address + n)
        require({x['offset'] for x in fields} == set(operands), 'nested operands')
        close.check_fields(node, address, fields, operands)
    return 'fixed'


def bindings(node, img, fields, data, blob):
    refs, helpers = data['refs'], data['helpers']
    require(set(map(int, refs)) == {x for x, *_ in fields}, 'field set')
    counts, checked, links = Counter(), {}, {}
    for at, kind, *_ in fields:
        tag, value = refs[str(at)]
        x = position(at)
        to = img.operand(START, x)
        if kind == 9:
            to = img.pointers.get(to, to)
        if tag == 'helper':
            links[at] = (value, to)
            if to not in checked:
                checked[to] = (value, compare_helper(node, img, helpers[value], blob, to))
            require(checked[to][0] == value, 'inconsistent callee')
        elif tag in ('bytes', 'strings', 'table'):
            require(rebuild.refers(img, START, x, (tag, value)) is True, f'constant at {at}')
        else:
            require(tag in ('symbol', 'data'), 'unexpected operand')
        counts[tag] += 1
    print('Operands', dict(sorted(counts.items())))
    gaps = {a: state for a, (_, state) in checked.items() if state != 'fixed'}
    require(len(checked) == 21 and gaps == {0x2bd6070: 'length 71 vs 74', 0x2c97a00: 'length 5009 vs 4192'}, 'helper gaps')
    for to, (_, state) in sorted(checked.items()):
        if state != 'fixed':
            print(f'Open helper {to:#x} {state}')
    print('Directly referenced helper bodies equal outside fields', sum(s == 'fixed' for _, s in checked.values()), '/', len(checked))
    signer, user = links[1267], links[1376]
    require(signer == links[2258] and user == links[1943] and signer[0] != user[0], 'address slots')
    require((signer[1], user[1]) == (SIGNER, USER), 'address targets')
    for key, address, offsets, expected in ((user[0], USER, (46, 74), SIGNER), (signer[0], SIGNER, (90, 164), 0x1fee910)):
        rec = helpers[key]
        require(checked[address][1] == 'fixed' and 'frame' in rec, 'address decoder')
        child = rec['children'][str(offsets[0])]
        require(rec['children'] == {str(i): child for i in offsets}, 'nested symbol')
        require(all(img.operand(address, i) == expected for i in offsets), 'nested target')
        if address == USER:
            require(child == signer[0], 'user must call signer decoder')
        else:
            require('frame' in helpers[child] and compare_helper(node, img, helpers[child], blob, expected) == 'fixed', 'string decoder')
        print(f'{address:#x} +{offsets[0]}, +{offsets[1]} -> {expected:#x} (fields)')
    return checked


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--objects', type=Path)
    parser.add_argument('--flat', type=Path, help='compare original control objects')
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    node = close.Node()
    img = rebuild.Image(node.data)
    case, code = next((c, b) for c, b in compare.stored() if c['key'] == 'multisig')
    result = compare.judge(node.unwind, case, code)
    require(result['differing'] == 70 and result['unwind_fields_that_differ'] == ['lsda'], 'original distance')
    parent = 0x2109050
    callers = [parent + x - 1 for x, (kind, to) in node.operands(parent, node.ends[parent]).items()
               if kind == 'call' and to == START]
    require(callers == [0x2109697, 0x2109e11], 'MultiSigAction calls')
    print('Linux x86-64 #115', compare.SHA)
    print('0x20f00b0 remains unmatched, 70 fixed bytes and the LSDA differ')
    index, binary = HERE / 'bindings.json', HERE / 'helpers.bin'
    if args.objects:
        built, raw = extract(args.objects, node.unwind, case, code)
        text = json.dumps(built, separators=(',', ':'), sort_keys=True) + '\n'
        if args.write:
            index.write_text(text)
            binary.write_bytes(raw)
        require(index.read_text() == text and binary.read_bytes() == raw, 'fresh build')
    data, blob = json.loads(index.read_text()), binary.read_bytes()
    tag, table = data['refs']['423']
    require(tag == 'table', 'switch')
    calls = flow(node, code, img.body(START), case['fields'], table)
    exceptions(case['frame'], compare.frame(node.unwind.frame(START)), calls)
    bindings(node, img, case['fields'], data, blob)
    if args.flat:
        flat, control = extract(args.flat, node.unwind, case, code)
        key, = {flat['refs'][str(x)][1] for x in (1267, 1376, 1943, 2258)}
        rec = flat['helpers'][key]
        require(compare_helper(node, img, rec, control, SIGNER) == 'fixed', 'flat signer')
        require(compare_helper(node, img, rec, control, USER) == 'length 323 vs 237', 'flat control')
        print('Original model has the same reader bytes and frame but calls the 323-byte decoder at all four sites')


if __name__ == '__main__':
    main()
