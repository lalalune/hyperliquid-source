"""Static comparison of the node #115 signing TWAP arm and its call destinations."""
import argparse
import importlib.util
import json
from pathlib import Path
import struct

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
SPEC = importlib.util.spec_from_file_location('wire_modify', ROOT /
    'research/work-items/RE-005-node115-wire-low-modify/verify.py')
V = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(V)
require, operand, digest = V.require, V.operand, V.digest
START, END = 0x3c20f20, 0x3c213bb
LITERALS = dict(zip((53, 112, 285, 353, 473, 534, 607, 668, 821),
                    ('TwapOrderAction', 'twap', 'a', 'b', 's', 'r', 'm', 't', 'details')))
CALLS = {74: '16serialize_struct', 190: '18wire_qty_to_string', 215: '13write_map_len',
         256: '15write_array_len', 417: '5to_u8', 575: '14serialize_bool',
         686: '15serialize_field', 856: 'TwapDetailsWire$GT$9serialize',
         1037: '11finish_grow', 1126: '21do_reserve_and_handle', 1175: '_Unwind_Resume',
         761: '_rjem_sdallocx', 1167: '_rjem_sdallocx', 324: '10write_uint', 644: '10write_uint'}
CALLS.update(dict.fromkeys((125, 298, 366, 486, 510, 547, 620, 834), '9write_str'))
# Standalone helper matches and the disjoint Order::serialize witness.
HELPERS = {190: 0x41c57f0, 686: 0x3d34470, 856: 0x3c4b7f0}
ORDER_EDGES = {215: 213, 256: 233, 575: 634, 761: 808, 1167: 831, 1175: 1102}


def unwind(image, va):
    f = image.frames[va]
    pos = f['fde']
    size = int.from_bytes(image.read('.eh_frame', pos, 4), 'little') + 4
    raw = image.read('.eh_frame', pos, size)
    require(raw[16] == 4 and f['lsda'] == operand(raw, pos - 4, 17), 'LSDA pointer')
    table = image.read('.gcc_except_table', f['lsda'], 33)
    require(table[:4] == bytes.fromhex('ffff011d'), 'LSDA encoding and length')
    return dict(cfi=raw[21:].rstrip(b'\0').hex(), lsda=table.hex())


def resume(image, addr):
    stub = image.read('.plt', addr, 6)
    require(stub[:2] == b'\xff\x25', 'PLT jump')
    slot = operand(stub, addr, 2)
    [(info, add)] = [(i, h) for a, i, h in image.rows('.rela.plt') if a == slot]
    require(info & 0xffffffff == 7 and add == 0, 'JUMP_SLOT')
    name, = struct.unpack('<I', image.read('.dynsym',
        image.sec['.dynsym']['address'] + 24 * (info >> 32), 4))
    require(image.read('.dynstr', image.sec['.dynstr']['address'] + name, 15)
            == b'_Unwind_Resume\0', 'unwind import')


def helper(elf, relas, node, source, target):
    left, right = elf.body(source), node.body(target)
    fields = [dict(offset=a-source, width=4, kind=i & 0xffffffff, addend=h)
              for a, i, h in relas if source <= a < source+len(left)]
    if len({f['offset'] for f in fields}) != len(fields):
        raise ValueError('duplicate relocation field offset')
    require(V.compare(left, right, fields)['relocation_qualified'], 'helper differs')
    return dict(target=hex(target), size=len(right), target_sha256=digest(right),
                linked_sha256=digest(left))


def verify_edges(elf, node, start, body, target, fields, bindings):
    require(set(fields) == CALLS.keys() | LITERALS.keys(), 'relocation set')
    rows, edges = [], []
    for off, (kind, (name, value, _, typ), add) in sorted(fields.items()):
        src, dst = operand(body, start, off), operand(target, START, off)
        expected = 2 if off in LITERALS else 9 if off in (761, 1167) else 4
        require(kind == expected, 'relocation kind')
        V.check_field(body, off, kind)
        V.check_field(target, off, kind)
        if off in LITERALS:
            text = LITERALS[off].encode()
            require(src == value + add + 4 and elf.read('.rodata', src, len(text))
                    == text == node.read('.rodata', dst, len(text)), 'literal')
        else:
            require((src, dst) == bindings[CALLS[off]], 'wrong destination')
            if off == 1175:
                require(name == '_Unwind_Resume' and value == 0 and add == -4, 'PLT symbol')
                resume(elf, src)
                resume(node, dst)
            elif off == 686:
                require(typ == 3 and value == elf.sec['.text']['address']
                        and src == value + add + 4, 'section-relative field writer')
            elif kind == 9:
                require(name == '_rjem_sdallocx' and typ == 2 and add == -4 and
                        elf.relative[src] == value and node.relative[dst] == 0x635de30, 'deallocator')
            else:
                V.check_call(elf, body, start, off, fields[off], CALLS[off])
        rows.append(dict(offset=off, width=4, kind=kind, addend=add))
        edges.append(dict(offset=off, role=LITERALS.get(off) or CALLS[off],
                          symbol=name or ('.text' if typ == 3 and kind == 4 else '.rodata'),
                          linked=hex(src), target=hex(dst)))
    result = V.compare(body, target, rows)
    require(result['relocation_qualified'], 'instruction mismatch')
    return rows, edges, result


def generate(node, directory):
    elf = V.Image(directory / 'wire')
    relas, syms = list(elf.rows('.rela.text')), elf.symbols()
    bindings, proof = V.witnesses(node, elf, relas, syms)
    name, start, body, fields = V.linked_function(
        elf, relas, syms, 'wire..twap..TwapOrderAction$GT$9serialize', END-START)
    require(unwind(node, START) == unwind(elf, start), 'CFI or LSDA')
    target = node.body(START)
    order = bindings[V.ORDER_NAME][0]
    for off, pos in ORDER_EDGES.items():
        pair = operand(elf.body(order), order, pos), operand(node.body(V.ORDER), V.ORDER, pos)
        require(bindings.setdefault(CALLS[off], pair) == pair, 'inconsistent Order witness')
    for off, dest in HELPERS.items():
        addr = operand(body, start, off)
        [(symbol, _, _, _)] = [s for s in syms if s[1] == addr and s[3] == 2 and CALLS[off] in s[0]]
        proof.append(dict(symbol=symbol, **helper(elf, relas, node, addr, dest)))
        bindings[CALLS[off]] = addr, dest
    rows, edges, comparison = verify_edges(elf, node, start, body, target, fields, bindings)
    for off in fields:
        for side in ('compiled', 'target', 'kind'):
            left, right, bad = bytearray(body), bytearray(target), fields.copy()
            if side == 'kind':
                kind, sym, add = fields[off]
                bad[off] = (2 if kind != 2 else 4, sym, add)
            else:
                (left if side == 'compiled' else right)[off] ^= 8
            try:
                verify_edges(elf, node, start, left, right, bad, bindings)
            except ValueError:
                continue
            raise ValueError(f'accepted {side} mutation +{off}')
    return body, dict(symbol=name, linked_start=hex(start), witnesses=proof,
                      bindings=edges, relocations=rows, comparison=comparison,
                      linked_sha256=digest(body), elf_sha256=digest(elf.data),
                      unwind=unwind(elf, start), target_sha256=V.SHA,
                      target_body_sha256=digest(target), component='action-wire',
                      start=START, end=END, issue=3912,
                      driver_sha256=digest((HERE / 'driver.rs').read_bytes()))


def replay(node, body, record):
    target = node.body(START)
    require(len(body) == len(target) == END-START, 'extent')
    require(record['target_sha256'] == V.SHA and digest(target) == record['target_body_sha256']
            and digest(body) == record['linked_sha256'], 'digest')
    require(record['unwind'] == unwind(node, START), 'unwind')
    require(record['comparison'] == V.compare(body, target, record['relocations'])
            and record['comparison']['relocation_qualified'], 'comparison')
    for w in record['witnesses']:
        require(digest(node.body(int(w['target'], 16))) == w['target_sha256'], 'witness')
    caller = node.body(0x36b1600)
    require(caller[0x914] == 0xe8 and operand(caller, 0x36b1600, 0x915) == START, 'caller')
    for va, lit in zip((0x36b1eb3, 0x36b1ec8, 0x36b1edd, 0x36b1ef2),
                       (b'Action', b'TwapOrder', b'type', b'twapOrder')):
        src = operand(caller, 0x36b1600, va + 3 - 0x36b1600)
        require(node.read('.rodata', src, len(lit)) == lit, 'caller literal')
    mask = set()
    for off, row, edge in zip(sorted(CALLS.keys() | LITERALS.keys()), record['relocations'],
                              record['bindings'], strict=True):
        mask.update(range(off, off+4))
        require(off == row['offset'] == edge['offset'], 'offset')
        V.check_field(target, off, row['kind'])
        dst = operand(target, START, off)
        require(hex(dst) == edge['target'] and
                hex(operand(body, int(record['linked_start'],16), off)) == edge['linked'], 'binding')
        if off in LITERALS:
            lit = LITERALS[off].encode()
            require(node.read('.rodata', dst, len(lit)) == lit, 'literal')
        elif off in HELPERS:
            require(dst == HELPERS[off], 'helper')
        else:
            va, pos = (V.ORDER, ORDER_EDGES[off]) if off in ORDER_EDGES else V.WITNESSES[CALLS[off]]
            require(dst == operand(node.body(va), va, pos), 'witness call')
    for i in set(range(len(body))) - mask:
        flipped = bytearray(body)
        flipped[i] ^= 1
        require(not V.compare(flipped, target, record['relocations'])['relocation_qualified'],
                'accepted instruction mutation')


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--build', type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    node = V.Image(ROOT / 'artifacts/node/115/hl-node', True)
    print(HERE.name, V.SHA)
    archive, path = HERE / 'rebuilt.bin', HERE / 'records.json'
    if args.build:
        body, record = generate(node, args.build / '1')
        require((body, record) == generate(node, args.build / '2'), 'two builds differ')
        print('Two identical ELFs', record['elf_sha256'])
        print('Rejected 32 kind changes and 32 operand shifts per image in both builds')
        if args.write:
            archive.write_bytes(body)
            path.write_text(json.dumps(record, indent=2) + '\n')
        require(body == archive.read_bytes() and record == json.loads(path.read_text()), 'rebuild drift')
    record = json.loads(path.read_text())
    replay(node, archive.read_bytes(), record)
    c = record['comparison']
    print('raw', c['raw_equal_bytes'], '/', c['bytes'], 'non-relocation',
          c['equal_non_relocation_bytes'], '/', c['non_relocation_bytes'])
    print('PASS dispatcher, FDE, CFI, LSDA, 32 operands and 1051 non-relocation flips')


if __name__ == '__main__':
    main()
