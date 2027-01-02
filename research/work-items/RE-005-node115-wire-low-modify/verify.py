"""Static #115 ModifyAction comparison. No captured process or operand placement."""
import argparse
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
from byte_progress import compare, digest, require
from elf_index import sections
from fde_extents import eh_frame_records

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START, END = 0x3c25d80, 0x3c25ff2
WEIGHT, ORDER = 0x3c22740, 0x3be35f0
# Disjoint, named serializer witnesses. Both refer to the same linked functions
# as Modify. Order is itself compared in full below.
WITNESSES = {
    '16serialize_struct': (WEIGHT, 60), '9write_str': (WEIGHT, 110),
    '10write_uint': (WEIGHT, 134), '10to_hex_raw': (WEIGHT, 232),
    '5to_u8': (ORDER, 406), '11finish_grow': (ORDER, 906),
    '21do_reserve_and_handle': (ORDER, 1053),
}
ORDER_NAME = 'types..Order$GT$9serialize'
LITERALS = {51: 'ModifyAction', 102: 'oid', 262: 'order', 332: 'a'}
CALLS = {70: '16serialize_struct', 115: '9write_str', 176: '10to_hex_raw',
         187: '9write_str', 234: '10write_uint', 275: '9write_str', 303: ORDER_NAME,
         345: '9write_str', 376: '5to_u8', 524: '11finish_grow',
         573: '5to_u8', 611: '21do_reserve_and_handle'}


def operand(body, start, off):
    return start + off + 4 + struct.unpack_from('<i', body, off)[0]


class Image:
    def __init__(self, path, target=False):
        self.data = path.read_bytes()
        if target:
            require(digest(self.data) == SHA, 'wrong #115 capture')
        self.sec = {s['name']: s for s in sections(self.data)}
        self.frames = {f['start']: f for f in eh_frame_records(self.data)[1]}
        self.relative = {a: add for a, info, add in self.rows('.rela.dyn') if info == 8}

    def read(self, section, addr, size):
        s = self.sec[section]
        delta = addr - s['address']
        require(0 <= delta <= s['size'] - size, f'{addr:#x} outside {section}')
        pos = s['offset'] + delta
        return self.data[pos:pos + size]

    def rows(self, section, fmt='<QQq'):
        s = self.sec[section]
        return struct.iter_unpack(fmt, self.read(section, s['address'], s['size']))

    def body(self, addr):
        return self.read('.text', addr, self.frames[addr]['end'] - addr)

    def cfi(self, addr):
        f = self.frames[addr]
        require(f['lsda'] is None, 'unexpected LSDA')
        pos = f['fde']
        length, = struct.unpack('<I', self.read('.eh_frame', pos, 4))
        # Skip length, CIE displacement and function PC only.
        return self.read('.eh_frame', pos + 12, length - 8)

    def symbols(self):
        names = self.read('.strtab', 0, self.sec['.strtab']['size'])
        return [(names[i:names.index(b'\0', i)].decode(), addr, size, info & 15)
                for i, info, _, _, addr, size in self.rows('.symtab', '<IBBHQQ')]


def check_field(body, offset, kind):
    if isinstance(offset, bool) or not 1 <= offset <= len(body):
        raise ValueError("field offset out of range")
    if kind == 4:
        require(body[offset-1] == 0xe8, 'expected direct call')
    elif kind == 9:
        require(body[offset-2:offset] == b'\xff\x15', 'expected GOT call')
    else:
        require(kind == 2 and body[offset-2] == 0x8d and
                body[offset-1] & 0xc7 == 5, 'expected RIP-relative lea')


def linked_function(elf, relas, symbols, marker, size):
    [(name, start, _, _)] = [s for s in symbols if marker in s[0] and s[2:] == (size, 2)]
    body = elf.body(start)
    require(len(body) == size, 'compiled STT_FUNC / FDE disagreement')
    fields = {}
    for addr, info, add in relas:
        if not start <= addr < start + size:
            continue
        off, kind = addr - start, info & 0xffffffff
        require(off not in fields, 'duplicate relocation')
        fields[off] = (kind, symbols[info >> 32], add)
    return name, start, body, fields


def check_call(elf, body, start, off, field, role):
    kind, (name, value, size, typ), add = field
    require(kind == (9 if role == '10to_hex_raw' else 4) and add == -4, 'call RELA')
    check_field(body, off, kind)
    dst = operand(body, start, off)
    if kind == 9:
        elf.read('.got', dst, 8)
        dst = elf.relative[dst]
    require(role in name and typ == 2 and dst == value and size > 0, 'wrong linked callee')
    return dst


def witnesses(node, elf, relas, symbols):
    bindings, proof = {}, []
    for va, marker in [(WEIGHT, '..ReserveRequestWeightAction$GT$9serialize'), (ORDER, ORDER_NAME)]:
        target = node.body(va)
        name, start, body, fields = linked_function(elf, relas, symbols, marker, len(target))
        masks = [dict(offset=o, width=4, kind=k, addend=add) for o, (k, _, add) in fields.items()]
        require(compare(body, target, masks)['relocation_qualified'], 'witness code mismatch')
        for o, (kind, (_, value, _, _), add) in fields.items():
            if kind == 2:
                check_field(body, o, kind)
                addr = operand(body, start, o)
                require(addr == value + add + 4, 'witness PC32')
                pos = o + (7 if body[o+4:o+7] == b'\x48\x89\xe7' else 4)
                length = struct.unpack_from('<I', body, pos + 1)[0]
                require(body[pos] in (0xba, 0xb9) and 0 < length < 64, 'witness literal length')
                require(elf.read('.rodata', addr, length) ==
                        node.read('.rodata', operand(target, va, o), length), 'witness literal')
        if va == ORDER:
            bindings[ORDER_NAME] = (start, va)
        for role, (caller, off) in WITNESSES.items():
            if caller == va:
                dest = check_call(elf, body, start, off, fields[off], role)
                check_field(target, off, fields[off][0])
                bindings[role] = (dest, operand(target, va, off))
        proof.append(dict(target=hex(va), symbol=name, size=len(body),
                          target_sha256=digest(target), linked_sha256=digest(body)))
    return bindings, proof


def validate(node, elf, start, body, fields, bindings, target):
    require(set(fields) == LITERALS.keys() | CALLS.keys(), 'relocation set')
    rows, resolved = [], []
    for off, field in sorted(fields.items()):
        kind, (sym, value, _, _), add = field
        dst, src = operand(target, START, off), operand(body, start, off)
        check_field(target, off, kind)
        if off in LITERALS:
            check_field(body, off, kind)
            lit = LITERALS[off].encode()
            require(kind == 2 and value + add + 4 == src, 'literal RELA')
            require(elf.read('.rodata', src, len(lit)) == lit ==
                    node.read('.rodata', dst, len(lit)), 'literal mismatch')
            role = LITERALS[off]
        else:
            role = CALLS[off]
            callee = check_call(elf, body, start, off, field, role)
            require((callee, dst) == bindings[role], 'wrong witness destination')
            if kind == 9:
                node.read('.got', dst, 8)
                require(node.relative[dst] == 0x2eabb50, 'hex GOT slot')
            require((node.relative[dst] if kind == 9 else dst) in node.frames, 'not FDE start')
        rows.append(dict(offset=off, kind=kind, width=4, addend=add))
        resolved.append(dict(offset=off, role=role, linked=hex(src), target=hex(dst),
                             symbol=sym, **(dict(linked_function=hex(callee),
                             target_function=hex(node.relative[dst])) if kind == 9 else {})))
    comparison = compare(body, target, rows)
    require(comparison['relocation_qualified'], 'non-relocation difference')
    return rows, resolved, comparison


def generate(node, directory):
    elf = Image(directory / 'wire')
    relas, symbols = list(elf.rows('.rela.text')), elf.symbols()
    bindings, proof = witnesses(node, elf, relas, symbols)
    name, start, body, fields = linked_function(
        elf, relas, symbols, 'wire..modify..ModifyAction$GT$9serialize', END-START)
    require(node.cfi(START) == elf.cfi(start), 'unwind program')
    target = node.body(START)
    rows, resolved, comparison = validate(node, elf, start, body, fields, bindings, target)
    for off in fields:
        for side in ('compiled', 'target', 'kind'):
            left, right, altered = bytearray(body), bytearray(target), fields.copy()
            if side == 'kind':
                _, symbol, add = fields[off]
                altered[off] = (4 if fields[off][0] == 2 else 2, symbol, add)
            else:
                (left if side == 'compiled' else right)[off] ^= 8
            try:
                validate(node, elf, start, left, altered, bindings, right)
            except (ValueError, KeyError):
                continue
            raise ValueError(f'accepted {side} mutation +{off}')
    return body, dict(symbol=name, linked_start=hex(start), witnesses=proof,
                      bindings=resolved, relocations=rows, comparison=comparison,
                      linked_sha256=digest(body), elf_sha256=digest(elf.data))


def replay(node, body, record):
    require(node.frames[START]['end'] == END and len(body) == END-START, 'extent')
    require(digest(body) == record['linked_sha256'], 'wrong compiler bytes')
    target = node.body(START)
    require(digest(target) == record['target_body_sha256'], 'target body')
    require(node.cfi(START).hex() == record['fde_after_pc'], 'FDE change')
    require(compare(body, target, record['relocations']) == record['comparison']
            and record['comparison']['relocation_qualified'], 'comparison')
    require(record['target_sha256'] == SHA and record['start'] == START and record['end'] == END,
            'target identity or extent')
    require([r['offset'] for r in record['relocations']] == sorted(LITERALS.keys() | CALLS.keys()),
            'wrong relocation set')
    for w in record['witnesses']:
        require(digest(node.body(int(w['target'], 16))) == w['target_sha256'], 'witness drift')
    for r, b in zip(record['relocations'], record['bindings'], strict=True):
        o = r['offset']
        check_field(target, o, r['kind'])
        require(b['offset'] == o and hex(operand(target, START, o)) == b['target'], 'target binding')
        require(hex(operand(body, int(record['linked_start'], 16), o)) == b['linked'], 'linked binding')
        addr = int(b['target'], 16)
        if o in LITERALS:
            lit = LITERALS[o].encode()
            require(node.read('.rodata', addr, len(lit)) == lit, 'target literal')
        elif o == 303:
            require(addr == ORDER, 'order callee')
        else:
            va, pos = WITNESSES[CALLS[o]]
            require(operand(node.body(va), va, pos) == addr, 'target helper')
            if o == 176:
                require(node.relative[addr] == 0x2eabb50, 'hex GOT slot')
    caller = node.body(0x36b1600)
    off = 0x36b2799 - 0x36b1600
    require(caller[off] == 0xe8 and operand(caller, 0x36b1600, off+1) == START, 'dispatcher')
    for va, lit in zip((0x36b2738, 0x36b274d, 0x36b2762, 0x36b2777),
                       (b'Action', b'Modify', b'type', b'modify')):
        at = va - 0x36b1600 + 3
        check_field(caller, at, 2)
        require(node.read('.rodata', operand(caller, 0x36b1600, at), len(lit)) == lit, 'caller')
    mask = {r['offset'] + i for r in record['relocations'] for i in range(4)}
    for i in set(range(len(body))) - mask:
        flipped = bytearray(body)
        flipped[i] ^= 1
        require(not compare(flipped, target, record['relocations'])['relocation_qualified'],
                'accepted instruction mutation')


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--build', type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    node = Image(ROOT / 'artifacts/node/115/hl-node', True)
    print(HERE.name, SHA)
    archive, path = HERE / 'rebuilt.bin', HERE / 'records.json'
    if args.build:
        body, record = generate(node, args.build / '1')
        require((body, record) == generate(node, args.build / '2'), 'two builds differ')
        print('Two identical ELFs', record['elf_sha256'])
        print('Rejected 16 kind changes and 16 operand shifts per image in both builds')
        record.update(component='action-wire', issue=3912, start=START, end=END,
                      target_sha256=SHA, target_body_sha256=digest(node.body(START)),
                      fde_after_pc=node.cfi(START).hex(), driver_sha256=digest((HERE/'driver.rs').read_bytes()))
        if args.write:
            archive.write_bytes(body)
            path.write_text(json.dumps(record, indent=2) + '\n')
        require(body == archive.read_bytes() and record == json.loads(path.read_text()), 'rebuild drift')
    record = json.loads(path.read_text())
    replay(node, archive.read_bytes(), record)
    c = record['comparison']
    print('raw', c['raw_equal_bytes'], '/', c['bytes'], 'non-relocation',
          c['equal_non_relocation_bytes'], '/', c['non_relocation_bytes'])
    print('PASS dispatcher, FDE, 16 operands and 562 non-relocation flips')


if __name__ == '__main__':
    main()
