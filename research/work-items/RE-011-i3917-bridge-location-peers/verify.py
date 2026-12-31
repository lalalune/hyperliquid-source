#!/usr/bin/env python3
"""RE-011 #3917. Check cross-references and repeated Location storage on #115."""
from collections import defaultdict
import json
from pathlib import Path
import struct
import sys

import capstone as cs

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[2] / 'tools'))
from unwind_compare_115 import SHA256, load_target, require

# FDE, instruction. These witnesses were selected after looking at #115.
# Each pair is in the same storage order as the two calls in finish_deposit.
ENTRY = [
    ((0x23F6680, 0x23F69F3), (0x23CE3E0, 0x23D0411)),
    ((0x4DA8D40, 0x4DA8D8A), (0x4D52B60, 0x4D53637)),
]
ADD = {
    0x644D780: (0x3876290, 0x38768E7),
    0x64AA4D0: (0x3876290, 0x38768E7),
    0x648BD40: (0x433D6F0, 0x433D804),
}


def fits(image, section, address, size):
    s = image.secs[section]
    return s['address'] <= address <= s['address'] + s['size'] - size


def locations(image, paths):
    """Index path/line/column triples without requiring identical path addresses."""
    lengths = {len(path) for path in paths}
    groups = defaultdict(list)
    for slot, target in image.slots.items():
        if not target.startswith('0x') or not fits(image, '.data.rel.ro', slot, 24):
            continue
        at = image._offset('.data.rel.ro', slot)
        length, line, col = struct.unpack_from('<QII', image.data, at + 8)
        ptr = int(target, 16)
        if length not in lengths or not fits(image, '.rodata', ptr, length):
            continue
        start = image._offset('.rodata', ptr)
        raw = image.data[start:start + length]
        if raw in paths:
            groups[raw.decode(), line, col].append(slot)
    return {key: sorted(slots) for key, slots in groups.items()}


def rip(ins, mnemonic, index):
    require(ins.mnemonic == mnemonic and len(ins.operands) == index + 1, 'instruction')
    op = ins.operands[index]
    require(op.type == cs.CS_OP_MEM and op.mem.base == cs.x86.X86_REG_RIP, 'RIP operand')
    return ins.address + ins.size + op.mem.disp


def inspect(image, decoder, site, kind):
    fde, address = site
    extent = image.fdes[fde]['end'] - fde
    code = list(decoder.disasm(image.body(fde, extent), fde))
    i = next(i for i, op in enumerate(code) if op.address == address)
    slot = rip(code[i], 'lea', 1)
    row = dict(fde=hex(fde), lea=hex(address), location=hex(slot))
    if kind is None:
        return row
    load, arg, call = code[i:i+3]
    got = rip(call, 'call', 0)
    row.update(got=hex(got), callee=image.slots[got])
    if kind == 'entry':
        require(i > 0 and load.reg_name(load.operands[0].reg) == 'rdx', 'entry location')
        message = rip(code[i-1], 'lea', 1)
        require(code[i-1].reg_name(code[i-1].operands[0].reg) == 'rdi', 'message register')
        require((arg.mnemonic, arg.op_str) == ('mov', 'esi, 0x14'), 'message length')
        require(row['callee'] == '0x1680bd0', 'entry callee')
        require(fits(image, '.rodata', message, 20), 'message range')
        at = image._offset('.rodata', message)
        row.update(message_va=hex(message), message=image.data[at:at + 20].decode())
    else:
        require(load.reg_name(load.operands[0].reg) == 'rsi', 'addition location')
        require((arg.mnemonic, arg.op_str) == ('xor', 'edi, edi'), 'addition argument')
        require(row['callee'] == '0x4524e40', 'addition callee')
        edges = [hex(add.address) for add, branch in zip(code[:i], code[1:i])
                 if add.mnemonic == 'add' and branch.mnemonic == 'jb'
                 and branch.operands[0].imm == address]
        require(bool(edges), 'checked addition edge')
        row.update(add=edges)
    return row


def compare(own, other, reserved, functions, group):
    slot = int(other['location'], 16)
    require(int(other['fde'], 16) not in functions, 'same function set')
    require(all(abs(slot - a) >= 24 for a in reserved), 'overlapping location')
    require(slot in group, 'different source position')
    for key in ('got', 'callee', 'message'):
        require(own.get(key) == other.get(key), 'different ' + key)


def check():
    ledger = json.loads((HERE.parent / 'RE-011-i3917-bridge-own-locations/locations.json').read_text())
    require(ledger['target_sha256'] == SHA256, 'ledger target')
    image = load_target()
    decoder = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    decoder.detail = True
    records = ledger['records']
    reserved = {int(r['address'], 16) for r in records}
    functions = {int(r['start'], 16) for r in ledger['functions']}
    require(len(records) == len(reserved) == 15 and len(functions) == 11, 'scope')
    groups = locations(image, {r['file'].encode() for r in records})
    witnesses = {addr: [site] for addr, site in ADD.items()}
    for j, addr in enumerate((0x647DC70, 0x647DC88)):
        witnesses[addr] = [pair[j] for pair in ENTRY]
    rows = []
    for record in records:
        address = int(record['address'], 16)
        key = record['file'], record['line'], record['column']
        group = groups[key]
        require(address in group, 'ledger position')
        require((address in witnesses) == (len(group) > 1), 'repeated position coverage')
        kind = 'add' if address in ADD else 'entry' if address in witnesses else None
        reads = []
        for ref in record['read_by']:
            base, delta = ref.split('+')
            fde = int(base, 16)
            require(fde in functions, 'function scope')
            own = inspect(image, decoder, (fde, fde + int(delta)), kind)
            require(own['location'] == record['address'], 'wrong LEA target')
            reads.append(own)
        peers = []
        for site in witnesses.get(address, []):
            peer = inspect(image, decoder, site, kind)
            for own in reads:
                compare(own, peer, reserved, functions, group)
            peers.append(peer)
        rows.append(dict(address=hex(address), position=list(key), copies=list(map(hex, group)),
                         reads=reads, peers=peers))
    by_addr = {int(r['address'], 16): r for r in rows}
    for left, right in zip(by_addr[0x647DC70]['peers'], by_addr[0x647DC88]['peers'], strict=True):
        require(int(left['location'], 16) + 24 == int(right['location'], 16), 'pair stride')
    require(sum(len(r['reads']) for r in rows) == 18, 'use count')
    row = by_addr[0x644D780]
    peer = row['peers'][0]
    own = row['reads'][0]
    tests = [
        (dict(peer, fde=own['fde']), 'same function set'),
        (dict(peer, location='0x64aa4d0'), 'overlapping location'),
        (dict(peer, location='0x6493948'), 'different source position'),
        (dict(peer, callee='0x1680bd0'), 'different callee'),
    ]
    require(any(path == row['position'][0] and line == 682 and 0x6493948 in slots
                for (path, line, _), slots in groups.items()), 'control site')
    for changed, reason in tests:
        try:
            compare(own, changed, reserved, functions, groups[tuple(row['position'])])
        except ValueError as error:
            require(str(error) == reason, 'unexpected rejection')
        else:
            raise ValueError('accepted ' + reason)
    return dict(target_sha256=SHA256, records=rows, rejected=[reason for _, reason in tests])


if __name__ == '__main__':
    result = json.dumps(check(), indent=2, sort_keys=True) + '\n'
    output = HERE / 'locations.json'
    if sys.argv[1:] == ['--write']:
        output.write_text(result)
    else:
        require(not sys.argv[1:] and result == output.read_text(), 'saved report')
    print(SHA256, '18 reads, 15 records, 5 corroborated, 10 singletons, 4 controls rejected')
