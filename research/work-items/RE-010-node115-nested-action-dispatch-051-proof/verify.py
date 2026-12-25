"""Static #115 display-name caller proof. Run from repository root."""
import hashlib
import io
import json
from pathlib import Path
import struct
import sys

from capstone import Cs, CS_ARCH_X86, CS_MODE_64, CS_GRP_JUMP, CS_AC_WRITE
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_REG_RSP
from elftools.elf.elffile import ELFFile

sys.path.insert(0, 'tools')
from fde_extents import eh_frame_records

HERE = Path(__file__).resolve().parent
WAVE = HERE.parent / 'RE-010-i3924-action-dispatch-relocations-wave1'
DIRECT = 0x2c08600
NESTED = 0x2392200
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'


def check(ok, label):
    if not ok:
        raise ValueError(label)


def one(items):
    item, = items
    return item


def digest(data):
    return hashlib.sha256(data).hexdigest()


def packet(name):
    return json.loads((HERE.parent / ('RE-010-node115-' + name) / 'records.json').read_text())


blob = Path('artifacts/node/115/hl-node').read_bytes()
check(digest(blob) == SHA, 'node digest')
print('node115', SHA)
elf = ELFFile(io.BytesIO(blob))
sections = {s: elf.get_section_by_name(s) for s in ('.text', '.data.rel.ro', '.rodata')}
_, frames = eh_frame_records(blob)
decoder = Cs(CS_ARCH_X86, CS_MODE_64)
decoder.detail = True


def read(section, va, n):
    s = sections[section]
    i = va - s['sh_addr']
    check(0 <= i <= s['sh_size'] - n, section)
    pos = s['sh_offset'] + i
    return blob[pos:pos+n]


def body(start, end=None):
    f = one(x for x in frames if x['start'] == start)
    check(end is None or end == f['end'], 'extent')
    raw = read('.text', start, f['end'] - start)
    ins = {i.address: i for i in decoder.disasm(raw, start)}
    check(sum(i.size for i in ins.values()) == len(raw), 'decode')
    print('FDE', hex(f['fde']), hex(start), hex(f['end']), digest(raw))
    return raw, ins


def show(i):
    print(f'{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}')


def at_field(ins, offset, mnemonic):
    i = one(i for i in ins.values() if i.address + i.size == min(ins) + offset + 4)
    check(i.mnemonic == mnemonic and (i.imm_size if mnemonic == 'call' else i.disp_size) == 4,
          'field type')
    show(i)
    return i


# Predict from disjoint code and data. Ignore historical destination annotations.
records = json.loads((WAVE / 'comparison.json').read_text())['records']
row = one(r for r in records if r['start'] == DIRECT)
pos = row['source_offset']
source = (WAVE / 'placed.bin').read_bytes()[pos:pos+row['length']]
check(digest(source) == row['source_body_sha256'], 'registered input')
builds = packet('text-handlers')['builds']
name = one(r for r in builds if r['start'] == DIRECT)
call, loc = [one(x for x in name['relocations'] if x['offset'] == r['offset'])
             for r in row['relocations']]
check('7display17h' in call['symbol'] and (call['kind'], loc['kind']) == (4, 2), 'symbols')
nested = one(r for r in packet('request-wrappers-2')['records'] if r['start'] == NESTED)
inner = one(r for r in nested['relocations'] if 'display_inner' in r['symbol'])
_, wrapper = body(NESTED, nested['end'])
peer = at_field(wrapper, inner['offset'], 'call')
check(peer.operands[0].type == X86_OP_IMM, 'direct peer')
core = peer.operands[0].imm
core_raw, _ = body(core)
catalogue = json.loads(Path('research/catalogue/byte-coverage.json').read_text())['windows']
anchor = one(w for w in catalogue if w['start'] == core and w['id'].startswith('node115-i3924-display-core-'))
check(anchor['start'] == core and digest(core_raw) == anchor['target_body_sha256'], 'core anchor')

peers = []
for b in builds:
    if b['start'] == DIRECT:
        continue
    field = one(r for r in b['relocations'] if r['symbol'] == loc['symbol'])
    _, instructions = body(b['start'], b['end'])
    lea = at_field(instructions, field['offset'], 'lea')
    check('[rip ' in lea.op_str, 'location addressing')
    peers.append(lea.address + lea.size + lea.disp)
check(len(peers) == 2 and len(set(peers)) == 1, 'peer disagreement')
location = peers[0]
ptr = one(p for a, info, p in struct.iter_unpack('<QQq', elf.get_section_by_name('.rela.dyn').data())
          if a == location and info == 8)
data = read('.data.rel.ro', location, 24)


def validate_location(record):
    _, length, line, col = struct.unpack('<QQII', record)
    path = read('.rodata', ptr, length)
    check(path.endswith(b'/indexmap/src/map.rs') and (line, col) == (762, 26), 'Location')
    return path, line, col


path, line, col = validate_location(data)
try:
    validate_location(data[:8] + struct.pack('<Q', 56) + data[16:])
except ValueError as error:
    check(str(error) == 'Location', 'unexpected data rejection')
    print('rejected corrupt Location filename length')
else:
    raise ValueError('accepted corrupt Location')
print('Location', hex(location), data.hex(), 'RELATIVE', hex(ptr), path[-19:].decode(), line, col)
predicted = {}
for field, symbol in ((call, core), (loc, location)):
    offset = field['offset']
    check(field['width'] == 4 and field['addend'] == -4, 'RELA')
    check(source[offset:offset+4] == bytes(4), 'unplaced field')
    predicted[offset] = struct.pack('<i', symbol + field['addend'] - (DIRECT + offset))
    print('prediction', offset, field['kind'], field['symbol'], hex(symbol), predicted[offset].hex())

raw, ins = body(DIRECT, row['end'])
diffs = [i for i, (a, b) in enumerate(zip(source, raw)) if a != b]
registered = one(w for w in catalogue if w['id'] == row['id'])
# The original wave1 comparison and worker log agree on all seven positions.
check(digest(source) == '088a64877f62036de12e74cfa9e78b36218a81e016c82b76dccca0b90a52e911',
      'wave1 source digest')
check(registered['target'] == 'node115' and registered['start'] == DIRECT
      and registered['end'] == row['end'] and registered['bytes'] == len(raw)
      and registered['target_body_sha256'] == digest(raw), 'registered caller')
check(diffs == [1038, 1039, 1040, 1161, 1162, 1163, 1164]
      and registered['raw_equal_bytes'] == len(raw) - len(diffs), 'raw differences')
print('registered', row['id'], len(raw)-len(diffs), '/', len(raw), 'diffs', diffs)
at_field(ins, call['offset'], 'call')
at_field(ins, loc['offset'], 'lea')


def compare(candidate, predictions):
    fields = {o+j: v for o, values in predictions.items() for j, v in enumerate(values)}
    check(len(candidate) == len(source) and len(fields) == 8, 'extent')
    check(all(byte == fields.get(i, source[i]) for i, byte in enumerate(candidate)), 'comparison')


compare(raw, predicted)
print('1216 unchanged bytes + 8 predicted bytes agree, no mask')

# Normal intraprocedural successors. Omit exceptional edges and terminal calls.
def reachable(block=None):
    seen, todo = set(), [DIRECT]
    while todo:
        a = todo.pop()
        if a in seen or a == block:
            continue
        seen.add(a)
        i = ins[a]
        if i.group(CS_GRP_JUMP):
            check(i.operands[0].type == X86_OP_IMM, 'indirect branch')
            todo.append(i.operands[0].imm)
        if i.mnemonic not in ('jmp', 'ret') and a not in (0x2c08a96, 0x2c08aa4, 0x2c08abd, 0x2c08ac2):
            todo.append(a + i.size)
    return seen


sink = DIRECT + call['offset'] - 1
live = reachable()
check(sink in live and 0x2c08a86 in live, 'reachable')
for a in live:
    if ins[a].group(CS_GRP_JUMP):
        check(ins[a].operands[0].imm in ins, 'branch boundary')
print('normal reachable instructions', len(live), '/', len(ins))

# Removing any listed instruction must sever every entry-to-writer path.
required = {
    0x2c08619: 'mov r12, rdx',
    0x2c08627: 'call 0x2a8ab70',
    0x2c0888a: 'lea rdx, [rsp + 0x20]',
    0x2c0889a: 'call 0x2c202b0',
    0x2c088a8: 'mov eax, dword ptr [rsp + 0x30]',
    0x2c088ac: 'mov dword ptr [rsp + 0x10], eax',
    0x2c088b0: 'movdqa xmm0, xmmword ptr [rsp + 0x20]',
    0x2c088b6: 'movdqa xmmword ptr [rsp], xmm0',
    0x2c088c0: 'mov rdx, rsp',
    0x2c088d1: 'call 0x2c206b0',
    0x2c088e3: 'mov eax, dword ptr [r12 + 0x10]',
    0x2c088e8: 'mov dword ptr [rsp + 0x110], eax',
    0x2c088ef: 'movdqu xmm0, xmmword ptr [r12]',
    0x2c088f5: 'movdqa xmmword ptr [rsp + 0x100], xmm0',
    0x2c0890a: 'cmp r12, 0x65',
    0x2c089ff: 'lea rdx, [rsp + 0x100]',
}
for a, expected in required.items():
    i = ins[a]
    check(i.mnemonic + ' ' + i.op_str == expected and sink not in reachable(a), 'dominator')
    show(i)
for a in live:
    i = ins[a]
    if 0x2c08619 < a < 0x2c088ef:
        check(not any(i.reg_name(r).startswith('r12') for r in i.regs_access()[1]), 'key clobber')
    if 0x2c088f5 < a < sink:
        for op in i.operands:
            if op.type == X86_OP_MEM and op.access & CS_AC_WRITE and op.mem.base == X86_REG_RSP:
                check(op.mem.disp + op.size <= 0x100, 'copy overwritten')
for a in (0x2c086dd, 0x2c086e6, 0x2c086e9, 0x2c08a8d, 0x2c08a90, 0x2c08a93, 0x2c08a96):
    show(ins[a])
check(ins[0x2c086e9].mnemonic == 'jae' and ins[0x2c086e9].operands[0].imm == 0x2c08a86,
      'bounds branch')

# Neither mutate the ELF nor patch a candidate. Reject a truncated input and
# independently wrong disjoint symbol selections with the same comparator.
for label, sample, values, reason in (
    ('truncated caller', raw[:-1], predicted, 'extent'),
    ('wrapper as writer', raw, {**predicted, call['offset']: struct.pack(
        '<i', NESTED - 4 - DIRECT - call['offset'])}, 'comparison'),
    ('filename as Location', raw, {**predicted, loc['offset']: struct.pack(
        '<i', ptr - 4 - DIRECT - loc['offset'])}, 'comparison'),
):
    try:
        compare(sample, values)
    except ValueError as error:
        check(str(error) == reason, 'unexpected rejection')
        print('rejected', label, reason)
    else:
        raise ValueError('accepted ' + label)
