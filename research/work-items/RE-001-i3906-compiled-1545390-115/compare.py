# SPDX-License-Identifier: MIT
"""Run from repository root with the scratch directory as argument."""
from hashlib import sha256
import json
from pathlib import Path
import sys

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86 import X86_OP_MEM, X86_REG_RIP
from elftools.elf.elffile import ELFFile

VA = 0x1545390
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
work = Path(sys.argv[1])
md = Cs(CS_ARCH_X86, CS_MODE_64)
md.detail = True


def check(ok):
    if not ok:
        raise ValueError("count evidence mismatch")


def digest(b):
    return sha256(b).hexdigest()


def decode(body):
    ins = list(md.disasm(body, 0))
    check(sum(i.size for i in ins) == len(body))
    return ins


def unwind(data, ins):
    check(data[:4] == bytes.fromhex('ff9b2101'))
    end = 5 + data[4]
    stream = iter(data[5:end])

    def field():
        n = 0
        for shift in range(0, 35, 7):
            x = next(stream)
            n |= (x & 127) << shift
            if x < 128:
                return n
        raise ValueError("LSDA field")

    rows = []
    starts = {i.address for i in ins}
    calls = [i.address for i in ins if i.mnemonic == 'call']
    check(len(calls) == 9)
    for lo, hi in [(0, 2), (2, 5), (5, 6), (6, 7), (7, 8)]:
        a, size, pad, action = [field() for _ in range(4)]
        check({a, a + size, pad} <= starts)
        check([x for x in calls if a <= x < a + size] == calls[lo:hi])
        rows.append((a, a + size, pad, action))
    check(next(stream, None) is None and data[end:end+2] == b'\x7f\x00')
    check(all(x[1] == y[0] for x, y in zip(rows, rows[1:])))
    p = rows[0][2]
    check(p and [x[2:] for x in rows] ==
          [(p, 0), (0, 0), (p, 0), (0, 0), (calls[8], 1)])
    check(calls[5] < p < calls[6] and rows[-1][1] <= calls[8])
    return rows


def extract(path):
    with path.open('rb') as f:
        o = ELFFile(f)
        check(o['e_machine'] == 'EM_X86_64')
        syms = o.get_section_by_name('.symtab')
        sym, = [s for s in syms.iter_symbols() if s.name.startswith('_ZN6driver5count17')]
        sec = o.get_section(sym['st_shndx'])
        check(sym['st_value'] == 0 and sym['st_size'] == sec.data_size)
        body = sec.data()
        lsda = o.get_section_by_name('.gcc_except_table.' + sym.name).data()
        rel = []
        constant = None
        for r in o.get_section_by_name('.rela' + sec.name).iter_relocations():
            s = syms.get_symbol(r['r_info_sym'])
            off, kind, add = r['r_offset'], r['r_info_type'], r['r_addend']
            rel.append((off, kind, add, s.name))
            if kind == 2:
                pos = s['st_value']
                constant = o.get_section(s['st_shndx']).data()[pos:pos+16]
                check(body[off+4] == 2 and add == -5)
        check(constant == linked_constant)
        return body, lsda, rel, constant


def offsets(fields):
    return {x for start in fields for x in range(start, start+4)}


def log_body(body, table):
    ins = decode(body)
    print('size', len(body), 'sha256', digest(body))
    print('raw', body.hex())
    print('LSDA', table.hex(), unwind(table, ins))
    for i in ins:
        if i.mnemonic in ('call', 'lock cmpxchg', 'shufpd') or (
                i.mnemonic == 'mov' and '[rbx +' in i.op_str and i.address < 160):
            print(hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str)


with Path('artifacts/node/115/hl-node').open('rb') as f:
    h = sha256()
    for chunk in iter(lambda: f.read(1048576), b''):
        h.update(chunk)
    check(h.hexdigest() == SHA)
    elf = ELFFile(f)

    def read(va, n):
        off, = elf.address_offsets(va, n)
        f.seek(off)
        return f.read(n)

    target = read(VA, 1377)
    check(digest(target) == '983ac35acf9ba0f5740fb7f08106d1ea4fb93c1ff2c2bda4d4880582b004e9a1')
    target_lsda = read(0x179544, 36)
    fields = []
    for i in decode(target):
        if any(op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP for op in i.operands):
            check(i.size - i.disp_offset - i.imm_size == 4)
            fields.append(i.address + i.disp_offset)
            if i.mnemonic == 'shufpd':
                address = VA + i.address + i.size + i.disp
                check(address == 0x450790 and i.bytes[-1] == 2)
                linked_constant = read(address, 16)
        elif i.bytes[0] == 0xe8 and i.mnemonic == 'call':
            fields.append(i.address + i.imm_offset)
    check(len(fields) == 9 and linked_constant == bytes(8) + b'\xff'*8)

prior = json.loads(Path('research/work-items/RE-001-node115-foundation-critical-counts/records.json')
                   .read_text(encoding="utf-8"))['negative'][hex(VA)]
results = {name: extract(work / (name + '.o'))
           for name in ('base1', 'borrow', 'lazy', 'vector', 'new1')}
base, new = results['base1'], results['new1']
check(base[0] == bytes.fromhex(prior['source_hex']))
check([dict(offset=a, kind=k, addend=d) for a, k, d, _ in base[2]] == prior['relocations'])
for name in ('base', 'new'):
    check(results[name+'1'] == extract(work / (name+'2.o')))
mask = offsets(fields)
for _, _, rel, _ in results.values():
    mask |= offsets(r[0] for r in rel)
keep = sorted(set(range(len(target))) - mask)
print('node115', SHA, hex(VA), 'target fields', fields, 'constant', linked_constant.hex())
log_body(target, target_lsda)
print('common unmasked target positions', len(keep))
for name, (body, lsda, rel, constant) in results.items():
    print(name, 'raw equal', sum(x == y for x, y in zip(body, target)),
          'common equal', sum(i < len(body) and body[i] == target[i] for i in keep))
    print('relocations', rel, 'constant', constant.hex())
    log_body(body, lsda)
    if name in ('base1', 'new1'):
        print('same-offset differences including length',
              [i for i in range(max(len(body), len(target))) if body[i:i+1] != target[i:i+1]])

# Compare only the two primary objects with one fixed exclusion set.
pair = offsets(fields) | offsets(r[0] for obj in (base, new) for r in obj[2])
positions = sorted(set(range(len(target))) - pair)


def evidence(body, table, constant):
    ins = decode(body)
    rows = unwind(table, ins)
    check(len(body) == 1378 and body[0xf0:0x139] == target[0xf0:0x139])
    check(rows[0][2] == 0x537 and rows[4][0] == 0x54e)
    check(constant == linked_constant)
    check(next(i for i in ins if i.address == 0x7a).op_str == 'r8, qword ptr [rbx + 0x10]')


print('primary mask', sorted(pair))
for label, (body, table, rel, constant) in [('base', base), ('new', new)]:
    print(label, 'unmasked equal', sum(i < len(body) and body[i] == target[i]
                                       for i in positions), 'of', len(positions))
    check([r[1] for r in rel] == [9, 9, 2, 9, 9, 9, 4, 9, 9])
    check(all(tag in r[3] for tag, r in zip(
        ['calendar_hour', 'bcmp', '.LCPI', 'lock_slow', 'unlock_slow',
         'reserve_rehash', '_Unwind_Resume', 'unlock_slow', 'panic_in_cleanup'], rel)))
    check(rel[4][3] == rel[7][3])
    print(label, 'two builds agree')
evidence(new[0], new[1], new[3])
for part, pos, label in [(0, 0x101, 'hash loop'), (1, 18, 'growth pad'),
                         (1, 31, 'nested action'), (2, 8, 'shuffle input')]:
    args = [bytearray(new[i]) for i in (0, 1, 3)]
    args[part][pos] ^= 1
    try:
        evidence(*args)
    except ValueError:
        print('rejected', label)
    else:
        raise ValueError(label)
