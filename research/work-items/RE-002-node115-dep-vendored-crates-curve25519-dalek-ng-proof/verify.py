"""Static #115 registration -> curve caller boundary, run from checkout root."""
import csv
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
import struct

from capstone import Cs, CS_ARCH_X86, CS_MODE_64, CS_GRP_JUMP
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP
from elftools.elf.elffile import ELFFile

PACKETS = Path(__file__).resolve().parent.parent
TARGET = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
CURVE = 'curve25519-dalek-ng'
LINK = PACKETS / 'RE-002-node115-curve25519-link'
report = json.loads((LINK / 'linked-comparison.json').read_bytes())
records = {report['base'] + r['offset']: r for r in report['records']}


def check(ok, why):
    if not ok:
        raise ValueError(why)


def digest(data):
    return sha256(data).hexdigest()


def provenance(data, elf):
    inventory = json.loads((PACKETS / 'RE-002-node115-vendor-inventory/inventory.json').read_bytes())
    facts = json.loads((PACKETS / 'RE-002-build-provenance/provenance-115.json').read_bytes())
    item, = [r for r in inventory['vendored'] if r['directory'] == CURVE]
    fact, = [r for r in facts['facts'] if r['key'] == 'crate.z_vendor_dir'
             and r['value']['dir'] == CURVE]
    check(item['version_in_path'] is fact['value']['version_in_path'] is None, 'version')
    prefix = f'z_vendor/{CURVE}/'.encode()
    ro = elf.get_section_by_name('.rodata')
    paths = [(prefix + f.encode()) for f in item['source_files']]
    check(data.count(prefix) == fact['evidence']['occurrences'] == len(paths) == 4
          and data.index(prefix) == int(fact['evidence']['file_offset'], 16)
          and all(ro.data().count(p) == 1 for p in paths)
          and f'z_forks/{CURVE}/'.encode() not in data, 'paths')
    comment = elf.get_section_by_name('.comment').data()
    check(b'rustc version 1.95.0 (59807616e' in comment and b'LLD 22.1.2' in comment, 'tools')
    print('4 vendor paths, first', hex(data.index(prefix)), 'rustc 1.95.0 LLD 22.1.2')


def decode(code, start):
    cs = Cs(CS_ARCH_X86, CS_MODE_64)
    cs.detail = True
    ins = {i.address: i for i in cs.disasm(code, start)}
    check(sum(i.size for i in ins.values()) == len(code), 'decode')
    # Only normal edges. Follow both conditional outcomes, stop at external jumps.
    pending, seen = [start], set()
    while pending:
        pc = pending.pop()
        if pc in seen:
            continue
        seen.add(pc)
        i = ins[pc]
        if i.group(CS_GRP_JUMP) and i.operands[0].type == X86_OP_IMM:
            dest = i.operands[0].imm
            if start <= dest < start + len(code):
                pending.append(dest)
        if i.mnemonic not in ('jmp', 'ret', 'ud2', 'int3') and pc+i.size in ins:
            pending.append(pc+i.size)
    return {pc: ins[pc] for pc in sorted(seen)}


def resolve(i, slots):
    op = i.operands[-1]
    if op.type == X86_OP_IMM:
        return None, op.imm
    check(op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP, 'RIP')
    slot = i.address + i.size + op.mem.disp
    return slot, slots.get(slot)


def boundary(ins, slots, emit=print):
    for pc, target in [
        (0x2c070bc, 0x36c8a10), (0x36c8bee, 0x1690c60), (0x36c8e3f, 0x169bd50),
        (0x169bee7, 0x168fc40), (0x169befa, 0x168f400), (0x169bf0c, 0x169bb20),
        (0x169bb41, 0x168d450), (0x169bb9b, 0x1690c60), (0x169bc13, 0x168ded0),
        (0x169bc29, 0x1690f30), (0x169bc3d, 0x1690a00), (0x169bd21, 0x5cae3f0)
    ]:
        i = ins[pc]
        slot, addr = resolve(i, slots)
        check(i.mnemonic == 'call' and addr == target, f'wrong call {pc:#x}')
        emit(hex(pc), i.bytes.hex(), hex(slot) if slot else 'direct', '->', hex(addr))

    for load, reg, target, calls in [
        (0x169bc9c, 'rbx', 0x168be70, [0x169bcb4, 0x169bccc, 0x169bcf6, 0x169bd10]),
        (0x169bcce, 'r15', 0x168c430, [0x169bcdb, 0x169bd18])
    ]:
        i = ins[load]
        slot, addr = resolve(i, slots)
        check(i.mnemonic == 'mov' and i.reg_name(i.operands[0].reg) == reg
              and addr == target, 'callee load')
        uses = []
        for pc, j in ins.items():
            if load < pc <= calls[-1]:
                check(reg not in [j.reg_name(r) for r in j.regs_access()[1]], 'clobber')
                if j.mnemonic == 'call' and j.op_str == reg:
                    uses.append(pc)
        check(uses == calls, 'saved register calls')
        emit(hex(load), hex(slot), '->', hex(addr), reg, *map(hex, uses))


def main():
    data = Path('artifacts/node/115/hl-node').read_bytes()
    check(digest(data) == report['target_sha256'] == TARGET, 'target')
    print(TARGET)
    elf = ELFFile(BytesIO(data))
    provenance(data, elf)
    text = elf.get_section_by_name('.text')
    code = text.data()
    eh = elf.get_section_by_name('.eh_frame')
    unwind = eh.data()
    slots = {va: add for va, info, add in struct.iter_unpack(
        '<QQq', elf.get_section_by_name('.rela.dyn').data()) if info == 8}
    with open('work/index/node-115-fde.tsv') as f:
        rows = {int(r['start_va'], 16): r for r in csv.DictReader(f, delimiter='\t')}

    def body(start):
        row = rows[start]
        va = int(row['fde_va'], 16)
        length, back, rel, size = struct.unpack_from('<IIiI', unwind, va-eh['sh_addr'])
        check(length >= 12 and va+4-back == int(row['cie_va'], 16)
              and va+8+rel == start and start+size == int(row['end_va'], 16), 'FDE')
        off = start-text['sh_addr']
        return code[off:off+size]

    linked = (LINK / 'linked-code.bin').read_bytes()
    for start, row in records.items():
        raw = body(start)
        off = row['offset']
        check(digest(raw) == row['sha256'] and raw == linked[off:off+row['length']], 'link')
    print('prior complete FDEs', len(records), sum(r['length'] for r in records.values()))
    ins = {}
    for start in (0x2c06da0, 0x36c8a10, 0x169bd50, 0x169bb20, 0x5cae3f0):
        raw = body(start)
        reachable = decode(raw, start)
        ins.update(reachable)
        print(hex(start), len(raw), digest(raw), 'normal CFG instructions', len(reachable))
    boundary(ins, slots)
    # Verify a path through both calls in the handler, excluding the reject edge.
    success = decode(body(0x36c8a10)[0x36c8bff-0x36c8a10:], 0x36c8bff)
    check(0x36c8e3f in success, 'no path to wrapper')
    for pc, expected in {
        0x36c8bf9: 'je 0x36c90f2', 0x36c8e45: 'cmp al, 4', 0x36c8e4b: 'jne 0x36c90fd',
        0x169bb4b: 'jne 0x169bd32', 0x169bba5: 'je 0x169bd32', 0x169bd1b: 'and al, bpl',
        0x169bd27: 'cmp al, 1', 0x169bd29: 'sete al', 0x169bd2c: 'add al, al',
        0x169bd2e: 'add al, 2', 0x169bd32: 'mov al, 2',
    }.items():
        check(ins[pc].mnemonic + ' ' + ins[pc].op_str == expected, 'guard or result drift')
    for start, end in [(0x36c8bf4, 0x36c8bff), (0x36c8e45, 0x36c8e51),
                       (0x36c90f2, 0x36c9102), (0x169bb31, 0x169bb51),
                       (0x169bb77, 0x169bbab), (0x169bc02, 0x169bc43),
                       (0x169bcdb, 0x169bce0), (0x169bd18, 0x169bd46),
                       (0x169bf11, 0x169bf23), (0x5cae3f0, 0x5cae3fb)]:
        while start < end:
            i = ins[start]
            print(hex(start), i.mnemonic, i.op_str.rstrip() or '-')
            start += i.size
        check(start == end, 'slice')
    # Change only the GOT displacement, to the adjacent valid decompression slot.
    bad = bytearray(body(0x169bb20))
    bad[0x169bc29+2-0x169bb20] -= 8
    changed = decode(bad, 0x169bb20)
    check(resolve(changed[0x169bc29], slots)[1] == 0x1690c60, 'mutation')
    try:
        boundary(ins | changed, slots, lambda *args: None)
    except ValueError as error:
        check(str(error) == 'wrong call 0x169bc29', 'unexpected failure')
        print('corrupt subtraction call rejected:', error)
    else:
        raise ValueError('corrupt call accepted')


if __name__ == '__main__':
    main()
