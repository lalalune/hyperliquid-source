"""RE-012 #3911. Read the ELF as data. Execute only the independent Rust probe."""
import hashlib
from pathlib import Path
import struct
import subprocess
import tempfile

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
SRC = ROOT / 'src/node115-lz4-decode/lib.rs'
NODE = ROOT / 'artifacts/node/115/hl-node'
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'


def require(ok, what):
    if not ok:
        raise ValueError(what)


def inspect(stream):
    elf = ELFFile(stream)
    require(elf['e_machine'] == 'EM_X86_64' and elf.little_endian, 'wrong ELF')
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    md.detail = True

    def read(va, size):
        offset, = elf.address_offsets(va, size)
        stream.seek(offset)
        return stream.read(size)

    code = {}
    # .eh_frame records with PC-relative signed 4-byte initial_location.
    eh = elf.get_section_by_name('.eh_frame')
    for record, start, end in [
        (0x1185f50, 0x2b788e0, 0x2b79e2e),
        (0x12c8354, 0x477f8c0, 0x4780322),
        (0xf00bc0, 0x477e5c0, 0x477e6d4),
        (0xefe17c, 0x4753c10, 0x4753ce0),
        (0xefe15c, 0x4753b10, 0x4753c09),
        (0xf00c24, 0x477e770, 0x477e7b2),
    ]:
        size, back, rel, length = struct.unpack('<IIiI', read(record, 16))
        cie = record + 4 - back
        require(eh['sh_addr'] <= cie < record and
                record + 4 + size <= eh['sh_addr'] + eh['sh_size'] and
                read(cie + 4, 4) == bytes(4) and
                (record + 8 + rel, length) == (start, end - start), 'FDE')
        body = list(md.disasm(read(start, length), start))
        require(sum(i.size for i in body) == length, 'incomplete disassembly')
        local = {i.address: i for i in body}
        code.update(local)
        edges = 0
        for i in body:
            if i.group(cs.CS_GRP_JUMP) and i.operands[0].type == cs.CS_OP_IMM:
                target = i.operands[0].imm
                if start <= target < end:
                    require(target in local, 'branch into instruction')
                    edges += 1
        print(f'FDE {record:x} {start:x}..{end:x} insns={len(body)} internal jumps={edges}')

    def show(addr):
        i = code[addr]
        print(f'{addr:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}')
        return i

    def rip(addr):
        i = show(addr)
        mem, = [op.mem for op in i.operands if op.type == cs.CS_OP_MEM]
        require(mem.base == cs.x86.X86_REG_RIP, 'rip operand')
        return addr + i.size + mem.disp

    relocs = list(struct.iter_unpack('<QQq', elf.get_section_by_name('.rela.dyn').data()))
    for addr, slot, target in [(0x2b79ace, 0x64e7790, 0x477f8c0),
                               (0x47800c7, 0x64eaff0, 0x4753c10)]:
        require(rip(addr) == slot and [(t, a) for s, t, a in relocs if s == slot]
                == [(8, target)], 'relative xref')
        print(f'RELATIVE {slot:x} -> {target:x}')

    for addr, target in [(0x477fc64, 0x4780082), (0x477fc79, 0x478008a),
                         (0x477fd60, 0x478006a), (0x4780074, 0x4780096),
                         (0x4780099, 0x47800ab), (0x47800de, 0x477e770)]:
        require(show(addr).operands[0].imm == target, 'edge')
    for addr in [
        0x477f8ee, 0x477f945, 0x477f994, 0x477fc00, 0x477fc05, 0x477fc46,
        0x477fc61, 0x477fc6a, 0x477fc6d, 0x477fc76, 0x477fc8e, 0x477e67c,
        0x477fce8, 0x477fcee, 0x477fd32, 0x477fd41, 0x477fd46, 0x477fd49,
        0x477fd58, 0x477fd5d, 0x477fd76, 0x478006a, 0x478006d, 0x478008a,
        0x4780093, 0x47800ab, 0x47800b0, 0x47800b5, 0x47800ba, 0x47800bf,
        0x47800ce, 0x47800d6, 0x4753c10, 0x4753c1a, 0x4753c1e, 0x4753c21,
        0x4753c27, 0x4753c2b, 0x4753c30, 0x4753c34, 0x4753c39, 0x4753c3e,
        0x4753c4a, 0x4753c4f, 0x4753c54, 0x4753c59, 0x4753c6c, 0x4753c71,
        0x4753b15, 0x4753b18, 0x477e770, 0x477e78c,
    ]:
        show(addr)
    table = rip(0x4753c13)
    require(table + struct.unpack('<i', read(table, 4))[0] == 0x4753c23, 'tag zero')
    require(rip(0x4753c43) == 0x4753b10 and
            read(rip(0x4753b20), 200) == b''.join(b'%02d' % n for n in range(100)),
            'decimal formatter')

    def template(addr, count):
        base = rip(addr)
        raw = read(base, 128)
        pos = 0
        parts = []
        for _ in range(count):
            n = raw[pos]
            parts.append(raw[pos+1:pos+1+n].decode('ascii'))
            pos += n + 1
            require(raw[pos] == 0xc0, 'format slot')
            pos += 1
        require(raw[pos] == 0, 'format end')
        print(f'template {base:x} {raw[:pos+1]!r}')
        return parts

    outer, = template(0x477e77d, 1)
    first, second = template(0x4753c65, 2)
    return outer + first, second


def cases(first, second):
    # Hand constructed runs. Numeric results follow the two failing CFG edges.
    prior = b'\x10A\x01\x00'  # A + four copies = 5
    for name, cap, body, result in [
        ('empty-cap', 0, b'\x10A', 1),
        ('literal-after-match', 6, prior + b'\x20BC', 7),
        ('literal-exact', 7, prior + b'\x20BC', 'ok 7'),
        ('truncated-literal', 6, prior + b'\x20B', 'Literal'),
        ('first-failure', 1, b'\x20AB\x01\x00\x00', 2),
        ('match-after-literal', 5, b'\x11A\x01\x00\x00', 6),
        ('match-exact', 6, b'\x11A\x01\x00\x00', 'ok 6'),
        ('match-before-history', 3, b'\x00\x01\x00', 4),
        ('history', 4, b'\x00\x01\x00', 'History'),
        ('zero-offset', 1, b'\x11A\x00\x00\x00', 'ZeroOffset'),
        ('truncated-extension', 1, b'\x1fA\x01\x00\xff', 'Input'),
        ('long-literal', 274, prior + b'\xf0\xff\x00' + b'B'*270, 275),
        ('long-match', 10000, prior + b'\x0f\x01\x00' + b'\xff'*40 + b'\x00', 10224),
    ]:
        if isinstance(result, int):
            result = f'{cap} {result} {first}{cap}{second}{result}'
        yield name, cap, struct.pack('<I', cap) + body, result
    yield 'limit', 1, b'\x02\x00\x00\x00\x30ABC', 'Limit'


def probe(src, tmp, inputs):
    lib = tmp / 'libnode115_lz4_decode.rlib'
    run = tmp / 'probe'
    rust = ['rustc', '+1.95.0', '--edition=2021', '-O', '-C', 'overflow-checks=yes']
    subprocess.run(rust + ['--crate-type=rlib', '--crate-name=node115_lz4_decode',
                           src, '-o', lib], check=True)
    subprocess.run(rust + [PACKET / 'probe.rs', '--extern', f'node115_lz4_decode={lib}',
                           '-o', run], check=True)
    return subprocess.check_output([run], text=True, input=inputs).splitlines()


def main():
    print('RE-012 #3911 python3 -B research/work-items/RE-012-node115-part-transport-01-proof/verify.py')
    print('capstone', cs.__version__, 'pyelftools', elftools.__version__)
    print(subprocess.check_output(['rustc', '+1.95.0', '-V'], text=True).strip())
    with NODE.open('rb') as stream:
        require(hashlib.sha256(stream.read()).hexdigest() == SHA, 'node digest')
        print('node #115', SHA)
        rows = list(cases(*inspect(stream)))
    print('lib.rs', hashlib.sha256(SRC.read_bytes()).hexdigest())
    inputs = ''.join(f"{limit} " + ' '.join(map(str, data)) + '\n'
                     for _, limit, data, _ in rows)
    with tempfile.TemporaryDirectory(dir=ROOT / 'work') as scratch:
        tmp = Path(scratch)
        actual = probe(SRC, tmp, inputs)
        for (name, _, _, expected), got in zip(rows, actual, strict=True):
            require(got == expected, (name, got, expected))
            print(name, got)
        for run in ['literals', 'length']:
            mutant = tmp / 'mutant.rs'
            old = f'expected: output.len() + {run},'
            require(SRC.read_text().count(old) == 1, 'mutation site')
            mutant.write_text(SRC.read_text().replace(old, f'expected: {run},'))
            changed = probe(mutant, tmp, inputs)
            detected = [row[0] for row, a, b in zip(rows, actual, changed, strict=True) if a != b]
            require(detected, 'undetected mutant')
            print('rejected run-only', run, detected)
    print('PASS', len(rows), 'cases, 2 compiled mutants')


if __name__ == '__main__':
    main()
