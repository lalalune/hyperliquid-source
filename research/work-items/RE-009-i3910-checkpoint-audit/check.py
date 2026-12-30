"""Static #115 checks, historical compiled comparisons, and acceptance vectors. Never executes the node."""
import argparse
import csv
import json
import struct
import sys
from hashlib import sha256
from pathlib import Path

import capstone as cs
import project
import shapes

HERE, WORK = project.HERE, project.WORK
sys.path.insert(0, str(WORK / 'RE-009-i3910-storage-reference-check'))
import refs  # noqa: E402

TARGET = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
TEST_SHA = 'bf2a25e9e08ea9fb8266f825c58f06a85eba5027f1c18eaf99ababdbffa48047'
PREVIOUS_MISSES = set("""
    balance-array balance-array-long-key balance-array-positional code-array-33-nil
    code-text-plain code-text-lower code-positional trailing-byte empty-text empty-prefix
    plain lower one-byte eip-23-hex code-array-33-negative code-array-33-256 code-array-33-bool
""".split())
TYPED_MISSES = {'code-text-upper', 'bad-prefix', 'upper'}


def require(ok, msg):
    if not ok:
        raise ValueError(msg)


def digest(data):
    return sha256(data).hexdigest()


def rows(root):
    for path, want in ((project.FILE, project.AFTER), (project.TEST, TEST_SHA)):
        require(digest((root / path).read_bytes()) == want, str(path))
    inputs = '\n'.join(shapes.vectors()) + '\n'
    require((HERE / 'vectors.tsv').read_bytes() == inputs.encode(), 'generated cases')
    tests = list(csv.DictReader(inputs.splitlines(), delimiter='\t'))
    results = list(csv.DictReader((HERE / 'result.tsv').read_text(encoding="utf-8").splitlines(), delimiter='\t'))
    require(len(tests) == len(results) == len({v['label'] for v in tests}) == 78, 'case count')
    for case, actual in zip(tests, results):
        name, want = case['label'], case['expected']
        require((name, case['table']) == (actual['label'], actual['table']), name)
        require(actual['after'] == want, name)
        for col, misses in [('before', PREVIOUS_MISSES), ('typed', TYPED_MISSES)]:
            require((actual[col] != want) == (name in misses), name + ' ' + col)
            if name in misses:
                require((actual[col] == '-') != (want == '-'), name + ' admission')
    return {k: {'cases': sum(v['table'] == k for v in tests),
                'accepted': sum(v['table'] == k and v['expected'] != '-' for v in tests),
                'before_misses': sum(v['table'] == k and v['label'] in PREVIOUS_MISSES for v in tests),
                'typed_misses': sum(v['table'] == k and v['label'] in TYPED_MISSES for v in tests)}
            for k in ('Ea', 'Ec')}


# Strings check exact decoded instructions. Integers check direct or RIP-relative call destinations.
BALANCE, CODE, CONTRACT = 0x3151e90, 0x3350c00, 0x31a0a10
ANCHORS = {
    0x3d4acf0: {0x262: 0x3d48330, 0x267: 'cmp dword ptr [rsp + 0xc0], 1', 0x26f: 'jne 0x3d4afa3'},
    0x3d4b410: {0x265: 0x3d484f0, 0x272: 'cmp rax, 5', 0x276: 'jne 0x3d4b887'},
    0x3d48330: {
        0x2b: 'mov byte ptr [rsp + 0x44], 0', 0x35: 'mov word ptr [rsp + 0x42], 0x20',
        0x4b: 0x3262b90, 0x50: 'cmp dword ptr [rsp + 0x78], 1', 0x55: 'jne 0x3d48445',
    },
    0x3d484f0: {
        0x2b: 'mov byte ptr [rsp + 0x44], 0', 0x35: 'mov word ptr [rsp + 0x42], 0x20',
        0x46: 0x3916520, 0x4b: 'cmp byte ptr [rsp + 0x60], 9', 0x50: 'jne 0x3d48555',
    },
    0x3262b90: {
        0x2e6: 'cmp byte ptr [rbp + 0x24], 0', 0x2ea: 'je 0x3262fc0', 0x2fd: 0x3244cc0,
        0x319: 'mov edx, 1', 0x31e: CODE, 0x438: 'mov edx, 1', 0x43d: BALANCE,
        0x1517: 'mov edx, 1', 0x151c: CODE,
    },
    0x3916520: {
        0x13: 'mov edx, 1', 0x18: CONTRACT, 0xc7: 'cmp word ptr [rsi], 0x1ef', 0xcc: 'je 0x39166b6',
        0x1b6: 'cmp r14, 0x17', 0x1ba: 'jne 0x39167c2', 0x1c0: 'cmp word ptr [rsi], 0x1ef',
        0x1c5: 'jne 0x39167c6', 0x1cb: 'cmp byte ptr [rsi + 2], 0', 0x1cf: 'jne 0x39167cb',
    },
    BALANCE: {
        0x1c5: 0x431e380, 0x477: 0x43ca520, 0x4b6: 'jae 0x315235f', 0x4ed: 0x16815e0,
        0x4f3: 'cmp dword ptr [rsp + 0x38], 1', 0x4f8: 'jne 0x3152499', 0x4fe: 'cmp ebx, 0x20',
        0x501: 'jne 0x31525b1', 0x50b: 'bswap rax', 0x512: 'bswap rcx', 0x519: 'bswap rdx',
        0x51f: 'bswap rsi', 0x616: 0x431eef0,
    },
    CODE: {
        0x196: 'mov dword ptr [rsp + 0x58], ebx', 0x1a4: 0x3d44cc0,
        0x1a9: 'cmp byte ptr [rsp + 0x28], 1', 0x1ae: 'jne 0x3350fd9',
        0x31f: 'cmp r8d, 0x20', 0x323: 'jne 0x3351346',
        0x3ed: 'mov ebp, dword ptr [rsp + 0x58]', 0x3f1: 'test ebp, ebp', 0x3f6: 'je 0x33511cd',
        0x404: 'mov byte ptr [rsp + 8], 4', 0x4e5: 'jae 0x33510fe', 0x51a: 0x16815e0,
        0x520: 'cmp dword ptr [rsp], 1', 0x524: 'jne 0x335114b', 0x526: 'cmp ebx, 0x20',
        0x529: 'jne 0x33512c3', 0x545: 'mov byte ptr [r15], 0', 0x558: 0x3d47590,
    },
    CONTRACT: {
        0x1c4: 0x3efaab0, 0x4e1: 0x3efa220, 0x520: 'jae 0x31a0f49', 0x557: 0x16815e0,
        0x55d: 'cmp dword ptr [rsp + 8], 1', 0x562: 'jne 0x31a0fd3',
        0x56f: 0x3efa220, 0x5d0: 0x3efaeb0,
    },
    0x431e380: {0x5f: 0x3046740, 0x64: 'mov qword ptr [rbx], 1'},
    0x431eef0: {0x69: 0x3046740, 0x6e: 'mov qword ptr [rbx], 1'},
    0x43ca520: {
        3: 'cmp rdx, 0x20', 7: 'jne 0x43ca55a', 0xd: 'bswap rcx', 0x14: 'bswap rdx',
        0x1b: 'bswap rdi', 0x21: 'bswap rsi',
    },
    0x3d47590: {0x10: 'mov r8d, 0x20', 0x16: 0x167a9c0},
    0x3efaeb0: {0x1c: 0x167afd0},
    0x167a9c0: {
        0xb: 'test dl, 1', 0xe: 'jne 0x167aa95', 0x1a: 'cmp byte ptr [rsi], 0x30',
        0x1d: 'jne 0x167a9ed', 0x1f: 'cmp byte ptr [rsi + 1], 0x78', 0x23: 'jne 0x167a9ed',
        0x25: 'add rsi, 2', 0x29: 'add rdx, -2', 0x30: 'shr rax, 1', 0x33: 'cmp r8, rax',
        0x36: 'jne 0x167aaa0', 0x10d: 'cmp byte ptr [r11 + r14], 0xff', 0x117: 0x167a940,
    },
    0x167afd0: {
        0x14: 'test r13b, 1', 0x18: 'jne 0x167b028', 0x23: 'cmp byte ptr [r15], 0x30',
        0x27: 'jne 0x167b008', 0x29: 'cmp byte ptr [r15 + 1], 0x78', 0x2e: 'jne 0x167b008',
        0x30: 'add r15, 2', 0x34: 'add r13, -2', 0x3b: 'shr rdi, 1',
        0x11c: 'cmp byte ptr [rsi + r14], 0xff', 0x12e: 0x167a940,
    },
    0x167a940: {0x18: 'cmp byte ptr [r8 + rax], 0xff', 0x1d: 'jne 0x167a950'},
    0x3d44cc0: {
        0x23: 'mov eax, dword ptr [rsi + 8]', 0x2e: 'lea ebp, [rax - 1]',
        0x40: 'cmp ebp, -1', 0x43: 'je 0x3d44ec7', 0xcc: 'call rbx', 0xd7: 'cmp cl, 9',
        0xda: 'jne 0x3d44e22', 0xe0: 'mov byte ptr [rsp + r12 + 0x50], al', 0xe5: 'inc r12',
        0xe8: 'dec ebp', 0xea: 'cmp r12, 0x20', 0xee: 'jne 0x3d44d00',
        0xf4: 'cmp ebp, -1', 0xfc: 'je 0x3d44f90', 0x102: 'mov dword ptr [r15 + 8], ebp',
        0x262: 0x14bae70, 0x26c: 'cmp eax, 9', 0x26f: 'je 0x3d44fb7',
        0x296: 'cmp eax, 6', 0x299: 'ja 0x3d44f90', 0x2b9: 'mov rsi, qword ptr [rsp + 0x30]',
        0x2c1: 'je 0x3d44f90', 0x2ca: 0x635de30, 0x2d0: 'movaps xmm0, xmmword ptr [rsp + 0x50]',
        0x2e2: 'mov byte ptr [rbx], 0', 0x2fb: 'mov esi, 0x21', 0x300: 0x3d47230,
    },
    0x14bae70: {
        9: 'lea eax, [r8 - 0xc0]', 0x11d: 'mov byte ptr [rdi + 1], cl', 0x120: 'jmp 0x14bb10f',
        0x29f: 'mov byte ptr [rdi], 9', 0x2ae: 0x1513f30,
    },
    0x1513f30: {0x5b: 0x14a9620},
    0x14a9620: {0x7d: 'mov byte ptr [rbx], 6'},
}


def disassemble(elf, pc, decoder):
    end = elf.fdes[pc]['end']
    body = elf.body(pc, end - pc)
    insns = {i.address - pc: i for i in decoder.disasm(body, pc)}
    require(sum(i.size for i in insns.values()) == len(body), f'incomplete disassembly {pc:x}')
    return body, insns


def rip(insn):
    # These RIP-relative references all end in disp32. Decode the actual
    # field, including 66-prefixed movdqa where Capstone 5 reports size 2.
    require(insn.disp_offset + 4 == insn.size and 'rip' in insn.op_str, 'not RIP-relative')
    require(struct.unpack('<i', insn.bytes[-4:])[0] == insn.disp, 'displacement mismatch')
    return insn.address + insn.size + insn.disp


def contract(insn, want, pointers):
    text = f'{insn.mnemonic} {insn.op_str}'
    out = {'at': hex(insn.address), 'bytes': insn.bytes.hex(), 'asm': text}
    if isinstance(want, str):
        require(text == want, f'{out} expected {want}')
    else:
        require(insn.mnemonic == 'call', 'missing call')
        if insn.operands[0].type == cs.CS_OP_IMM:
            dest = insn.operands[0].imm
        else:
            slot = rip(insn)
            dest = pointers[slot]
            out['slot'] = hex(slot)
        require(dest == want, f'{out} expected {want:#x}')
        out['target'] = hex(dest)
    return out


def reject(fn, *args):
    try:
        fn(*args)
    except ValueError:
        return
    raise ValueError('negative control accepted')


def table_entry(raw, base, target):
    require(base + struct.unpack('<i', raw)[0] == target, 'jump arm changed')


def switches(target, insns):
    # Marker 0xc4 BIN8, 0xd9 STR8, 0xdc ARRAY16 and 0xdd ARRAY32.
    # The u8 switch subtracts 0xc0. The cleanup switch uses the result tag.
    for pc, off, addr, entries in [
        (BALANCE, 0x87, 0x6b0dc0, {0xc4: 0x2e2, 0xd9: 0x367, 0xdc: 0x305, 0xdd: 0x2bb}),
        (CODE, 0x85, 0x7472b0, {0xc4: 0x2dc, 0xd9: 0x3a3, 0xdc: 0x341, 0xdd: 0x2b1}),
        (CONTRACT, 0x84, 0x6c7a0c, {0xc4: 0x2ed, 0xd9: 0x372, 0xdc: 0x310, 0xdd: 0x2c6}),
        (0x14bae70, 0x15, 0x4638d0, {0: 0x2ab, 2: 0x2c0, 12: 0xeb, 13: 0x161}),
        (0x3d44cc0, 0x29d, 0x7bc97c, {0: 0x2ad, 1: 0x2ad, 2: 0x2d0, 3: 0x2d0,
                                     4: 0x2d0, 5: 0x2b9, 6: 0x2b9}),
    ]:
        ops = insns[pc]
        require(rip(ops[off]) == addr and ops[off].mnemonic == 'lea', 'table address')
        for index, dest in entries.items():
            raw = target.read(addr + index * 4, 4)
            table_entry(raw, addr, pc + dest)
            reject(table_entry, bytes([raw[0] ^ 1]) + raw[1:], addr, pc + dest)
            require(dest in ops, 'non-instruction target')
            row = {'lea': hex(pc + off), 'table': hex(addr), 'index': hex(index),
                   'raw': raw.hex(), 'to': hex(pc + dest)}
            # For a sufficiently long input, with bytes enabled and depth
            # remaining, follow the fallthroughs (except STR8's bounds jae).
            if pc in (BALANCE, CODE, CONTRACT):
                endpoint = {BALANCE: (0x477, 0x4ed, 0x1c5), CODE: (0x31f, 0x51a, 0x1a4),
                            CONTRACT: (0x4e1, 0x557, 0x1c4)}[pc][{0xc4: 0, 0xd9: 1}.get(index, 2)]
                pos, branches = dest, []
                for _ in range(64):
                    if pos == endpoint:
                        break
                    op = ops[pos]
                    require(op.mnemonic not in ('call', 'ret'), 'unexpected call or return')
                    take = op.mnemonic == 'jmp' or (index == 0xd9 and op.mnemonic == 'jae')
                    if op.group(cs.CS_GRP_JUMP):
                        branches.append([hex(op.address), op.mnemonic, take])
                    pos = op.operands[0].imm - pc if take else pos + op.size
                require(pos == endpoint, f'dispatch {pc:x} {index:x}')
                row.update(branches=branches, endpoint=hex(pc + pos))
            yield row


def hex_digits(target, insns):
    table = target.read(0x46d50c, 256)
    expect = bytes(int(chr(b), 16) if b in b'0123456789abcdefABCDEF' else 255 for b in range(256))
    require(table == expect, 'invalid hex nibble table')
    for pc, off in [(0x167a9c0, 0xee), (0x167afd0, 0x107), (0x167a940, 3)]:
        require(rip(insns[pc][off]) == 0x46d50c, 'wrong scalar table')
    for pc, off in [(0x167a9c0, 0x5a), (0x167afd0, 0x94)]:
        local = [target.read(rip(insns[pc][off + 8 * n]), 16) for n in range(5)]
        require(all(x == x[:1] * 16 for x in local), 'non-uniform SIMD lane')
        delta, max_d, mask, delta_a, max_a = (x[0] for x in local)
        # Packed add wraps; pminub followed by pcmpeqb detects bytes
        # outside each alphabet. pand combines the two failure masks.
        for b in range(256):
            invalid = (b + delta) % 256 <= max_d and ((b & mask) + delta_a) % 256 <= max_a
            require(invalid == (expect[b] == 255), f'hex SIMD lane {b}')
        loop = 0x9f if pc == 0x167a9c0 else 0xcf
        require([insns[pc][loop + 4 * n].mnemonic for n in range(11)] == [
            'paddb', 'movdqa', 'pminub', 'pcmpeqb', 'pand', 'paddb', 'movdqa', 'pminub',
            'pcmpeqb', 'pand', 'pmovmskb'], 'unexpected SIMD decoder')
    return {'table': hex(0x46d50c), 'table_sha256': digest(table), 'tested_byte_values': 256}


def priors(bodies):
    for packet, pc in [
        ('RE-009-i3910-account-visitor', 0x3262b90),
        ('RE-009-i3910-contract-decoder', 0x3916520),
        ('RE-001-i3906-foundation-relocations-wave6', BALANCE),
        ('RE-011-alt-evm-decoders', CODE),
        ('RE-011-alt-evm-decoders', CONTRACT),
    ]:
        path = WORK / packet
        one = (path / 'census.json').is_file()
        data = json.loads((path / ('census.json' if one else 'comparison.json')).read_text(encoding="utf-8"))
        require(data['target_sha256'] == TARGET, packet)
        record, = [r for r in data.get('windows', data.get('records')) if r['start'] == pc]
        off = record.get('source_offset', record.get('offset'))
        body = bodies[pc]
        previous = (path / ('bodies.bin' if one else 'placed.bin')).read_bytes()[off:off + len(body)]
        require(digest(previous) == record.get('source_body_sha256', record.get('body_sha256')), packet)
        require(record['end'] == pc + len(body), packet)
        masked = set()
        for r in record['relocations']:
            field = set(range(r['offset'], r['offset'] + r.get('width', 4)))
            require(not masked & field and max(field) < len(body), 'relocation range')
            masked.update(field)
        mismatches = [i for i, (x, y) in enumerate(zip(previous, body)) if x != y]
        require(set(mismatches) <= masked, f'non-relocation mismatch {pc:x}')
        equal = len(body) - len(mismatches)
        require(equal == record.get('raw_equal', record.get('raw_equal_bytes')), packet)
        yield {'origin': packet, 'pc': hex(pc), 'bytes': len(body), 'raw_equal': equal,
               'masked_bytes': len(masked), 'raw_difference_offsets': mismatches}


def check(root):
    target = refs.Target()
    require(digest(target.elf.data) == TARGET, 'wrong node')
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    md.detail = True
    anchors, bodies, ops, got = [], {}, {}, 0
    for pc, rules in ANCHORS.items():
        bodies[pc], ops[pc] = disassemble(target.elf, pc, md)
        for offset, want in rules.items():
            op = ops[pc][offset]
            item = contract(op, want, target.node.pointer)
            anchors.append(item)
            reject(contract, next(md.disasm(b'\x90', op.address)), want, target.node.pointer)
            if 'slot' in item:
                reject(contract, op, want, {rip(op): want + 1})
                got += 1
    require(target.node.pointer[rip(ops[0x3d44cc0][0x37])] == 0x14bae70, 'different first 32 u8 readers')
    dispatch = list(switches(target, ops))
    return {'node_sha256': TARGET, 'source_sha256': project.AFTER, 'test_sha256': TEST_SHA,
            'vectors': rows(root), 'historical_comparisons': list(priors(bodies)),
            'negative_controls': {'nop': len(anchors), 'wrong_got': got, 'jump_displacement': len(dispatch)},
            'hex': hex_digits(target, ops), 'switches': dispatch, 'instructions': anchors}


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--write', action='store_true')
    parser.add_argument('--overlay', default=Path('.'), type=Path)
    args = parser.parse_args()
    result = check(args.overlay)
    raw = json.dumps(result, indent=2) + '\n'
    path = HERE / 'trace.json'
    if args.write:
        path.write_text(raw, encoding="utf-8")
    require(raw == path.read_text(encoding="utf-8"), 'trace mismatch')
    print(TARGET)
    for key in ['vectors', 'negative_controls', 'hex']:
        print(key, result[key])
