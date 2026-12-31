"""RE-010 #3912. Trace word 50 and build four tables from the key and owner layouts."""
import argparse
import csv
import hashlib
import json
from pathlib import Path
import struct
import sys

import capstone

HERE = Path(__file__).resolve().parent
ITEMS = HERE.parent
sys.path.insert(0, str(ITEMS / 'RE-010-i3912-action-wire-closing-table'))
import close
from unwind_compare_115 import require

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
CASES = [
    (0x28cd7a0, 0x28d8ac4, 0x5fc024, 0x5ffe48, 0x3a00, 0x28d31c8),
    (0x538cd30, 0x5397b4d, 0x92246c, 0x9255e0, 0x3a00, 0x5392296),
    (0x5397b50, 0x53a296d, 0x9226b4, 0x9255f8, 0x4570, 0x539d0b6),
]


def rip(ins):
    require('rip ' in ins.op_str, 'expected PC-relative operand')
    return ins.address + ins.size + ins.disp


def decode(node, lo, hi):
    return {i.address: i for i in node.md.disasm(node.body(lo, hi), lo)}


def text(i):
    return (i.mnemonic + ' ' + i.op_str).strip()


def keys(node):
    writer = decode(node, 0x28edaca, 0x28edb92)
    require(text(writer[0x28edb11]) == 'lea rdx, [r14 + 0x30]'
            and text(writer[0x28edb6f]) == 'call 0x25c3e70', 'F key writer')
    name = decode(node, 0x25c3e70, 0x25c3eb8)
    require(text(name[0x25c3e7f]) == 'movzx eax, byte ptr [rdx]'
            and text(name[0x25c3e89]) == 'mov rcx, qword ptr [rcx + rax*8]'
            and text(name[0x25c3eaf]) == 'mov qword ptr [rsp + 0x20], 1', 'key index and width')
    title = rip(name[0x25c3e95])
    require(node.body(title, title+14) == b'GasAuctionName', 'key type')
    base = rip(name[0x25c3e82])
    require(base == 0x6433d00, 'key slots')
    rels = []
    for i, key in enumerate(b'HRS'):
        kind, va = node.dynamic[base+8*i]
        require(kind == 8 and node.body(va, va+1) == bytes([key]), 'wrong key order')
        rels.append(dict(offset=8*i, width=8, kind=kind, addend=va))
    params = decode(node, 0x53a7cd0, 0x53a7f71)
    for at, expected in [(0x53a7d26, 'mov rsi, qword ptr [r14 + 0x10]'), (0x53a7e39, 'mov r8, r14'),
                         (0x53a7e4c, 'mov rsi, qword ptr [r14 + 0x18]'), (0x53a7f4f, 'add r14, 0x20')]:
        require(text(params[at]) == expected, 'd/s/i/m source')
    return base, rels


def paths(ins, start):
    # Enumerate both outcomes of each conditional branch. Calls are boundaries.
    pending = [(start, [])]
    while pending:
        ip, prefix = pending.pop()
        require(len(prefix) < 160 and ip in ins, 'loop or branch outside FDE')
        r = ins[ip]
        path = prefix + [r]
        if r.mnemonic == 'ret':
            yield path
            continue
        if r.mnemonic.startswith('j'):
            require(r.operands[0].type == capstone.CS_OP_IMM, 'indirect branch')
            pending.append((r.operands[0].imm, path))
        if r.mnemonic != 'jmp':
            pending.append((ip+r.size, path))


def check(ins, start, slots, call, first):
    owner, key, price = ('r12', 'r13', 'r14') if first else ('r13', 'r14', 'r12')
    out = {}
    for path in paths(ins, start):
        ops = [text(r) for r in path]
        branches = ''.join('T' if y.address == x.operands[0].imm else 'F'
                           for x, y in zip(path, path[1:]) if x.mnemonic.startswith('j') and x.mnemonic != 'jmp')
        require(branches not in out, 'duplicate branch trace')
        out[branches] = path
        require(ops[:4] == [f'movzx {key}d, byte ptr [r15 + 0x30]', 'mov rbx, qword ptr [r15 + 8]',
                            'mov eax, 2', 'cmp rbx, 2'] and path[4].mnemonic == 'jne', 'D/E')
        stores = [r for r in path if r.mnemonic == 'lea' and 'rip ' in r.op_str and rip(r) == slots]
        success = branches in ('F', 'TTFFFFF')
        require(len(stores) == int(success), 'slot lookup on failure')
        if success:
            j = path.index(stores[0])
            require(ops[j+1:j+3] == [f'mov rcx, qword ptr [rcx + {key}*8]',
                                     f'mov qword ptr [{owner} + rcx], rax']
                    and f'mov qword ptr [{owner} + rcx + 0x38], rax' in ops
                    and 'mov word ptr [rbp], 0x1a2' in ops, 'store')
        if branches == 'F':
            require(not any(r.mnemonic == 'call' for r in path), 'disable calls')
            continue
        require(ops[5:11] == ['movabs rbp, 0xccccccccccccccc', f'mov {price}, qword ptr [r15 + 0x10]',
                              'lea rax, [rbp - 1]', f'cmp {price}, rax', 'seta al', 'test bl, al'], 'price check')
        require([r.mnemonic for r in path if r.mnemonic.startswith('j') and r.mnemonic != 'jmp']
                == ['jne', 'je', 'jae', 'je', 'jae', 'jae', 'jne'][:len(branches)], 'condition order')
        if len(branches) >= 3:
            require(f'mov {owner}, qword ptr [r15 + 0x18]' in ops and f'cmp {owner}, rbp' in ops, 'duration')
        if len(branches) >= 4:
            require('cmp byte ptr [r15 + 0x80], 0' in ops and 'mov rdx, qword ptr [r15 + 0x88]' in ops, 'token')
        if len(branches) >= 5:
            require('mov rax, qword ptr [r15 + 0x20]' in ops and 'cmp rax, rbp' in ops, 'multiplier')
        if len(branches) >= 6:
            require('mov rcx, qword ptr [r15 + 0x28]' in ops and 'cmp r10, rbp' in ops, 'minimum')
        if len(branches) == 7:
            j = path.index(ins[call])
            require(rip(path[j]) == 0x64e6b68 and ops[j-6:j-3] == [f'mov rdx, {owner}', 'mov rcx, rbx',
                    f'mov r8, {price}'] and ops[j-2:j] == ['push r10', 'push rax']
                    and ops[j+3] == 'cmp eax, 0x1a2', 'constructor')
            if not success:
                require('mov word ptr [rbp], ax' in ops, 'constructor error tag')
        elif branches == 'TTFT':
            require('mov word ptr [rbp], 0x10a' in ops, 'missing token')
        else:
            detail = {'TF': '1', 'TTT': owner, 'TTFFT': 'rax', 'TTFFFT': 'rax'}[branches]
            require('mov word ptr [rbp], 0x154' in ops and f'mov qword ptr [rbp + 8], {detail}' in ops,
                    'numeric error detail')
    require(set(out) == {'F','TF','TTT','TTFT','TTFFT','TTFFFT','TTFFFFT','TTFFFFF'}, 'all eight paths')
    return out


def main(write):
    node = close.Node()
    require(close.unwind.SHA256 == SHA and hashlib.sha256(node.data).hexdigest() == SHA, 'node #115')
    require(node.dynamic[0x64e6b68] == (8, 0x3be5a00) and node.ends[0x3be5a00] == 0x3be5b6a
            and node.body(0x3be5a00, 0x3be5b6a) == (ITEMS/'RE-001-node115-gas-auction-init/body.bin').read_bytes(),
            'constructor body')
    with (ITEMS/'RE-005-node115-global-votes/selectors.tsv').open() as fh:
        row, = [x for x in csv.DictReader(fh, delimiter='\t') if x['word'] == '50']
        require((row['index'], row['key'], row['target']) == ('30', 'F', '0x28edaca'), 'wire selector')
    print('#115', SHA, 'Capstone', capstone.__version__)
    records, blob, lines = [], bytearray(), []
    def record(a, body, rels):
        require(node.body(a, a+len(body)) == body, 'data mismatch')
        records.append(dict(address=a, section=node.section(a), offset=len(blob), size=len(body),
                            sha256=hashlib.sha256(body).hexdigest(), relocations=rels))
        blob.extend(body)
    key_base, rels = keys(node)
    record(key_base, bytes(24), rels)
    for lo, hi, table, slots, base, call in CASES:
        require(node.ends[lo] == hi, 'executor FDE')
        ins = decode(node, lo, hi)
        start = table + struct.unpack('<i', node.body(table+120, table+124))[0]
        require(rip(ins[lo+47]) == table, 'dispatch table')
        traces = check(ins, start, slots, call, lo == CASES[0][0])
        offsets = [base+64*x for x in (1, 0, 2)]
        record(slots, struct.pack('<3Q', *offsets), [])
        visited = {r.address for path in traces.values() for r in path}
        lines.extend(f'{ip:#x}\t{text(ins[ip])}\n' for ip in sorted(visited))
        print(hex(lo), 'F', hex(start), 'H R S', *(hex(x) for x in offsets),
              'constructor', hex(call), len(visited), 'instructions', len(traces), 'paths')
        for ip in (start, traces['F'][3].address, traces['TF'][5].address, call):
            changed = bytearray(ins[ip].bytes)
            changed[-1] ^= 1
            bad, = node.md.disasm(bytes(changed), ip)
            try:
                check({**ins, ip:bad}, start, slots, call, lo == CASES[0][0])
            except ValueError:
                continue
            raise ValueError('accepted operand change')
    print('24 paths, 12 corruptions rejected, 96 data bytes including 3 RELATIVE slots')
    for name, content in [('paths.tsv', ''.join(lines).encode()), ('tables.bin', bytes(blob)),
                          ('tables.json', (json.dumps(dict(target_sha256=SHA, records=records), indent=1, sort_keys=True)+'\n').encode())]:
        if write:
            (HERE/name).write_bytes(content)
        require((HERE/name).read_bytes() == content, name)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--write', action='store_true')
    main(parser.parse_args().write)
