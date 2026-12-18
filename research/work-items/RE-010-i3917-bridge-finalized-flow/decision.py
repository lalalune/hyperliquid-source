"""Check the result back edge in the two complete #115 tracker comparisons."""
import argparse
import json
from pathlib import Path
import tempfile

import capstone
from capstone import x86 as x

from result import (HERE, ROOT, TRACKER, STOP, Image, analyze, checked, digest,
                    reject, require, schedule, trial, v)
from verify import validate

CLONE = 0x4586260
WIDTH = 1196
TAG = 1 << 63
BRANCH = 0x368d08b
RING_CALL = 0x368cee7


def decode(code, start):
    dis = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    dis.detail = True
    instructions = {i.address: i for i in dis.disasm(code, start)}
    last = list(instructions.values())[-1]
    require(last.address + last.size == start + len(code), 'partial body')
    return instructions


def last_defs(code, site, name):
    """All reaching writes on ordinary CFG edges, including loop edges."""
    previous = {pc: set() for pc in code}
    for pc, i in code.items():
        if i.mnemonic.startswith('j'):
            require(i.operands[0].type == x.X86_OP_IMM and i.operands[0].imm in code, 'branch')
            previous[i.operands[0].imm].add(pc)
        if i.mnemonic not in ('jmp', 'ret', 'ud2') and pc+i.size in code:
            previous[pc+i.size].add(pc)
    queue, seen, writes = [site], set(), set()
    while queue:
        pc = queue.pop()
        if pc in seen:
            continue
        seen.add(pc)
        require(pc != min(code), 'undefined at entry')
        for addr in previous[pc]:
            i = code[addr]
            if any(i.reg_name(r).rstrip('bdw') == name for r in i.regs_access()[1]):
                writes.add(addr)
            else:
                queue.append(addr)
    return sorted(writes)


def tracker(body, pc, clone):
    # Decode at the target base so local branch and stack operands share coordinates.
    code = decode(body, TRACKER)
    defs = {name: last_defs(code, BRANCH, name) for name in ('r12', 'r14')}
    require(defs['r12'] and all((code[a].mnemonic, code[a].op_str) ==
                                ('movabs', 'r12, 0x8000000000000000')
                                for a in defs['r12']), 'tag definitions')
    require(defs['r14'] == [0x368ce9e, 0x368ceec, 0x368cf29], 'clone definitions')
    for a in defs['r14']:
        i = code[a]
        expected = 'r14, qword ptr [rsp + 0x30]' if a == 0x368ceec else 'r14, r12'
        require(i.mnemonic == 'mov' and i.op_str == expected, 'first word')
        require(set(last_defs(code, a, 'r12')) <= set(defs['r12']), 'tag before copy')
    call = code[RING_CALL]
    require(call.mnemonic == 'call' and call.operands[0].imm + pc - TRACKER == clone
            and call.address+call.size == 0x368ceec, 'ring clone')
    require([(code[a].mnemonic, code[a].op_str) for a in (0x368cedf, 0x368cee4)] ==
            [('lea', 'rdi, [rsp + 0x30]'), ('mov', 'rsi, rbx')], 'clone arguments')
    tail = [i for a, i in code.items() if TRACKER+STOP <= a <= BRANCH]
    require([i.mnemonic for i in tail] == ['lea', 'cmp', 'mov', 'mov', 'mov', 'je']
            and [i.op_str for i in tail] == ['rcx, [r12 + 1]', 'r14, rcx',
                'rbx, qword ptr [rsp + 0x10]', 'r15, qword ptr [rsp + 0xd0]',
                'rbp, qword ptr [rsp + 0xe8]', '0x368c6b6'], 'branch condition')
    for i in code.values():
        if i.mnemonic.startswith('j'):
            dest = i.operands[0].imm
            require(not (0x368cedf < dest <= 0x368ceec or
                        TRACKER+STOP <= dest < 0x368d0b8), 'interior entry')
    uses = schedule(body)['frontier']
    kills = [k for k in uses if STOP <= k[0] < 0x368d0b8-TRACKER]
    require([k[:2] for k in kills] == [[a-TRACKER, r] for a, r in (
        (0x368d06e, 'rcx'), (0x368d099, 'rdx'), (0x368d0a5, 'xmm0'), (0x368d0b4, 'xmm1'))],
        'fall-through liveness')
    return dict(definitions=defs, overwrites=kills)


def capacity(body):
    """Check the split arithmetic and the first output word on normal return."""
    code = decode(body, CLONE)
    def block(a, b):
        return [(i.mnemonic+' '+i.op_str).strip() for pc, i in code.items() if a <= pc < b]

    require(block(0x458626e, 0x458628d) == [
        'mov r15, qword ptr [rsi + 0x18]', 'mov r14, r15', 'shl r14, 5',
        'mov rax, r15', 'shr rax, 0x3b', 'setne al', 'test r14, r14',
        'sets cl', 'or cl, al', 'je 0x4586298'], 'allocation bounds')
    require(block(0x4586298, 0x45862a6) == [
        'test r14, r14', 'je 0x45862c0', 'mov r12, rdi', 'mov rbx, rsi', 'mov rdi, r14']
        and code[0x45862a6].mnemonic == 'call', 'allocation')
    require(block(0x45862ac, 0x45862e4) == [
        'test rax, rax', 'je 0x45866c9', 'mov r14, r15', 'mov rsi, rbx', 'mov rdi, r12',
        'jmp 0x45862c8', 'mov eax, 1', 'xor r14d, r14d', 'xorps xmm0, xmm0',
        'movups xmmword ptr [rsp + 0x18], xmm0', 'mov qword ptr [rsp + 8], r14',
        'mov qword ptr [rsp + 0x10], rax', 'test r15, r15', 'mov qword ptr [rsp + 0x30], rdi',
        'je 0x4586310'], 'capacity initialization')
    require(block(0x45862e4, 0x45862fd) == [
        'mov r13, qword ptr [rsi]', 'mov rbx, qword ptr [rsi + 0x10]',
        'xor eax, eax', 'cmp rbx, r13', 'cmovae rax, r13', 'sub rbx, rax',
        'mov rax, r13', 'sub rax, rbx'], 'distance to ring end')
    # Coefficients of length, capacity and adjusted head modulo 2**64.
    n, c, h, zero = (1, 0, 0), (0, 1, 0), (0, 0, 1), (0, 0, 0)
    splits = {}
    for case in ('empty', 'one', 'two'):
        regs = dict(r15=n, r13=c, rbx=h, rax=(0, 1, -1))
        pc = 0x4586310 if case == 'empty' else 0x45862fd
        while pc != 0x4586324:
            i = code[pc]
            pc += i.size
            if i.mnemonic in ('ja', 'jmp'):
                require((i.address, i.op_str) in ((0x4586303, '0x4586318'), (0x458630e, '0x4586318')),
                        'split destination')
                if i.mnemonic == 'jmp' or case == 'two':
                    pc = 0x4586318
            elif i.address in (0x4586318, 0x458631c):
                require(i.mnemonic == 'mov' and i.op_str in ('rbp, qword ptr [rsi + 8]',
                        'qword ptr [rsp + 0x28], r13'), 'saved end')
            else:
                dst, src = i.op_str.split(', ')
                if i.mnemonic == 'xor':
                    require(dst == src and dst in ('ebx', 'r12d', 'r13d'), 'zero')
                    regs['rbx' if dst == 'ebx' else dst[:-1]] = zero
                elif i.mnemonic == 'mov':
                    regs[dst] = regs[src]
                else:
                    require(i.mnemonic in ('sub', 'add'), 'split arithmetic')
                    sign = 1 if i.mnemonic == 'add' else -1
                    regs[dst] = tuple(a+sign*b for a, b in zip(regs[dst], regs[src]))
        pieces = regs['r12'], regs['r13']
        require(tuple(map(sum, zip(*pieces))) == (zero if case == 'empty' else n), 'reserve reachable')
        splits[case] = pieces
    require(block(0x4586324, 0x4586331) == [
        'lea rdx, [r12 + r13]', 'cmp rdx, r14', 'jbe 0x45863cb'], 'reserve condition')
    # Only the no-reserve edge is feasible. Walk all copy loop successors.
    queue, seen = [0x45863cb], set()
    while queue:
        pc = queue.pop()
        if pc in seen:
            continue
        seen.add(pc)
        require(pc in code and 0x45863cb <= pc < 0x45866ba, 'copy edge')
        if pc == 0x458660b:
            continue
        i = code[pc]
        require(i.mnemonic not in ('call', 'ret') and x.X86_REG_RSP not in i.regs_access()[1], 'stack base')
        for op in i.operands:
            if op.type == x.X86_OP_MEM and op.mem.base == x.X86_REG_RSP and op.access & capstone.CS_AC_WRITE:
                require(not op.mem.index and (op.mem.disp+op.size <= 8 or
                        16 <= op.mem.disp and op.mem.disp+op.size <= 48), 'saved word clobbered')
        if i.mnemonic.startswith('j'):
            target = i.operands[0].imm
            if target != 0x45866ba:
                queue.append(target)
        if i.mnemonic != 'jmp':
            queue.append(pc+i.size)
    require(0x458660b in seen and block(0x458660b, 0x4586641) == [
        'add r11, r13', 'mov qword ptr [rsp + 0x20], r11', 'movups xmm0, xmmword ptr [rsp + 8]',
        'mov rax, qword ptr [rsp + 0x30]', 'movups xmmword ptr [rax], xmm0',
        'mov rcx, qword ptr [rsp + 0x18]', 'mov qword ptr [rax + 0x10], rcx',
        'mov rcx, qword ptr [rsp + 0x20]', 'mov qword ptr [rax + 0x18], rcx',
        'add rsp, 0x38', 'pop rbx', 'pop r12', 'pop r13', 'pop r14', 'pop r15', 'pop rbp',
        'ret'], 'result capacity')
    max_len = (TAG-1)//32
    require(0 < max_len < TAG < TAG+1 and 32*max_len < TAG <= 32*(max_len+1), 'tag exclusion')
    return dict(splits=splits, copy_sites=len(seen), max_len=max_len)


BINDINGS = [
    (0x64df498, '0x141e264', 'handle_error'), (0x64df480, '0x6355830', 'je_malloc'),
    (0x43bd910, '0x43bd910', 'do_reserve_and_handle'), (0x64df568, 'memmove', 'memmove'),
    (0x64df508, 'memcpy', 'memcpy'), (0x646e110, 'enumerate.rs:141:17', 'enumerate.rs:141:17'),
    (0x64df520, '0x1681da0', 'panic_const_add_overflow'), (0x64df498, '0x141e264', 'handle_error'),
    (0x64df4a0, '0x635de30', 'je_sdallocx'), (0x63f0a50, 'plt', 'plt')]


def compare_clone(node, image, addr):
    a, b = analyze(node, CLONE, WIDTH, 10), analyze(image, addr, WIDTH, 10)
    rows = []
    for i, j, (dst, meaning, symbol) in zip(a['fields'], b['fields'], BINDINGS, strict=True):
        require(i['offset'] == j['offset'] and i['kind'] == j['kind'] and i['destination'] == dst
                and i['meaning'].endswith(meaning) and j['meaning'].endswith(symbol), 'clone binding')
        if dst == 0x646e110:
            require(i['meaning'] == j['meaning'], 'Location')
        rows.append(dict(offset=i['offset'], width=4, kind=j['kind'], symbol=j['symbol'],
                         addend=j['addend'], target_va=dst, probe_va=j['destination']))
    source, target = image.read(addr, WIDTH), node.read(CLONE, WIDTH)
    result = validate(source, target, addr, CLONE, rows)
    require(result['relocation_bytes'] == 40 and not result['raw_equal'], 'clone masks')
    for k in range(WIDTH):
        bad = bytearray(source)
        bad[k] ^= 1
        reject(validate, bad, target, addr, CLONE, rows)
    for k in range(len(rows)):
        reject(validate, source, target, addr, CLONE, rows[:k]+rows[k+1:])
    unwind = {}
    for key in ('common', 'frame', 'table'):
        left, right = a['unwind'], b['unwind']
        unwind[key] = checked(left, key, bytes.fromhex(left[key])) == checked(right, key, bytes.fromhex(right[key]))
    require(all(unwind.values()), 'clone unwind mismatch')
    proof = capacity(target)
    require(proof == capacity(source), 'capacity drift')
    return source, dict(node=a, probe=b, comparison=result, relocations=rows, capacity=proof,
                        equal_unwind=unwind)


def run(node, directory):
    body, record = trial(node, directory)
    require(body == (HERE/'result.bin').read_bytes()
            and json.dumps(record, indent=1) == (HERE/'result.json').read_text().rstrip(), 'tracker replay')
    image = Image((directory/'target/release/signature_pair_probe').read_bytes(), False)
    pc = record['probe']['unwind']['start']
    addr, = [r['probe_va'] for r in record['relocations'] if r['target_va'] == CLONE]
    source, detail = compare_clone(node, image, addr)
    original = node.read(TRACKER, len(body))
    paths = tracker(original, TRACKER, CLONE)
    require(paths == tracker(body, pc, addr), 'tracker paths')
    insns = decode(body, TRACKER)
    for a in paths['definitions']['r12'] + [0x368ceec, 0x368d06e, BRANCH]:
        bad = bytearray(body)
        bad[a-TRACKER + (1 if a == BRANCH else insns[a].size-1)] ^= 1
        reject(tracker, bad, pc, addr)
    for va, mask in ((0x4586278, 1), (0x4586306, 0x28), (0x458632c, 1),
                     (0x4586322, 0x28), (0x4586617, 8)):
        bad = bytearray(source)
        bad[va-CLONE] ^= mask
        reject(capacity, bad)
    return source, dict(target_sha256=v.SHA, tracker=paths, clone=detail)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    data = (ROOT/'artifacts/node/115/hl-node').read_bytes()
    require(digest(data) == v.SHA, 'node #115')
    node = Image(data, True)
    print('RE-010 #3917 Linux x86-64 node #115', v.SHA)
    with tempfile.TemporaryDirectory(dir=ROOT/'work') as temp:
        first = run(node, Path(temp)/'first')
        require(first == run(node, Path(temp)/'second'), 'two builds')
    raw, record = first
    for name, data in [('decision.bin', raw), ('decision.json', (json.dumps(record, indent=1)+'\n').encode())]:
        if args.write:
            (HERE/name).write_bytes(data)
        require(data == (HERE/name).read_bytes(), name)
    print('Two identical builds. 0x368cee7 -> 0x4586260')
    print({k: v for k, v in record['clone']['comparison'].items() if not isinstance(v, list)})
    print('Unwind equality', record['clone']['equal_unwind'])
    print(record['clone']['capacity'])
    print('0x368d08b on normal success: tree tag or ring length, neither equals tag + 1.')
    print('Rejected 1196 clone flips, 10 omissions, 5 capacity changes and 10 tracker changes.')


if __name__ == '__main__':
    main()
