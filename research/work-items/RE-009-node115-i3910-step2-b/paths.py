"""Check the two linked mismatched-row loops against independent Rust Drop events."""
import csv


def audit(body, start, sites, md, slots, trace, check):
    ops = {i.address: i for i in md.disasm(body, start)}
    disasm = []

    def block(pc, sequence):
        for expected in sequence:
            i = ops[pc]
            observed = (i.mnemonic+' '+i.op_str).strip()
            if isinstance(expected, int):
                check(i.mnemonic == 'call' and i.disp_size == 4 and
                      slots[pc+i.size+i.disp] == expected, 'indirect call')
            else:
                check(observed == expected, f'loop instruction {pc:#x}: {observed}')
            disasm.append([hex(pc), i.bytes.hex(), observed])
            pc += i.size
        return pc

    def pad(call, action):
        site, = [s for s in sites if hex(call) in s['calls']]
        check(site['action'] == action, 'cleanup action')
        return int(site['pad'],16)

    block(0x2a0b0ec, ['cmp r14, qword ptr [rbx + 0xe0]', 'jne 0x2a0b10b',
                       'mov r15b, 0x28', 'mov rax, r14', 'jmp 0x2a0b147'])
    free = 0x635de30
    block(0x2a0b10b, ['inc r14', 'nop', 'cmp r14, 1', 'je 0x2a0b12a',
                       'lea r15, [rdi + 0x3e0]', 'dec r14', 'call 0x230e6e0',
                       'mov rdi, r15', 'jmp 0x2a0b110', 'mov r15b, 9', 'test r12, r12',
                       'je 0x2a0b144', 'imul rsi, r12, 0x3e0', 'mov rdi, rbp', 'xor edx, edx', free])
    first = pad(0x2a0b120, 0)
    end = block(first, ['mov qword ptr [rsp + 8], rax', 'dec r14', 'je 0x2a0b2f9',
                        'lea r13, [r15 + 0x3e0]', 'mov rdi, r15', 'call 0x230e6e0',
                        'mov r15, r13', 'jmp 0x2a0b2e0', 'test r12, r12', 'je 0x2a0b310',
                        'imul rsi, r12, 0x3e0', 'mov rdi, rbp', 'xor edx, edx', free,
                        'mov byte ptr [rbx + 0xf0], 2', 'mov rdi, qword ptr [rsp + 8]',
                        'call 0x63f0a50'])
    check(end == pad(0x2a0b2ef, 1), 'secondary panic pad')
    block(end, [0x1680cab])
    stride = ops[0x2a0b116].operands[1].mem.disp
    cases = []
    with trace.open() as stream:
        for row in csv.DictReader(stream, delimiter='\t'):
            n, capacity = int(row['len']), int(row['capacity'])
            fault = None if row['fault']=='-' else int(row['fault'])
            check(capacity==n+2, 'unexpected synthetic allocation')
            # Input rows requested by tests.rs span heights [8,13]. r14 starts
            # at len, rdi at row zero. Keep only offsets inside this vector.
            events = []
            r14, rdi = n+1, 0
            if n == 6:
                # Caller owns the returned vector and drops it in the test.
                result = 'transfer'
                check(row['result']==result and fault is None, 'transfer')
            else:
                result = 'gap'
                while r14 != 1:
                    r15 = rdi + stride
                    r14 -= 1
                    events.append(f'{rdi//stride}N')
                    if fault == rdi//stride:
                        result = 'unwind'
                        while True:
                            r14 -= 1
                            if not r14:
                                break
                            events.append(f'{r15//stride}U')
                            r15 += stride
                        break
                    rdi = r15
                check(result == row['result'] and ','.join(events) == row['rows'], 'drop suffix')
            cases.append(dict(length=n, fault=fault, result=result, poll_drops=events,
                              rust_drops=row['rows'], inferred_free_bytes=0 if n==6 else capacity*stride))
    check([(r['length'],r['fault']) for r in cases] ==
          [(n,f) for n in [0,1,2,5,6,7] for f in [None,*range(n if n!=6 else 0)]], 'case coverage')
    print(f'PASS {len(cases)} traces including 15 destructor panics, two LSDA edges')
    return dict(loops=disasm,cases=cases)
