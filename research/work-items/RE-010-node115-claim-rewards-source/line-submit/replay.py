"""Offline claimRewards submit, normal returns. No target execution."""
import runpy
from pathlib import Path
import tempfile

here = Path(__file__).parent
a = runpy.run_path(str(here.parent / 'immediate-writer/replay.py'))
body, run, rip, digest = (a[k] for k in ('body', 'run', 'rip', 'digest'))
ins = body(0x14c37f0, 0x14c389b, [(0, 2**32)])
ins.update(body(0x1533d60, 0x1533e75, [(0, 2**32)]))
relocs = run('readelf', '-rW', 'artifacts/node/115/hl-node').splitlines()
for pc, name in [(0x14c382b, 'memcpy@'), (0x1533db0, 'memcpy@'),
                 (0x1533dd0, 'write@'), (0x1533dd7, '__errno_location@'),
                 (0x14c383f, '154ce40'), (0x14c3882, '1533d60')]:
    slot = rip(ins[pc])
    row, = [r for r in relocs if r.startswith(f'{slot:016x} ')]
    print(row)
    assert name in row
for pc, op in {
    0x14c3807:'call 0x14c3950', 0x14c3816:'sub rax, rbp',
    0x14c3819:'cmp r15, rax', 0x14c381c:'jae 0x14c3879',
    0x14c3838:'lea rdi, [rbx + 0x38]', 0x14c3847:'je 0x14c386a',
    0x14c384c:'call 0x14c3950', 0x14c3854:'call 0x1533e80',
    0x14c3865:'call 0x14c4d00', 0x14c388b:'je 0x14c3838',
    0x14c3894:'call 0x14c4d00', 0x14c3899:'jmp 0x14c3838',
    0x1533d81:'cmp rdx, rcx', 0x1533d84:'jbe 0x1533d9a',
    0x1533d89:'call 0x1533e80', 0x1533d91:'jne 0x1533e47',
    0x1533d9a:'cmp r14, rax', 0x1533d9d:'jae 0x1533dc4',
    0x1533ded:'call r13', 0x1533df9:'je 0x1533e56',
    0x1533dfe:'sub rcx, rax', 0x1533e03:'add r15, rax',
    0x1533e30:'jne 0x1533e43', 0x1533e3f:'jmp 0x1533de0',
}.items():
    assert f'{ins[pc].mnemonic} {ins[pc].op_str}' == op, hex(pc)
retry = ins[0x1533e2d].operands[1].imm


def model(n, size, due, seq, mutation):
    pending, line = list(range(n)), list(range(10, 10 + size))
    trace = []

    def send(data, direct=False):
        nonlocal seq
        while data:
            trace.append(data[:])
            seq, op = divmod(seq, 5)
            if op == 2:
                return False
            if op >= 3:
                if op + 1 == (5 if direct and mutation == 4 else retry):
                    continue
                return False
            del data[:len(data) if op == 0 else 1]
        return True

    if size < 4 - n:
        pending.extend(line)
    else:
        skip = size < 4 - n if mutation == 1 else size <= 4 - n
        ok = skip or send(pending)
        if ok:
            if size >= (5 if mutation == 2 else 4):
                ok = send(line, True)
            else:
                pending.extend(line)
        if not ok and mutation == 3:
            return f'{trace} {pending}'
    trace.append([])
    if due:
        send(pending)
    return f'{trace} {pending}'


def cases(mutation):
    return [model(n, size, due, seq, mutation) for n in range(5)
            for size in range(7) for due in (False, True) for seq in range(125)]


with tempfile.TemporaryDirectory() as tmp:
    lib = Path(tmp) / 'libnode115_claim_rewards.rlib'
    exe = Path(tmp) / 'probe'
    for opt in ['-Copt-level=0', '-O']:
        args = ['rustc', '--edition=2024', opt]
        run(*args, '--crate-name=node115_claim_rewards', '--crate-type=lib',
            'src/node115-claim-rewards/lib.rs', '-o', lib)
        run(*args, here/'probe.rs', '--extern', f'node115_claim_rewards={lib}', '-o', exe)
        output = run(exe)
        actual = output.splitlines()
        assert actual == cases(0)
        print(opt, len(actual), 'matched', digest(output.encode()))
        for change in range(1, 5):
            n = sum(x != y for x, y in zip(actual, cases(change), strict=True))
            assert n
            print('mutation', change, n)
