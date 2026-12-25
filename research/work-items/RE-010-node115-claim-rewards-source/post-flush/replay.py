"""Static flush CFG versus independently compiled Rust. No node execution."""
import runpy
from pathlib import Path
import tempfile

here = Path(__file__).parent
a = runpy.run_path(str(here.parent / 'immediate-writer/replay.py'))
body, run, read, rip, digest = (a[k] for k in ('body', 'run', 'read', 'rip', 'digest'))
writer = a['writer']
assert writer[0x4e3c71e].op_str == '0x1533e80'
assert writer[0x4e3c726].op_str == '0x4e3c737'
assert writer[0x4e3c732].op_str == '0x14c4d00'
ins = body(0x1533e80, 0x1533fda, [(0, 2**32)])
relocs = run('readelf', '-rW', 'artifacts/node/115/hl-node').splitlines()
for pc, name in [(0x1533ea8, 'write'), (0x1533eaf, '__errno_location'),
                 (0x1533f6c, 'memmove')]:
    slot = rip(ins[pc])
    row, = [r for r in relocs if r.startswith(f'{slot:016x} ')]
    print(row)
    assert name + '@' in row
for pc, operand in [(0x1533ef5, 'r12'), (0x1533efe, 'rbp'),
                    (0x1533ec9, 'r14, rax'), (0x1533f4d, 'r15, r14'),
                    (0x1533f75, 'qword ptr [rbx + 0x10], r15')]:
    assert ins[pc].op_str == operand
for pc, op in [(0x1533e9a, 'je'), (0x1533efc, 'jne'), (0x1533ec7, 'je'),
               (0x1533f21, 'jne'), (0x1533ed6, 'jae')]:
    assert ins[pc].mnemonic == op
retry = ins[0x1533f1e].operands[1].imm
assert ins[0x1533f2b].op_str == '0x1533ecf'
assert ins[0x1533ed8].operands[1].imm == 1
assert ins[0x1533ec0].operands[1].imm == ins[0x1533f1a].operands[1].imm == 0


def model(length, seq, interrupted=retry, lose=False, zero=False):
    def target(va):
        return ins[va].operands[0].imm
    pc = target(0x1533e9a) if not length else target(0x1533ebc)
    sent = 0
    calls = []
    while True:
        if pc == 0x1533ed8:
            calls.append(sent)
            seq, op = divmod(seq, 5)
            result = [length - sent, 1, 0, -1, -1][op]
            if result != -1:
                pc = target(0x1533efc)
            elif op + 1 != interrupted:
                pc = target(0x1533f21)
            else:
                pc = target(0x1533f2b)
        elif pc == 0x1533ec0:
            if result == 0 and not zero:
                pc = target(0x1533ec7)
            else:
                sent += result
                pc = 0x1533ecf
        elif pc == 0x1533ecf:
            pc = target(0x1533ed6) if sent >= length else 0x1533ed8
        elif pc in (0x1533f2d, 0x1533f31, 0x1533f33, 0x1533f3a):
            if lose and pc == 0x1533f33:
                sent = length
            return f'{calls} {list(range(sent, length))}'
        else:
            raise AssertionError(hex(pc))


def traces(*args):
    return [model(n, seq, *args) for n in range(9) for seq in range(625)]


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
        assert actual == traces()
        print(opt, len(actual), 'matched', digest(output.encode()))
        for change in [(5,), (retry, True), (retry, False, True)]:
            n = sum(x != y for x, y in zip(actual, traces(*change), strict=True))
            assert n
            print('mutation', change, n)
