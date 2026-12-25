"""Static node #115 option stores and lazy writer transitions versus Rust."""
import runpy
import tempfile
from itertools import product
from pathlib import Path

here = Path(__file__).parent
a = runpy.run_path(str(here.parent / 'immediate-writer/replay.py'))
body, run, read, rip, digest = (a[k] for k in ('body', 'run', 'read', 'rip', 'digest'))
writer = a['writer']
assert writer[0x4e3c716].op_str == '0x14c3950'
assert writer[0x4e3c71b].op_str == 'rdi, rax'
assert writer[0x4e3c71e].op_str == '0x1533e80'
ins = body(0x14c3950, 0x14c3ab2, [(0, 2**32)])
err = body(0x14c3ac0, 0x14c3b27, [(0, 2**32)])
assert read(rip(err[0x14c3af1]), 6) == b'\xc0\x02: \xc0\0'
assert err[0x14c3b0a].mnemonic == 'ud2'
assert ins[0x14c3969].op_str == 'rax, qword ptr [rdi + 0x18]'
assert ins[0x14c396d].mnemonic == 'jno' and ins[0x14c396d].op_str == '0x14c3a3b'
assert ins[0x14c39f5].op_str == '0x15b6b70'
assert ins[0x14c39fa].operands[1].imm == 1
assert ins[0x14c39ff].mnemonic == 'je' and ins[0x14c39ff].op_str == '0x14c3a4d'
assert ins[0x14c3a57].op_str == '0x14c3ac0'
assert ins[0x14c3a1b].op_str == '0x14c48d0'
assert ins[0x14c3a38].op_str == 'dword ptr [rbx + 0x34], ebp'
assert ins[0x14c3a01].op_str == 'ebp, dword ptr [rsp + 0x24]'
options = bytearray([255] * 14)
for pc in [0x14c3980, 0x14c3985, 0x14c398d, 0x14c3994, 0x14c3999]:
    dst, src = ins[pc].operands
    value = ins[0x14c3976].operands[1].imm if pc == 0x14c3980 else src.imm
    start = dst.mem.disp - 8
    options[start:start+dst.size] = value.to_bytes(dst.size, 'little')
cap, length, flag = [ins[p].operands[1].imm for p in (0x14c3a20, 0x14c3a2c, 0x14c3a34)]
assert cap == ins[0x14c3a05].operands[1].imm
print('options', options.hex(), 'initial', cap, length, flag)


def predict(opts, capacity, reverse=False):
    for _, active, failed, fd in product(range(4), range(2), range(2), range(64)):
        if active:
            yield ' 2 2 1 91'
        elif bool(failed) != reverse:
            yield opts.hex() + ' 1'
        else:
            yield f'{opts.hex()} {capacity} {length} {flag} {fd}'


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
        assert actual == list(predict(options, cap))
        print(opt, len(actual), 'matched', digest(output.encode()))
        wrong = options.copy()
        wrong[10] ^= 1
        for change in [(wrong, cap), (options, cap//2), (options, cap, True)]:
            n = sum(x != y for x, y in zip(actual, predict(*change), strict=True))
            assert n
            print('mutation', change[0].hex(), change[1:], n)
