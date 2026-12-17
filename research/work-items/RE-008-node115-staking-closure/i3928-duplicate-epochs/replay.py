"""Run from project root. Only the independently built probe runs natively."""
from itertools import combinations_with_replacement
from pathlib import Path
from subprocess import check_output
from tempfile import TemporaryDirectory
import hashlib
import platform
import sys

import capstone
sys.path.insert(0, 'tools')
import staking_validator_snapshot115 as target

base = '7b1575460db65981f2b7b7b0c2d31c869e8ca31c'
source = 'src/node115-validator-epoch-ring/src/lib.rs'
here = Path(__file__).parent
sha = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
image = target.load_image(expected=sha)
print('RE-008 i3928', sha, platform.system(), platform.machine(),
      platform.python_version(), capstone.__version__, check_output(['rustc', '-V']).decode().strip())
decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
for entry, start, end in [(0x36c8430, 0x36c84e7, 0x36c851b), (0x4551810, 0x4551810, 0x455192b)]:
    bounds = image.exact_fde(entry)
    print('FDE', *map(hex, bounds))
    assert bounds[1] >= end and (entry != start or bounds[1] == end)
    raw = image.blob[image.offset(start):image.offset(end)]
    if entry != start:
        assert raw[6:11] == bytes.fromhex('e81e93e800')
    insns = list(decoder.disasm(raw, start))
    assert sum(i.size for i in insns) == len(raw)
    for i in insns:
        print(hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str or "-")

lookup = target.Lookup(image)
cases = []
maximum = 2**64 - 1
for n in range(6):
    for keys in combinations_with_replacement([0, 2**63, maximum], n):
        snaps = [dict(epoch=k, kind='vec', head=0, spare=0, addrs=[]) for k in keys]
        for spare in (0, 1):
            cap = n + spare
            for head in range(max(1, cap)):
                slots = [17] * cap
                for i, k in enumerate(keys):
                    slots[(i + head) % cap] = k
                for key in (0, 1, 2**63-1, 2**63, maximum-1, maximum):
                    world = dict(shape=1, signer=bytes(20), snaps=snaps, epoch=key,
                                 head=head, spare=spare)
                    _, flag, index = lookup.run_search(world)
                    line = ' '.join(map(str, [head, n, key, *slots]))
                    cases.append((line, f'{flag} {index}', world))

inputs = ''.join(line + '\n' for line, _, _ in cases)
for label, rust in [('before', check_output(['git', 'show', base + ':' + source])),
                    ('after', Path(source).read_bytes())]:
    with TemporaryDirectory() as tmp:
        lib = tmp + '/libring.rlib'
        exe = tmp + '/probe'
        check_output(['rustc', '--edition=2024', '-O', '--crate-name=ring', '--crate-type=rlib',
                      '-', '-o', lib], input=rust)
        check_output(['rustc', '--edition=2024', '-O', here/'probe.rs', '--extern', 'ring='+lib, '-o', exe])
        rows = check_output([exe], input=inputs, text=True).splitlines()
    wrong = [(line, exp, got) for (line, exp, _), got in zip(cases, rows, strict=True) if got != exp]
    print(label, hashlib.sha256(rust).hexdigest(), len(wrong), '/', len(cases), 'mismatches', wrong[:2])
    assert bool(wrong) == (label == 'before')
for va in (0x4551886, 0x45518f6):
    assert image.blob[image.offset(va)] == 0x47
    mutant = target.Lookup(image, {va: 0x43})
    for line, exp, world in cases:
        _, flag, index = mutant.run_search(world)
        if exp != f'{flag} {index}':
            print('cmova -> cmovae detected', hex(va), line, 'expected', exp, 'mutant', flag, index)
            break
    else:
        raise AssertionError(hex(va))
