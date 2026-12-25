"""RE-005 static differential for the profile decimal formatter."""
from pathlib import Path
import runpy
import struct
from types import SimpleNamespace

here = Path(__file__).resolve().parent
leaf = runpy.run_path(str(here.parent / 'validator-profile-leaves/compare.py'))
ctx = leaf['ctx']
elf = leaf['elf']
model = ctx['signing'].model
machine = ctx['oracle'].rig.m
pc = 0x1689495


def cases():
    values = [999, 1000, 1001, 9999, 10000, 10001, 9999999, 10000000,
              2**32, 10**19, 2**64-1]
    pool = bytearray(540)
    leaf['node'](pool, 0, 0, len(values))
    for i, n in enumerate(values):
        struct.pack_into('<Q', pool, 48*i, n)
    for flags in [0, 31]:
        yield from leaf['records'](flags, pool, 0, len(values))


def check(raw):
    if raw != bytes.fromhex('66420fc4045f01'):
        raise ValueError('unexpected pinsrw encoding')


def extend():
    # Packet-local interpretation of just this authenticated instruction.
    raw = machine.read_code(pc, 7)
    check(raw)
    try:
        check(raw[:6] + b'\x02')
    except ValueError:
        print('lane mutation rejected')
    else:
        raise AssertionError
    prior = machine.step
    marker = SimpleNamespace(va=pc)
    machine.cache[pc] = marker

    def step(row):
        if row is not marker:
            return prior(row)
        address = machine.regs[model.RDI] + 2 * machine.regs[model.R11]
        pair = machine.memory.read(address, 2)
        machine.xmm[0] = (machine.xmm[0] & ~(65535 << 16)) | (pair << 16)
        return pc + 7

    machine.step = step


if __name__ == '__main__':
    leaf['trace']()
    ctx['trace']([], [0x1689420])
    digits = elf.binary[0x46ea12:0x46ea12+200]
    print('pairs', hex(0x46ea12), digits.hex())
    assert digits == b''.join(b'%02d' % i for i in range(100))
    slot = 0x2699d68 + 0x3e4c458
    target = ctx['oracle'].rig.image.relative()[slot]
    print('formatter relocation', hex(slot), hex(target))
    assert target == 0x44e61c0
    ctx["trace"]([], [target])
    target = ctx["oracle"].rig.image.relative()[0x64e0a98]
    print("digit callback", hex(0x64e0a98), hex(target))
    assert target == 0x1689420
    try:
        model.decode(machine.read_code, pc)
    except model.EvidenceError as error:
        print('baseline', error)
        extend()
    ctx['compare'](cases())
