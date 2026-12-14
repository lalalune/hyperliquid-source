#!/usr/bin/env python3
"""RE-010. Follow both class transfers into the node #115 ledger and cleanup."""
from collections import Counter
from hashlib import sha256
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-010-node115-account-ledgers"))
import legs
from legs import RDI, RSI, RDX, RCX, R8, R9, RAX, cpu, check

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
WRAPPER, DROP = 0x2c037a0, 0x3fbb2a0
ALLOC, FREE = 0x6355830, 0x635de30
SLOTS = legs.SLOTS | {0x64df480: ALLOC, 0x64df4a0: FREE, 0x64e6ad0: DROP}
ACTOR = cpu.HEAP_BASE + 0xd000
VAULT = cpu.HEAP_BASE + 0xe000
MEMCMP = 0x64dfb50
OK = 0x1a2


class Wrapper(cpu.Machine):
    def __init__(self, image, patches=None):
        super().__init__(image, patches)
        self.real = legs.REAL | {legs.LEG, DROP}
        self.memory.statics.update(SLOTS)
        self.memory.statics[MEMCMP] = MEMCMP
        self.layout = None

    def run(self, entry, args, stack=()):
        check(entry == legs.LEG and args[RDX] == 0 and not stack, 'DEX 0 fixture')
        self.report = []
        self.amount = args[R9]
        self.to_perp = args[R8] ^ 1
        key = self.memory.bytes_at(args[RCX], 20)

        def allocate(m):
            check(m.regs[RDI] == 20, 'actor size')
            m.regs[RAX] = ACTOR
            self.report.append('allocate')

        def release(m):
            check((m.regs[RDI], m.regs[RSI]) == (ACTOR, 20), 'actor free')
            check(m.memory.bytes_at(ACTOR, 20) == key, 'actor account')
            self.report.append('release')

        def compare(m):
            left, right = [m.memory.bytes_at(m.regs[r], m.regs[RDX]) for r in (RDI, RSI)]
            m.regs[RAX] = ((left > right) - (left < right)) & legs.MAX

        self.slots.update({ALLOC: allocate, FREE: release, MEMCMP: compare})
        if self.layout is not None:
            tree, enabled = self.layout
            mem = self.memory
            mem.put_bytes(VAULT, bytes(0x900))
            mem.put_bytes(legs.EX + 0xa18, struct.pack('<4Q', 1 << 63 if tree else 1, VAULT, 0, 1))
            mem.put_bytes(VAULT + (0x7f0 if tree else 0), key)
            if tree:
                mem.put_bytes(VAULT + 0x8ce, b'\1\0')
            mem.put_bytes(VAULT + (8 if tree else 0x18) + 0xb7, bytes([enabled]))
        return super().run(WRAPPER, {
            RDI: args[RDI], RSI: args[RSI], RDX: args[RCX], RCX: self.amount, R8: self.to_perp
        })

    def step(self, row):
        if row.va == DROP:
            ptr = self.regs[R8]
            self.report.append(struct.unpack('<QdB', self.memory.bytes_at(ptr, 17)))
        return super().step(row)


def expected(case, result):
    if result[0] != OK:
        return []
    return ['allocate', (0x800000000000000d, case[3] / 1_000_000, case[0] ^ 1), 'release']


def main():
    image = cpu.load_image(expected=SHA)
    relative = image.relative()
    check(all(relative[k] == v for k, v in SLOTS.items()), 'slot target')
    sym, = [idx for slot, typ, addend, idx in image.relocations()
            if (slot, typ, addend) == (MEMCMP, 6, 0)]
    offset = image.offset(image.named['.dynsym']['address'] + 24 * sym)
    name, = struct.unpack_from('<I', image.blob, offset)
    start = image.offset(image.named['.dynstr']['address'] + name)
    check(image.blob[start:start+7] == b'memcmp\0', 'vault comparison slot')
    print('Linux x86-64 node #115', SHA)
    path = legs.HERE / 'legs.tsv'
    print('ledger inputs and outputs', sha256(path.read_bytes()).hexdigest())
    m = Wrapper(image)
    outcomes = Counter()
    vaults = Counter()
    success = None
    for i, (case, line) in enumerate(zip(legs.cases(), path.read_text().splitlines(), strict=True)):
        if case[1] or case[3] >= 0x0ccc_cccc_cccc_cccc:
            continue
        m.layout = None
        result = legs.reference(m, case)
        check(' '.join(map(str, (*case, *result))) == line, f'ledger mismatch {i}')
        check(m.report == expected(case, result), f'cleanup {i} {m.report}')
        outcomes[str(result[0])] += 1
        for tree in (False, True):
            for enabled in (False, True):
                m.layout = tree, enabled
                trial = legs.reference(m, case)
                # 0x2a830a3 tests the DEX token and the vault mode before scaling.
                blocked = case[2] != 0 or not enabled
                want = (0x15, case[4], case[7], *case[8:11], case[14], '-') if blocked else result
                check(trial == want, f'vault row {i} {m.layout} {trial} != {want}')
                check(m.report == expected(case, trial), f'vault cleanup {i}')
                vaults[('tree' if tree else 'ring', 'blocked' if blocked else 'admitted')] += 1
        if success is None and result[0] == OK and case[3]:
            success = (i, case, result)
    print(sum(outcomes.values()), 'cases', sorted(outcomes.items()), m.steps, 'steps')
    print('vault comparisons', sorted(vaults.items()))
    for start in (WRAPPER, legs.LEG, DROP, 0x24cd450):
        end = image.exact_fde(start)[1]
        print(hex(start), hex(end), sum(start <= pc < end for pc in m.seen), 'instructions reached')
    check(success is not None and sum(outcomes.values()) == 712, 'case coverage')
    i, case, result = success
    for address, old, new in [
        (0x2c037b8, 0, 1),       # sends disabled
        (0x2c037d5, 1, 0),       # toPerp inversion
        (0x2c03903, 13, 12),     # cleanup tag
        (0x2c03930, 0xa2, 0xa1), # success
    ]:
        check(image.blob[image.offset(address)] == old, hex(address))
        mutant = Wrapper(image, {address: new})
        actual = legs.reference(mutant, case)
        check(actual != result or mutant.report != expected(case, result), f'missed {address:#x}')
        print('detected', hex(address), 'on case', i)
    for address, byte in [(0x2a830b0, 0x85), (0x2a830c3, 0x84)]:
        check(image.blob[image.offset(address)] == byte, 'vault branch')
        mutant = Wrapper(image, {address: byte ^ 1})
        mutant.layout = True, True
        check(case[2] == 0 and legs.reference(mutant, case)[0] == 0x15, 'vault bypass')
        print('detected', hex(address), 'on case', i)


if __name__ == '__main__':
    main()
