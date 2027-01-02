"""Static #115 ledger writer comparison. Run at repository root with PYTHONPATH=tools."""
import hashlib
import struct
import subprocess

import risk_position_update115 as cpu
from risk_position_update115 import RAX, RDI, RSI, RDX

if not __debug__:
    raise SystemExit("assertions required")
CTX, USER, ROW, BUCKET, ROOT = [cpu.HEAP_BASE + 4096*i for i in range(5)]
IMAGE = cpu.load_image()


def key(v):
    return bytes(range(19)) + bytes([v])


def machine(patches=None):
    vm = cpu.Machine(IMAGE, patches=patches)
    vm.real = {0x4717ed0, 0x3708fc0, 0x3506430}
    vm.calls = {0x4717440: lambda m: m.regs.__setitem__(RAX, 0),
                0x3ee6740: lambda m: m.regs.__setitem__(RAX, BUCKET)}
    return vm


def fixture(vm, credit, selected, tree, spare, index, old, units, position):
    # Each tree row gives keys, parent index, parent slot and child indices.
    mem = vm.memory
    mem.reset(0x10000)
    mem.put_bytes(CTX, bytes(4096))
    mem.write(CTX+0x68, 8, ROW)
    mem.write(CTX+0x70, 8, 3)
    mem.write(BUCKET-8, 8, index)
    row = ROW + 152*index
    mem.put_bytes(ROW, bytes(range(152))*3)
    mem.put_bytes(row+128, key(selected))
    mem.write(row+32, 8, position)
    mem.write(row+72, 8, old & ((1<<64)-1))
    args = struct.pack('<BQ', index, units) + mem.bytes_at(ROW, 456)
    reports = []

    def report(m):
        if not (m.regs[RDI] == 0):
            raise AssertionError()
        if not (m.regs[RSI] == (0x648b9c0 if credit else 0x648ba50)):
            raise AssertionError()
        reports.append(bytes([1])+mem.bytes_at(row+72, 8)+mem.bytes_at(CTX+0x138, 8))

    mem.put_bytes(USER, key(selected))
    n = sum(len(row[0]) for row in tree)
    addr = lambda i: ROOT+512*i
    if tree:
        mem.write(CTX+0x128, 8, ROOT)
    mem.write(CTX+0x130, 8, int(len(tree) > 1))
    mem.write(CTX+0x138, 8, n)
    sizes = []
    for i, (keys, parent, slot, children) in enumerate(tree):
        p = addr(i)
        mem.write(p, 8, addr(parent) if i else 0)
        if i:
            mem.write(p+0xe4, 2, slot)
        mem.write(p+0xe6, 2, len(keys))
        mem.put_bytes(p+8, b''.join(map(key, keys)))
        for j, child in enumerate(children):
            mem.write(p+0xe8+8*j, 8, addr(child))
        sizes.append(328 if children else 232)
    sizes.extend(spare)

    def snapshot(headers):
        data = mem.bytes_at(CTX, 320)
        for i, size in enumerate(sizes):
            if headers:
                data += struct.pack('<QBB', addr(i), size == 328, i >= len(tree))
            data += mem.bytes_at(addr(i), size)
        return data

    before = snapshot(True)
    inp = bytes([credit])+before[:320]+key(selected)+args+bytes([len(sizes)])+before[320:]
    allocations = []

    def allocate(m):
        if not (m.regs[RDI] == spare[len(allocations)]):
            raise AssertionError()
        m.regs[RAX] = addr(len(tree)+len(allocations))
        allocations.append(m.regs[RDI])

    def copy(m):
        dst, src, size = (m.regs[i] for i in (RDI, RSI, RDX))
        mem.put_bytes(dst, mem.bytes_at(src, size))
        m.regs[RAX] = dst

    def compare(m):
        if not (m.regs[RDX] == 20):
            raise AssertionError()
        a, b = (mem.bytes_at(m.regs[i], 20) for i in (RDI, RSI))
        m.regs[RAX] = ((a > b)-(a < b)) & 0xffffffff

    vm.slots = {0x64e4ea8: report, 0x64dfb50: compare, 0x6355830: allocate, 0x64df568: copy, 0x64df508: copy}
    mem.statics.update({slot: slot for slot in vm.slots})
    mem.statics[0x64df480] = 0x6355830
    vm.run(0x4472ea0 if credit else 0x447db40, {RDI: CTX, RSI: USER, RDX: units})
    if not (allocations == spare and len(reports) <= 1):
        raise AssertionError()
    event = reports[0] if reports else bytes(17)
    return inp, event+mem.bytes_at(ROW,456)+bytes([mem.read(CTX+0x138, 8) != n])+snapshot(False)


def check(cases, patches):
    vm = machine()
    inputs, outputs = zip(*(fixture(vm, *case) for case in cases))
    expected = b''.join(outputs)
    actual = subprocess.check_output(['work/vleaf/probe'], input=b''.join(inputs))
    if not (actual == expected):
        raise AssertionError(next((i for i, pair in enumerate(zip(actual, expected))
                                     if pair[0] != pair[1]), 'length'))
    if not ({0x44730a3, 0x447dd43, 0x3709013, 0x3709089} <= vm.seen):
        raise AssertionError()
    if not ({0x4473267, 0x447df09, 0x4717f6d, 0x4717f88} <= vm.seen):
        raise AssertionError()
    print(sum(o[0] for o in outputs), 'overflow reports')
    print(cpu.SHA256, len(cases), 'cases', len(actual), 'equal bytes',
          hashlib.sha256(expected).hexdigest())
    for va, old, new in patches:
        if not (vm.read_code(va, 1) == bytes([old])):
            raise AssertionError()
        mutant = machine({va: new})
        changes = sum(fixture(mutant, *case)[1] != output for case, output in zip(cases, outputs))
        if not (changes):
            raise AssertionError()
        print(hex(va), hex(old), '->', hex(new), 'changed', changes, 'snapshots')


lo, hi = -(1 << 63), (1 << 63)-1
cases = []
for credit in (0, 1):
    for units in (0, 1, 3, hi):
        edge = hi-units if credit else lo+units
        starts = {lo, lo+1, -1, 0, 1, hi-1, hi, edge, edge-1, edge+1}
        for old in sorted(v for v in starts if lo <= v <= hi):
            for index in range(3):
                for position in (0, 3):
                    for selected, keys, spare in (
                        (2, [], [232]), (3, [1, 3], []), (2, [1, 3], []),
                        (12, range(1, 22, 2), [232, 328])
                    ):
                        tree = [(keys, 0, 0, [])] if keys else []
                        cases.append((credit, selected, tree, spare, index, old, units, position))
check(cases, [(0x44730d0, 0x48, 0x50), (0x447dd70, 0x48, 0x50),
              (0x447324a+2, 0, 1), (0x447deec+2, 0xff, 0xfe)])
