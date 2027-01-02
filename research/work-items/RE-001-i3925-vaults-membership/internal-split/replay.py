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
    return bytes(range(18)) + v.to_bytes(2, "big")


def machine(patches=None):
    vm = cpu.Machine(IMAGE, patches=patches)
    vm.real = {0x4717ed0, 0x3708fc0, 0x3506430}
    vm.calls = {0x4717440: lambda m: m.regs.__setitem__(RAX, 0),
                0x3ee6740: lambda m: m.regs.__setitem__(RAX, BUCKET)}
    return vm


def fixture(vm, credit, selected, tree, spare):
    # Each tree row gives keys, parent index, parent slot and child indices.
    mem = vm.memory
    mem.reset(0x20000)
    mem.put_bytes(CTX, bytes(4096))
    mem.write(CTX+0x68, 8, ROW-152)
    mem.write(CTX+0x70, 8, 2)
    mem.write(BUCKET-8, 8, 1)
    mem.put_bytes(ROW, bytes(152))
    mem.write(ROW+32, 8, 3)
    mem.write(ROW+72, 8, 10)
    mem.put_bytes(USER, key(selected))
    n = sum(len(row[0]) for row in tree)
    addr = lambda i: ROOT+512*i
    if tree:
        mem.write(CTX+0x128, 8, ROOT)
    mem.write(CTX+0x130, 8, 1 + int(bool(tree[1][3])))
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
    inp = bytes([credit])+before[:320]+key(selected)+bytes([len(sizes)])+before[320:]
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

    vm.slots = {0x64dfb50: compare, 0x6355830: allocate, 0x64df568: copy, 0x64df508: copy}
    mem.statics.update({slot: slot for slot in vm.slots})
    mem.statics[0x64df480] = 0x6355830
    vm.run(0x4472ea0 if credit else 0x447db40, {RDI: CTX, RSI: USER, RDX: 3})
    if not (allocations == spare and mem.read(ROW+72, 8) == (13 if credit else 7)):
        raise AssertionError()
    return inp, bytes([mem.read(CTX+0x138, 8) != n])+snapshot(False)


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


# In-order odd keys leave even insertion gaps. All off-path nodes
# have minimum occupancy. Depth two can split one or both branches.
def case(credit, path, gap, full_root=True):
    tree = []
    cursor = 0

    def build(parent, slot, depth, selected):
        nonlocal cursor, incoming
        index = len(tree)
        keys, children = [], []
        tree.append((keys, parent, slot, children))
        count = 11 if selected and (depth or full_root) else 5
        for i in range(count+1):
            if depth < len(path):
                children.append(build(index, i, depth+1, selected and path[depth] == i))
            elif selected and i == gap:
                incoming = cursor
            if i != count:
                keys.append(cursor+1)
                cursor += 2
        return index

    incoming = None
    build(0, 0, 0, True)
    return credit, incoming, tree, [232] + [328]*(len(path) + (1 if full_root else -1))


cases = [case(c, [i], j) for c in range(2) for i in range(12) for j in range(12)]
cases += [case(c, [i, j], (i+j) % 12, full)
          for c in range(2) for full in (True, False) for i in range(12 if full else 6) for j in range(12)]
check(cases, [(0x3506848, 0xe4, 0xe2), (0x35069ae, 0xe4, 0xe2)])
