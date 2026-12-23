"""Static model of the external calls on the fee owner's sort path."""
import sys

sys.path.insert(0, "tools")
import x86_115 as x

ENTRIES = (0x4f42680, 0x4f96670, 0x4e6fac0, 0x5402560, 0x4e65760)


def bind(m, img):
    def compare(m):
        assert m.regs[x.RDX] == 20
        a, b = (m.memory.bytes_at(m.regs[i], 20) for i in (x.RDI, x.RSI))
        m.regs[x.RAX] = (int(a > b) - int(a < b)) & 0xffffffff

    def copy(m):
        dst, src, size = (m.regs[i] for i in (x.RDI, x.RSI, x.RDX))
        assert abs(dst-src) >= size
        m.memory.put_bytes(dst, m.memory.bytes_at(src, size))
        m.regs[x.RAX] = dst

    for slot, target in [(0x64e8140, ENTRIES[0]), (0x64eb378, ENTRIES[2])]:
        assert img.relative()[slot] == target
        m.memory.statics[slot] = target
    m.real = set(m.real).union(ENTRIES)
    for slot, hook in [(0x64dfb50, compare), (0x64df508, copy)]:
        m.memory.statics[slot] = slot
        m.slots[slot] = hook

    scratch = x.HEAP_BASE + 0x40000
    sizes = []

    def allocate(m):
        assert not sizes
        sizes.append(m.regs[x.RDI])
        m.regs[x.RAX] = scratch

    def release(m):
        assert m.regs[x.RDI] == scratch and m.regs[x.RSI] == sizes[0]
        sizes.append(-m.regs[x.RSI])

    for slot, hook in [(0x64df480, allocate), (0x64df4a0, release)]:
        m.memory.statics[slot] = slot
        m.slots[slot] = hook
    return sizes
