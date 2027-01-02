"""Static calls through both collectors, walkers, reserve and finish_grow."""
import hashlib
import subprocess
import sys

sys.path.insert(0, "tools")
import re007_oracle_sum_115 as t

if not __debug__:
    raise SystemExit("assertions required")
image = t.load_image()
collectors = {0x5b90730: t.FILTERED_A, 0x5b918f0: t.FILTERED_B}
reserve, grow = 0x5963a10, 0x5963650
malloc, copy, realloc = 0x64df480, 0x64df508, 0x64df588
state, out = t.NESTED_STATE, t.NESTED_OUT


def raw(va, length):
    offset = image.offset(va)
    return image.blob[offset:offset+length]


class Collection(t.FilteredRig):
    def __init__(self, patches=None):
        super().__init__(image, patches)
        m = self.machine
        m.real |= frozenset([*collectors.values(), reserve, grow])
        for slot, hook in [(malloc, self.alloc), (copy, self.copy), (realloc, self.move)]:
            m.memory.statics[slot] = t.MARK_BASE + slot
            m.slots[t.MARK_BASE + slot] = hook

    def alloc(self, m):
        size = m.regs[t.RDI]
        if not (size == 128 and not self.sizes):
            raise AssertionError()
        self.sizes.append(size)
        self.ptr = m.regs[t.RAX] = self.arena.allocate(size)

    def copy(self, m):
        dst, src, size = (m.regs[r] for r in (t.RDI, t.RSI, t.RDX))
        if not (src == state and size == 0x120 and not self.snapshot):
            raise AssertionError()
        self.snapshot = m.memory.bytes_at(src, size)
        m.memory.put_bytes(dst, self.snapshot)
        m.regs[t.RAX] = dst

    def move(self, m):
        old, size = m.regs[t.RDI], m.regs[t.RSI]
        if not (old == self.ptr and size == self.sizes[-1]*2):
            raise AssertionError()
        used = self.sizes[-1]
        self.ptr = m.regs[t.RAX] = self.arena.allocate(size)
        m.memory.put_bytes(self.ptr, m.memory.bytes_at(old, used))
        m.memory.put_bytes(old, bytes([0xdd])*used)
        self.sizes.append(size)

    def prepare(self, n):
        def rows(start, length):
            return t.InnerCollection("ring", range(2*start, 2*(start+length)),
                                     capacity=2*length+1, head=length)
        t.filter_word = lambda k, salt=0: 7 if k % 2 == 0 else 9
        cut = n//3
        entries = [(bytes([i+1])*20, rows(i*cut, cut)) for i in range(2)]
        outer = t.OuterCollection("ring", entries, capacity=2, head=1)
        phase = t.NestedPhase(outer, rows(2*cut, n-2*cut), bytes([3])*20)
        self.prepare_filtered(t.FilteredCase("growth", phase, 7))
        self.ptr, self.sizes, self.snapshot = 8, [], None

    def run_case(self, entry, n):
        self.prepare(n)
        m = self.machine
        mem = m.memory
        if not (m.run(entry, {t.RDI: out, t.RSI: state}) == out):
            raise AssertionError()
        cap, ptr, length = (mem.read(out+i, 8) for i in (0, 8, 16))
        if not (ptr == self.ptr and length == n and length <= cap):
            raise AssertionError()
        if not (cap*32 == (self.sizes[-1] if self.sizes else 0)):
            raise AssertionError()
        if not (collectors[entry] in m.seen and (grow in m.seen) == (n > 4)):
            raise AssertionError()
        if n:
            if not (self.snapshot == mem.bytes_at(state, 0x120)):
                raise AssertionError()
        rows = [f"{mem.bytes_at(p,20).hex()}/{mem.read(p+24,8)}"
                for p in range(ptr, ptr+32*length, 32)]
        return " ".join([str(length), str(cap), *rows])


if __name__ == "__main__":
    print("RE-007 #115", t.SHA256)
    for va in [*collectors, *collectors.values(), reserve, grow]:
        start, end = image.exact_fde(va)
        data = raw(va, end-start)
        print(hex(va), hex(end), hashlib.sha256(data).hexdigest(), data.hex())
    print("relative", [(hex(s), hex(image.relative()[s])) for s in (malloc, realloc)])
    expected = subprocess.check_output([sys.argv[1]], text=True).splitlines()
    if not (len(expected) == 36):
        raise AssertionError()
    rig = Collection()
    for entry in collectors:
        for n, line in enumerate(expected):
            result = rig.run_case(entry, n)
            if not (result == line.strip()):
                raise AssertionError((result, line))
            print(hex(entry), n, rig.sizes, hashlib.sha256(result.encode()).hexdigest())
        # Change the second-half store displacement, then redirect the
        # refreshed pointer into rdi (overwritten at the next poll).
        for offset, before, after, first in [(0xad, 16, 8, 2), (0xf2, 0x4c, 0x48, 5)]:
            site = entry + offset
            if not (raw(site, 1) == bytes([before])):
                raise AssertionError()
            mutant = Collection({site: after})
            if not (mutant.run_case(entry, first-1) == expected[first-1].strip()):
                raise AssertionError()
            damaged = mutant.run_case(entry, first)
            if not (damaged != expected[first].strip()):
                raise AssertionError()
            print("rejected", hex(site), before, after, first, damaged)
