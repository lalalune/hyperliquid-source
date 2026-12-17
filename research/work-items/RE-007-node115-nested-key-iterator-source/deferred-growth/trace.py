"""Follow the deferred Vec to allocator and error boundaries."""
import hashlib
import sys
import subprocess
from pathlib import Path
import importlib.util
spec = importlib.util.spec_from_file_location("drain", Path(__file__).resolve().parents[1]/"dispatch-drain/check.py")
d = importlib.util.module_from_spec(spec)
spec.loader.exec_module(d)

g, t = d.g, d.t
slot, grow, finish, error = 0x64e5c18, 0x43bbc60, 0x43bd550, 0x64df498


class Failed(Exception):
    pass


class Growth(d.Drain):
    fail = None

    def visit(self, m):
        super().visit(m)
        if len(self.trace) == 3:
            self.requests = []
            m.real |= {grow, finish}
            m.memory.statics[slot] = grow
            m.memory.statics[error] = t.MARK_BASE + error
            m.slots[t.MARK_BASE + error] = self.stop

    def stop(self, m):
        assert self.fail == len(self.requests)
        assert (m.regs[t.RDI], m.regs[t.RSI]) == (8, self.requests[-1])
        assert m.memory.bytes_at(self.base, 24) == self.heap
        assert m.memory.bytes_at(self.vector, 24) == self.header
        assert not self.saved or m.memory.bytes_at(self.old, len(self.saved)) == self.saved
        raise Failed

    def alloc(self, m):
        if finish not in m.seen:
            return super().alloc(m)
        self.request(m, 0, m.regs[t.RDI])

    def move(self, m):
        self.request(m, m.regs[t.RDI], m.regs[t.RSI])

    def request(self, m, old, size):
        mem = m.memory
        assert size == 160 << len(self.requests), size
        self.requests.append(size)
        # finish saves grow_one's RBX after R12, then pushes RAX. calli hooks omit the return PC.
        self.vector = mem.read(m.regs[t.RSP]+8, 8)
        self.heap = mem.bytes_at(self.base, 24)
        self.header = mem.bytes_at(self.vector, 24)
        cap, ptr, length = d.struct.unpack("<QQQ", self.header)
        assert cap == length and cap*40 == self.held.get(old, 0)
        assert ptr == (old or 8)
        self.old = old or ptr
        self.saved = mem.bytes_at(self.old, cap*40) if cap else b""
        if len(self.requests) == self.fail:
            m.regs[t.RAX] = 0
            return
        new = m.regs[t.RAX] = self.arena.allocate(size)
        if old:
            mem.put_bytes(new, self.saved)
            mem.put_bytes(old, b"\xdd"*self.held.pop(old))
        self.held[new] = size


if __name__ == "__main__":
    print(t.SHA256)
    for addr in (slot, error, g.malloc, g.realloc, 0x64df4a0):
        print(hex(addr), hex(g.image.relative()[addr]))
    assert g.image.relative()[slot] == grow
    for addr in (grow, finish):
        start, end = g.image.exact_fde(addr)
        print(hex(start), hex(end), g.raw(start, end-start).hex())
    lines = subprocess.check_output([sys.argv[1]], text=True).splitlines()
    assert len(lines) == 112
    for index in range(4):
        rig = Growth()
        digest = hashlib.sha256()
        counts = [0]*6
        for line in lines:
            n, mode = map(int, line.split()[:2])
            assert rig.run(index, n, mode) == line
            count = line.count(" r")
            assert len(rig.requests) == bool(count) + (max(0, count-1)//4).bit_length()
            counts[len(rig.requests)] += 1
            digest.update((line+" "+str(rig.requests)+"\n").encode())
        print(index, counts, digest.hexdigest())
        for attempt in range(1, 6):
            rig.fail = attempt
            try:
                rig.run(index, 34, 8)
            except Failed:
                print(index, "null", rig.requests, rig.header.hex(), rig.heap.hex(),
                      hashlib.sha256(rig.saved).hexdigest())
            else:
                raise AssertionError("missing failure")
        assert g.raw(grow+46, 1) == b"\x28"
        try:
            Growth({grow+46:32}).run(index, 17, 0)
        except AssertionError as exc:
            assert exc.args == (128,)
            print(index, "wrong stride requested", exc.args[0])
        else:
            raise AssertionError("stride control")
