import hashlib
import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "RE-012-node115-server-is-node-ip"))
import verify as v

x = v.x
blob = Path("artifacts/node/115/hl-node").read_bytes()
assert hashlib.sha256(blob).hexdigest() == v.SHA256
image = x.Image(blob)
start = v.TREE_NEXT
assert image.exact_fde(start) == (start, 0x5135277)
assert image.exact_fde(v.CLOSURE) == (v.CLOSURE, 0x4fc577f)


def ip(k):
    return f"192.0.2.{k}"


class Scan(v.Run):
    def on_next(self, cpu):
        mem = cpu.memory
        ret = mem.read(cpu.regs[x.RSP], 8)
        assert ret == dict(A=0x4fc51e8, B=0x4fc54e8)[self.case["path"]]
        assert mem.read(v.OBJ + 0x6a8, 8) == 16
        it = cpu.regs[x.RDI]
        if self.iter_at is None:
            self.iter_at = it
            self.order = []
            self.nodes = 0
            self.done = False
            self.build(mem, 2, 0, 0)
            assert struct.unpack("<9Q", mem.bytes_at(it, 72)) == (1, 0, v.TREE, 2, 1, 0, v.TREE, 2, 71)
        assert it == self.iter_at and not self.done
        pc = start
        for _ in range(150):
            assert start <= pc < 0x5135277
            if pc not in cpu.cache:
                cpu.cache[pc] = x.decode(cpu.read_code, pc)
            pc = cpu.step(cpu.cache[pc])
            if pc == ret:
                cpu.push(ret)  # outer hook dispatcher pops it
                break
        else:
            raise RuntimeError("iterator failed to return")
        cpu.keep_rdx = True
        key, val = cpu.regs[x.RAX], cpu.regs[x.RDX]
        if key:
            assert (key, val) == self.order[self.yielded], ("pair", self.yielded, key, val)
            self.yielded += 1
        else:
            assert self.yielded == 71
            self.done = True
        assert mem.read(it + 64, 8) == 71 - self.yielded

    def build(self, mem, height, parent, edge):
        node = v.TREE + 512 * self.nodes
        self.nodes += 1
        n = 1 if height == 2 else 5
        mem.put_bytes(node, bytes(512))
        mem.write(node, 8, parent)
        mem.write(node + 272, 2, edge)
        mem.write(node + 274, 2, n)
        for i in range(n + 1):
            if height:
                child = self.build(mem, height - 1, node, i)
                mem.write(node + 280 + i * 8, 8, child)
            if i < n:
                key, val = node + 8 + 20*i, node + 228 + 4*i
                self.order.append((key, val))
                k = len(self.order)
                mem.put_bytes(key, bytes([k])*20)
                mem.write(val, 4, v.ip_word(ip(k)))
        return node


def run(machine, path, q):
    scan = Scan(machine, dict(path=path, lock=0, form="tree", query=ip(q),
                             live=[v.entry(k, ip(k)) for k in range(1, 72)]))
    hit, lock = scan.go()
    assert lock == 0 and scan.done == (hit == 0)
    return hit, scan.yielded


machine = x.Machine(image)
lines = list(sys.stdin)
assert [int(s.split()[0]) for s in lines] == list(range(1, 73))
for line in lines:
    q, hit, count = map(int, line.split())
    for path in "AB":
        result = run(machine, path, q)
        assert result == (hit, count)
        if q in (1, 6, 35, 36, 37, 71, 72):
            print(path, q, "AL/count", *result, "rust", hit, count)
print(v.SHA256, "144 comparisons passed")
for address, old, new, index in [(0x5135231, 228, 232, 0), (0x513518d, 32, 24, 6)]:
    assert bytes(machine.read_code(address, 1)) == bytes([old])
    for path in "AB":
        try:
            run(x.Machine(image, {address: new}), path, 72)
        except AssertionError as error:
            assert error.args[0][:2] == ("pair", index)
            print(path, hex(address), old, "->", new, "rejected", error)
        else:
            raise RuntimeError("undetected mutation")
