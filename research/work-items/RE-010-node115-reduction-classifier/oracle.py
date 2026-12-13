"""Run the two #115 predicates in the offline instruction evaluator."""
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "tools"))
import order_gate_checks_115 as c

CLASSIFY = 0x36c30f0
BATCH = 0x41d5cb0
DROP = 0x42320d0
TABLE = 0x79afb0
SLOT = 0x64e8e28


def check(test, why):
    if not test:
        raise ValueError(why)


class Trace(c.Machine):
    def call(self, target, where):
        check((target, where) == (DROP, 0x41d5cc9), "unexpected call")
        self.log.append(self.load(self.get(c.RDI, 64), 2))
        sp = self.get(c.cpu.RSP, 64)-8
        self.store(sp, 8, self.pc)
        self.set_reg(c.cpu.RSP, sp)
        self.pc = target

    def step(self):
        if self.pc != 0x36c3144:
            return super().step()
        # Indirect tail transfer. Leave the caller's return address in place.
        insn = self.image.fetch(self.pc)
        check(insn.key == 0xff and self.operand(insn)[4] == SLOT
              and self.image.slots[SLOT] == BATCH, "batch tail")
        self.seen.add(self.pc)
        self.pc = BATCH


def cases():
    # Raw discriminants below 134 occupy the VoteGlobal payload niche.
    for tag in range(134):
        yield tag, 0, 0, -1
    for depth in (0, 2):
        for i in range(92):
            yield i + 134, depth, 0, -1
        for i in (12, 36):
            yield i + 134, depth, 1, -1
        for i in (2, 14):
            for n in (1, 3):
                for bad in range(-1, n):
                    yield i + 134, depth, n, bad
    for i in (2, 14):
        for n in (10_000, 10_001):
            for bad in (-1, 0, n-1):
                yield i + 134, 1, n, bad


def evaluate(image, tag, depth, count, first_false):
    m = Trace(image, {})
    drops = m.log
    m.set_reg(c.cpu.RSP, c.cpu.STACK)
    m.store(c.cpu.STACK, 8, c.cpu.RETURN_MARK)
    addr = c.REC1
    m.set_reg(c.RDI, addr)
    for _ in range(depth):
        c.put_word(m, addr, 134+52)
        c.put_word(m, addr+0x20, addr+256)
        addr += 256
    index = tag - 134 if tag >= 134 else 20
    c.put_word(m, addr, tag)
    stride = 0
    reject = index == 2 and count > 10_000
    if index == 52:
        c.put_word(m, addr+0x20, addr+256)
        c.put_word(m, addr+256, 134)
    elif index in (12, 36):
        c.put_word(m, addr+0x55, int(index == 12) ^ count, 1)
        c.put_word(m, addr+0x56, int(index == 36) ^ count, 1)
    elif index in (2, 14):
        c.put_word(m, addr+0x10, c.REC2)
        c.put_word(m, addr+0x18, count)
        stride = 80 if index == 2 else 56
        for i in range(count):
            m.mem[c.REC2 + stride*(i+1)-2] = int(i != first_false)
    m.pc = CLASSIFY
    for _ in range(80_200):
        try:
            m.step()
        except c.cpu.Done as done:
            check(done.how == "ret", "abnormal stop")
            break
    else:
        raise ValueError("no predicate return")
    result = m.get(c.RAX, 8)
    expected = (index in (3, 4, 18, 35) or (index in (12, 36) and count)
                or (stride and (reject or first_false == -1)))
    check(result == int(expected), f"wrong flag for {tag}/{depth}/{count}/{first_false}")
    check(drops == ([0x158] if reject else []), "wrong error disposal")
    indexes = [52]*depth + [index] + ([0] if index == 52 else [])
    check([x for x in m.reads.elements() if TABLE <= x[0] < TABLE+368]
          == [(TABLE + 4*i, 4) for i in indexes], "table read")
    read_count = 0 if reject or not stride else count if first_false == -1 else first_false+1
    check([x for x in m.reads.elements() if x[0] >= c.REC2 and x[0] < c.REC2+0x100000]
          == [(c.REC2 + stride*(i+1)-2, 1) for i in range(read_count)], "row reads")
    return m.seen, [tag, depth, count, first_false, result, read_count, len(drops)]


def run(blob):
    image = c.cpu.Image(blob)
    seen, rows = set(), []
    for case in cases():
        visited, row = evaluate(image, *case)
        seen.update(visited)
        rows.append(row)
    return seen, rows
