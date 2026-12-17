"""Concrete #115 reads at the freeze gate, including the linked pair check."""
import itertools
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "tools"))
import order_gate_checks_115 as c

CHECK = 0x2c202b0
PAIR = 0x3c48920
TABLE = 0x60a730
PAIRS = ((0, 1), (1, 0), (0, 2), (2, 0))
SPOT = c.CTX + 0x90
LIMIT = (1 << 64) - 1


def check(condition, reason):
    if not condition:
        raise ValueError(reason)


def address(i):
    return bytes([0x81]) + bytes(range(1, 19)) + bytes([i])


def tree(m, at, node, values, width, keys_at, length_at):
    """Place zero to eleven keys or one internal root between two complete leaves."""
    check(len(values) <= 11 or len(values) == 23, "shape")
    c.put_word(m, at, node if values else 0)
    c.put_word(m, at+8, int(len(values) > 11))
    c.put_word(m, at+16, len(values))

    def place(base, rows, parent=0, edge=0):
        c.put_word(m, base + (0 if keys_at else length_at-10), parent)
        c.put_word(m, base + length_at-2, edge, 2)
        c.put_word(m, base + length_at, len(rows), 2)
        for j, data in enumerate(rows):
            check(len(data) == width, "stride")
            c.put(m, base + keys_at + j*width, data)

    if len(values) == 23:
        place(node, [values[11]])
        for i in range(2):
            child = node + (i+1)*0x1000
            c.put_word(m, node + ((length_at + 9) & ~7) + 8*i, child)
            place(child, values[12*i:12*i+11], node, i)
    elif values:
        place(node, values)


class Gate(c.Machine):
    def call(self, target, where):
        if target == PAIR:
            check(where == 0x2c20540 and self.get(c.RDI, 64) == SPOT, "pair arguments")
            user = self.get(c.RSI, 64)
            check(bytes(self.mem[user+i] for i in range(20)) == address(self.user), "copied user")
            self.pairs.append(self.get(c.RDX, 64))
            super().call(target, where)
        elif target == c.MEMCMP_MARK:
            check(self.get(c.RDX, 64) == 20, "address width")
            u = self.get(c.RDI, 64)
            check(bytes(self.mem[u+i] for i in range(20)) == address(self.user), "memcmp user")
            super().call(target, where)
        elif target == 0x1680cbf:
            check(where == 0x3c48b2b and self.get(c.RDX, 64) == 0x6476678
                  and self.get(c.RSI, 64) == len(PAIRS) and self.get(c.RDI, 64) == self.pairs[-1],
                  "pair bounds")
            raise c.cpu.Done("pair", where)
        elif target == 0x1680c10:
            check(where in (0x3c48b18, 0x2c20694) and self.get(c.RDI, 64) == 0x64768d8,
                  ("token unwrap", hex(where)))
            raise c.cpu.Done("token", where)
        else:
            raise ValueError(("unexpected call", hex(where), hex(target)))


def members(index):
    return [address(x) for x in range(2+index, 48+index, 2)]


def evaluate(image, table, user, modes, keys):
    m = Gate(image, {c.MEMCMP_MARK: c.memcmp_hook})
    m.user, m.pairs = user, []
    c.put(m, TABLE, table)
    c.put_word(m, c.SLOT_MEMCMP, c.MEMCMP_MARK)
    c.put(m, c.KEYP, address(user))
    c.put_word(m, SPOT+8, c.RING)
    c.put_word(m, SPOT+16, len(PAIRS))
    for i, (a, b) in enumerate(PAIRS):
        c.put_word(m, c.RING+32*i, a)
        c.put_word(m, c.RING+32*i+8, b)
    c.put_word(m, SPOT+32, c.TBL)
    c.put_word(m, SPOT+40, len(modes))
    for i, mode in enumerate(modes):
        at = c.TBL + i*0x158
        c.put_word(m, at+16, 1 if mode == 3 else mode, 4)
        tree(m, at+24, c.VALS+i*0x4000, [] if mode == 3 else members(i), 20, 8, 0xe6)
    rows = [kind.to_bytes(8, "little")+v.to_bytes(8, "little") for kind, v in keys]
    tree(m, c.STATE, c.NODES, rows, 16, 0, 0xba)
    m.set_reg(c.cpu.RSP, c.cpu.STACK)
    m.store(c.cpu.STACK, 8, c.cpu.RETURN_MARK)
    for reg, ptr in zip((c.RDI, c.RSI, c.RDX, c.RCX), (c.OUT, c.CTX, c.KEYP, c.STATE)):
        m.set_reg(reg, ptr)
    result = c.run(m, CHECK)
    if result == "ret":
        result = hex(m.load(c.OUT, 2))
    return result, m


def model(user, modes, keys):
    calls = []
    for tag, v in keys:
        if tag == 1:
            calls.append(v)
            if v >= len(PAIRS):
                return "pair", calls
            tokens = PAIRS[v]
        elif tag == 4:
            tokens = [v]
        else:
            continue
        for i in tokens:
            if i >= len(modes):
                return "token", calls
            if modes[i] == 1 and address(user) in members(i):
                return "0x16e", calls
    return "0x1a2", calls


def cases():
    sets = [
        [], [(4, 0)], [(4, 1)], [(4, 2)], [(4, LIMIT)], [(4, 0), (4, 2)],
        [(1, 0)], [(1, 1)], [(1, 2)], [(1, 3)], [(1, 4)], [(1, LIMIT)],
        [(2, LIMIT), (0, LIMIT), (5, 0), (6, 0), (6, 1)],
        [(2, 0), (0, 0), (1, 0), (1, 1), (1, 4), (4, 2), (5, 0), (6, 0)],
        [(2, i) for i in range(11)]+[(0, i) for i in range(6)]+
        [(1, 0), (4, 0), (4, 1), (5, 0), (6, 0), (6, 1)],
        [(2, i) for i in range(11)]+[(0, i) for i in range(11)]+[(4, 1)],
        [(2, i) for i in range(11)]+[(1, 0)]+[(4, i) for i in range(11)],
    ]
    for user, modes, keys in itertools.product(
            (0, 2, 23, 24, 25, 46, 47, 255),
            [(a, b) for a in (0, 1, 2, 3) for b in (0, 1, 2, 3)], sets):
        yield user, modes, keys


def run(blob, table):
    image = c.cpu.Image(blob)
    image.slots[c.SLOT_MEMCMP] = c.MEMCMP_MARK
    rows = ["user\tmode0\tmode1\tkeys\tresult\tpairs\tcomparisons"]
    seen = set()
    for user, modes, keys in cases():
        result, machine = evaluate(image, table, user, modes, keys)
        check((result, machine.pairs) == model(user, modes, keys),
              (user, modes, keys, result, machine.pairs))
        seen.update(machine.seen)
        rows.append("\t".join([str(user), *map(str, modes), ",".join(f"{t}:{v}" for t, v in keys),
                               result, ",".join(map(str, machine.pairs)), str(len(machine.log))]))
    return seen, "\n".join(rows)+"\n"

