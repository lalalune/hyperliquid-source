"""Bounded, data-only interpretation of the #115 range helper and its Rust object."""
import struct

import order_gate_checks_115 as c


FAMILIES = [(0x20, 0, 99999), (0x30, 0, 1000000), (0x31, 0, 1000000),
            (0x32, 0, 99999), (0x40, 1, 2000), (0x50, 0, 99999)]
TABLE = 0x7c75c0
SLOT = 0x64dfb50
USER = 0x3000_0000


class View:
    """Read the supplied text unchanged. Resolve the two external names at use."""
    def __init__(self, data, instructions, entries, base):
        self.data, self.ops, self.base = data, instructions, base
        self.table = struct.pack("<6i", *(address - TABLE for address in entries))
        self.cache = {}

    def fetch(self, va):
        if va not in self.cache:
            ins = c.cpu.decode(self.data, va-self.base, va)
            if ins.size != self.ops[va].size:
                raise ValueError("inconsistent decoding")
            self.cache[va] = ins
        return self.cache[va]

    def read_only(self, at):
        if TABLE <= at < TABLE + len(self.table):
            return self.table[at-TABLE]
        raise ValueError(f"unexpected read at {at:#x}")


class RangeMachine(c.Machine):
    def step(self):
        i = self.image.ops[self.pc]
        op = i.mnemonic
        if op not in ("bt", "bswap", "call") and not (op == "lea" and "rip" in i.op_str):
            return super().step()
        self.seen.add(i.address)
        self.pc += i.size
        if op == "bt":
            # Only the two 32-bit register tests. The next branch consumes CF.
            if i.bytes[:2] != b"\x0f\xa3" or i.bytes[2] < 0xc0 or i.size != 3:
                raise ValueError("unexpected bit test")
            value = self.get(i.bytes[2] & 7, 32)
            index = self.get((i.bytes[2] >> 3) & 7, 32)
            self.flags = [bool(value & (1 << (index & 31))), None, None, None]
        elif op == "bswap":
            if i.bytes[:2] != b"\x48\x0f" or not 0xc8 <= i.bytes[2] <= 0xcf:
                raise ValueError("unexpected bswap")
            reg = i.bytes[2] & 7
            self.set_reg(reg, int.from_bytes(self.get(reg, 64).to_bytes(8, "little"), "big"))
        elif op == "lea":
            if i.bytes[:2] != b"\x48\x8d" or i.bytes[2] & 0xc7 != 5:
                raise ValueError("unexpected table base")
            self.set_reg((i.bytes[2] >> 3) & 7, TABLE)
        else:
            self.call(SLOT, i.address)


def run(data, ops, entries):
    base = min(ops)
    view = View(data, ops, entries, base)
    seen, traces = set(), []
    for family, (prefix, low, high) in enumerate(FAMILIES):
        begin = (prefix << 152) + low
        end = (prefix << 152) + high
        for value in (begin-1, begin, begin+1, end-1, end, end+1, begin+(1 << 64)):
            address = value.to_bytes(20, "big")
            pairs = []

            def compare(machine):
                def point(reg):
                    return machine.get(reg, 64)

                if point(c.RDX) != 20:
                    raise ValueError("address width")
                a, b = point(c.RDI), point(c.RSI)
                pairs.append((machine.load(a, 20).to_bytes(20, "little"),
                              machine.load(b, 20).to_bytes(20, "little")))
                return c.memcmp_hook(machine)

            m = RangeMachine(view, {SLOT: compare})
            m.set_reg(c.cpu.RBX, 0xdeadbeef)
            m.set_reg(c.cpu.RSP, c.cpu.STACK)
            m.store(c.cpu.STACK, 8, c.cpu.RETURN_MARK)
            m.set_reg(c.RDI, family)
            m.set_reg(c.RSI, USER)
            c.put(m, USER, address)
            if c.run(m, base) != "ret" or m.get(c.RAX, 8) != int(begin <= value < end):
                raise ValueError(f"range result {family}, {address.hex()}")
            expected = [(begin.to_bytes(20, "big"), address)]
            if value >= begin:
                expected.append((address, end.to_bytes(20, "big")))
            if pairs != expected:
                raise ValueError("range comparison inputs")
            seen.update(m.seen)
            traces.append([family, address.hex(), len(pairs), m.get(c.RAX, 8)])
    return traces, sorted(set(ops) - seen)
