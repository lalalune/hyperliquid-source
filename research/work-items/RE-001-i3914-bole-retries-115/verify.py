"""Interpret the retry wrapper of node #115 with supplied maximums and inner results."""
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[2] / "tools"))
import x86_115 as cpu

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
ENTRY = 0x2BB52A0
OUTPUT, USER, INPUT = (cpu.HEAP_BASE + k for k in (0, 512, 1024))


def require(condition, message):
    if not condition:
        raise cpu.EvidenceError(message)


class Retry(cpu.Machine):
    maximum = 0x2BBA100
    reserve = 0x2BB55D4
    join = 0x2BB598A
    marker = cpu.RCX
    copies = {0x2BB59B0: 255, 0x2BB680C: 272}

    def step(self, row):
        reg, mem = self.regs, self.memory
        if row.va == 0x2BB54AB:
            require(row.target == self.maximum and reg[cpu.RSI] == USER, "maximum call")
            base = self.bases[self.iteration]
            self.lookups += 1
            out = reg[cpu.RDI]
            mem.write(out, 1, int(base < 0))
            mem.write(out + 1, 1, -base if base < 0 else 0)
            mem.write(out + 8, 8, max(base, 0))
            return row.next
        if row.va == self.reserve:
            # Supplying tags bypasses accounting. Otherwise follow the reserve search.
            self.quantities.append(reg[cpu.R14])
            if self.tags is not None:
                reg[cpu.R15] = self.tags[self.iteration]
                reg[self.marker] = 21 + self.iteration
                return self.join
        if row.va == self.join:
            self.iteration += 1
        if row.va in self.copies:
            size = reg[cpu.RDX]
            require(size == self.copies[row.va], "payload size")
            mem.copy(reg[cpu.RDI], reg[cpu.RSI], size)
            return row.next
        return super().step(row)

    def evaluate(self, supplied, bases, tags, setup=None):
        require(supplied is None or 0 <= supplied < 2**64, 'supplied amount out of u64 range')
        self.bases, self.tags = bases, tags
        self.iteration = self.lookups = 0
        self.quantities = []
        self.memory.reset(2048)
        self.memory.put_bytes(USER, bytes(80))
        self.memory.put_bytes(INPUT, struct.pack("<QQ", int(supplied is not None), supplied or 0) + bytes(72))
        if setup is not None:
            setup(self.memory)
        result = self.run(ENTRY, {cpu.RDI: OUTPUT, cpu.RSI: USER, cpu.RDX: INPUT})
        require(result == OUTPUT, "output pointer")
        return (self.lookups, self.quantities, self.memory.read(OUTPUT, 8), self.memory.read(OUTPUT+8, 1))


def cases():
    for amount in (0, 1, (1 << 53) + 1, (1 << 64) - 1):
        for tag in (0, 2, 3):
            yield amount, [1, 2, 3], [tag, 3, 3]
    for bases in ([10000, 20000, 30000], [0, 1, 9], [1, 100, 101],
                  [2**53+1, 2**53+3, 2**53+5], [2**63-1, 2**63, 2**63+1],
                  [2**64-1]*3, [-8, 123, 456], [123, -9, 789], [-1, -2, -3]):
        for tags in ([0, 3, 3], [2, 3, 3], [3, 0, 3], [3, 2, 3],
                     [3, 3, 0], [3, 3, 2], [3, 3, 3]):
            yield None, bases, tags


def vectors(image, patches=None):
    m = Retry(image, patches)
    rows = ["request\tbases\ttags\tlookups\tquantities\tfinal_tag\tmarker"]

    def join(seq):
        return ",".join(map(str, seq)) or "-"

    for amount, bases, tags in cases():
        lookups, quantities, tag, marker = m.evaluate(amount, bases, tags)
        request = "-" if amount is None else str(amount)
        rows.append(f"{request}\t{join(bases)}\t{join(tags)}\t{lookups}\t{join(quantities)}\t{tag}\t{marker}")
    return "\n".join(rows) + "\n"


def main():
    image = cpu.load_image(expected=SHA)
    require(image.exact_fde(ENTRY) == (ENTRY, 0x2BB68D6), "retry extent")
    ceiling = struct.unpack_from("<d", image.blob, image.offset(0x4590B8))[0]
    pc = 0x2BB54F5
    disp = struct.unpack_from("<i", image.blob, image.offset(pc)+4)[0]
    require(pc + 8 + disp == 0x4590B8 and ceiling == 1.01, "factor ceiling")
    result = vectors(image)
    path = HERE / "vectors.tsv"
    if sys.argv[1:] == ["--write"]:
        path.write_text(result)
    require(result == path.read_text(), "stored vectors")
    print("node #115", SHA)
    print("0x2bb52a0..0x2bb68d6", len(result.splitlines())-1, "vectors, factor ceiling", ceiling)
    for va, old, new in [(0x2BB59F5, 3, 2), (0x2BB59E4, 0xfb, 0xfa),
                         (0x2BB5365, 0x3f, 0x3e), (0x2BB5383, 0x3f, 0x3e)]:
        require(image.blob[image.offset(va)] == old, "patch site")
        changed = vectors(image, {va: new})
        count = sum(a != b for a, b in zip(result.splitlines(), changed.splitlines(), strict=True))
        require(count, "undetected corruption")
        print(hex(va), "changed", count, "vectors")


if __name__ == "__main__":
    main()
