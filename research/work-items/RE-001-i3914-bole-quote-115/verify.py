"""RE-001 #3914. Interpret #115 supply and repay quotes with same-time accrual."""
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[2] / "tools"))
import x86_115 as cpu

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
ENTRY, END = 0x2C62820, 0x2C64862
OUT, STATE, REQUEST, USER, POOLS, REGISTRY, ROW, POS = (
    cpu.HEAP_BASE + i * 512 for i in range(8))
SCALE, MAX = 10**14, 2**64 - 1
TOKEN = 17


def require(condition, message):
    if not condition:
        raise cpu.EvidenceError(message)


CLONE = cpu.HEAP_BASE + 4096


class Quote(cpu.Machine):
    entry = ENTRY
    conversion, equity, cap_site, scale_site = 0x2C62DD1, 0x2C63D85, 0x2C632E2, 0x2C639C5
    mode = 0
    moved_offset = 0xF0
    quantity_reg = cpu.R10
    capped_reg = cpu.RBX
    copies = (255, 223, 167, 40, 176)

    def __init__(self, image, patches=None):
        super().__init__(image, patches)
        self.real = {0x4556410, 0x24CB0A0, 0x24CCAC0, 0x63EFEC0}
        self.real.update((0x24F1660, 0x2517C30, 0x2DB34C0, 0x2423E80, 0x2BBF970))
        self.real.update((0x4217E60, 0x455B7B0, 0x36A0040, 0x36939F0, 0x36945B0, 0x36A0200))
        for slot, target, hook in (
                (0x64DFAF8, 0x63EFEC0, None),
                (0x64E7830, 0x36A0040, None),
                (0x64DF480, 0x6355830, Quote.allocate),
                (0x64DF4A0, 0x635DE30, Quote.free),
                (0x64E7840, 0x36939F0, None),
                (0x64E7838, 0x36945B0, None),
                (0x64E7828, 0x36A0200, None),
                (0x64E4EA8, 0x4524E40, Quote.alert)):
            require(image.relative()[slot] == target, "helper relocation")
            self.memory.statics[slot] = target
            if hook:
                self.slots[target] = hook
        self.memory.statics[0x64DF508] = 0x64DF508
        self.slots[0x64DF508] = Quote.copy

    def allocate(self):
        require(not self.live and self.regs[cpu.RDI] == 40, "clone allocation")
        self.live = True
        self.regs[cpu.RAX] = CLONE

    def free(self):
        require(self.live and self.regs[cpu.RDI] == CLONE and self.regs[cpu.RSI] == 40, "free")
        self.live = False

    def alert(self):
        self.alerts += 1

    def copy(self):
        r = self.regs
        require(r[cpu.RDX] in self.copies, f"payload size {r[cpu.RDX]}")
        self.memory.copy(r[cpu.RDI], r[cpu.RSI], r[cpu.RDX])
        r[cpu.RAX] = r[cpu.RDI]

    def step(self, row):
        if row.va == self.conversion:
            self.lookups += 1
        if row.va == self.equity:
            self.equities += 1
        if row.va == self.cap_site:
            self.capped.append(self.regs[self.capped_reg])
        if row.va == self.scale_site:
            self.quantities.append(self.regs[self.quantity_reg])
        return super().step(row)

    def fixture(self, op, requested, shares, carried, total, cap, user_cap, index,
                 other, cash, fees, pending, price, present, *, prepare=None):
        self.live = False
        self.alerts = self.lookups = self.equities = 0
        self.capped, self.quantities = [], []
        mem = self.memory
        mem.reset(12288)
        mem.put_bytes(STATE, bytes(4096 - 512))
        mem.put_bytes(REQUEST, struct.pack("<5Q", op, requested, USER, POOLS, TOKEN))
        mem.write(REQUEST + 0x3C, 1, self.mode)
        mem.put_bytes(POOLS, struct.pack("<5Q", 1, ROW, 0, 0, REGISTRY))
        mem.put_bytes(REGISTRY, struct.pack("<4Q", 1, ROW, 0, present))
        mem.put_bytes(USER, struct.pack("<4Q", 1, POS, 0, 1))
        leg = 8 + 16 * (op & 1)
        side = 0x40 + 32 * (op & 1)
        mem.write(POS, 8, TOKEN)
        mem.put_bytes(POS + leg, struct.pack("<QQ", carried, shares))
        mem.write(ROW, 8, TOKEN)
        meta = CLONE + 512
        mem.put_bytes(meta, bytes((TOKEN + 1) * 0x158))
        mem.put_bytes(STATE + 0x90 + 0x20, struct.pack("<QQ", meta, TOKEN + 1))
        mem.put_bytes(ROW + 8 + 16, struct.pack("<4Q", price, cash, fees, pending))
        mem.put_bytes(ROW + 8 + (side ^ 32), struct.pack("<4Q", other, MAX, MAX, SCALE))
        mem.put_bytes(ROW + 8 + side, struct.pack("<4Q", total, cap, user_cap, index))
        if prepare is not None:
            prepare(mem)
        return leg, side

    def evaluate(self, *case, prepare=None):
        leg, side = self.fixture(*case, prepare=prepare)
        mem = self.memory
        before = mem.bytes_at(STATE, 4096 - 512)
        self.run(self.entry, {cpu.RDI: OUT, cpu.RSI: STATE, cpu.RDX: REQUEST})
        require(before == mem.bytes_at(STATE, len(before)), "modified input")
        tag = mem.read(OUT, 8)
        require(tag in (mem.read(ROW + 8, 8), 2, 3) and self.live == (tag < 2), "clone ownership")
        if tag < 2:
            require(mem.read(OUT + 0xE8, 8) == TOKEN and mem.read(OUT + 0xB8, 8) == CLONE, "result")
            require(mem.read(CLONE, 8) == TOKEN, "cloned key")
            result = [mem.read(at, 8) for at in (
                OUT + self.moved_offset, CLONE + leg + 8, CLONE + leg, OUT + side,
                OUT + 24, OUT + 32, OUT + 40)]
        else:
            result = []
        return (self.lookups, join(self.capped), join(self.quantities),
                self.equities, self.alerts, tag, join(result))


def join(values):
    values = list(values)
    if any(not isinstance(v, int) or isinstance(v, bool) for v in values):
        raise ValueError('join expects integers')
    return ",".join(map(str, values)) or "-"


def cases():
    for op in (1, 2):
        for amount in (0, 1, 19, 20, 21, 78, 79, 80, 81, 98, 99, 100, 101, 130, 199, MAX):
            for index in (SCALE, SCALE + 1, 3 * SCALE // 2):
                yield op, amount, 100, 109, 123, 280, 230, index, 50, 1000, 3, 4, 5_000_000, 1
        for present, index in ((0, SCALE), (1, 0), (1, 1), (1, MAX)):
            yield op, 99, 100, 109, 123, MAX, MAX, index, 0, 1000, 0, 0, 5_000_000, present
        for amount in (1, 19, 20, 21, 100, 2**53+1, 2**63+1, MAX):
            for shares, total, cash in ((0, 0, 0), (100, 300, 0), (100, 99, 1000),
                                        (100, 100, MAX - 95), (100, 100, MAX - 99)):
                yield op, amount, shares, MAX - 10, total, MAX, MAX, SCALE, 0, cash, 0, 0, 5_000_000, 1
        for index in (SCALE - 1, SCALE + 1, 3 * SCALE // 2, 2 * SCALE):
            for amount in (99, 100, 101, 149, 150, 199, 200, 201):
                for price in (1_000_000, 5_000_003, 100_000_000):
                    yield op, amount, 100, 109, 123, 480, 470, index, 50, 1000, 3, 4, price, 1
        for cap, user in ((98, 230), (253, 98), (230, 340), (230, 200)):
            yield op, 300, 100, 103, 123, cap, user, SCALE, 50, 200, 7, 300, 5_000_000, 1


def vectors(image, patches=None):
    m = Quote(image, patches)
    rows = ["op request shares carried total cap user_cap index other cash fees pending price present "
            "attempts capped quantities equities alerts tag moved,shares,carried,total,cash,fees,pending"]
    for case in cases():
        rows.append(" ".join(map(str, (*case, *m.evaluate(*case)))))
    require(m.real <= m.seen, "missing real helper")
    return "\n".join(rows) + "\n"


if __name__ == "__main__":
    image = cpu.load_image(expected=SHA)
    require(image.exact_fde(ENTRY) == (ENTRY, END), "quote extent")
    print("node #115", SHA)
    result = vectors(image)
    path = HERE / "vectors.txt"
    if sys.argv[1:] == ["--write"]:
        path.write_text(result)
    require(result == path.read_text(), "stored vectors")
    print("0x2c62820..0x2c64862", len(result.splitlines()) - 1, "vectors")
    for va, old, new in (
            (0x2C631A9, 0x42, 0x47),  # reserve cap
            (0x2C63259, 0x42, 0x47),  # user cap
            (0x2C632E0, 0x47, 0x43),  # supply minimum equality
            (0x2C62E3D, 0x86, 0x82),  # full repayment equality
            (0x2C62F04, 0x86, 0x83),  # minimum comparison
            (0x2C6293A, 0x3F, 0x3E), (0x2C62958, 0x3F, 0x3E),
            (0x2C63901, 3, 2)):  # attempt count
        require(image.blob[image.offset(va)] == old, "patch site")
        changed = vectors(image, {va: new})
        pairs = list(zip(result.splitlines(), changed.splitlines(), strict=True))
        totals = sum(a != b for a, b in pairs)
        outputs = sum(a.split()[-2:] != b.split()[-2:] for a, b in pairs)
        require(outputs, "undetected output mutation")
        print(hex(va), "changed traces", totals, "changed outputs", outputs)
