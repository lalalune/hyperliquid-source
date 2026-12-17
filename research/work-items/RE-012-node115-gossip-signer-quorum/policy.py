"""Read #115 signer decisions with the existing listed-set interpreter."""
from staking_listed_set115 import (
    SetRun, load_image, RAX, RDI, RSI, RDX, RCX, HEAP_BASE, MARK_BASE, MAP_AT,
    STATIC_A, STATIC_B, BUILD_A, BUILD_B, Panicked, SHA256,
)

LEFT, RIGHT = 0x1506e40, 0x1507680
CHAIN_SET, OTHER_COUNT = 0x14cd400, 0x14c2d90
ROWS = HEAP_BASE + 0x30000
MESSAGE = HEAP_BASE + 0x500
ERROR = HEAP_BASE + 0x600
MSG = bytes(range(0xa0, 0xc0))


class Policy(SetRun):
    def __init__(self, image):
        super().__init__(image)
        m = self.machine
        self.memory.statics[0x64f01a8] = 0
        self.memory.statics[0x64f0190] = 0
        target = self.memory.statics[0x64e0ad8]
        assert target == 0x1536a90
        m.real.skip.add(target)
        m.slots[target] = self.recover
        m.real.skip.add(0x150d950)
        m.calls[0x150d950] = self.error
        m.slots[MARK_BASE] = self.drop
        self.memory.statics[MARK_BASE] = MARK_BASE
        for slot, handler in [(0x64e0990, self.time), (0x64e0ae8, self.log_error), (0x64df6b8, self.h_panic)]:
            ref = self.memory.statics[slot]
            m.real.skip.add(ref)
            m.slots[ref] = handler

    def init(self):
        self.reset()
        self.memory.overlay = bytearray(96)
        self.memory.write(ERROR, 8, MARK_BASE)
        self.memory.put_bytes(MESSAGE, MSG)
        self.calls = self.errors = self.logs = self.drops = 0
        self.first = None
        self.addresses = []

    def error(self, m):
        if not self.errors:
            self.first = self.calls - 1
        self.errors += 1
        m.regs[RAX] = ERROR

    def drop(self, m):
        assert m.regs[RDI] == ERROR
        self.drops += 1

    def time(self, m):
        self.memory.put_bytes(m.regs[RDI], bytes(12))

    def log_error(self, m):
        assert m.regs[RDI] == 0x439974
        args = m.regs[RSI]
        def field(offset):
            return self.memory.read(self.memory.read(args+offset,8),8)
        assert self.memory.read(field(48),8) == self.errors
        assert self.memory.read(field(64),8) == ROWS + 72*self.first
        self.logs += 1

    def recover(self, m):
        assert m.regs[RSI] == ROWS + self.calls*72
        assert self.memory.bytes_at(m.regs[RSI], 65) == bytes([1+self.calls])*65
        assert self.memory.bytes_at(m.regs[RDX], 32) == MSG
        addr = self.addresses[self.calls]
        self.calls += 1
        if addr is None:
            self.memory.write(m.regs[RDI], 1, 1)
            self.memory.write(m.regs[RDI]+8, 8, ERROR)
            self.error(m)
        else:
            self.memory.put_bytes(m.regs[RDI], b'\0'+addr)

    def keys(self, record):
        root, height, count = (self.memory.read(record+i, 8) for i in (0, 8, 16))
        assert height == 0 and count == self.memory.read(root+0xe6, 2)
        return [self.memory.bytes_at(root+8+i*20,20) for i in range(count)]

    def build(self, kind, chain):
        if kind == LEFT:
            self.machine.run(CHAIN_SET, {RDI: MAP_AT, RSI:chain})
            return self.keys(MAP_AT)
        at, builder = (STATIC_B, BUILD_B) if chain == 3 else (STATIC_A, BUILD_A)
        self.machine.run(builder, {RDI:at})
        self.threshold = self.memory.read(at+24, 8)
        return self.keys(at)

    def check(self, kind, chain, addresses):
        self.init()
        if kind == RIGHT:
            self.build(kind, chain)
        self.addresses = addresses
        assert len(addresses) <= 65 and self.top < ROWS
        for i in range(len(addresses)):
            self.memory.put_bytes(ROWS+72*i, bytes([i+1])*65)
        result = self.machine.run(kind, {RDI:chain, RSI:ROWS, RDX:len(addresses), RCX:MESSAGE})
        assert self.calls == len(addresses)
        assert self.drops == self.errors and self.logs == int(self.errors != 0)
        return result & 255
