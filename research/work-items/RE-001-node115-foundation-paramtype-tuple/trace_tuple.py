"""Interpret the #115 tuple arms, including both paths that drop a Vec<String>."""
import struct

from x86_115 import HEAP_BASE, Machine, RAX, RCX, RDI, RDX, RSI, RSP, R8
from byte_progress import require

WRITER, COLLECT, PARTIAL, COMPLETE = 0x169D050, 0x169C2B0, 0x169C740, 0x169CB60
RESUME, DEALLOC, TOKEN = 0x63F0A50, 0x635DE30, 0x71000000
OUT, PARAM, INPUT, VECTOR, JOINED, OUTPUT, STRINGS = (HEAP_BASE + 256*i for i in range(1, 8))


class Fault(Exception):
    pass


class Unwound(Exception):
    pass


def triple(capacity, pointer, length):
    return struct.pack("<3Q", capacity, pointer, length)


class TupleWriter(Machine):
    def __init__(self, im, sites):
        super().__init__(im)
        self.sites = sites
        self.real = {COLLECT, PARTIAL, COMPLETE}
        self.calls = {0x169CBE0: TupleWriter.join, RESUME: TupleWriter.resume}
        self.slots = {0x6355830: TupleWriter.allocate, DEALLOC: TupleWriter.free,
                      WRITER: TupleWriter.child, 0x141E3A0: TupleWriter.wrap}
        self.memory.statics = {key: im.relative()[key] for key in (
            0x64DF480, 0x64DF4A0, 0x64E2158, 0x64DF6E8)}

    def allocate(self):
        require(self.regs[RDI] == (24*self.count if self.full else 5), "allocation size")
        self.regs[RAX] = VECTOR if self.full else OUTPUT

    def child(self):
        i = self.index
        require((self.regs[RSI], self.regs[RDX]) == (INPUT+24*i, 1), "member and flag")
        if self.fault == i:
            raise Fault
        self.memory.put_bytes(self.regs[RDI], self.strings[i])
        self.index += 1

    def join(self):
        require((self.regs[RSI], self.regs[RDX], self.regs[RCX], self.regs[R8]) ==
                (VECTOR if self.count else 8, self.count, 0x47B68E, 1), "comma join")
        require(self.memory.bytes_at(VECTOR, self.count*24) == b"".join(self.strings), "members")
        if self.fault == "join":
            raise Fault
        self.memory.put_bytes(self.regs[RDI], self.joined)

    def wrap(self):
        a, b = struct.unpack("<QQ", self.memory.bytes_at(self.regs[RDX], 16))
        require((self.regs[RDI], self.regs[RSI], b) == (OUT, 0x43AC95, 0x169CB40)
                and self.memory.bytes_at(a, 24) == self.joined, "parentheses")
        if self.fault == "wrap":
            raise Fault
        self.memory.put_bytes(OUT, self.result)

    def free(self):
        self.frees.append(tuple(self.regs[i] for i in (RDI, RSI, RDX)))

    def resume(self):
        require(self.regs[RDI] == TOKEN, "exception")
        raise Unwound

    def step(self, row):
        stack = self.regs[RSP]
        if row.va in (PARTIAL, COMPLETE):
            self.drops.append((row.va, self.memory.bytes_at(self.regs[RDI], 24)))
        try:
            return super().step(row)
        except Fault:
            region, = [s for s in self.sites if s["start"] < row.next <= s["end"]]
            require(region["landing"] is not None, "missing cleanup")
            self.regs[RSP], self.regs[RAX] = stack, TOKEN
            return region["landing"]

    def case(self, capacities, fault=None, full=True):
        n = len(capacities)
        self.fault, self.count, self.full, self.index = fault, n, full, 0
        self.frees, self.drops = [], []
        self.strings = [triple(c, STRINGS+32*i if c else 1, int(c > 0)) for i, c in enumerate(capacities)]
        self.joined = triple(17, JOINED, 2*n-1) if n else triple(0, 1, 0)
        self.result = triple(19, OUTPUT, 2*n+1 if n else 2)
        self.memory.reset(2304)
        self.memory.put_bytes(PARAM, triple(n, INPUT, n))
        try:
            result = self.run(WRITER, {RDI: OUT, RSI: PARAM, RDX: int(full)})
            require(fault is None and result == OUT, "tuple success")
            if full:
                require(self.memory.bytes_at(OUT, 24) == self.result, "format result")
            else:
                require(self.memory.bytes_at(OUT, 24) == triple(5, OUTPUT, 5)
                        and self.memory.bytes_at(OUTPUT, 5) == b"tuple", "short name")
        except Unwound:
            require(fault is not None, "unexpected exception")
        built = fault if isinstance(fault, int) else n if full else 0
        require(self.index == built, "initialized prefix")
        frees = [(STRINGS+32*i, c, 0) for i, c in enumerate(capacities[:built]) if c]
        if full and n:
            frees.append((VECTOR, 24*n, 0))
            if fault in (None, "wrap"):
                frees.append((JOINED, 17, 0))
        expected = []
        if fault is not None and fault != "wrap":
            expected.append((COMPLETE if fault == "join" else PARTIAL,
                             triple(n, VECTOR if n else 8, built)))
        require(self.drops == expected and self.frees == frees, "cleanup order, capacity or length")


def exercise(im, sites):
    vm = TupleWriter(im, sites)
    count = 0
    for sizes in ((), (3,), (0, 7, 11), (4, 0, 15, 3, 2)):
        vm.case(sizes, full=False)
        count += 1
        for fault in (None, "join", "wrap", *range(len(sizes))):
            vm.case(sizes, fault)
            count += 1
    return dict(cases=count, steps=vm.steps, instructions=len(vm.seen))
