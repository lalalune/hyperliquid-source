"""Static execution of the ten #115 owned payload receivers, with synthetic child replies."""
import struct

from layout import model, require

ACT, OUT = model.ACT, model.OUT
CTX, SIG, USER, OUTER = ACT + 0x300, ACT + 0x600, ACT + 0x500, ACT + 0x514
RAX, RDI, RSI, RDX, RCX = model.RAX, model.RDI, model.RSI, model.RDX, model.RCX
NONCE = 0x0123456789abcdef
CHAIN_ID = struct.pack("<4Q", 1, 2, (1 << 64) - 1, 1 << 63)
BORROWED, CLONE, RELEASE = 0x6403fc0, 0x161bd20, 0x161bce0
ALLOC, COPY, FREE, FAIL = 0x6355830, 0x64df508, 0x635de30, 0x141e264
SCALARS = {
    "address": bytes([67])*20, "bool": b"\1", "category": b"\3",
    "uint32": struct.pack("<I", 0xfedcba98), "uint64": struct.pack("<Q", 0x123456789),
}


class AllocationFailure(Exception):
    pass


class Receiver(model.Machine):
    def __init__(self, img):
        super().__init__(img)
        rel = img.relative()
        for slot, addr in [(0x64df480, ALLOC), (0x64df4a0, FREE), (0x64df498, FAIL),
                           (BORROWED, CLONE), (BORROWED+32, RELEASE)]:
            require(rel[slot] == addr, "allocation or borrowed bytes slot")
            self.memory.statics[slot] = addr
        self.memory.statics[COPY] = COPY
        self.slots = {ALLOC: self.allocate, COPY: self.copy, FREE: self.free, FAIL: self.fail}
        self.real = {0x44e1b20, 0x44e2cd0, CLONE}

    def step(self, row):
        if row.va == CLONE:
            require(self.regs[RSI] == ACT+0x78 and self.regs[RDX] == model.STR_AREA+512
                    and self.regs[RCX] == len(self.data), "borrowed clone arguments")
            self.timeline.append("clone")
        if row.va == RELEASE:
            require(self.regs[RSI] == model.STR_AREA+512 and self.regs[RDX] == len(self.data)
                    and self.memory.read(self.regs[RDI], 8) == 0, "borrowed release")
            self.timeline.append("release")
        return super().step(row)

    def allocate(self, cpu):
        n = len(self.owned)
        key, src, value = self.live[n]
        require(self.regs[RDI] == len(value), "clone allocation size")
        dst = model.HEAP_BASE + 0x1000 + n*128
        self.timeline.append("alloc")
        if n == self.reject:
            self.regs[RAX] = 0
            return
        self.owned[key] = (dst, len(value))
        self.regs[RAX] = dst

    def fail(self, cpu):
        require(self.reject is not None and self.regs[RDI] == 1 and
                self.regs[RSI] == len(self.live[self.reject][2]), "allocation error arguments")
        require(self.timeline == ["alloc", "copy"] * self.reject + ["alloc"], "allocation prefix")
        raise AllocationFailure

    def copy(self, cpu):
        key, src, value = self.live[len(self.owned)-1]
        dst, size = self.owned[key]
        require((self.regs[RDI], self.regs[RSI], self.regs[RDX]) == (dst, src, size)
                and self.memory.bytes_at(src, size) == value, "clone copy arguments")
        self.memory.copy(dst, src, size)
        self.regs[RAX] = dst
        self.timeline.append("copy")

    def free(self, cpu):
        key, _, value = self.live[self.freed]
        dst, size = self.owned[key]
        require((self.regs[RDI], self.regs[RSI], self.regs[RDX]) == (dst, size, 0)
                and self.memory.bytes_at(dst, size) == value, "free order, flags and contents")
        self.freed += 1
        self.timeline.append("free")

    def case(self, row, sample, flags, mode, reject=None):
        mem = self.memory
        mem.reset(0x2000)
        self.reject, self.timeline, self.live, self.owned, self.freed = reject, [], [], {}, 0
        i = row["index"]
        self.data = bytes.fromhex("0001ff8042") if i == 75 and sample & 16 else b""
        number = "time" if "time" in row["direct"] else "nonce"
        values = {number: struct.pack("<Q", NONCE), "hyperliquidChain": b"\3"}
        for k, kind in row["fields"].items():
            if kind == "bytes":
                mem.put_bytes(model.STR_AREA+512, self.data)
                values[k] = struct.pack("<4Q", BORROWED, model.STR_AREA+512, len(self.data), 0)
            elif kind == "addressEncoding":
                values[k] = bytes([sample >> 5])
            elif kind in ("string", "agentName"):
                if kind == "agentName" and sample == 2:
                    values[k] = struct.pack("<Q", 1 << 63)
                    continue
                bit = row["strings"].index(k)
                value = (k+"-π").encode() if sample & (1 << bit) else b""
                src = model.STR_AREA + bit*64
                mem.put_bytes(src, value)
                values[k] = struct.pack("<3Q", 80, src, len(value))
                if value:
                    self.live.append((k, src, value))
            else:
                values[k] = SCALARS[kind]
        require(values.keys() == row["direct"].keys(), "all input fields")
        mem.put_bytes(ACT + row["cid"], CHAIN_ID)
        for k, value in values.items():
            mem.put_bytes(ACT+row["direct"][k], value)
        before = mem.bytes_at(ACT, 256)
        mem.put_bytes(OUT, b"\xa5"*112)
        mem.put_bytes(USER, bytes([21])*20)
        mem.put_bytes(OUTER, bytes([41])*20)
        mem.write(CTX, 8, 1 << 63 if flags & 8 else 0)
        mem.write(CTX+8, 8, (1 << 64)-1)
        mem.write(CTX+16, 8, NONCE ^ (1 << 63 if flags & 4 else 0))
        mem.write(CTX+24, 1, 0xfe | ((flags >> 1) & 1))

        def recover(cpu):
            self.timeline.append("recover")
            p = self.regs[RDX]
            require(self.regs[RSI] == SIG and mem.bytes_at(p+row["cid"], 32) == CHAIN_ID,
                    "signature and chain id")
            full = dict(values, payloadMultiSigUser=bytes([21])*20, outerSigner=bytes([41])*20)
            for k in row["strings"]:
                if len(values[k]) == 24:
                    dst, n = self.owned.get(k, (1, 0))
                    full[k] = struct.pack("<3Q", n, dst, n)
            for k, value in full.items():
                require(mem.bytes_at(p+row["payload"][k], len(value)) == value, k)
            address = bytes([i if mode == 0 else 0])*20
            reply = struct.pack("<QQ", 1, 0x24680) if mode == 1 else bytes([0])+address
            mem.put_bytes(self.regs[RDI], reply)

        self.calls = {row["child"]: recover}
        result = self.run(row["start"], {RDI: OUT, RSI: ACT, RDX: 3 ^ (flags & 1),
                                         RCX: USER, 8: OUTER, 9: CTX}, (SIG,))
        require(result == OUT and mem.bytes_at(ACT, 256) == before, "return pointer or original action")
        for _, src, value in self.live:
            require(mem.bytes_at(src, len(value)) == value, "source string changed")
        require(mem.bytes_at(model.STR_AREA+512, len(self.data)) == self.data, "data changed")
        events = ["alloc", "copy"] * len(self.live)
        if i == 75:
            events.append("clone")
        if not flags:
            events.append("recover")
        events += ["free"] * len(self.live)
        if i == 75:
            events.append("release")
        require(self.timeline == events, f"ownership sequence {i} {sample} {self.timeline}")
        tag = mem.read(OUT, 2)
        if flags:
            expected = next(t for j, t in enumerate((147, 21, 96, 144)) if flags & (1 << j))
            require(tag == expected and mem.bytes_at(OUT+2, 110) == b"\xa5"*110, "guard writes")
            data = ""
        elif mode == 1:
            require(tag == 126, "recovery error")
            data = f"{mem.read(OUT+8, 8):x}"
        else:
            require(tag == 418 and mem.read(OUT+2, 1) == 1, "Some")
            data = mem.bytes_at(OUT+3, 20).hex()
        return f"{i} {sample} {flags} {mode} {i if not flags else 0} {tag} {data}\n"


def replay(image, rows):
    cpu = Receiver(image)
    results, failures, copies = [], 0, 0
    for row in rows:
        for sample in range(row["samples"]):
            for flags in range(16):
                for mode in range(3):
                    results.append(cpu.case(row, sample, flags, mode))
                    copies += cpu.freed
            for n in range(len(cpu.live)):
                try:
                    cpu.case(row, sample, 1, 0, reject=n)
                except AllocationFailure:
                    failures += 1
                else:
                    raise ValueError("allocation failure must precede chain rejection")
    require(len(results) == 7536 and copies == failures * 48, "case counts")
    print(f"{len(results)} static cases, {copies} string copies and frees, {failures} allocation failures")
    return "".join(results).encode()
