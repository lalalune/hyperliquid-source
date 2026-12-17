"""Static #115 replay. Digest and curve replies are synthetic in both builds."""
import json
import struct

from verify import model, require

ACT, OUT, SIG = model.ACT, model.OUT, model.ACT+0x600
RAX, RDI, RSI, RDX, RCX, R8 = model.RAX, model.RDI, model.RSI, model.RDX, model.RCX, model.R8
INPUT, BUFFER = model.STR_AREA, model.STR_AREA+1024
CURVE, COPY, FREE, WRITE = 0x1536a90, 0x64df508, 0x635de30, 0x1680500
DROP, RESERVE, CONVERT = 0x46ee560, 0x43bd910, 0x4303490
PANIC, RESUME, ABORT = 0x1680c30, 0x63f0a50, 0x1680cab
SLOTS = {0x64e0ad8: CURVE, 0x64df4a0: FREE, 0x64df6f0: WRITE,
         0x64df6a0: PANIC, 0x64df4c0: ABORT}
TOKEN, EXCEPTION = 0x47890, 0x56870
MESSAGES = {9: ("", 0), 10: ("", 17), 11: ('a\n\t"\\π', 7), 12: ("z"*257, 257)}


def render(memory, text):
    # For these samples JSON and Rust Debug use the same escapes.
    size = memory.read(0x443e54, 1)
    prefix = memory.bytes_at(0x443e55, size)
    return prefix + json.dumps(text, ensure_ascii=False).encode()


class Unwound(Exception):
    pass


class Recovery(model.Machine):
    def __init__(self, img):
        super().__init__(img)
        self.real = {DROP}
        for slot, target in SLOTS.items():
            require(img.relative()[slot] == target, "indirect call target")
            self.memory.statics[slot] = target
        self.memory.statics[COPY] = COPY
        self.slots = {CURVE: self.curve, COPY: self.copy, FREE: self.free,
                      WRITE: self.write, ABORT: self.abort}

    def step(self, row):
        if row.va == DROP:
            require(self.memory.bytes_at(self.regs[RDI], 24) == self.error, "original error")
            self.events.append("drop")
        # Dispatch only to landing pads checked against .gcc_except_table.
        off = row.va - self.row["start"]
        if off in self.inject:
            require(row.op in ("call", "calli"), "exception call site")
            if off == 0x20e:
                require(self.regs[RSI] == 55 and self.regs[RDI] == 0x7db90e and
                        self.regs[RCX] == 0x6493748 and self.regs[R8] == 0x6493730,
                        "formatting panic arguments")
            self.events.append("throw")
            self.regs[RAX] = EXCEPTION
            return self.row["start"] + self.row["pads"][off]
        return super().step(row)

    def wrapper(self, cpu):
        self.events.append("digest")
        dst = self.regs[RDI]
        require(self.regs[RSI] == ACT, "payload forwarding")
        if self.mode < 4:
            data = b"\0" + self.digest
        else:
            data = struct.pack("<Q", 1) + self.error
        self.memory.put_bytes(dst, data)
        self.regs[RAX] = dst

    def curve(self, cpu):
        self.events.append("curve")
        require(self.mode < 4 and self.regs[RSI] == SIG and self.regs[RDI] == OUT and
                self.memory.bytes_at(self.regs[RDX], 32) == self.digest, "curve arguments")
        if self.mode == 3:
            reply = struct.pack("<B7xQ", 1, TOKEN)
        else:
            i = self.row["index"]
            address = [bytes(20), b"\xff"*20, bytes(range(i, i+20))][self.mode]
            reply = b"\0"+address
        self.memory.put_bytes(OUT, reply)
        self.regs[RAX] = OUT

    def empty(self):
        dst = self.regs[RDI]
        require(self.memory.bytes_at(dst, 24) == struct.pack("<3Q", 0, 1, 0), "fresh string")
        return dst

    def reserve(self, cpu):
        self.events.append("reserve")
        cap = self.regs[RDX]
        require(4 <= self.mode <= 8 and (self.regs[RSI], self.regs[RCX], self.regs[R8]) == (0, 1, 1)
                and 0 < cap <= 54, "reserve arguments")
        self.memory.put_bytes(self.empty(), struct.pack("<QQ", cap, BUFFER))
        self.capacity = cap

    def copy(self, cpu):
        self.events.append("copy")
        require(self.regs[RDI] == BUFFER and self.regs[RDX] == self.capacity, "static copy")
        self.memory.copy(BUFFER, self.regs[RSI], self.capacity)
        self.regs[RAX] = BUFFER

    def write(self, cpu):
        self.events.append("write")
        mem = self.memory
        args = self.regs[RCX]
        src = mem.read(mem.read(args, 8), 8)
        require(self.regs[RSI] == 0x6493700 and self.regs[RDX] == 0x443e54 and
                mem.read(args+8, 8) == 0x16a22a0 and mem.bytes_at(src, 24) == self.error,
                "format vtable, template, adapter or message")
        cap, ptr, size = struct.unpack("<3Q", mem.bytes_at(src, 24))
        require(size <= cap and cap == self.input_cap, "message extent")
        text = mem.bytes_at(ptr, size).decode() if size else ""
        require(text == self.message, "message content")
        data = render(mem, text)
        self.capacity = len(data)
        mem.put_bytes(self.empty(), struct.pack("<3Q", len(data), BUFFER, len(data)))
        mem.put_bytes(BUFFER, data)
        self.regs[RAX] = int(0x20e in self.inject)

    def convert(self, cpu):
        self.events.append("convert")
        mem = self.memory
        cap, ptr, size = struct.unpack("<3Q", mem.bytes_at(self.regs[RDI], 24))
        require(cap == size == self.capacity and ptr == BUFFER, "converted Message")
        self.text = render(mem, mem.bytes_at(ptr, size).decode())
        self.regs[RAX] = TOKEN

    def free(self, cpu):
        addr = self.regs[RDI]
        cap = self.capacity if addr == BUFFER else self.input_cap
        require(addr in (INPUT, BUFFER) and cap and (self.regs[RSI], self.regs[RDX]) == (cap, 0),
                "released pointer, size and flags")
        self.events.append("buffer" if addr == BUFFER else "input")

    def resume(self, cpu):
        require(self.regs[RDI] == EXCEPTION, "forward exception")
        self.events.append("resume")
        raise Unwound

    def abort(self, cpu):
        self.events.append("abort")
        raise Unwound

    def case(self, row, mode, inject=()):
        mem = self.memory
        mem.reset(4096)
        self.row, self.mode, self.inject, self.events = row, mode, inject, []
        self.calls = {row["wrapper"]: self.wrapper, RESERVE: self.reserve, CONVERT: self.convert,
                      RESUME: self.resume}
        self.capacity = self.input_cap = 0
        i = row["index"]
        if mode < 4:
            self.digest = (bytes([255*mode])*32 if mode < 2 else
                           bytes(range(i+mode, i+mode+32)))
        elif mode <= 8:
            self.error = struct.pack("<3Q", (1 << 63)+mode-4, INPUT, 0)
            if mode == 4:
                # Model a JSON error box with no secondary allocation.
                self.input_cap = 40
                mem.put_bytes(INPUT, struct.pack("<Q", 2) + bytes(32))
        else:
            self.message, self.input_cap = MESSAGES[mode]
            data = self.message.encode()
            mem.put_bytes(INPUT, data)
            self.error = struct.pack("<3Q", self.input_cap, INPUT if self.input_cap else 1, len(data))
        try:
            result = self.run(row["start"], {RDI: OUT, RSI: SIG, RDX: ACT})
        except Unwound:
            require(inject and mem.bytes_at(OUT, 24) == b"\xa5"*24, "exception wrote result")
            return self.events
        require(not inject and result == OUT, "normal return")
        if mode < 4:
            expected = ["digest", "curve"]
        else:
            expected = ["digest"] + (["reserve", "copy"] if mode <= 8 else ["write"]) + ["drop"]
            if self.input_cap:
                expected.append("input")
            expected.append("convert")
        require(self.events == expected, ("call order", mode, self.events))
        if mode < 3:
            require(mem.read(OUT, 1) == 0, "address discriminant")
            value = "ok " + mem.bytes_at(OUT+1, 20).hex()
        else:
            require(mem.read(OUT, 1) == 1 and mem.read(OUT+8, 8) == TOKEN, "error discriminant")
            text = f"curve failure {i}".encode() if mode == 3 else self.text
            value = "err " + text.hex()
        return f"{i} {mode} {value}\n"


def cases(img, rows):
    cpu = Recovery(img)
    output = "".join(cpu.case(row, mode) for mode in range(13) for row in rows)
    tests = [
        (4, (0x123,), ["digest", "throw", "drop", "input", "resume"]),
        (9, (0x1e1,), ["digest", "throw", "drop", "resume"]),
        (11, (0x1e1,), ["digest", "throw", "drop", "input", "resume"]),
        (11, (0x20e,), ["digest", "write", "throw", "buffer", "drop", "input", "resume"]),
        (11, (0x20e, 0x235), ["digest", "write", "throw", "buffer", "throw", "abort"]),
    ]
    for row in rows:
        for mode, inject, expected in tests:
            require(cpu.case(row, mode, inject) == expected, "exception cleanup order")
    print(f"{len(rows)*13} static returns, {len(rows)*len(tests)} injected unwind paths")
    return output.encode()
