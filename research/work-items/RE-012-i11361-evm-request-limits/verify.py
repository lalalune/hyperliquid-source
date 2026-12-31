#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""RE-012 #11361: how node #115 reads a POST /evm body and which limits it has.

Interprets the handler 0x2e3cb60 from the bytes of the pinned ELF, which is read as data and never
executed. It is entered at 0x2e3d1aa, where the body is known to be UTF-8, and left at 0x2e3dd18,
where the reply body and status are complete. In between run, all interpreted: the reader of a
batch 0x1d78580, the single call 0x2e38640 with its readers 0x1d78040, 0x1d78410 and 0x1d782c0, the
batch builder 0x2f1ce60, 0x2f1cec0, 0x2f1d2b0, and the error writers.

Then reads the limit of a request body and the texts for a refused body as constants of the code.
Prints the observations and compares vectors.json, or writes it with --write.
"""
import importlib.util
import json
import pathlib
import struct
import sys

from capstone import CS_ARCH_X86, CS_MODE_64, Cs

HERE = pathlib.Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("i11361_seal", HERE.parent / "RE-012-i11361-block-seal/verify.py")
S = importlib.util.module_from_spec(spec)
spec.loader.exec_module(S)
X, require = S.X, S.require

HANDLER, ENTER, FRAME = 0x2E3CB60, 0x2E3D1AA, 0x878 + 0x38
SINGLE, METHODS = 0x2E38640, 0x318
# Served: the clock, the check of the request rate (allowed), the insertion into the extensions
# of a request, the copy of the shortest digits of a double.
NOW, RATE, EXTENSIONS, FORMAT_F64, HEADER = 0x5C842E0, 0x29C15B0, 0x29F5F00, 0x5D0E4C0, 0x2ACC470
MEMCMP, MEMCMP_MARK = 0x64DF9F8, 0xFEEF0000
# memchr keeps the function it chose for this processor here.
MEMCHR_CHOICE = (0x64FDC00, 0x64FDC08)
STATE, ARC, TABLE, TEXT, BIG = (S.H + at for at in (0x8000, 0x9000, 0x9100, 0xA000, 0x900000))
LIMIT, X.HEAP_SIZE = 0x100000, 0x1000000


class Done(Exception):
    pass


class Handler(S.Run):
    def __init__(self, image, patches=None):
        super().__init__(image, patches)
        self.sizes, self.calls = None, 0
        self.m.step_limit = 50_000_000
        m, mem = self.m, self.m.memory
        mem.statics[MEMCMP] = MEMCMP_MARK
        write = mem.write

        def kept(address, count, value):
            if address in MEMCHR_CHOICE:
                mem.statics[address] = value
            else:
                write(address, count, value)
        mem.write = kept
        for target, hook in ((MEMCMP_MARK, self.memcmp), (NOW, self.now), (RATE, self.allowed),
                             (EXTENSIONS, lambda m: None), (FORMAT_F64, self.format), (HEADER, self.done)):
            m.slots[target] = m.calls[target] = hook
            m.real = S.Without(m.real, target)
        self.native = m.real

    def memcmp(self, m):
        a, b, n = m.regs[X.RDI], m.regs[X.RSI], m.regs[X.RDX]
        m.regs[X.RAX] = int(n > 0 and m.memory.bytes_at(a, n) != m.memory.bytes_at(b, n))

    def now(self, m):
        m.regs[X.RAX], m.regs[X.RDX], m.keep_rdx = 1000, 0, True

    def allowed(self, m):
        m.regs[X.RAX] = 0

    def format(self, m):
        text = repr(struct.unpack("<d", struct.pack("<Q", m.xmm[0] & X.MASK[8]))[0]).encode()
        m.memory.put_bytes(m.regs[X.RDI], text)
        m.regs[X.RAX] = m.regs[X.RDI] + len(text)

    def done(self, m):
        at, mem = m.regs[X.RSP] + 8, m.memory
        self.reply = mem.read(at + 0x148, 2), mem.bytes_at(mem.read(at, 8), mem.read(at + 0x10, 8))
        self.header = mem.bytes_at(m.regs[X.RDX], m.regs[X.RCX]), mem.bytes_at(m.regs[X.R8], m.regs[X.R9])
        raise Done

    def answered(self, m):
        """A call of a method whose reply has the next of the given sizes."""
        size, mem, out = self.sizes[self.calls], m.memory, m.regs[X.RDI]
        self.calls += 1
        mem.put_bytes(BIG, b'"' + b"r" * (size - 2) + b'"')
        mem.put_bytes(out, struct.pack("<11Q", 0, 0, 0, BIG, size, 0, 0, 0, 0, 0, 0))
        m.regs[X.RAX] = 0

    def post(self, body, sizes=None):
        m, mem = self.m, self.m.memory
        self.fresh()
        self.sizes, self.calls = sizes, 0
        m.real = self.native
        if sizes is not None:
            m.real = S.Without(self.native, SINGLE)
            m.slots[SINGLE] = m.calls[SINGLE] = self.answered
        mem.put_bytes(STATE, bytes(0x558))
        mem.put_bytes(ARC, bytes(0x100))
        mem.put_bytes(TABLE, bytes(0x100))
        mem.put_bytes(TEXT, body + b"\xAA" * 16)
        mem.put_bytes(STATE + 0x2D0, struct.pack("<3Q", len(body), TEXT, len(body)))
        mem.put_bytes(STATE + 0x308, struct.pack("<3Q", ARC, ARC, TABLE))
        try:
            m.run(ENTER, {X.RBX: STATE, X.R13: STATE + 0x600}, struct.unpack(f"<{FRAME // 8}Q", bytes(FRAME)))
        except Done:
            require(self.header == (b"Content-Type", b"application/json"), "the content type")
            return self.reply
        require(False, "a reply")

    def result(self, count):
        """0x22d16f0: the reply of a method whose result is a string of `count` bytes."""
        m, mem = self.m, self.m.memory
        self.fresh()
        m.real = self.native
        mem.put_bytes(BIG, b"r" * count)
        mem.put_bytes(STATE, bytes(0x400))
        mem.put_bytes(STATE + 0x100, struct.pack("<3Q", 0x8000000000000002, 7, 0))
        mem.put_bytes(STATE + 0x210, struct.pack("<4Q", 3, count, BIG, count))
        m.run(0x22D16F0, {X.RDI: STATE, X.RSI: STATE + 0x100, X.RDX: STATE + 0x200, X.RCX: LIMIT})
        return mem.bytes_at(mem.read(STATE + 0x18, 8), mem.read(STATE + 0x20, 8))

    def limit(self):
        """0x2a5f020: the bytes that a request body may have, for a request without extensions."""
        m, mem = self.m, self.m.memory
        self.fresh()
        m.real = S.Without(self.native, 0x2AAFCC0)
        m.slots[0x2AAFCC0] = m.calls[0x2AAFCC0] = lambda m: None
        mem.put_bytes(STATE, bytes(0x400))
        m.run(0x2A5F020, {X.RDI: STATE + 0x200, X.RSI: STATE})
        return mem.read(STATE + 0x230, 8)

    def chunk(self, left, size):
        """0x24545d0: a chunk of `size` bytes when `left` more are allowed; the error, if it is one."""
        m, mem = self.m, self.m.memory
        self.fresh()
        m.real = S.Without(self.native, 0x2E72670)

        def data(m):
            mem.put_bytes(m.regs[X.RDI], struct.pack("<5Q", 1, S.E.BYTES_VTABLE_ADDR, TEXT, size, 0))
        m.slots[0x2E72670] = m.calls[0x2E72670] = data
        mem.put_bytes(STATE, bytes(0x100))
        mem.write(STATE + 0x30, 8, left)
        m.run(0x24545D0, {X.RDI: STATE + 0x80, X.RSI: STATE, X.RDX: 0})
        if mem.read(STATE + 0x88, 8):
            return None
        return mem.read(STATE + 0x90, 8), mem.read(STATE + 0x98, 8)

    def refusal(self, function, error, vtable):
        """The status and text of a refused body. 0x146ae30 makes the response of a String."""
        m, mem, text = self.m, self.m.memory, []
        self.fresh()
        m.real = S.Without(S.Without(self.native, 0x146AE30), 0x2F08CC0)

        def string(m):
            text.append(mem.bytes_at(mem.read(m.regs[X.RSI] + 8, 8), mem.read(m.regs[X.RSI] + 16, 8)))
        m.slots[0x146AE30] = m.calls[0x146AE30] = string
        m.slots[0x2F08CC0] = m.calls[0x2F08CC0] = lambda m: None
        mem.put_bytes(STATE, bytes(0x100))
        mem.put_bytes(STATE + 0x100, error + bytes(16))
        m.run(function, {X.RDI: STATE, X.RSI: STATE + 0x100, X.RDX: vtable})
        return mem.read(STATE + 0x68, 2), text[0].decode()


B = chr(92)
CALL = '{"jsonrpc":"2.0","id":%s,"method":"nope"}'
TEXTS = [CALL % "7", "", " ", "x", "1", '"text"', "null", "{}", "7 7", CALL % "1" + " trailing", (CALL % "1")[:-1],
         " " + CALL % "1" + B.replace(B, "\n"), CALL % "null", CALL % "0", CALL % "-1", CALL % "1.5", CALL % "1.0",
         CALL % "01", CALL % "18446744073709551615", CALL % "18446744073709551616", CALL % "true", CALL % "[1]",
         CALL % '{"a":1}', CALL % '""', CALL % f'"{B}u0041{B}/{B}u20ac{B}"{B}n{B}u0001"', CALL % '"€"',
         '{"jsonrpc":"2.0","method":"nope"}', '{"jsonrpc":"2.0","method":"nope","params":[]}',
         '{"id":1,"method":"nope"}', '{"jsonrpc":"1.0","id":1,"method":"nope"}', '{"jsonrpc":2.0,"id":1,"method":"nope"}',
         '{"jsonrpc":"2.0","id":1}', '{"jsonrpc":"2.0","id":"a","method":7}', '{"jsonrpc":"2.0","id":1,"method":null}',
         '{"jsonrpc":"2.0","id":1,"id":2,"method":"nope"}', '{"jsonrpc":"2.0","id":1,"method":"a","method":"nope"}',
         '{"jsonrpc":"2.0","id":1,"method":"nope","params":{"a":[1,2]},"extra":{"x":[1]}}',
         '{"jsonrpc":"2.0","id":1,"method":"nope","params":7}', '{"jsonrpc":"2.0","id":1,"method":"nope","params":null}',
         '{"jsonrpc":"2.0","id":1,"method":"nope","params":[1,]}', '{"other":{"id":3},"jsonrpc":"2.0","id":1,"method":"nope"}',
         f'{{"jsonrpc":"2.0","{B}u0069d":4,"method":"no{B}u0070e"}}',
         "[]", "[ ]", " []", "[", "[1,", "[1,]", "[7]", "[[]]", " [7]", '[[7],["a"]]', '["2.0",3,"m",null]', ' ["2.0",3,"m",null]', ' ["2.0",3,"m"]',
         ' ["2.0",3,"m",null,5]', '[["2.0",3,"m",null]]', "[1," + CALL % "5" + " , {}]", "[" + CALL % "1" + "] x",
         "[" + ",".join(CALL % i for i in range(20)) + "]", "[" + ",".join(CALL % i for i in range(21)) + "]",
         "[" + ",".join("1" * 21) + "]"]
# Sizes of the replies in a batch, and results of a single call.
HALF = LIMIT // 2
SIZES = [[LIMIT - 2], [LIMIT - 1], [HALF, HALF - 3], [HALF, HALF - 2, 5], [LIMIT, 5]]
RESULTS = [LIMIT - 36, LIMIT - 35]
LIMIT_ERROR, UTF8_ERROR = 0x642FE78, 0x644E960
BODY_LIMIT_ID = (0xDF41C43E080D495A, 0x613D8096BAFF2199)


def measure(image, patches=None, quick=False):
    run = Handler(image, patches)
    texts = []
    for text in TEXTS:
        status, reply = run.post(text.encode())
        require(status == 200, "status 200")
        texts.append([text, reply.decode()])
    sizes = []
    for case in SIZES[:2] + SIZES[3:] if quick else SIZES:
        status, reply = run.post(b"[" + b",".join([b"1"] * len(case)) + b"]", case)
        sizes.append([case, run.calls, len(reply), reply.decode() if len(reply) < 200 else ""])
    results = []
    for count in [] if quick else RESULTS:
        reply = run.result(count)
        results.append([count, len(reply), reply.decode() if len(reply) < 200 else ""])
    limit = run.limit()
    refused = dict(limit=limit, fits=run.chunk(limit, limit) is None, over=run.chunk(limit, limit + 1) == (1, LIMIT_ERROR))
    refused["evm"] = [run.refusal(0x146B2B0, b"", LIMIT_ERROR),
                      run.refusal(0x146B1B0, struct.pack("<QBB", 3, 1, 1), UTF8_ERROR),
                      run.refusal(0x146B1B0, struct.pack("<QBB", 3, 0, 0), UTF8_ERROR)]
    refused["info"] = [run.refusal(0x2F07400, struct.pack("<QQ", tag, STATE + 0x100), 0) for tag in range(5)]
    return json.loads(json.dumps(dict(texts=texts, sizes=sizes, results=results, refused=refused), sort_keys=True))


def constant_users(image):
    """The functions with the type ID that 0x2a5f020 looks for: none but the reader sets a limit."""
    text = image.named[".text"]
    code = image.blob[text["offset"]:text["offset"] + text["size"]]
    found = []
    for value in BODY_LIMIT_ID:
        wanted, at = struct.pack("<Q", value), -1
        while (at := code.find(wanted, at + 1)) >= 0:
            found.append(image.fde(text["address"] + at)[0])
        for section in (".rodata", ".data.rel.ro"):
            part = image.named[section]
            require(wanted not in image.blob[part["offset"]:part["offset"] + part["size"]], "no copy in data")
    return found


def accept_loop(image):
    """0x2a1d950: its calls, and what it compares the result of an accept with."""
    start, end = image.fde(0x2A1D950)[:2]
    code = image.blob[image.offset(start):image.offset(start) + end - start]
    relative, rows = image.relative(), []
    for i in Cs(CS_ARCH_X86, CS_MODE_64).disasm(code, start):
        if i.mnemonic == "call":
            target = i.op_str
            if "rip" in target:
                sign, offset = target[target.index("rip") + 4:-1].split()
                slot = i.address + i.size + int(offset, 16) * (1 if sign == "+" else -1)
                target = hex(relative.get(slot, 0))
            rows.append(f"{i.address:#x} call {target}")
        elif i.mnemonic in ("xadd", "lock xadd", "lock inc", "lock dec", "lock cmpxchg"):
            rows.append(f"{i.address:#x} {i.mnemonic} {i.op_str}")
        elif i.mnemonic == "cmp":
            rows.append(f"{i.address:#x} cmp {i.op_str}")
    return rows


CONTROLS = [(0x2E3D86D, 0x16, "a batch of 21"), (0x2E3D209 + 2, 0x7B, "another first byte of a batch"),
            (0x2E3DA68 + 2, 0x20, "2 MiB of replies"), (0x2F1CF08, 0x72, "a batch of the limit"),
            (0x2F1CF50, 0xF6, "the code of a long batch reply"), (0x2A5F03D + 2, 0x10, "a body of 1 MiB"),
            (0x2F07458, 0x90, "the status of a long body")]


def main():
    image = X.load_image()
    found = measure(image)
    path = HERE / "vectors.json"
    if "--write" in sys.argv:
        path.write_text(json.dumps(found, ensure_ascii=False, indent=0, sort_keys=True) + "\n")
    require(json.loads(path.read_text()) == found, "vectors.json")
    print("bodies")
    for text, reply in found["texts"]:
        short = text if len(text) < 100 else f"{text[:40]}... ({len(json.loads(text))} calls)"
        print(f"  {short!r}\n    {reply if len(reply) < 300 else reply[:78] + f'... ({len(reply)} bytes)'}")
    print("sizes of the replies in a batch, calls made, bytes of the reply")
    for case, calls, length, text in found["sizes"]:
        print(f"  {case} {calls} {length} {text}")
    print("bytes of a string result, bytes of the reply")
    for count, length, text in found["results"]:
        print(f"  {count} {length} {text}")
    print("a request body")
    for name, value in found["refused"].items():
        print(f"  {name}: {value}")
    users = constant_users(image)
    print("functions with the type ID of a set body limit:", *map(hex, users))
    require(users == [0x2A5F020] * 2, "only the reader")
    print("the accept loop 0x2a1d950")
    for row in accept_loop(image):
        print(" ", row)
    quick = {**found, "sizes": found["sizes"][:2] + found["sizes"][3:], "results": []}
    for at, value, name in CONTROLS:
        require(image.blob[image.offset(at)] != value, name)
        try:
            same = measure(image, {at: value}, True) == quick
        except (S.X.EvidenceError, S.X.Halt, S.X.Panicked):
            same = False
        require(not same, "rejected: " + name)
        print(f"control {at:#x}={value:#x}, {name}: rejected")


if __name__ == "__main__":
    main()
