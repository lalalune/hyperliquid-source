#!/usr/bin/env python3
"""RE-011 #3922: which JSON-RPC requests node #115 admits, and the error it answers.

Interprets the router future 0x2e38640 of artifacts/node/115/hl-node from its
first state with tools/x86_115.py. All JSON reading (0x1d78040, 0x1d78410,
0x1d782c0 and their callees) is target code. Only the allocator, libc memory
functions and alloc::fmt::format are served. The ELF is read, never executed.

    emulate.py            compare with vectors.tsv, then run the controls
    emulate.py --write    write vectors.tsv
"""
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115 as x  # noqa: E402

POLL = 0x2E38640
ACCEPTED = 0x2E38B32  # both decoded forms of the method name meet here
ERROR_REPLY = 0x22D0150  # (out, id, error object)
TOO_MANY = 0x2F1E9B0  # the refusal of a batch, called with the limit
ERROR_NEW = 0x2F1E760  # (out, code, message, length, data)
FORMAT = 0x141E3A0
MALLOC, FREE = 0x6355830, 0x635DE30
MIN = 1 << 63
FUTURE, OUT, TEXT, HEAP = (x.HEAP_BASE + at for at in (0x1000, 0x3000, 0x4000, 0x40000))
KINDS = {0: "Parse", 2: "InvalidRequest"}

OK = '"jsonrpc":"2.0"'
CASES = {
    "complete": '{%s,"id":1,"method":"eth_chainId","params":[]}' % OK,
    "no params": '{%s,"id":1,"method":"eth_chainId"}' % OK,
    "null params": '{%s,"id":1,"method":"eth_chainId","params":null}' % OK,
    "other order": '{"method":"m","params":{},"id":"a",%s}' % OK,
    "unknown field": '{%s,"id":1,"method":"m","extra":[1,{"id":2}]}' % OK,
    "null id": '{%s,"id":null,"method":"m"}' % OK,
    "largest id": '{%s,"id":18446744073709551615,"method":"m"}' % OK,
    "string id": '{%s,"id":"x","method":"m"}' % OK,
    "no id": '{%s,"method":"m","params":[]}' % OK,
    "no jsonrpc": '{"id":7,"method":"m","params":[]}',
    "no jsonrpc, string id": '{"id":"x","method":"m"}',
    "no jsonrpc or id": '{"method":"m"}',
    "no method": '{%s,"id":7}' % OK,
    "no method, null id": '{%s,"id":null}' % OK,
    "old version": '{"jsonrpc":"1.0","id":"a","method":"m"}',
    "null version": '{"jsonrpc":null,"id":3,"method":"m"}',
    "number method": '{%s,"id":3,"method":4}' % OK,
    "null method": '{%s,"id":3,"method":null}' % OK,
    "negative id": '{%s,"id":-1,"method":"m"}' % OK,
    "fraction id": '{%s,"id":1.5,"method":"m"}' % OK,
    "id past u64": '{%s,"id":18446744073709551616,"method":"m"}' % OK,
    "bool id": '{%s,"id":true,"method":"m"}' % OK,
    "array id": '{%s,"id":[1],"method":"m"}' % OK,
    "object id": '{%s,"id":{},"method":"m"}' % OK,
    "id twice": '{%s,"id":1,"id":2,"method":"m"}' % OK,
    "method twice": '{%s,"id":5,"method":"m","method":"m"}' % OK,
    "version twice": '{%s,%s,"id":5,"method":"m"}' % (OK, OK),
    "params twice": '{%s,"id":5,"method":"m","params":[],"params":[]}' % OK,
    "number": "123",
    "string": '"m"',
    "null": "null",
    "empty object": "{}",
    "only id": '{"id":9}',
    "array of members": '["2.0",7,"m",[]]',
    "array of an id": "[7]",
    "scalar params": '{%s,"id":5,"method":"m","params":5}' % OK,
    "broken": '{%s,"id":1,"method":"m"' % OK,
    "trailing": '{%s,"id":1,"method":"m"}x' % OK,
}


class Reply(Exception):
    pass


class Target:
    def __init__(self, image, patches=None):
        self.m = m = x.Machine(image, patches)
        m.step_limit = 200_000
        relative = image.relative()
        got = image.named[".got"]
        for slot, value in relative.items():
            if got["address"] <= slot < got["address"] + got["size"]:
                m.memory.statics[slot] = value
        # memcpy, bcmp, memcmp, and the cells of memrchr and memchr::count behind 0x5c56920
        # (only the line and column of a JSON error come from those two).
        libc = {0x64DF508: self.copy, 0x64DF9F8: self.compare, 0x64DFB50: self.compare, relative[0x64EB010]: self.last_byte, relative[0x64EB018]: self.count}
        hooks = {MALLOC: self.malloc, FREE: lambda m: None, FORMAT: self.format, ERROR_REPLY: self.reply, ERROR_NEW: self.new}
        for index, (slot, hook) in enumerate(libc.items()):
            m.memory.statics[slot] = 0xFEED0000 + index
            hooks[0xFEED0000 + index] = hook
        m.calls = m.slots = hooks

        class Real:
            def __contains__(self, va):
                return va not in hooks

        m.real = Real()

    def malloc(self, m):
        m.regs[x.RAX] = self.next
        self.next += (m.regs[x.RDI] + 31) & ~15

    def copy(self, m):
        to, at, count = m.regs[x.RDI], m.regs[x.RSI], m.regs[x.RDX]
        if count:
            m.memory.put_bytes(to, m.memory.bytes_at(at, count))
        m.regs[x.RAX] = to

    def compare(self, m):
        a, b = (m.memory.bytes_at(m.regs[r], m.regs[x.RDX]) if m.regs[x.RDX] else b"" for r in (x.RDI, x.RSI))
        m.regs[x.RAX] = ((a > b) - (a < b)) & 0xFFFFFFFF

    def last_byte(self, m):
        start, end = m.regs[x.RSI], m.regs[x.RDX]
        at = bytes(m.memory.bytes_at(start, end - start)).rfind(m.regs[x.RDI] & 0xFF) if end > start else -1
        m.regs[x.RAX], m.regs[x.RDX], m.keep_rdx = int(at >= 0), start + max(at, 0), True

    def count(self, m):
        start, end = m.regs[x.RSI], m.regs[x.RDX]
        m.regs[x.RAX] = bytes(m.memory.bytes_at(start, end - start)).count(m.regs[x.RDI] & 0xFF) if end > start else 0

    def format(self, m):
        """Messages of errors. The router drops them, except that of a batch."""
        size = m.memory.read(m.regs[x.RSI], 1)
        text = m.memory.bytes_at(m.regs[x.RSI] + 1, size)
        if self.limit is not None:
            text += str(m.memory.read(m.memory.read(m.regs[x.RDX], 8), 8)).encode()
        out, at = m.regs[x.RDI], self.next
        self.next += 256
        m.memory.put_bytes(at, text)
        for index, word in enumerate((len(text), at, len(text))):
            m.memory.write(out + 8 * index, 8, word)
        m.regs[x.RAX] = out

    def text(self, at, count):
        return bytes(m_byte for m_byte in self.m.memory.bytes_at(at, count)).decode() if count else ""

    def reply(self, m):
        tag, word, size = (m.memory.read(m.regs[x.RSI] + at, 8) for at in (0, 8, 16))
        if tag == MIN + 1:
            who = "null"
        elif tag == MIN + 2:
            who = str(word)
        else:
            who = '"%s"' % self.text(word, size)
        error = m.regs[x.RDX]
        kind = KINDS[m.memory.read(error + 0x30, 4)]
        message = self.text(m.memory.read(error + 0x20, 8), m.memory.read(error + 0x28, 8))
        raise Reply(kind, message, who)

    def new(self, m):
        code = struct.unpack("<i", struct.pack("<I", m.regs[x.RSI] & 0xFFFFFFFF))[0]
        data = m.regs[x.R8]
        data = self.text(m.memory.read(data + 8, 8), m.memory.read(data + 16, 8))
        raise Reply(str(code), self.text(m.regs[x.RDX], m.regs[x.RCX]), data)

    def run(self, entry, args, stop=None):
        m = self.m
        self.next, self.limit = HEAP, args.get("limit")
        m.regs = [0] * 16
        m.regs[x.RSP] = x.STACK_TOP - 0x1000
        for register, value in args.items():
            if register != "limit":
                m.regs[register] = value
        m.push(x.RETURN_SENTINEL)
        pc = entry
        try:
            for _ in range(m.step_limit):
                if pc == stop:
                    return ("accepted", "", "")
                row = m.cache.get(pc)
                if row is None:
                    row = m.cache[pc] = x.decode(m.read_code, pc)
                m.seen.add(pc)
                pc = m.step(row)
        except Reply as reply:
            return reply.args
        raise x.Halt("no outcome")

    def request(self, text):
        memory = self.m.memory
        memory.reset()
        data = text.encode()
        memory.put_bytes(FUTURE, bytes(0x200))
        memory.put_bytes(TEXT, data)
        memory.write(FUTURE + 0xD0, 8, TEXT)
        memory.write(FUTURE + 0xD8, 8, len(data))
        memory.write(FUTURE + 0xE8, 8, OUT + 0x800)
        return self.run(POLL, {x.RDI: OUT, x.RSI: FUTURE, x.RDX: OUT + 0x900}, ACCEPTED)

    def batch(self, limit):
        self.m.memory.reset()
        return self.run(TOO_MANY, {x.RDI: OUT, x.RSI: limit, "limit": limit})


# The body code: 0 and 21 or more elements are answered without a call.
ANCHORS = {
    0x2E3D865: ("4885c0", "a batch without elements"),
    0x2E3D868: ("7461", "is an invalid request"),
    0x2E3D86A: ("4883f815", "a batch of 21 or more"),
    0x2E3D86E: ("0f82c4010000", "does not reach the loop"),
    0x2E3D891: ("be14000000", "and its error names 20"),
    0x2E3D896: ("ff154cb06a03", "through the slot of 0x2f1e9b0"),
    0x2E3E745: ("e8f69effff", "the loop polls 0x2e38640 for each element"),
}


def anchors(image, blob):
    return [hex(va) for va, (want, _) in ANCHORS.items()
            if blob[image.offset(va):image.offset(va) + len(want) // 2].hex() != want]


def table(target):
    rows = [(name, text, *target.request(text)) for name, text in CASES.items()]
    return rows + [("batch of 21", "", *target.batch(20))]


def render(rows):
    return "case\ttext\toutcome\tmessage\tid or data\n" + "".join("\t".join(row) + "\n" for row in rows)


def main():
    image = x.load_image()
    target = Target(image)
    rows = render(table(target))
    path = HERE / "vectors.tsv"
    if "--write" in sys.argv:
        path.write_text(rows)
    if rows != path.read_text():
        sys.exit("vectors.tsv differs from the target")
    if bad := anchors(image, image.blob):
        sys.exit("anchors differ: %s" % bad)
    if image.relative()[0x64E88E8] != TOO_MANY:
        sys.exit("the batch slot has another target")
    print("%d cases and %d anchors agree, %d target instructions" % (len(CASES) + 1, len(ANCHORS), len(target.m.seen)))

    # Changed target bytes must change the outcome.
    controls = {
        "the test of the decoded request inverted": ({0x2E3885B: 0x0F, 0x2E3885C: 0x84}, "complete"),
        "the test of the JSON text inverted": ({0x2E386C3: 0x85}, "complete"),
        "the id of the second reader ignored": ({0x2E38892: 0x84}, "no jsonrpc"),
    }
    for name, (patch, case) in controls.items():
        try:
            changed = Target(image, patch).request(CASES[case])
        except Exception as error:  # a broken path is a rejection too
            changed = type(error).__name__
        if changed == target.request(CASES[case]):
            sys.exit("control not detected: " + name)
        print("control changes the outcome:", name, "->", changed)
    for va in ANCHORS:
        blob = bytearray(image.blob)
        blob[image.offset(va)] ^= 1
        if anchors(image, blob) != [hex(va)]:
            sys.exit("a changed byte at %#x was not reported" % va)
    print("each anchor rejects a changed byte")
    return 0


if __name__ == "__main__":
    sys.exit(main())
