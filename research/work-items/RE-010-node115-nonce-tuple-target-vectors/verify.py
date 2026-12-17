#!/usr/bin/env python3
"""RE-010 #3914: run the #115 nonce tuple element reader 0x1ddf3b0 from the ELF bytes.

The reader is entered as the outer sequence hands it a present element: SeqAccess {de, first = 1} with
the cursor on the element. It runs its own has-next helper 0x1dbe700, the quoted key reader 0x1e3e180
(with the strict scanner and hex visitor of RE-010-node115-nonce-quoted-field-target-vectors), the
ordered nonce list 0x2923da0 -> 0x1e29f50 with the u64 number parser and VecDeque growth, and end_seq
0x1d77cf0. Rows are compared with the independently authored
`node115_nonce_key_decode::tuple::read_tuple` by src/node115-nonce-key-decode/tests/tuple_target_vectors.rs.
The binary is never executed; the shared offline interpreter tools/x86_115.py reads its bytes.

    python3 verify.py            re-derive vectors.tsv from the ELF, compare, run the patch controls
    python3 verify.py --write    rewrite vectors.tsv and verification.json
    python3 verify.py --rust     also run the Rust test and the corrupted-vector controls
"""
import hashlib
import json
import multiprocessing
import os
import pathlib
import random
import shutil
import subprocess
import sys
import tempfile
from concurrent.futures import ProcessPoolExecutor

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115 as x  # noqa: E402

TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
ENTRY = 0x1DDF3B0
# Executed from the ELF bytes; value = exact FDE end, checked by main().
REAL = {
    ENTRY: 0x1DDF7BF,      # tuple element reader
    0x1DBE700: 0x1DBE82F,  # has_next_element
    0x1D77CF0: 0x1D77DF0,  # end_seq
    0x2923DA0: 0x2923EE1,  # ordered list: strictly increasing check
    0x1E29F50: 0x1E2A28D,  # list visit into VecDeque<u64>
    0x1D772E0: 0x1D77465,  # deserialize u64
    0x1D76380: 0x1D76506,  # parse_integer
    0x1D75EA0: 0x1D761E2,  # parse_number tail
    0x4560AF0: 0x4560B7A,  # VecDeque grow (slot 0x64e2620)
    0x43BBCD0: 0x43BBD34,  # RawVec<u64>::grow_one (slot 0x64ea7b8)
    # number tails: exponent, long integer (slot 0x64e1340), decimal and f64 assembly
    0x1D76760: 0x1D769E8, 0x5C51B90: 0x5C51D67, 0x5C515F0: 0x5C51878, 0x5C50E60: 0x5C5111A,
    0x5C50DF0: 0x5C50E56, 0x5C52460: 0x5C525B3, 0x5C525C0: 0x5C52667, 0x5C52670: 0x5C526B7,
    # the quoted key chain (RE-010-node115-nonce-quoted-field-target-vectors)
    0x1E3E180: 0x1E3E2A3, 0x5C56B60: 0x5C56DCB, 0x5C567C0: 0x5C56919, 0x5C569E0: 0x5C56A2A,
    0x5C55F50: 0x5C5610A, 0x5C56110: 0x5C565F6, 0x5C571D0: 0x5C572A5, 0x5C56600: 0x5C56652,
    0x5C56660: 0x5C566AF, 0x5C566B0: 0x5C566F6, 0x5C56760: 0x5C567B1, 0x26FA2A0: 0x26FA3A8,
    0x2EABCE0: 0x2EABED0, 0x141E080: 0x141E0DB, 0x5C57DF0: 0x5C57E7E,
    # error positioning
    0x1D75420: 0x1D75486, 0x2CF8390: 0x2CF83E5, 0x1D77B20: 0x1D77B67,
}
SLOTS = {0x64E08F8: 0x5C56B60, 0x64E0BD0: 0x2EABCE0, 0x64DF688: 0x141E080, 0x64E2620: 0x4560AF0,
         0x64EA7B8: 0x43BBCD0, 0x64E0B08: 0x5C54800, 0x64E0900: 0x5C54BD0, 0x64E0910: 0x5C54C30,
         0x64DF6B8: 0x1680E80, 0x64E1340: 0x5C51B90, 0x64E1338: 0x5C52460, 0x64E1348: 0x5C525C0}
POSITION = 0x5C56920            # (input, len, index) -> (line, column): hooked, index recorded
SYNTAX_SLOT = 0x64E0B08         # box ErrorImpl {code, line, column}: hooked
INVALID_TYPE = 0x1D76FD0        # peek_invalid_type(de, visitor, expected): hooked
TYPE_SLOT, VALUE_SLOT = 0x64E0900, 0x64E0910   # invalid_type / invalid_value(&Unexpected, ..): hooked
INVALID_LENGTH, HEX_ERROR = 0x2CF1300, 0x2E31DA0
DROP_ERROR = 0x1DAEB80
FINISH_GROW = {0x141E0E0: None, 0x5C57D00: x.R9, 0x43BD550: x.R9}   # allocator calls; element size
MEMCPY_SLOT, MEMMOVE_SLOT, DEALLOC_SLOT = 0x64DF508, 0x64DF568, 0x64DF4A0
PANIC_SLOTS = (0x64DF520, 0x64DF570, 0x64DF620, 0x64DF848, 0x64DF4C0, 0x64DF498, 0x64DF870, 0x64DF6B8,
               0x64DF670)
EXPECTED = {0x6421578: "tuple", 0x6424380: "key", 0x6422C20: "list", 0x641FF40: "u64", 0x6434A30: "u64-number",
            0x64366F0: "hex"}
# Return address of the tuple reader's active call, at its fixed frame, names the phase.
PHASES = {0x1DDF46A: "peek", 0x1DDF4BE: "next1", 0x1DDF512: "key", 0x1DDF54D: "close", 0x1DDF5D6: "next2",
          0x1DDF60B: "list", 0x1DDF712: "missing", 0x1DDF741: "open", 0x1DDF76B: "depth0",
          0x1DDF75E: "cursor", 0x1DDF778: "restore", 0x1DDF3D1: "outer"}
FRAME = x.STACK_TOP - 0x100 - 8 - 6 * 8 - 0xB8   # rsp inside 0x1ddf3b0 after its prologue
DE, SEQ, OUT, INPUT = x.HEAP_BASE + 0x100, x.HEAP_BASE + 0x1C0, x.HEAP_BASE + 0x200, x.HEAP_BASE + 0x1000
ARENA, ARENA_END, USED = x.HEAP_BASE + 0x20000, x.HEAP_BASE + 0x70000, 0x70000
NONE, ERR = 0x8000000000000000, 0x8000000000000001
SEED = 3914
KEY = b"0123456789abcdefABCDEF0123456789abcdef01"
KQ = b'"' + KEY + b'"'

# (address, original byte, patched byte, description). Each must change at least one row.
PATCHES = [
    (0x1DDF46F + 2, 0x5B, 0x7B, "tuple opener '[' -> '{'"),
    (0x1DDF478 + 4, 0x00, 0x01, "tuple depth guard taken when the mode byte is 1"),
    (0x1DDF4FF + 5, 0x14, 0x13, "key width 20 -> 19"),
    (0x1DDF726 + 1, 0x01, 0x02, "second missing-element length 1 -> 2"),
    (0x1DBE77D + 3, 0x5D, 0x7D, "has-next closer ']' -> '}'"),
    (0x1DBE817 + 5, 0x15, 0x16, "trailing comma code 21 -> 22"),
    (0x2923E80, 0x72, 0x76, "strict increase jb -> jbe (contiguous run)"),
    (0x1D77DCE + 4, 0x16, 0x17, "end_seq trailing-characters code 22 -> 23"),
    (0x1D763C6 + 5, 0x0D, 0x0E, "leading-zero code 13 -> 14"),
    (0x1E29FD8 + 4, 0x00, 0x01, "list depth guard taken when the mode byte is 1"),
]


def require(test, message):
    if not test:
        raise SystemExit("verify failed: " + message)


class Reader:
    def __init__(self, image, patches=None):
        m = self.machine = x.Machine(image, patches)
        mem = self.mem = m.memory
        mem.statics.update(image.relative())
        m.real = frozenset(REAL)
        self.brk = ARENA
        self.reset()

        def fake(slot, hook):
            address = 0x7700000000 + 0x100 * len(m.slots)
            mem.statics[slot] = address
            m.slots[address] = hook

        def phase():
            name = PHASES.get(mem.read(FRAME - 8, 8))
            require(name is not None, "unknown tuple call site %#x" % mem.read(FRAME - 8, 8))
            return name

        def position(cpu):
            require(cpu.regs[x.RDI] == INPUT and cpu.regs[x.RSI] == self.length, "position input slice")
            self.last_index = cpu.regs[x.RDX]
            cpu.regs[x.RAX] = self.last_index + 1
            cpu.regs[x.RDX] = 0
            cpu.keep_rdx = True

        def box(desc, line):
            obj = self.alloc(0x28)
            mem.write(obj, 8, 0)
            mem.write(obj + 0x18, 8, line)
            self.errors[obj] = desc
            return obj

        def syntax(cpu):
            source, line = cpu.regs[x.RDI], cpu.regs[x.RSI]
            if source in self.errors:            # fix_position re-wraps an unpositioned error
                desc = self.errors[source]
                require(desc[-1] is None, "re-wrapped error already positioned")
                cpu.regs[x.RAX] = box(desc[:-1] + (self.last_index,), line)
            else:
                cpu.regs[x.RAX] = box((phase(), "syntax:%d" % mem.read(source, 8), self.last_index), line)

        def invalid_type(cpu):
            require(cpu.regs[x.RDI] == DE and cpu.regs[x.RDX] in EXPECTED, "invalid-type arguments")
            desc = (phase(), "type:%s" % EXPECTED[cpu.regs[x.RDX]], mem.read(DE + 0x28, 8))
            cpu.regs[x.RAX] = box(desc, 1)

        def unexpected(kind):
            def hook(cpu):
                at, expected = cpu.regs[x.RDI], cpu.regs[x.RDX]
                require(expected in EXPECTED, "unexpected-value expectation")
                tag = mem.read(at, 1)
                value = mem.read(at + 8, 8)
                if tag == 3:
                    text = "float:%016x" % value
                elif tag == 2:
                    text = "signed:%d" % (value - (1 << 64) if value >> 63 else value)
                else:
                    text = "unexpected%d:%x" % (tag, value)
                cpu.regs[x.RAX] = box((phase(), "%s:%s" % (kind, text), None), 0)
            return hook

        def invalid_length(cpu):
            require(cpu.regs[x.RDX] in EXPECTED, "length expectation")
            cpu.regs[x.RAX] = box((phase(), "len:%s:%d" % (EXPECTED[cpu.regs[x.RDX]], cpu.regs[x.RDI]), None), 0)

        def hex_error(cpu):
            at = cpu.regs[x.RDI]
            require(mem.read(at, 4) == 1, "hex error tag 1")
            desc = (phase(), "byte:%02x:%d" % (mem.read(at + 4, 4), mem.read(at + 8, 8)), None)
            cpu.regs[x.RAX] = box(desc, 0)

        def finish_grow(size_reg):
            def hook(cpu):
                out, old_cap, old_ptr, new_cap = (cpu.regs[r] for r in (x.RDI, x.RSI, x.RDX, x.RCX))
                size = 1 if size_reg is None else cpu.regs[size_reg]
                require(size in (1, 8) and 0 < new_cap < 0x4000 and new_cap > old_cap, "growth request")
                block = self.alloc(new_cap * size)
                if old_cap:
                    mem.copy(block, old_ptr, old_cap * size)
                    self.freed.add(old_ptr)
                mem.write(out, 8, 0)
                mem.write(out + 8, 8, block)
                mem.write(out + 16, 8, new_cap * size)
            return hook

        def memcpy(cpu):
            dst, src, count = cpu.regs[x.RDI], cpu.regs[x.RSI], cpu.regs[x.RDX]
            if count:
                mem.copy(dst, src, count)
            cpu.regs[x.RAX] = dst

        def drop_error(cpu):
            require(cpu.regs[x.RDI] in self.errors, "dropped object is an error box")
            self.dropped.append(self.errors[cpu.regs[x.RDI]])

        def dealloc(cpu):
            ptr, size = cpu.regs[x.RDI], cpu.regs[x.RSI]
            require(self.sizes.get(ptr, -1) >= size and ptr not in self.freed, "dealloc of a live block")
            self.freed.add(ptr)

        def panic(slot):
            def hook(cpu):
                # A slot reached by `call *` pushes no return address here, so a panic raised by the tuple
                # reader itself is recognised by its frame; rdi is the panic location or message.
                where = "tuple" if cpu.regs[x.RSP] == FRAME else phase()
                raise x.Panicked("%s:panic:%x:%x" % (where, slot, cpu.regs[x.RDI]))
            return hook

        for target, hook in ((POSITION, position), (INVALID_TYPE, invalid_type), (INVALID_LENGTH, invalid_length),
                             (HEX_ERROR, hex_error), (DROP_ERROR, drop_error)):
            m.calls[target] = hook
        for target, size_reg in FINISH_GROW.items():
            m.calls[target] = finish_grow(size_reg)
        fake(SYNTAX_SLOT, syntax)
        fake(TYPE_SLOT, unexpected("invalid_type"))
        fake(VALUE_SLOT, unexpected("invalid_value"))
        fake(MEMCPY_SLOT, memcpy)
        fake(MEMMOVE_SLOT, memcpy)   # the hook reads the source before writing, so overlap is safe
        fake(DEALLOC_SLOT, dealloc)
        for slot in PANIC_SLOTS:
            fake(slot, panic(slot))

    def reset(self):
        self.brk, self.errors, self.dropped, self.last_index = ARENA, {}, [], None
        self.sizes, self.freed = {}, set()

    def alloc(self, size):
        block = self.brk
        self.brk += (size + 0x2F) & ~0xF
        require(self.brk <= ARENA_END, "arena exhausted")
        self.sizes[block] = size
        return block

    def run(self, data, mode, depth):
        mem = self.mem
        mem.reset(USED)
        self.reset()
        self.length = len(data)
        for offset, value in ((0, 0), (8, 1), (0x10, 0), (0x18, INPUT), (0x20, len(data)), (0x28, 0)):
            mem.write(DE + offset, 8, value)
        mem.write(DE + 0x48, 1, mode)
        mem.write(DE + 0x49, 1, depth)
        mem.write(SEQ, 8, DE)
        mem.write(SEQ + 8, 1, 1)
        if data:
            mem.put_bytes(INPUT, data)
        try:
            self.machine.run(ENTRY, {x.RDI: OUT, x.RSI: SEQ})
        except x.Panicked as err:
            return str(err), mem.read(DE + 0x28, 8), mem.read(DE + 0x49, 1)
        require(mem.bytes_at(INPUT, len(data)) == data if data else True, "input unchanged")
        cursor, depth_after = mem.read(DE + 0x28, 8), mem.read(DE + 0x49, 1)
        tag = mem.read(OUT + 0x18, 8)
        if tag == NONE:
            return "outer:none", cursor, depth_after
        if tag == ERR:
            desc = self.errors[mem.read(OUT, 8)]
            require(desc[-1] is not None, "returned error is positioned")
            return "%s:%s@%d" % desc, cursor, depth_after
        cap, ptr, head, length = (mem.read(OUT + o, 8) for o in (0x18, 0x20, 0x28, 0x30))
        require(length <= cap and head < max(cap, 1), "deque shape")
        values = [mem.read(ptr + 8 * ((head + i) % cap), 8) for i in range(length)]
        require(all(e in self.freed for e in self.errors), "success leaves no live error")
        return "ok:%s:%s" % (mem.bytes_at(OUT, 20).hex(), ",".join(map(str, values))), cursor, depth_after


def esc(text):
    return text.replace("~", chr(92)).encode("ascii")


def cases():
    """(input, mode byte, depth byte). The first non-whitespace byte is never ']' (present element)."""
    good = b"[" + KQ + b",[0,1]]"
    for mode in (0, 1, 2, 255):
        for depth in (0, 1, 2, 3, 4, 128, 255):
            yield good, mode, depth
    structural = [
        "[]", "[ ]", "[", "[ ", "[,]", "[\"\"]", "x", "{}", "\"a\"", "0", "[[]]",
        "[K]", "[K ]", "[K", "[K,", "[K, ", "[K,]", "[K, ]", "[K x", "[K;[1]]", "[K,[1]", "[K,[1] ",
        "[K,[1],]", "[K,[1], ]", "[K,[1],5]", "[K,[1] 5]", "[K,[1]]tail", " \t\r\n[ K , [ 1 , 2 ] ]",
        "[K,[]]", "[K,[ ]]", "[K,[,]]", "[K,[1,]]", "[K,[1,,2]]", "[K,[1 2]]", "[K,[1]", "[K,[",
        "[K,[1", "[K,[1,", "[K,1]", "[K,\"1\"]", "[K,{}]", "[K,null]", "[K,[1]]]", "[K,[[1]]]",
        "[K,[1],[2]]", "[K,K]", "[[1],K]", "[1,[1]]", "[\"0x\",[1]]", "[\"~u0030\",[1]]",
        "[\"0x~u0061" + KEY[1:].decode() + "\",[1]]", "[ \"" + KEY.decode() + "\" ,[1]]",
        "[K,[1.5],5]", "[K,[2,1],]", "[K,[01] x", "[K,[1,1]",
    ]
    for text in structural:
        for mode, depth in ((0, 3), (1, 0)):
            yield esc(text.replace("K", KQ.decode())), mode, depth
    tokens = ["0", "1", "9", "10", "01", "00", "-0", "-1", "-01", "1.0", "1.", ".1", "1e2", "1E2", "1e", "1e+2",
              "1e-2", "0e0", "18446744073709551615", "18446744073709551616", "99999999999999999999",
              "12345678901234567890123", "\"1\"", "true", "null", "[]", "{}", "1x", "+1", "0x1", "- 1", "1 ",
              " 1", "4294967296", "9007199254740993", "-9223372036854775808", "1.5e300", "1e400", "tru"]
    for tok in tokens:
        for shape in ("[K,[%s]]", "[K,[1,%s]]", "[K,[%s,99]]"):
            yield esc(shape.replace("K", KQ.decode()) % tok), 0, 3
    for n in range(0, 41):
        values = list(range(3, 3 + 7 * n, 7))
        yield b"[" + KQ + b",[" + ",".join(map(str, values)).encode() + b"]]", 0, 3
        if n >= 2:
            dup = values[:]
            dup[n // 2] = dup[n // 2 - 1]
            yield b"[" + KQ + b",[" + ",".join(map(str, dup)).encode() + b"]]", 0, 3
            down = values[:]
            down[n - 1], down[n - 2] = down[n - 2], down[n - 1]
            yield b"[" + KQ + b",[" + ",".join(map(str, down)).encode() + b"]]", 0, 3
    for depth in range(0, 6):
        yield b"[" + KQ + b",[1,2]]", 0, depth
        yield b"[" + KQ + b",[[1]]]", 0, depth
    # Guard order: '[' is compared before the guard (tuple 0x1ddf46f/0x1ddf478, list 0x1e29fcf/0x1e29fd8),
    # so a non-'[' opener at a depth that would trip the guard reports the opener, not the guard.
    for text in ("x", "{}", '"a"', "0", " x"):
        for depth in (0, 1):
            yield text.encode(), 0, depth
    for text in ("[K,1]", '[K,"1"]', "[K,{}]", "[K,null]", "[K, x]"):
        yield text.replace("K", KQ.decode()).encode(), 0, 2
    # The tuple's guard (0x1ddf478) also precedes its first has-next (call 0x1dbe700, return 0x1ddf4be), so
    # an opened tuple that ends or closes at once still reports the guard at depths 0 and 1.
    for text in ("[", "[ ", "[]", "[ ]"):
        for depth in (0, 1):
            yield text.encode(), 0, depth
    full =[esc('[ "0x~u0061' + KEY[1:].decode() + '" , [ 5 , 18446744073709551615 ] ]x'),
            b"[" + KQ + b",[1,22,333]]", b" [" + KQ + b"\t,\n[]\r] "]
    for text in full:
        for end in range(1, len(text) + 1):
            if text[:end].strip(b" \t\r\n"):
                yield text[:end], 0, 3
    compact = b"[" + KQ + b",[1,2]]"
    for pos in range(len(compact)):
        for value in b' ,][{"0x\\-.e':
            mutated = bytearray(compact)
            mutated[pos] = value
            if bytes(mutated).lstrip(b" \t\r\n")[:1] not in (b"]", b""):
                yield bytes(mutated), 0, 3
    rnd = random.Random(SEED)
    keys = [KQ, b'"0x' + KEY + b'"', esc('"~u0030~u0078' + KEY.decode() + '"'), b'"' + KEY[:39] + b'"', b'"x"']
    numbers = ["0", "1", "7", "42", "100", "18446744073709551615", "-1", "1.5", "01", "1e1", "\"3\""]
    for _ in range(700):
        values = sorted(rnd.sample(range(0, 10 ** rnd.randrange(1, 19)), rnd.randrange(0, 9)))
        items = [str(v) for v in values]
        if rnd.random() < 0.3 and items:
            items[rnd.randrange(len(items))] = rnd.choice(numbers)
        ws = lambda: rnd.choice(["", "", " ", "\n", "\t ", "\r"])  # noqa: E731
        text = (ws() + "[" + ws() + rnd.choice(keys).decode() + ws() + "," + ws() + "[" + ws()
                + ("," + ws()).join(items) + ws() + "]" + ws() + "]" + rnd.choice(["", "", ",", "]", " x"]))
        data = text.encode()
        if rnd.random() < 0.15:
            data = data[:rnd.randrange(1, len(data) + 1)]
        if data.lstrip(b" \t\r\n")[:1] not in (b"]", b""):
            yield data, rnd.choice([0, 0, 0, 1]), rnd.choice([2, 3, 3, 4, 128])


def row(reader, case):
    data, mode, depth = case
    result, cursor, depth_after = reader.run(data, mode, depth)
    return "%s\t%d\t%d\t%s\t%d\t%d" % (data.hex(), mode, depth, result, cursor, depth_after)


def table(image, patches=None):
    reader = Reader(image, patches)
    lines = ["input\tmode\tdepth\tresult\tcursor\tdepth_after"]
    for case in cases():
        try:
            lines.append(row(reader, case))
        except (x.Halt, x.EvidenceError, SystemExit) as err:  # a patched run may break invariants
            if patches is None:
                raise
            lines.append("%s\thalt:%s" % (case[0].hex(), err))
    return "\n".join(lines) + "\n"


def summarize(text):
    kinds = {}
    for line in text.splitlines()[1:]:
        result = line.split("\t")[3]
        kind = "ok" if result.startswith("ok:") else ":".join(result.split("@")[0].split(":")[:2])
        kinds[kind] = kinds.get(kind, 0) + 1
    return kinds


IMAGE = None


def control(args):
    patch, committed = args
    va, before, after, what = patch
    require(IMAGE.blob[IMAGE.offset(va)] == before, "patch site %#x (%s)" % (va, what))
    text = table(IMAGE, {va: after})
    changed = sum(a != b for a, b in zip(text.splitlines(), committed.splitlines()))
    return dict(va="%#x" % va, bytes="%02x->%02x" % (before, after), what=what, rows_changed=changed)


def rust(env_dir=None):
    env = dict(os.environ)
    if env_dir:
        env["NONCE_TUPLE_TARGET_VECTORS"] = str(env_dir)
    env.setdefault("CARGO_TARGET_DIR", str(ROOT / "work" / "target" / "nonce-key-decode"))
    cmd = ["cargo", "test", "--offline", "--locked", "--manifest-path",
           str(ROOT / "src/node115-nonce-key-decode/Cargo.toml"), "--features", "tuple",
           "--test", "tuple_target_vectors"]
    return subprocess.run(cmd, env=env, capture_output=True, text=True).returncode


CORRUPTIONS = ["last value of a success", "consumed length of a success", "phase of a separator error",
               "phase of a list failure"]


def corrupt(lines, what):
    for index, line in enumerate(lines):
        cols = line.split("\t")
        if not index or len(cols) < 6:
            continue
        result = cols[3]
        if what.startswith("last value") and result.startswith("ok:") and not result.endswith(":"):
            head, values = result.rsplit(":", 1)
            items = values.split(",")
            items[-1] = str(int(items[-1]) + 1)
            cols[3] = head + ":" + ",".join(items)
        elif what.startswith("consumed") and result.startswith("ok:"):
            cols[4] = str(int(cols[4]) + 1)
        elif what.startswith("phase of a separator") and result.startswith("next2:"):
            cols[3] = "close:" + result[len("next2:"):]
        elif what.startswith("phase of a list") and result.startswith("list:syntax"):
            cols[3] = "close:" + result[len("list:"):]
        else:
            continue
        lines[index] = "\t".join(cols)
        return index
    raise SystemExit("verify failed: no row to corrupt for " + what)


def main():
    global IMAGE
    image = IMAGE = x.load_image(expected=TARGET)
    require(hashlib.sha256(image.blob).hexdigest() == TARGET, "target digest")
    for start, end in REAL.items():
        require(image.exact_fde(start) == (start, end), "FDE extent %#x" % start)
    rel = image.relative()
    for slot, target in SLOTS.items():
        require(rel.get(slot) == target, "slot %#x -> %#x" % (slot, target))
    text = table(image)
    if "--write" in sys.argv:
        (HERE / "vectors.tsv").write_text(text)
    require((HERE / "vectors.tsv").read_text() == text, "vectors.tsv differs from the re-derived vectors")
    for line in text.splitlines()[1:]:
        cols = line.split("\t")
        require(not cols[3].startswith("outer"), "outer has-next premise: " + line)
        if cols[3].startswith("ok:"):
            require(cols[5] == cols[2], "depth restored after success: " + line)
    with ProcessPoolExecutor(max_workers=4, mp_context=multiprocessing.get_context("fork")) as pool:
        controls = list(pool.map(control, [(p, text) for p in PATCHES]))
    for c in controls:
        require(c["rows_changed"] > 0, "patch control not detected: " + c["what"])
    result = dict(target=TARGET, rows=len(text.splitlines()) - 1, kinds=summarize(text), patch_controls=controls)
    if "--rust" in sys.argv:
        require(rust() == 0, "Rust vector test fails on the committed vectors")
        checks = []
        for what in CORRUPTIONS:
            tmp = pathlib.Path(tempfile.mkdtemp(prefix="tuple-vectors-", dir=ROOT / "work"))
            lines = text.splitlines()
            index = corrupt(lines, what)
            (tmp / "vectors.tsv").write_text("\n".join(lines) + "\n")
            code = rust(tmp)
            shutil.rmtree(tmp)
            checks.append(dict(line=index, what=what, rust_test_exit=code))
            require(code != 0, "corrupted line %d (%s) accepted by the Rust test" % (index, what))
        result["rust_corruption_controls"] = checks
    out = json.dumps(result, indent=1, sort_keys=True) + "\n"
    if "--write" in sys.argv:
        (HERE / "verification.json").write_text(out)
    else:
        kept = json.loads((HERE / "verification.json").read_text())
        for key, value in result.items():
            require(kept.get(key) == value, "verification.json field %s differs" % key)
    print(out, end="")


if __name__ == "__main__":
    main()
