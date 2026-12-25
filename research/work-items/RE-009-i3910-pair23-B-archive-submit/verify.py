"""RE-009 #3910. Interpret the store/submit path with in-memory C API boundaries."""
import argparse
import hashlib
import json
import struct
import subprocess
import sys
from pathlib import Path

import capstone

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(Path.cwd() / "tools"))
import x86_115 as x

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
FWD, EN, ET, EB, WRITE = 0x5B57860, 0x57C49F0, 0x57C5120, 0x5828A30, 0x58287C0
# All the allowed interpreter entry points, including the static jump-table reader.
REAL = {FWD: 406, EN: 1840, ET: 1967, EB: 1355, WRITE: 373, 0x5ADFC70: 235,
        0x57C48F0: 244, 0x57C4620: 240, 0x5B3DF10: 406, 0x5B57740: 274,
        0x57D00B0: 405, 0x57D0250: 381, 0x57D0510: 402, 0x57D0750: 397,
        0x57D08E0: 410, 0x57CEBA0: 735, 0x57D0B20: 78,
        0x5963650: 233, 0x141CA00: 565, 0x1687C30: 397,
        0x141C980: 114, 0x141E0E0: 130, 0x51EB7F0: 1438, 0x51EBD90: 1438}
SLOTS = {
    0x64DF480: (0x6355830, "malloc"), 0x64DF4A0: (0x635DE30, "sdallocx"),
    0x64DF588: (0x635A7A0, "realloc"), 0x64DF590: (0x63577F0, "malloc"),
    0x64DF580: (0x635A790, "realloc"), 0x64DF640: (0x141CA00, None),
    0x64DF648: (0x1687C30, None), 0x64E7390: (0x5D34A00, "create"),
    0x64E7398: (0x5D34A50, "put"), 0x64E6F70: (0x5D34D60, "options"),
    0x64E6F78: (0x5D34410, "write"), 0x64E6F80: (0x5D3A910, "destroy"),
    0x64E6F88: (0x5D34DA0, "end_options"),
}
IMPORTS = {0x64DF508: "memcpy", 0x64DF698: "strlen", 0x64E20D8: "free",
           0x64DFB50: "memcmp"}
MAX, NONE = 2**64 - 1, 1 << 63
H = x.HEAP_BASE
GROUP, EVENT, ROWS, ARC, ERR, TREE, BUMP = (H + i for i in
    (0x100, 0x1000, 0x2000, 0x20000, 0x21000, 0x22000, 0x24000))
DB, BATCH, OPTS = 0xDB0000, 0xB00000, 0xC00000
BLOCK = bytes(range(32))
HASH_OFFSETS = (232, 248, 264, 296, 280)
STAMP = b"fixture"
HEIGHTS = [0, 1, 127, 128, 255, 256, 65535, 65536, 2**32 - 1, 2**32, MAX]


def sha(buf):
    return hashlib.sha256(buf).hexdigest()


def body(image, address, n):
    pos = image.offset(address)
    return image.blob[pos:pos+n]


class Replay:
    def __init__(self, image, patches=None):
        m = self.m = x.Machine(image, patches)
        m.real = set(REAL)
        m.step_limit = 1000000
        m.calls = {0x5C842E0: self.clock, 0x5AF60D0: self.block, 0x57E3180: self.release}
        for slot, (target, role) in SLOTS.items():
            assert image.relative()[slot] == target
            m.memory.statics[slot] = target
            if role:
                m.slots[target] = getattr(self, role)
        for slot, role in IMPORTS.items():
            m.memory.statics[slot] = slot
            m.slots[slot] = getattr(self, role)

    def alloc(self, n):
        assert 0 < n <= 4096
        p = self.bump
        self.bump += (n + 15) & ~15
        assert self.bump < H + x.HEAP_SIZE
        self.live[p] = n
        return p

    def malloc(self, m):
        m.regs[x.RAX] = self.alloc(m.regs[x.RDI])

    def realloc(self, m):
        old, size = m.regs[x.RDI], m.regs[x.RSI]
        new = self.alloc(size)
        m.memory.copy(new, old, min(size, self.live.pop(old)))
        m.regs[x.RAX] = new

    def sdallocx(self, m):
        base, size = m.regs[x.RDI], m.regs[x.RSI]
        assert self.live.pop(base) == size
        if self.await_string:
            msg = self.error.decode(errors="replace").encode()
            assert size >= len(msg) and m.memory.bytes_at(base, len(msg)) == msg
            self.await_string = False
            self.trace.append("drop_message")

    def memcpy(self, m):
        dst, src, n = m.regs[x.RDI], m.regs[x.RSI], m.regs[x.RDX]
        assert n <= 1024
        if n:
            m.memory.copy(dst, src, n)
        m.regs[x.RAX] = dst

    def memcmp(self, m):
        assert m.regs[x.RDX] == 32
        a, b = (m.memory.bytes_at(m.regs[i], 32) for i in (x.RDI, x.RSI))
        m.regs[x.RAX] = ((a > b) - (a < b)) & MAX

    def clock(self, m):
        assert m.regs[x.RDI] == 1
        m.regs[x.RAX] = m.regs[x.RDX] = 0
        m.keep_rdx = True

    def block(self, m):
        # Stand in only for block serialization. Check the row and named-mode input.
        out, row, ser = m.regs[x.RDI], m.regs[x.RSI], m.regs[x.RDX]
        assert m.memory.bytes_at(row, 992) == m.memory.bytes_at(EVENT, 992)
        self.mode = m.memory.read(ser + 11, 1)
        vec = m.memory.read(ser, 8)
        assert m.memory.read(vec, 8) == 0 and m.memory.read(vec + 16, 8) == 0
        ptr = self.alloc(len(STAMP))
        m.memory.put_bytes(ptr, STAMP)
        m.memory.put_bytes(vec, struct.pack("<QQQ", len(STAMP), ptr, len(STAMP)))
        m.memory.write(out, 8, NONE + 4)
        self.trace.append("encode_fixture")

    def release(self, m):
        assert m.memory.bytes_at(m.regs[x.RDI], 992) == m.memory.bytes_at(EVENT, 992)
        self.trace.append("release")

    def create(self, m):
        assert not self.batch and not self.opts
        self.batch = BATCH + len(self.writes) + 1
        self.trace.append("create")
        m.regs[x.RAX] = self.batch

    def put(self, m):
        assert m.regs[x.RDI] == self.batch and self.batch and self.pair is None
        size, value_len = m.regs[x.RDX], m.regs[x.R8]
        assert size <= 40 and value_len <= 32
        key = m.memory.bytes_at(m.regs[x.RSI], size)
        value = m.memory.bytes_at(m.regs[x.RCX], value_len) if value_len else b""
        self.pair = (key, value)
        self.trace.append("put")

    def options(self, m):
        assert self.batch and not self.opts
        self.opts = OPTS + len(self.writes) + 1
        m.regs[x.RAX] = self.opts
        self.trace.append("options")

    def write(self, m):
        assert (m.regs[x.RDI], m.regs[x.RSI], m.regs[x.RDX]) == (DB, self.opts, self.batch)
        assert self.opts and self.batch and m.memory.read(m.regs[x.RCX], 8) == 0
        self.writes.append(self.pair)
        if len(self.writes) in self.fail:
            m.memory.write(m.regs[x.RCX], 8, ERR)
            self.trace.append("error")
        else:
            self.trace.append("ok")

    def strlen(self, m):
        assert m.regs[x.RDI] == ERR
        m.regs[x.RAX] = len(self.error)
        self.trace.append("strlen")

    def free(self, m):
        assert m.regs[x.RDI] == ERR and not self.await_string
        self.trace.append("free_c_error")
        self.await_string = bool(self.error)

    def destroy(self, m):
        assert m.regs[x.RDI] == self.batch and self.batch
        if not self.opts:
            self.discard.append(self.pair)
        self.pair = self.batch = None
        self.trace.append("destroy")

    def end_options(self, m):
        assert not self.batch and self.opts and m.regs[x.RDI] == self.opts
        self.opts = None
        self.trace.append("end_options")

    def run(self, height, count, fail=(), error=b"write failed", occupied=None, direct=None):
        m = self.m
        mem = m.memory
        mem.reset(self.bump - H if hasattr(self, "bump") else BUMP - H)
        self.bump, self.live, self.mode = BUMP, {}, None
        self.writes, self.trace, self.discard = [], [], []
        self.batch = self.opts = self.pair = None
        self.fail, self.error, self.await_string = fail, error, False
        mem.put_bytes(ERR, error + b"\0")
        mem.write(ARC + 64, 8, DB)
        for i, prefix in enumerate((b"Et", b"En", b"Eb")):
            table = GROUP + i*248
            p = H + 0x800 + i*8
            mem.put_bytes(p, prefix)
            mem.write(table, 8, 0)
            mem.put_bytes(table + 32, struct.pack("<QQQQB", len(prefix), p, len(prefix), ARC, 21+i))
            mem.write(table + 72, 8, NONE)
        mem.write(GROUP + 744, 8, NONE)
        mem.write(EVENT + 544, 8, height)
        mem.write(EVENT + 768, 8, 2)
        mem.put_bytes(EVENT + 777, BLOCK)
        mem.write(EVENT + 824, 8, ROWS)
        mem.write(EVENT + 832, 8, count)
        assert 0 <= count <= 257
        for n in range(count):
            tag = n % 5
            row = ROWS + 336*n
            mem.write(row, 8, tag)
            mem.put_bytes(row + HASH_OFFSETS[tag], n.to_bytes(2, "big") + bytes(range(30)))
            mem.write(row + HASH_OFFSETS[tag] + 32, 4, 0)
        entry, arg = FWD, GROUP
        if direct:
            entry = direct
            arg = GROUP + (248 if entry == EN else 0)
            mem.put_bytes(EVENT, BLOCK)
            mem.write(EVENT + 32, 8, 0 if occupied is None else EVENT + 128)
            mem.put_bytes(EVENT + 128, struct.pack("<QQ", height, count))
            if occupied is not None:
                mem.put_bytes(arg, struct.pack("<QQQQ", 1, TREE, 0, 1))
                mem.put_bytes(TREE, BLOCK)
                mem.write(TREE+538, 2, 1)
                mem.put_bytes(TREE+352, struct.pack("<QQ", occupied, MAX))
        m.run(entry, {x.RDI: arg, x.RSI: EVENT})
        if occupied is not None:
            assert mem.read(TREE+352, 8) == occupied and mem.read(TREE+360, 8) == MAX
        assert not (self.live or self.batch or self.opts or self.await_string)
        return self.writes, self.trace, self.discard, self.mode


def facts(image, seen):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    symbols = image.named[".dynsym"]["offset"]
    names = image.named[".dynstr"]["offset"]
    imports = {}
    for addr, kind, _, idx in image.relocations():
        if addr in IMPORTS:
            assert kind == 6
            off = names + struct.unpack_from("<I", image.blob, symbols + idx*24)[0]
            role = image.blob[off:image.blob.index(b"\0", off)].decode()
            assert role == IMPORTS[addr]
            imports[addr] = role
    assert imports == IMPORTS
    prefixes = {}
    for table in (0x6479DF0, 0x64B1038):
        for kind, prefix in enumerate((b"Et", b"En", b"Eb"), 21):
            slot = table + 8*kind
            va = image.relative()[slot]
            assert body(image, va, 2) == prefix
            prefixes[hex(slot)] = [hex(va), prefix.decode()]
    jump = 0x93C73C
    offsets = struct.unpack("<5i", body(image, jump, 20))
    cases = [jump+d for d in offsets]
    for dest, n in zip(cases, HASH_OFFSETS, strict=True):
        assert body(image, dest, 7) == b"\x48\x8d\x87" + struct.pack("<I", n)
        assert dest in seen
    ranges, sites, decoded = {}, {}, set()
    for addr, n in REAL.items():
        assert image.exact_fde(addr) == (addr, addr+n)
        raw = body(image, addr, n)
        insns = list(md.disasm(raw, addr))
        assert sum(i.size for i in insns) == n
        starts = {i.address for i in insns}
        decoded.update(starts)
        visited = starts & seen
        assert visited, hex(addr)
        ranges[hex(addr)] = dict(end=hex(addr+n), bytes=n, sha256=sha(raw),
                                 instructions=len(starts), reached=len(visited))
        for i in insns:
            if i.address not in visited or i.mnemonic != "call":
                continue
            op = i.operands[0]
            if op.type == capstone.x86.X86_OP_IMM:
                to = hex(op.imm)
            elif op.type == capstone.x86.X86_OP_MEM and op.mem.base == capstone.x86.X86_REG_RIP:
                slot = i.address + i.size + op.mem.disp
                to = imports[slot] if slot in imports else hex(image.relative()[slot])
                to = f"{slot:#x} -> {to}"
            else:
                to = "indirect register"
            sites[hex(i.address)] = [i.bytes.hex(), i.op_str, to]
    assert seen <= decoded
    return dict(target=SHA, prefixes=prefixes, jump_cases=list(map(hex, cases)),
                fdes=ranges, reached_calls=sites)


def queries():
    for height in HEIGHTS:
        for n in (0, 5):
            yield height, n, (), b""
    yield MAX, 257, (), b""
    for bits in range(32):
        fail = tuple(i+1 for i in range(5) if bits & (1 << i))
        for err in (b"", b"write failed", b"bad\xfferror"):
            yield 0x123456789ABCDEF0, 3, fail, err


def reference(exe, cases):
    queries = "".join(" ".join(map(str, (h, n, *fail))) + "\n" for h, n, fail, _ in cases)
    rows = subprocess.run([str(exe.resolve())], input=queries, text=True, check=True,
                          stdout=subprocess.PIPE).stdout.rstrip().split("\n\n")
    for group in rows:
        yield [tuple(bytes.fromhex(s) for s in line.split()) for line in group.splitlines()]


def trace(n, fail, err):
    result = []
    for pos in range(1, n+3):
        result.append("create")
        if pos == n+2:
            result.append("encode_fixture")
        result += ["put", "options"]
        result += ["error", "strlen", "free_c_error"] if pos in fail else ["ok"]
        result += ["destroy", "end_options"]
        if pos in fail and err:
            result.append("drop_message")
    return result + ["release"]


def compare(image, exe):
    run = Replay(image)
    cases = list(queries())
    captures, nwrites, errors = [], 0, 0
    for args, expected in zip(cases, reference(exe, cases), strict=True):
        h, n, fail, err = args
        result = run.run(*args)
        assert len(expected) == n+2
        assert result == (expected, trace(n, fail, err), [], 1), args
        actual, log, _, _ = result
        nwrites += len(actual)
        errors += len(fail)
        captures.append(dict(height=h, txs=n, fail=fail, message=err.hex(),
                             writes=[[k.hex(), v.hex()] for k, v in actual], trace=log))
    print(f"forward vectors {len(cases)}; writes {nwrites}; injected C errors {errors}; "
          "32/32 failure subsets x 3 string forms; traces and Rust writes agree")
    extras = []
    for direct, prefix, value in [(EN, b"En", b"\x2a"), (ET, b"Et", b"\x92\x2a\x05")]:
        pair = (prefix + BLOCK, value)
        for tag in (None, 0, 1, 2):
            result = run.run(42, 5, occupied=tag, direct=direct)
            if tag is None:
                assert result == ([None], ["create", "options", "ok", "destroy", "end_options"], [], None)
            elif tag == 0:
                assert result == ([], ["create", "put", "destroy"], [pair], None)
            else:
                assert result == ([pair], ["create", "put", "options", "ok", "destroy", "end_options"], [], None)
            extras.append(dict(entry=hex(direct), occupied=tag, trace=result[1]))
    print("direct writer controls 8/8; null payload submits empty batch; occupied tags 0/1/2 discard/write/write")
    stat = facts(image, run.m.seen)
    print("indexed FDEs reached", len(stat["fdes"]), "distinct instructions", len(run.m.seen),
          "reached call sites", len(stat["reached_calls"]))
    # In-memory controls must complete normally and produce a different observation.
    mutate = [
        ("shift block hash", 0x5B578DE, "09", "0a", 0),
        ("shift first cached tx hash", 0x5ADFC87, "e8", "e7", 0),
        ("pair two copies of height", 0x5B57965, "6c", "44", 0),
        ("omit height key bswap", 0x57C491C, "490fcf", "0f1f00", 0),
        ("skip C error handling", 0x5828810, "74", "eb", 1),
    ]
    args = (0x123456789ABCDEF0, 5, (1, 3, 7))
    base = run.run(*args)
    controls = []
    for name, va, before, after, field in mutate:
        assert body(image, va, len(before)//2) == bytes.fromhex(before)
        patched = Replay(image, {va+i: b for i, b in enumerate(bytes.fromhex(after))})
        changed = patched.run(*args)
        assert changed[field] != base[field], name
        controls.append(dict(what=name, va=hex(va), before=before, after=after,
                             writes=[[k.hex(), v.hex()] for k, v in changed[0]], trace=changed[1]))
        print("normal-return divergence", hex(va), name)
    return dict(**stat, vectors=captures, direct=extras, controls=controls)


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("requires Python assertions")
    ap = argparse.ArgumentParser()
    ap.add_argument("reference", type=Path)
    ap.add_argument("--write", action="store_true")
    args = ap.parse_args()
    print("RE-009 #3910 node115", SHA)
    data = compare(x.load_image(expected=SHA), args.reference)
    out = HERE / "records.json"
    buf = (json.dumps(data, sort_keys=True, separators=(",", ":")) + "\n").encode()
    if args.write:
        out.write_bytes(buf)
    assert out.read_bytes() == buf
    print("records.json", sha(buf))
