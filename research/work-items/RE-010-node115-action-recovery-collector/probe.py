"""Node #115 recovery collector and cleanup. The ELF is only read as data."""
from pathlib import Path
import hashlib
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.with_name("RE-005-node115-signed-envelope")))
import envelopes as env
from foundation_lsda_call_site import decode_lsda

model = env.signing.model
require = env.require
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
ACT, OUT, INPUT, BUF = env.ACT, env.OUT, env.DATA, env.OUTPUT
RDI, RSI, RDX = model.RDI, model.RSI, model.RDX
BATCH, CLEAN, RELEASE = env.COLLECT, 0x36d1860, 0x36dae30
CHECK, RESUME = 0x36c2050, 0x63f0a50
PANIC, ABORT = 0x1680e80, 0x1680cab
EXCEPTION = 0x123456789
OK, STOP, FAIL = 418, 419, -1
SIZE = 112


def sha(data):
    return hashlib.sha256(data).hexdigest()


def read_tables(im):
    _, fdes = model.eh_frame_records(im.blob, im.sections)
    section = im.named[".gcc_except_table"]
    data = im.blob[section["offset"]:section["offset"] + section["size"]]
    tables = {}
    for start, length in [(BATCH, 547), (CLEAN, 128)]:
        r, = [f for f in fdes if f["start"] == start]
        require(im.exact_fde(start) == (start, start+length) and r["end"] == start+length, "extent")
        tables[start] = dict(r, **decode_lsda(data, r["lsda"], section["address"]))
    require(im.relative()[0x64df6b8] == PANIC and im.relative()[0x64df4c0] == ABORT, "panic slots")
    file, line, col = im.location(0x6467920, im.relative())
    require(file.endswith("/rayon/src/iter/collect/consumer.rs") and (line, col) == (126, 9), "location")
    pos = im.offset(0x79c49d)
    require(im.blob[pos:pos+34] == b"too many values pushed to consumer", "message")
    return tables


class Unwind(Exception):
    """Inject a single synthetic unwind at an observed call instruction."""


class End(Exception):
    """Do not enter the system unwinder or panic runtime."""


class Probe(model.Machine):
    def __init__(self, image, tables, patches=None):
        super().__init__(image, patches)
        self.tables = tables
        self.memory.statics.update({k: image.relative()[k] for k in (0x64df6b8, 0x64df4c0)})
        self.calls.update({CHECK: self.recover, RELEASE: self.release, RESUME: self.resume})
        self.slots.update({PANIC: self.full, ABORT: self.abort})
        self.real = {CLEAN}

    def step(self, row):
        if row.op == "call" and row.target == CLEAN:
            self.caller = row, self.regs.copy()
        if row.op == "ret" and self.caller is not None:
            self.caller = None
        try:
            return super().step(row)
        except Unwind:
            require(row.op in ("call", "calli"), "injection point")
            if row.target == RESUME:
                # The synthetic exception passed out of the nested prefix destructor.
                # Restore the caller frame captured at the direct call to CLEAN.
                row, self.regs = self.caller
                self.caller = None
            elif row.op == "call":
                require(self.pop() == row.next, "return address")
            va = self.image.fde(row.va)[0]
            addr = row.va - va
            site, = [s for s in self.tables[va]["call_sites"]
                     if s["start_offset"] <= addr < s["start_offset"] + s["byte_length"]]
            dest = int(site["landing_pad"], 16)
            require(dest != 0, "missing landing pad")
            self.pads.append(va + dest)
            self.regs[model.RAX] = EXCEPTION
            return va + dest

    def recover(self, cpu):
        i = self.calls_seen
        p = INPUT + i*env.STRIDE
        require(i < len(self.tags) and cpu.regs[RSI] == p + 16 and cpu.regs[model.R8] == p + 256,
                "action and signature")
        require(cpu.regs[RDX] == (i*73 + 3) % 256, "chain reload")
        self.memory.write(ACT+0x88, 1, (i+1)*73 + 3)
        base = i*env.STRIDE
        suffix = self.native[base:base+16] + self.native[base+328:base+357]
        require(self.memory.bytes_at(cpu.regs[model.RCX], 45) == suffix, "context")
        require(self.memory.read(ACT+16, 8) == self.prefill+i, "committed length")
        self.calls_seen += 1
        tag = self.tags[i]
        if tag == FAIL:
            self.reason = "recover"
            raise Unwind
        self.memory.put_bytes(cpu.regs[RDI], item(tag, self.prefill+i))

    def full(self, cpu):
        require((cpu.regs[RDI], cpu.regs[RSI], cpu.regs[RDX]) ==
                (0x79c49d, 2*34+1, 0x6467920), "capacity panic")
        self.reason = "capacity"
        raise Unwind

    def release(self, cpu):
        addr = cpu.regs[RDI]
        tag, idx = struct.unpack("<HQ", self.memory.bytes_at(addr, 10))
        require(self.memory.bytes_at(addr, SIZE) == item(tag, idx), "drop payload")
        require(tag != OK, "released success")
        self.drops.append(idx)
        if idx in self.faults:
            raise Unwind

    def resume(self, cpu):
        require(cpu.regs[RDI] == EXCEPTION, "exception identity")
        if self.caller is not None:
            raise Unwind
        raise End

    def abort(self, cpu):
        self.reason = "abort"
        raise End

    def case(self, prefix, capacity, tags, faults=(), cleanup=False):
        mem = self.memory
        self.caller = None
        self.reason = "ok"
        self.drops, self.pads = [], []
        self.tags, self.faults = tags, faults
        self.calls_seen, self.prefill = 0, len(prefix)
        self.native = b"".join(env.record(0x86, bytes(232), i, i % 8, i+1, (1 << 64)-1-i)
                               for i in range(len(tags)))
        mem.reset(0)
        mem.put_bytes(INPUT, self.native)
        mem.put_bytes(ACT+0x80, struct.pack("<QB", ACT+0x88, 3))
        mem.put_bytes(ACT+0x40, struct.pack("<3Q", INPUT, INPUT+len(self.native), ACT+0x80))
        mem.put_bytes(ACT, struct.pack("<3Q", BUF, capacity, len(prefix)))
        mem.put_bytes(BUF-SIZE, bytes([0xcd])*((capacity+2)*SIZE))
        mem.put_bytes(BUF, payload(prefix))
        if cleanup:
            self.reason = "drop" if faults else "ok"
            start, args = CLEAN, {RDI: BUF, RSI: len(prefix)}
        else:
            start, args = BATCH, {RDI: OUT, RSI: ACT, RDX: ACT+0x40}
        try:
            self.run(start, args)
            require(self.reason == "ok", "unexpected return")
        except End:
            require(self.reason != "ok", "unexpected unwind")
        used, calls, reason, drops = expected(prefix, capacity, tags, faults, cleanup)
        require((self.reason, self.calls_seen) == (reason, calls), f"call count or exit {self.reason} {self.calls_seen} {reason} {calls} {prefix} {tags} {faults} {self.pads}")
        require(self.drops == drops, f"drop order {self.drops}, expected {drops}")
        require(mem.bytes_at(INPUT, len(self.native)) == self.native, "changed input")
        expected_buf = bytes([0xcd])*SIZE + payload(used) + bytes([0xcd])*((capacity-len(used)+1)*SIZE)
        require(mem.bytes_at(BUF-SIZE, len(expected_buf)) == expected_buf, "output or guard")
        result = struct.pack("<3Q", BUF, capacity, len(used))
        require(mem.bytes_at(ACT, 24) == result, "committed prefix")
        if not cleanup:
            require(mem.bytes_at(OUT, 24) == (result if reason == "ok" else bytes([model.STACK_MARK])*24),
                    "returned sink")
        return (self.reason, self.calls_seen, self.drops, self.pads, sha(payload(used)))


def item(tag, index):
    return struct.pack("<HQ", tag, index) + bytes((index*13 + i*11) & 255 for i in range(SIZE-10))


def payload(tags):
    return b"".join(item(t, i) for i, t in enumerate(tags))


def expected(prefix, capacity, tags, faults, cleanup):
    used, calls, reason, drops = list(prefix), 0, "ok", []
    for tag in tags:
        calls += 1
        if tag == STOP:
            break
        if tag == FAIL:
            reason = "recover"
            break
        if len(used) == capacity:
            reason = "capacity"
            if tag != OK:
                drops.append(len(used))
            break
        used.append(tag)
    if cleanup or reason != "ok":
        drops.extend(i for i, t in enumerate(used) if t != OK)
        failed = [i for i in drops if i in faults]
        if failed:
            if cleanup and len(failed) == 1:
                reason = "drop"
            else:
                reason = "abort"
                drops = drops[:drops.index(failed[int(cleanup)])+1]
    return used, calls, reason, drops


def cases():
    for prefix in [[], [OK], [417, OK, 0]]:
        for extra in [0, 1, 2, 4]:
            for tags in [[], [OK], [0], [STOP, 0], [FAIL, OK], [OK, STOP, 0],
                         [0, OK, 417, 126], [OK, 126, FAIL], [126, 417, STOP, OK]]:
                yield "batch", prefix, len(prefix)+extra, tags, []
    for tag in range(OK+1):
        yield "batch", [0], 1, [tag, 0], []
    yield "batch", [], 419, list(range(419)), []
    yield "raw", [], 4, [420, 65535, OK, STOP], []
    yield "abort", [0], 1, [417], [1]
    yield "abort", [0], 1, [FAIL], [0]
    for tags in [[], [OK], [417], [0, OK, 126, 417, OK, 15], list(range(419))]:
        yield "cleanup", tags, len(tags), [], []
    for faults in [[0], [2], [3], [5], [0, 2], [2, 5]]:
        yield "cleanup", [0, OK, 126, 417, OK, 15], 6, [], faults


def generate(im, tables):
    probe = Probe(im, tables)
    lines = ["mode\tprefix\tcapacity\ttags\tfaults\tresult\tcalls\tdrops\tlanding_pads\tcommitted_sha256"]
    pads = set()
    for mode, prefix, capacity, tags, faults in cases():
        reason, calls, drops, trace, digest = probe.case(prefix, capacity, tags, faults, mode == "cleanup")
        pads.update(trace)
        lines.append("\t".join(",".join(map(str, x)) or "-" if isinstance(x, list) else str(x)
                               for x in (mode, prefix, capacity, tags, faults, reason, calls, drops,
                                         [hex(va) for va in trace], digest)))
    require(pads == {0x37134d6, 0x37134ed, 0x37134e7, 0x371351d, 0x36d18a4, 0x36d18da}, "pads")
    controls = [(0x37133bd, 0xa3, [STOP]), (0x3713429, 0x83, [OK]), (0x36d1890, 0xa2, [OK, FAIL])]
    for addr, byte, tags in controls:
        require(im.blob[im.offset(addr)] == byte, "mutation site")
        mutant = Probe(im, tables, {addr: byte ^ 1})
        try:
            mutant.case([], 0 if addr == 0x3713429 else 1, tags)
        except (ValueError, model.Halt):
            continue
        raise AssertionError("mutation accepted")
    print(f"{len(lines)-1} synthetic collector/cleanup cases, {len(pads)} landing pads, "
          f"{len(probe.seen)} instruction addresses, {len(controls)} mutations rejected")
    return "\n".join(lines)+"\n"
