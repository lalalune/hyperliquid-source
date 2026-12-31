#!/usr/bin/env python3
"""RE-012 #3911: replay the #115 frame writer 0x5ab6ce0 -> 0x5ab5be0 with scripted poll_write results.

The pinned node #115 bytes are interpreted offline by tools/x86_115.py; the binary is never executed.
The write shell 0x5ab6ce0, the body poll 0x5ab5be0, its drop 0x5a59590, the timer drops, the timeout
error builder 0x5aa9050, the Instant subtraction 0x5c84210 and both LZ4 compressors (0x477e950 below
64 KiB, 0x477f040 above) with their callees run as #115 code. The socket write (0x5cdfc90), the clock,
the Tokio timer entry poll (0x5ce94c0), the runtime handle (0x5cf2b50), allocation, formatting and error
boxing are scripted boundaries whose inputs are recorded. The fs-segment and 32-bit cvtsi2sd support,
the template renderer and the Elapsed literal come from the sibling reader packet's verify.py.

    python3 verify.py               # replay, compare with vectors.tsv and records.json
    python3 verify.py --self-test   # also require every byte-patch control to change the observations
    python3 verify.py --write       # rewrite the retained copies
"""

import hashlib
import importlib.util
import json
import pathlib
import struct
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import x86_115 as X  # noqa: E402

_spec = importlib.util.spec_from_file_location(
    "frame_reader_replay", HERE.parent / "RE-012-i3911-frame-reader-replay" / "verify.py")
R = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(R)

SHELL = 0x5AB6CE0
BODY = 0x5AB5BE0
POLL_WRITE = 0x5CDFC90
INSTANT_NOW = 0x5C842E0
IO_TO_ERROR = 0x4ECE740
LEN_TO_ERROR = 0x4ECE720
REAL = {SHELL, BODY, 0x5A59590, 0x5A47700, 0x5A47A00, 0x5A52490, 0x5A423A0, 0x5AA9050, 0x5C84210,
        0x5CF1CE0, 0x5963A10, 0x477E950, 0x477F040, 0x477E5C0, 0x477E7C0, 0x477F750}
SLOT_TARGETS = {
    0x64DF598: 0x6355900,  # zeroed allocation (1, size)
    0x64DF480: 0x6355830,  # allocation (size)
    0x64DF588: 0x635A7A0,  # reallocation (ptr, new size), the shrink after compression
    0x64DF4A0: 0x635DE30,  # sized free
    0x64E0F70: 0x15ED960,  # Duration from f64 seconds
    0x64E0848: 0x5CF2B50,  # runtime handle lookup
    0x64E1358: 0x5CE94C0,  # timer entry poll
    0x64DF6E8: 0x141E3A0,  # fmt::format
    0x64E7798: 0x47855C0,  # LZ4 timing observer
    0x64E77A0: 0x477E950,  # compressor below 0xffff input bytes
    0x64E77A8: 0x477F040,  # compressor from 0xffff input bytes
    0x64DFE40: 0x5CEAFD0,  # timer entry cancel
    0x64E0178: 0x5CE9840,  # Elapsed Display
}
GLOB_SLOTS = {0x64DF508: "memcpy", 0x64DF568: "memmove", 0x64DF750: "memset"}
PANICS = {0x1681E80, 0x1681E60, 0x1680BD0, 0x16817E0, 0x1680CAB, 0x1681E40, 0x5CE86D0, 0x5CE8DA0,
          0x5CF1EE0, 0x141E264, 0x1681DA0, 0x1681DC0, 0x1680C30, 0x141E080, 0x1680E80}

REC = X.HEAP_BASE + 0x1000      # 0x318-byte write_timed future
STREAM = X.HEAP_BASE + 0x1400
TRAFFIC = X.HEAP_BASE + 0x1600
CX = X.HEAP_BASE + 0x1700
HANDLE = X.HEAP_BASE + 0x2000
PAYLOAD = X.HEAP_BASE + 0x10000
BUMP = X.HEAP_BASE + 0x40000
STATE = 0x310


def _strict_object_pairs_219_0004(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


class Run:
    def __init__(self, image, case, patches=None):
        self.image = image
        self.m = R.Machine(image, patches)
        self.cursor = BUMP
        self.errors = {}
        self.events = []
        self.elapse = False
        self.offered = []
        self.written = bytearray()
        self.observer = []
        self.durations = []
        self.timer_polls = 0
        self.clock = 0
        self.frees = []
        self.case = case
        self.setup()

    def alloc(self, n):
        addr = self.cursor
        self.cursor = (addr + max(n, 16) + 15) & ~15
        if n:
            self.m.memory.put_bytes(addr, bytes(n))
        if self.cursor > X.HEAP_BASE + X.HEAP_SIZE:
            raise X.Halt("interpreter heap exhausted")
        return addr

    def token(self, *detail):
        tok = 0x7E000000 + 0x100 * (len(self.errors) + 1)
        self.errors[tok] = detail
        return tok

    def setup(self):
        m, image = self.m, self.image
        rel = image.relative()
        got = image.named[".got"]
        for slot, target in rel.items():
            if got["address"] <= slot < got["address"] + got["size"]:
                m.memory.statics[slot] = target
        for slot, target in SLOT_TARGETS.items():
            if rel.get(slot) != target:
                raise X.EvidenceError("slot %#x resolves to %#x" % (slot, rel.get(slot, 0)))
        names = dict(R.Run.glob_names(self))
        for slot, name in GLOB_SLOTS.items():
            if names.get(slot) != name:
                raise X.EvidenceError("slot %#x is %r" % (slot, names.get(slot)))
            m.memory.statics[slot] = 0xF0000000 + slot
        m.real = frozenset(REAL)
        m.calls = {POLL_WRITE: self.poll_write, INSTANT_NOW: self.now, IO_TO_ERROR: self.io_to_error,
                   LEN_TO_ERROR: self.len_to_error, 0x4ECE230: self.format_to_error,
                   0x4ECE1F0: self.unexpected("static str error")}
        m.slots = {
            0x6355900: self.calloc, 0x6355830: self.malloc, 0x635A7A0: self.realloc, 0x635DE30: self.free,
            0x15ED960: self.from_secs_f64, 0x5CF2B50: self.handle, 0x5CE94C0: self.timer_poll,
            0x141E3A0: self.format, 0x47855C0: self.observe, 0x5CEAFD0: self.unexpected("timer cancel"),
            0xF0000000 + 0x64DF508: self.memcpy, 0xF0000000 + 0x64DF568: self.memcpy,
            0xF0000000 + 0x64DF750: self.memset,
        }
        for va in PANICS:
            m.slots[va] = self.unexpected("panic %#x" % va)
        mem = m.memory
        mem.put_bytes(X.HEAP_BASE, bytes(0x40000))
        payload = self.case["payload"]
        if len(payload) > BUMP - PAYLOAD:
            raise X.EvidenceError("payload too large for the fixed region")
        mem.put_bytes(PAYLOAD, payload)
        mem.write(STREAM + 0x78, 8, TRAFFIC)
        mem.write(STREAM + 0x90, 2, self.case["port"])
        mem.write(TRAFFIC, 8, 1 << 32)
        mem.write(HANDLE, 8, 1 << 32)
        mem.write(R.TLS + 0x48, 1, 1)
        mem.write(R.TLS + 0x44, 1, 1)
        mem.write(R.TLS + 0x45, 1, 128)
        seconds = self.case["seconds"]
        mem.write(REC + 0x00, 8, 0 if seconds is None else 1)
        mem.write(REC + 0x08, 8, struct.unpack("<Q", struct.pack("<d", seconds or 60.0))[0])
        mem.write(REC + 0x10, 8, STREAM)
        mem.write(REC + 0x18, 8, PAYLOAD)
        mem.write(REC + 0x20, 8, len(payload))
        mem.write(REC + STATE, 1, 0)

    # --- scripted boundaries -------------------------------------------------
    def unexpected(self, what):
        def hook(m):
            raise X.Halt("unexpected call: " + what)
        return hook

    def poll_write(self, m):
        ptr, n = m.regs[X.RDX], m.regs[X.RCX]
        self.offered.append(n)
        if not self.events:
            raise X.Halt("script exhausted")
        kind, value = self.events.pop(0)
        m.keep_rdx = True
        if kind == "p":
            m.regs[X.RAX], m.regs[X.RDX] = 2, 0
        elif kind == "x":
            m.regs[X.RAX], m.regs[X.RDX] = 1, self.token("io", "scripted")
        else:
            take = min(value, n)
            self.written += m.memory.bytes_at(ptr, take) if take else b""
            m.regs[X.RAX], m.regs[X.RDX] = 0, take

    def now(self, m):
        self.clock += 1_000_000
        m.keep_rdx = True
        m.regs[X.RAX], m.regs[X.RDX] = 1000 + self.clock // 10**9, self.clock % 10**9

    def from_secs_f64(self, m):
        value = R.f64(m.xmm[0])
        whole = int(value)
        m.keep_rdx = True
        m.regs[X.RAX], m.regs[X.RDX] = whole, round((value - whole) * 1e9)
        self.durations.append(value)

    def handle(self, m):
        m.keep_rdx = True
        m.regs[X.RAX], m.regs[X.RDX] = 0, HANDLE

    def timer_poll(self, m):
        self.timer_polls += 1
        m.regs[X.RAX] = 0 if self.elapse else 1

    def io_to_error(self, m):
        repr_ = m.regs[X.RDI]
        if repr_ & 3 == 3:  # simple-kind io::Error representation: kind in the high half
            m.regs[X.RAX] = self.token("io", "kind%d" % (repr_ >> 32))
        else:
            m.regs[X.RAX] = self.token("io", *self.errors.get(repr_, ("?",))[1:])

    def len_to_error(self, m):
        m.regs[X.RAX] = self.token("length", "u32")

    def format(self, m):
        out, tpl, args = m.regs[X.RDI], m.regs[X.RSI], m.regs[X.RDX]
        m.memory.put_bytes(out, struct.pack("<QQQ", 0, 1, 0))
        self.last_format = (tpl, args)

    def string_to_error(self, text):
        return self.token("message", text)

    def observe(self, m):
        self.observer.append((m.regs[X.RDI] - STREAM, m.regs[X.RSI], m.regs[X.RDX]))

    def calloc(self, m):
        m.regs[X.RAX] = self.alloc(m.regs[X.RSI])

    def malloc(self, m):
        m.regs[X.RAX] = self.alloc(m.regs[X.RDI])

    def realloc(self, m):
        ptr, size = m.regs[X.RDI], m.regs[X.RSI]
        new = self.alloc(size)
        m.memory.put_bytes(new, m.memory.bytes_at(ptr, size))
        m.regs[X.RAX] = new

    def free(self, m):
        self.frees.append(m.regs[X.RSI])

    memcpy = R.Run.memcpy
    memset = R.Run.memset

    # --- driver --------------------------------------------------------------
    def poll(self, events, elapse):
        self.events = list(events)
        self.elapse = elapse
        self.offered = []
        before = self.m.memory.read(TRAFFIC + 0x10, 8)
        rax = self.m.run(SHELL, {X.RDI: REC, X.RSI: CX})
        if self.events:
            raise X.Halt("poll left scripted writes unconsumed: %r" % self.events)
        rdx = self.m.regs[X.RDX]
        requested = self.m.memory.read(TRAFFIC + 0x10, 8) - before
        state = self.m.memory.read(REC + STATE, 1)
        if rax & 1:
            return {"status": "P", "state": state, "writes": self.offered, "requested": requested, "result": None}
        if rdx == 0:
            result = ("ok",)
        else:
            result = ("err",) + tuple(str(x) for x in self.errors.get(rdx, ("unknown", hex(rdx))))
        return {"status": "R", "state": state, "writes": self.offered, "requested": requested, "result": result}

    def format_to_error(self, m):
        tpl, args = self.last_format
        renderer = R.Run.__new__(R.Run)
        renderer.image, renderer.m = self.image, self.m
        m.regs[X.RAX] = self.token("message", renderer.render(tpl, args))


def parse_script(script):
    polls = []
    for chunk in script.split("|"):
        elapse = chunk.startswith("T")
        body = chunk[1:] if elapse else chunk
        events = []
        for token in filter(None, body.split(";")):
            events.append((token, 0) if token in ("p", "x") else ("w", int(token)))
        polls.append((events, elapse))
    return polls


def payload(n, seed=0):
    # Mixed text so the compressors find matches and literals.
    base = b"hyperliquid node 115 frame writer %d " % seed
    out = bytearray()
    i = 0
    while len(out) < n:
        out += base + bytes([i & 0xFF])
        i += 1
    return bytes(out[:n])


BIG = 4_000_000
CASES = [
    # name, payload length, port, explicit chunk seconds or None, script (w<N> accepts N bytes; 0 = WriteZero)
    ("raw_whole", 3, 4001, None, "8"),
    ("raw_empty_payload", 0, 4001, None, "5"),
    ("raw_short_writes", 10, 4001, None, "1;4;10"),
    ("raw_pending_between", 10, 4001, None, "2;p|p|3;p|10"),
    ("raw_write_zero_first", 3, 4001, None, "0"),
    ("raw_write_zero_after_progress", 10, 4001, None, "6;0"),
    ("raw_io_error", 10, 4001, None, "4;x"),
    ("raw_timeout_default", 10, 4001, None, "p|Tp"),
    ("raw_timeout_explicit", 10, 4001, 1.5, "3;p|Tp"),
    ("raw_explicit_ok", 6, 4001, 0.25, "11"),
    ("raw_limit_1024", 1024, 4001, None, "1029"),
    ("compress_1025", 1025, 4001, None, "%d" % BIG),
    ("compress_1025_short", 1025, 4001, None, "7;p|50;%d" % BIG),
    ("compress_4096", 4096, 4002, None, "%d" % BIG),
    ("compress_65535", 65535, 4001, None, "%d" % BIG),
    ("port_3998_raw", 2000, 3998, None, "%d" % BIG),
    ("port_3999_raw", 2000, 3999, None, "%d" % BIG),
    ("port_4000_compress", 2000, 4000, None, "%d" % BIG),
    ("port_3997_compress", 2000, 3997, None, "%d" % BIG),
    ("compress_timeout", 2000, 4001, 3.0, "p|Tp"),
]

CONTROLS = [
    ("compress_size_threshold", [(0x5AB6D10, "01040000", "00040000")]),   # cmp rax,0x401 -> 0x400
    ("port_exclusion_base", [(0x5AB6D21, "60f0ffff", "61f0ffff")]),       # 4000 -> 3999 window base
    ("requested_charge", [(0x5AB6796, "f048014a10", "f048294a10")]),     # lock add -> lock sub
    ("write_zero_kind", [(0x5AB67BD, "17", "15")]),                       # WriteZero (23) -> 21
    ("header_marker_store", [(0x5AB5FF8, "44887804", "c6400400")]),      # marker byte forced to 0
    ("chunk_size", [(0x5AB6059, "00093d00", "04000000")]),               # 4,000,000-byte chunks -> 4
    ("pending_code", [(0x5AB6842, "75", "eb")]),                          # Pending no longer suspends
]


def run_case(image, case, patches=None):
    name, size, port, seconds, script = case
    data = payload(size, len(name))
    run = Run(image, {"payload": data, "port": port, "seconds": seconds}, patches)
    polls = []
    for events, elapse in parse_script(script):
        polls.append(run.poll(events, elapse))
        if polls[-1]["status"] == "R":
            break
    return {
        "case": name, "size": size, "port": port, "seconds": seconds, "script": script,
        "payload_sha256": hashlib.sha256(data).hexdigest(), "polls": polls,
        "written_sha256": hashlib.sha256(bytes(run.written)).hexdigest(), "written_len": len(run.written),
        "written_hex": bytes(run.written).hex(), "observer": run.observer,
        "durations": run.durations, "timer_polls": run.timer_polls, "frees": sorted(run.frees),
        "seen": run.m.seen,
    }


def observations(image, patches=None):
    out = []
    for case in CASES:
        try:
            out.append(run_case(image, case, patches))
        except (X.Halt, X.Panicked, X.EvidenceError) as error:
            out.append({"case": case[0], "halt": str(error)})
    return out


def comparable(rows):
    return [{k: v for k, v in r.items() if k != "seen"} for r in rows]


def tsv_rows(records):
    rows = ["case\tsize\tport\tseconds\tscript\tpolls\tresult_hex\twritten_hex\tobserver"]
    for rec in records:
        polls = ",".join("%s:%s:%d" % (p["status"], "+".join(map(str, p["writes"])), p["requested"])
                         for p in rec["polls"])
        result = rec["polls"][-1]["result"]
        result = "pending" if result is None else "\x1f".join(result)
        observer = "|".join("%d:%d" % (o[1], o[2]) for o in rec["observer"])
        rows.append("\t".join([rec["case"], str(rec["size"]), str(rec["port"]),
                               "" if rec["seconds"] is None else repr(rec["seconds"]), rec["script"], polls,
                               result.encode().hex(), rec["written_hex"], observer]))
    return "\n".join(rows) + "\n"


def main():
    image = X.load_image()
    rows = observations(image)
    halted = [r for r in rows if "halt" in r]
    for r in halted:
        print("HALT", r["case"], r["halt"])
    if halted:
        raise SystemExit(1)
    seen = set().union(*(r["seen"] for r in rows))
    coverage = {}
    for va in (SHELL, BODY):
        start, end = image.exact_fde(va)
        listing = R.linear(image, start, end)
        coverage["%#x" % va] = {"end": "%#x" % end, "bytes": end - start, "instructions": len(listing),
                                "instructions_executed": sum(1 for x in listing if x in seen)}
    records = comparable(rows)
    controls = []
    if "--self-test" in sys.argv or "--write" in sys.argv:
        for name, sites in CONTROLS:
            patches = {}
            for va, old, new in sites:
                old_b, new_b = bytes.fromhex(old), bytes.fromhex(new)
                at = image.offset(va)
                if image.blob[at:at + len(old_b)] != old_b:
                    raise SystemExit("control %s: bytes at %#x are %s" % (name, va, image.blob[at:at + len(old_b)].hex()))
                patches.update({va + i: b for i, b in enumerate(new_b)})
            mutated = comparable(observations(image, patches))
            changed = [b["case"] for b, m in zip(records, mutated) if b != m]
            controls.append({"name": name, "sites": [{"va": "%#x" % va, "old": o, "new": n} for va, o, n in sites],
                             "changed_cases": changed})
            print("control %-26s changed %d/%d cases" % (name, len(changed), len(records)))
            if not changed:
                raise SystemExit("control %s changed nothing" % name)
    tsv = tsv_rows(records)
    doc = {
        "target": {"path": "artifacts/node/115/hl-node", "sha256": X.SHA256},
        "coverage": coverage,
        "real_functions": ["%#x" % va for va in sorted(REAL)],
        "scripted_boundaries": {"direct": ["%#x" % va for va in (POLL_WRITE, INSTANT_NOW, IO_TO_ERROR, LEN_TO_ERROR,
                                                                 0x4ECE230)],
                                "slots": {"%#x" % s: "%#x" % t for s, t in sorted(SLOT_TARGETS.items())}},
        "cases": records,
        "controls": controls,
        "vectors_sha256": hashlib.sha256(tsv.encode()).hexdigest(),
    }
    text = json.dumps(doc, indent=1, sort_keys=True) + "\n"
    if "--write" in sys.argv:
        (HERE / "vectors.tsv").write_text(tsv)
        (HERE / "records.json").write_text(text)
    else:
        if (HERE / "vectors.tsv").read_text() != tsv:
            raise SystemExit("vectors.tsv differs from the replay")
        retained = json.loads((HERE / "records.json").read_text(), object_pairs_hook=_strict_object_pairs_219_0004)
        if retained["cases"] != json.loads(json.dumps(records)):
            raise SystemExit("records.json cases differ from the replay")
        if controls and retained["controls"] != controls:
            raise SystemExit("records.json controls differ")
    for name, c in coverage.items():
        print("%s executed %d/%d instructions" % (name, c["instructions_executed"], c["instructions"]))
    print("cases=%d controls=%d vectors_sha256=%s" % (len(records), len(controls), doc["vectors_sha256"]))


if __name__ == "__main__":
    main()
