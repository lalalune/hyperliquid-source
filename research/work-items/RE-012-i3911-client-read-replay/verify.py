#!/usr/bin/env python3
"""RE-012 #3911: replay the #115 validator RPC exchange 0x59f73d0, whose inlined `Client::read_response`
path awaits the frame reader 0x5ab4390, with scripted connect, socket, timer and decode results.

The pinned node #115 bytes are interpreted offline by tools/x86_115.py; the binary is never executed.
0x59f73d0 runs as #115 code together with the `Client::write` poll 0x5ab2e60 and frame writer of
RE-012-i3911-client-write-replay and the frame reader 0x5ab4390 of RE-012-i3911-frame-reader-replay.
The node-IP lookup, the connect poll, the request encoder, the response decoder, the socket, the clock,
the timer entry poll, formatting and the destructors of the connect/read futures are scripted boundaries
whose inputs are recorded. A run ends when the exchange returns Pending or reaches its first consumer of
the RPC result (anyhow Display 0x1456ae0 on an error, 0x4fae2f0 on a decoded response, 0x5aa86a0 on an
exchange-level error), so the consensus code after the client is outside this replay.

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
    "client_write_replay", HERE.parent / "RE-012-i3911-client-write-replay" / "verify.py")
C = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(C)
W, R = C.W, C.R

EXCHANGE = 0x59F73D0
LOOKUP = 0x4F13690          # node-IP lookup under the lock site "make_rpc_request_get_node_ip"
CONNECT = 0x5AB2680         # Client::connect poll (scripted; RE-012-node115-rpc-frame-read-poll-partial owns it)
CONNECT_DROP = 0x5A5B2E0
ENCODE = 0x5861230          # net_utils tcp/write.rs encode wrapper
DECODE = 0x5860E10          # timed response decode
DECODE_ERROR = 0x5AB25F0
POLL_READ = R.POLL_READ
ANYHOW_DISPLAY = 0x1456AE0  # terminal: the exchange formats the client error
RESULT_OK = 0x4FAE2F0       # terminal: slot 0x64ebb80 receives the decoded response
RESULT_ERR = 0x5AA86A0      # terminal: slot 0x64ebf90 formats an exchange-level error
ONCE = 0x5C87D50
DROPS = {0x5A45960: "read future", 0x5A41550: "client future", 0x5A50650: "stream",
         0x5A3A2C0: "lookup future", 0x5A3FBC0: "read deadline"}
EXCHANGE_DROP = 0x5A411D0   # terminal on the exchange-deadline path: drop of the timed inner future
PEER_LOG = 0x4E40220        # clocked "Peer timed out" record under the exchange lock (scripted)
FMT_H160 = 0x581F7A0        # address Display; rendered as a harness placeholder, not #115 text
FMT_H160_DEBUG = 0x581FE40

EXFUT = X.HEAP_BASE + 0x20000   # 0x2a00-byte exchange future, state byte +0x29f8
PIN = X.HEAP_BASE + 0x2F00
SELF = X.HEAP_BASE + 0x3000
MAPS = X.HEAP_BASE + 0x3400
RTRAFFIC = X.HEAP_BASE + 0x3800
LOCKED = X.HEAP_BASE + 0x3A00
CLIENT = 0x1D10                 # Client inside the future (Option<Stream> +0, desc +0x98, address +0xb0)
STATE = 0x29F8
TIMERS = {0x1BC8: "exchange", 0x22D8: "read", 0x1E18 + C.OUTER_TIMER: "write"}
REQUEST = bytes(range(0x40, 0x68))  # 40 opaque request bytes at future +0x08
OWN = bytes.fromhex("11" * 20)
REAL = set(C.REAL) | R.SHARED_REAL | R.READERS["rpc"]["real"] | {EXCHANGE, R.READERS["rpc"]["entry"]}


class Stop(Exception):
    pass


class Renderer(C.Renderer):
    def argument(self, ptr, fmt):
        if fmt in (FMT_H160, FMT_H160_DEBUG):
            return "H160(%s)" % self.m.memory.bytes_at(ptr, 20).hex()
        return super().argument(ptr, fmt)


class ExchangeRun(C.ClientRun):
    def setup(self):
        W.Run.setup(self)
        m, mem = self.m, self.m.memory
        m.real = frozenset(REAL)
        self.drops, self.timers, self.formats, self.alerts, self.reads = [], [], [], [], []
        self.boundary = []
        m.calls.update({
            C.STREAM_DROP: self.drop_stream, POLL_READ: self.poll_read, LOOKUP: self.lookup,
            CONNECT: self.connect, CONNECT_DROP: self.record("connect future drop"), ENCODE: self.encode,
            DECODE: self.decode, DECODE_ERROR: self.decode_error, ANYHOW_DISPLAY: self.stop_error,
            0x4ECE1F0: self.unexpected("static str error"), PEER_LOG: self.peer_log, EXCHANGE_DROP: self.stop_exchange_drop,
            R.LZ4_ERR_HEADER: lambda mm: self.lz4_error("Header"), R.LZ4_ERR_LIMIT: lambda mm: self.lz4_error("Limit"),
        })
        for va, what in DROPS.items():
            m.calls[va] = self.record(what + " drop")
        m.slots.update({0x5C700A0: self.io_new, 0x150B310: self.alert, RESULT_OK: self.stop_ok,
                        RESULT_ERR: self.stop_exchange_error, ONCE: self.record("once")})
        mem.put_bytes(EXFUT, bytes(0x2A00))
        mem.write(PIN, 8, EXFUT)
        mem.write(EXFUT + 0x00, 8, SELF)
        mem.put_bytes(EXFUT + 0x08, REQUEST)
        mem.put_bytes(EXFUT + 0x29D0, self.case["validator"])
        mem.write(EXFUT + STATE, 1, 0)
        mem.write(SELF + 0x10, 8, MAPS)
        mem.write(SELF + 0x18, 8, LOCKED)
        mem.put_bytes(SELF + 0x20, OWN)
        mem.write(RTRAFFIC, 8, 1 << 32)

    # --- scripted boundaries -------------------------------------------------
    def record(self, what):
        def hook(m):
            self.boundary.append([what, "%#x" % (m.regs[X.RDI] - EXFUT) if EXFUT <= m.regs[X.RDI] < EXFUT + 0x2A00
                                  else "other"])
        return hook

    def peer_log(self, m):
        mem = m.memory
        args = m.regs[X.RDX]
        self.boundary.append(["peer log", m.regs[X.RSI] - LOCKED,
                              mem.bytes_at(mem.read(args, 8), mem.read(args + 8, 8)).decode()])

    def take(self, channel):
        if not self.events:
            raise X.Halt("script exhausted at %s" % channel)
        kind, value = self.events[0]
        if kind != channel:
            raise X.Halt("script expects %s, exchange called %s" % (kind, channel))
        return self.events.pop(0)[1]

    def drop_stream(self, m):
        self.drops.append({"client": m.regs[X.RDI] - EXFUT, "tag": m.memory.read(m.regs[X.RDI], 8)})

    def lookup(self, m):
        args = m.regs[X.RSI]
        validator = m.memory.bytes_at(m.memory.read(args + 8, 8), 20)
        self.boundary.append(["lookup", m.regs[X.RDI] - MAPS, validator.hex()])
        ip = self.case["ip"]
        m.regs[X.RAX] = 0 if ip is None else (struct.unpack(">I", bytes(ip))[0] << 8 | 1)

    def connect(self, m):
        fut = m.regs[X.RDI]
        seconds = R.f64(m.memory.read(fut + 8, 8))
        client = m.memory.read(fut, 8)
        self.boundary.append(["connect", fut - EXFUT, client - EXFUT, seconds])
        outcome = self.take("c")
        m.keep_rdx = True
        if outcome == "p":
            m.regs[X.RAX], m.regs[X.RDX] = 1, 0
        elif outcome == "x":
            m.regs[X.RAX], m.regs[X.RDX] = 0, self.token("connect", "scripted")
        else:
            mem = m.memory
            port = mem.read(client + 0xB6, 2)
            mem.write(client + 0x00, 8, 0)
            mem.write(client + 0x60, 8, RTRAFFIC)
            mem.write(client + 0x78, 8, W.TRAFFIC)
            mem.write(client + 0x90, 2, port)
            m.regs[X.RAX], m.regs[X.RDX] = 0, 0

    def encode(self, m):
        mem = m.memory
        out, req, mode = m.regs[X.RDI], m.regs[X.RSI], m.regs[X.RDX] & 0xFF
        desc = mem.bytes_at(m.regs[X.RCX], m.regs[X.R8]).decode()
        body = self.case["request_bytes"]
        ptr = self.alloc(len(body))
        mem.put_bytes(ptr, body)
        mem.put_bytes(out, struct.pack("<QQQ", len(body), ptr, len(body)))
        self.boundary.append(["encode", out - EXFUT, req - EXFUT, mode, desc])

    def decode(self, m):
        mem = m.memory
        out = m.regs[X.RDI]
        data = mem.bytes_at(m.regs[X.RSI], m.regs[X.RDX]) if m.regs[X.RDX] else b""
        rsp = m.regs[X.RSP]
        desc = mem.bytes_at(m.regs[X.R9], mem.read(rsp + 8, 8)).decode()
        self.decoded = [data.hex(), m.regs[X.RCX], m.regs[X.R8] & 0xFF, desc]
        outcome = self.take("D")
        if outcome == "x":
            mem.write(out, 1, 3)
            mem.write(out + 8, 8, 0x77)
        else:
            mem.write(out, 1, 0x12)
            mem.put_bytes(out + 8, struct.pack("<QQQ", 0x10, 0x5151, 0x2020))

    def decode_error(self, m):
        m.regs[X.RAX] = self.token("decode", "scripted")

    def stop_error(self, m):
        raise Stop(("err",) + tuple(str(x) for x in self.errors.get(m.regs[X.RDI], ("unknown", hex(m.regs[X.RDI])))))

    def stop_ok(self, m):
        value = struct.unpack("<QQQ", m.memory.bytes_at(m.regs[X.RSI], 24))
        raise Stop(("ok",) + tuple("%#x" % v for v in value))

    def stop_exchange_drop(self, m):
        raise Stop(("exchange_deadline", "%#x" % (m.regs[X.RBP] & 0xFF), "%#x" % (m.regs[X.RDI] - EXFUT)))

    def stop_exchange_error(self, m):
        raise Stop(("exchange_err", "%#x" % m.memory.read(m.regs[X.RDI], 1)))

    def lz4_error(self, kind):
        self.m.regs[X.RAX] = self.token("lz4", kind)

    def io_new(self, m):
        msg = m.memory.bytes_at(m.regs[X.RSI], m.regs[X.RDX]).decode()
        m.regs[X.RAX] = self.token("io_new", m.regs[X.RDI] & 0xFF, msg)

    def alert(self, m):
        tpl, args = m.regs[X.RSI], m.regs[X.RDX]
        self.alerts.append(self.render(tpl, args))
        m.regs[X.RAX] = 0

    def render(self, tpl, args):
        renderer = Renderer.__new__(Renderer)
        renderer.image, renderer.m = self.image, self.m
        return renderer.render(tpl, args)

    def poll_write(self, m):
        ptr, n = m.regs[X.RDX], m.regs[X.RCX]
        self.offered.append(n)
        value = self.take("w")
        m.keep_rdx = True
        if value == "p":
            m.regs[X.RAX], m.regs[X.RDX] = 2, 0
        elif value == "x":
            m.regs[X.RAX], m.regs[X.RDX] = 1, self.token("io", "scripted")
        else:
            take = min(value, n)
            self.written += m.memory.bytes_at(ptr, take) if take else b""
            m.regs[X.RAX], m.regs[X.RDX] = 0, take

    def poll_read(self, m):
        buf = m.regs[X.RDX]
        ptr, cap, filled = (m.memory.read(buf + off, 8) for off in (0, 8, 16))
        self.reads.append(cap - filled)
        if not self.events or self.events[0][0] != "r":
            raise X.Halt("script expects %s, exchange called r" % (self.events[0][0] if self.events else "nothing"))
        value = self.events[0][1]
        m.keep_rdx = True
        if value in ("p", "x", "e"):
            self.events.pop(0)
            m.regs[X.RAX], m.regs[X.RDX] = (1, 0) if value == "p" else (0, self.token("io", "scripted")) \
                if value == "x" else (0, 0)
            return
        n = min(len(value), cap - filled)
        m.memory.put_bytes(ptr + filled, value[:n])
        m.memory.write(buf + 16, 8, filled + n)
        if m.memory.read(buf + 24, 8) < filled + n:
            m.memory.write(buf + 24, 8, filled + n)
        if n == len(value):
            self.events.pop(0)
        else:
            self.events[0] = ("r", value[n:])
        m.regs[X.RAX], m.regs[X.RDX] = 0, 0

    def timer_poll(self, m):
        which = TIMERS.get(m.regs[X.RSI] - EXFUT, "chunk")
        self.timers.append(which)
        self.timer_polls += 1
        fire = self.elapse == "all" or self.elapse == which
        m.regs[X.RAX] = 0 if fire else 1

    def poll(self, events, elapse):
        self.events = list(events)
        self.elapse = elapse
        self.offered, self.reads = [], []
        mem = self.m.memory
        before = (mem.read(W.TRAFFIC + 0x10, 8), mem.read(RTRAFFIC + 0x10, 8))
        try:
            self.m.run(EXCHANGE, {X.RDI: X.HEAP_BASE + 0x2E00, X.RSI: PIN, X.RDX: W.CX})
            status, result = "P", None
            if mem.read(EXFUT + STATE, 1) != 3:
                raise X.Halt("exchange returned Ready without reaching a result consumer")
        except Stop as stop:
            status, result = "R", list(stop.args[0])
        if self.events:
            raise X.Halt("poll left scripted events unconsumed: %r" % self.events)
        after = (mem.read(W.TRAFFIC + 0x10, 8), mem.read(RTRAFFIC + 0x10, 8))
        return {"status": status, "writes": self.offered, "reads": self.reads,
                "write_requested": after[0] - before[0], "read_requested": after[1] - before[1],
                "result": result}


def parse_script(script):
    """Polls separated by `|`. A leading T fires every timer; X, R or W fires only the exchange (3.0 s),
    read (6.0 s) or write (2.0 s) deadline. Tokens: c/cp/cx connect, w<N>/wp/wx socket write,
    r<hex>/rp/rx/re socket read, D/Dx decode."""
    polls = []
    for chunk in script.split("|"):
        elapse = {"T": "all", "X": "exchange", "R": "read", "W": "write"}.get(chunk[:1])
        body = chunk[1:] if elapse else chunk
        events = []
        for tok in filter(None, body.split(";")):
            kind, rest = tok[0], tok[1:]
            if kind == "c":
                events.append(("c", rest or "ok"))
            elif kind == "w":
                events.append(("w", rest if rest in ("p", "x") else int(rest)))
            elif kind == "r":
                events.append(("r", rest if rest in ("p", "x", "e") else bytes.fromhex(rest)))
            elif kind == "D":
                events.append(("D", rest or "ok"))
            else:
                raise ValueError(tok)
        polls.append((events, elapse))
    return polls


def frame(body, marker=0):
    return (struct.pack(">I", len(body)) + bytes([marker]) + body).hex()


VALIDATOR = bytes.fromhex("22" * 19 + "07")
IP = (192, 0, 2, 7)
REQ = b"req!"  # 4-byte request body: below the 1,025-byte compression threshold, raw frame on port 4004
WROTE = 4 + 1 + len(REQ)
RESP = b"response body"
CASES = [
    # name, ip (None = unknown validator), script
    ("unknown_validator", None, ""),
    ("connect_error", IP, "cx"),
    ("connect_pending_then_ok", IP, "cp|c;w%d;r%s;D" % (WROTE, frame(RESP))),
    ("ok", IP, "c;w%d;r%s;D" % (WROTE, frame(RESP))),
    ("ok_split_read", IP, "c;w%d;r%s;rp|r%s;D" % (WROTE, frame(RESP)[:14], frame(RESP)[14:])),
    ("ok_empty_body", IP, "c;w%d;r%s;D" % (WROTE, frame(b""))),
    ("ok_lz4_body", IP, "c;w%d;r%s;D" % (WROTE, frame(R.GOOD, 1))),
    ("write_error", IP, "c;wx"),
    ("read_io_error", IP, "c;w%d;rx" % WROTE),
    ("read_eof", IP, "c;w%d;r0000;re" % WROTE),
    ("read_over_limit", IP, "c;w%d;r%s" % (WROTE, (struct.pack(">I", 40_000_001) + b"\0").hex())),
    ("decode_error", IP, "c;w%d;r%s;Dx" % (WROTE, frame(RESP))),
    ("read_deadline", IP, "c;w%d;rp|Rrp" % WROTE),
    ("read_deadline_after_progress", IP, "c;w%d;r000000;rp|Rrp" % WROTE),
    ("all_deadlines_in_read", IP, "c;w%d;rp|Trp" % WROTE),
    ("exchange_deadline_in_read", IP, "c;w%d;rp|Xrp" % WROTE),
    ("write_deadline", IP, "c;wp|Wwp"),
]


def run_case(image, case, patches=None):
    name, ip, script = case
    run = ExchangeRun(image, {"payload": b"", "port": 0, "seconds": 0.0, "desc": "", "disconnected": False,
                              "validator": VALIDATOR, "ip": ip, "request_bytes": REQ}, patches)
    run.decoded = None
    polls = []
    for events, elapse in parse_script(script or ""):
        polls.append(run.poll(events, elapse))
        if polls[-1]["status"] == "R":
            break
    mem = run.m.memory
    return {
        "case": name, "ip": None if ip is None else ".".join(map(str, ip)), "script": script, "polls": polls,
        "written_hex": bytes(run.written).hex(), "decoded": run.decoded, "durations": run.durations,
        "timers": run.timers, "formats": run.formats, "alerts": run.alerts, "stream_drops": run.drops,
        "observer": run.observer,
        "boundary": run.boundary, "tag_after": mem.read(EXFUT + CLIENT, 8),
        "desc": mem.bytes_at(mem.read(EXFUT + CLIENT + 0xA0, 8), mem.read(EXFUT + CLIENT + 0xA8, 8)).decode()
        if mem.read(EXFUT + CLIENT + 0xA8, 8) else "",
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


CONTROLS = [
    ("read_limit", [(0x59F7FEB, "49c785f81d0000005a6202", "49c785f81d0000015a6202")]),  # 40,000,000 -> 40,000,001
    ("read_seconds", [(0x59F8026, "f20f1005da0da6fa", "f20f1005da15a6fa")]),  # load 6.0 (0x458e08) -> 3.0 (0x459608)
    ("decode_mode", [(0x59F8024, "b101", "b100")]),                                      # mov cl,1 -> mov cl,0
    ("read_invalidation", [(0x59F8762, "49c70602000000", "49c70600000000")]),           # tag store 2 -> 0
    ("read_timer_fires_while_pending", [(0x59F855A, "74", "eb")]),                      # je -> jmp
    ("connect_seconds", [(0x59F7C13, "48b80000000000000040", "48b80000000000000840")]), # 2.0 -> 3.0
]


def tsv_rows(records):
    rows = ["case\tip\tscript\tpolls\tresult_hex\twritten_hex\tdecoded\tdesc_hex\talerts_hex\tobserver\tinvalidated"]
    for rec in records:
        polls = ",".join("%s:%s:%s:%d:%d" % (p["status"], "+".join(map(str, p["writes"])),
                                             "+".join(map(str, p["reads"])), p["write_requested"],
                                             p["read_requested"]) for p in rec["polls"])
        result = rec["polls"][-1]["result"] if rec["polls"] else None
        result = "pending" if result is None else "\x1f".join(result)
        decoded = "" if rec["decoded"] is None else "%s:%d:%d" % tuple(rec["decoded"][:3])
        if rec["decoded"] is not None and rec["decoded"][3] != rec["desc"]:
            raise X.EvidenceError("%s: decode description differs from the client description" % rec["case"])
        observer = "|".join("%d:%d" % (o[1], o[2]) for o in rec["observer"])
        rows.append("\t".join([rec["case"], rec["ip"] or "", rec["script"], polls, result.encode().hex(),
                               rec["written_hex"], decoded, rec["desc"].encode().hex(),
                               "\x1e".join(rec["alerts"]).encode().hex(), observer,
                               str(int(rec["tag_after"] == 2))]))
    return "\n".join(rows) + "\n"


def linear(image, start, end):
    """Instruction starts of [start, end) by capstone: the exchange holds `lock cmpxchg` forms (0x59f8a8a)
    outside the interpreter's decoder, all on paths after the replay's terminal boundaries."""
    import capstone
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    code = image.blob[image.offset(start):image.offset(start) + end - start]
    starts = [insn.address for insn in md.disasm(code, start)]
    if not starts or starts[-1] >= end or sum(1 for _ in md.disasm(code, start)) != len(starts):
        raise X.EvidenceError("capstone listing of %#x incomplete" % start)
    last = list(md.disasm(code, start))[-1]
    if last.address + last.size != end:
        raise X.EvidenceError("capstone listing of %#x stops at %#x" % (start, last.address + last.size))
    return starts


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
    for va in (EXCHANGE, R.READERS["rpc"]["entry"], C.CLIENT_WRITE):
        start, end = image.exact_fde(va)
        listing = linear(image, start, end)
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
            print("control %-30s changed %d/%d cases" % (name, len(changed), len(records)))
            if not changed:
                raise SystemExit("control %s changed nothing" % name)
    tsv = tsv_rows(records)
    doc = {
        "target": {"path": "artifacts/node/115/hl-node", "sha256": X.SHA256},
        "entry": "%#x" % EXCHANGE,
        "coverage": coverage,
        "real_functions": ["%#x" % va for va in sorted(REAL)],
        "scripted_boundaries": {
            "direct": ["%#x" % va for va in sorted({W.POLL_WRITE, POLL_READ, W.INSTANT_NOW, W.IO_TO_ERROR, W.LEN_TO_ERROR,
                                                    0x4ECE230, C.STREAM_DROP, LOOKUP, CONNECT, CONNECT_DROP, ENCODE,
                                                    DECODE, DECODE_ERROR, PEER_LOG, *DROPS})],
            "terminal": {"%#x" % ANYHOW_DISPLAY: "client error formatted by the exchange",
                         "%#x" % RESULT_OK: "decoded response (slot 0x64ebb80)",
                         "%#x" % RESULT_ERR: "exchange-level error (slot 0x64ebf90)",
                         "%#x" % EXCHANGE_DROP: "exchange deadline: drop of the timed inner future"},
            "slots": {"%#x" % s: "%#x" % t for s, t in sorted(W.SLOT_TARGETS.items())}},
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
        retained = json.loads((HERE / "records.json").read_text())
        if retained["cases"] != json.loads(json.dumps(records)):
            raise SystemExit("records.json cases differ from the replay")
        if controls and retained["controls"] != controls:
            raise SystemExit("records.json controls differ")
    for name, c in coverage.items():
        print("%s executed %d/%d instructions" % (name, c["instructions_executed"], c["instructions"]))
    print("cases=%d controls=%d vectors_sha256=%s" % (len(records), len(controls), doc["vectors_sha256"]))


if __name__ == "__main__":
    main()
