#!/usr/bin/env python3
"""RE-012 #3911: replay the #115 queued outbound worker 0x5a7f6f0 (node/src/consensus/network.rs) with
scripted queue items, connect results, socket results and clock values.

The pinned node #115 bytes are interpreted offline by tools/x86_115.py; the binary is never executed.
0x5a7f6f0 runs as #115 code together with the `Client::write` poll 0x5ab2e60 and the frame writer it
awaits (the real set of RE-012-i3911-client-write-replay) and the Instant subtraction 0x5c84210. The
queue read 0x58193b0, the permit release 0x5ce5310, the connect poll 0x5ab2680, the clock 0x5c842e0, the
waker registration, the call-site Once 0x5c87d50, the anyhow drop, the payload and channel releases and
the socket are scripted boundaries whose inputs are recorded. Two instruction forms outside the
interpreter's decoder are handled here, packet-locally: the `lock cmpxchg byte` of the channel's byte lock
(0x5a7f98b, 0x5a7f9d5) is decoded as cmpxchg with width 1.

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

WORKER = 0x5A7F6F0
WORKER_END = 0x5A8024B
RECV = 0x58193B0            # bounded block read: (out, rx list = chan+0x1a0, tx = chan+0x80)
SEM_ADD = 0x5CE5310         # batch semaphore release under the byte lock at chan+0x1c0
CONNECT = 0x5AB2680         # Client::connect poll (scripted, as in RE-012-i3911-client-read-replay)
CONNECT_DROP = 0x5A5B2E0
STREAM_DROP_CLOSE = 0x5A50650   # Option<Stream> drop on receiver close
DRAIN = 0x5AAB270           # receiver drain on close
SLOTS = {
    0x64E0518: 0x5CE91B0,   # AtomicWaker::register
    0x64E0520: 0x5CF3B90,   # wake_by_ref (coop budget exhausted)
    0x64E0510: 0x5CA0D20,   # thread-local destructor registration
    0x64E01F8: 0x5BB59D0,   # byte lock slow path
    0x64E4CB8: 0x5A8E7C0,   # Arc<Vec<u8>> payload, last release
    0x64E5B80: 0x5A8BD00,   # channel Arc, last release
    0x64DF9F0: 0x5C87D50,   # Once::call of the call-site cache
    0x64E0528: 0x5CF2FF0,   # unwind-only
}
ONCE_STATE = 0x64F01D8      # call-site cache state read at 0x5a7fc43, 0x5a7fc72 and 0x5a7fe74
ERR_DROP = 0xE0000010       # fake vtable entry: anyhow::Error drop through (*(*err))(err)
NANOS_NONE = 1_000_000_000  # Option<Instant> niche (and the closed read result)
EMPTY = NANOS_NONE + 1

FUTURE = X.HEAP_BASE + 0x20000  # worker future, state byte +0x1e9
CHAN = X.HEAP_BASE + 0x22000
DESC = X.HEAP_BASE + 0x22800
ERR_VTABLE = X.HEAP_BASE + 0x22900
RTRAFFIC = X.HEAP_BASE + 0x22A00
STATE = 0x1E9
CLIENT = 0x68
WRITE_FUT = 0x1F8           # Client::write future: +0 client, +8 payload, +0x10 len, +0x18 seconds, state +0xb00
CONNECT_FUT = 0x200         # connect future: +0 client, +8 seconds, state +0x3d8
WRITE_CALL = 0x5A7FE1A      # call of the Client::write poll (first poll and every resume)
REAL = set(C.REAL) | {WORKER}
BASE_SECS = 1000
DESCRIPTION = "consensus 192.0.2.9:4001"
ADDRESS = (bytes([192, 0, 2, 9]), 4001)

# Block starts whose execution classifies an item (recorded in order per item).
MARKS = {
    0x5A7FAE6: "stale",            # first age gate: saturating drop count, payload released
    0x5A7FBD1: "connect",          # connect attempt: clock sampled, 2.0 s future built
    0x5A7FC37: "connect_err",
    0x5A7FC72: "connect_ok",
    0x5A7FDD8: "write",            # write future built with 20.0 s
    0x5A7FE68: "write_err",
    0x5A7FEA1: "drop",             # second gate or write error: saturating drop count
}


def _strict_object_pairs_212_2034(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


class Machine(R.Machine):
    """Reader-packet machine plus `lock cmpxchg r/m8, r8` (0f b0), decoded as the 0f b1 form at width 1."""

    def __init__(self, image, patches=None):
        super().__init__(image, patches)
        machine, inner = self, self.cache
        self.marks = []

        class Cache(type(inner)):
            def get(self, pc, default=None):
                row = dict.get(self, pc)
                if row is not None:
                    return row
                code = machine.read_code(pc, 16)
                at = 0
                while code[at] in (0xF0, 0x2E):
                    at += 1
                if 0x40 <= code[at] <= 0x4F:
                    at += 1
                if code[at:at + 2] == b"\x0f\xb0":
                    if code[at - 1] & 0xF8 == 0x48:
                        raise X.EvidenceError("REX.W on a byte cmpxchg at %#x" % pc)
                    patched = bytearray(code)
                    patched[at + 1] = 0xB1
                    row = X.decode(lambda va, n: patched[va - pc:va - pc + n], pc)
                    row.width = 1
                    self[pc] = row
                    return row
                return super().get(pc, default)

        fresh = Cache()
        fresh.update(inner)
        self.cache = fresh

    def step(self, row):
        if row.va in MARKS:
            self.marks.append(MARKS[row.va])
        if row.va == WRITE_CALL:
            self.on_write_call()
        return super().step(row)


class WorkerRun(C.ClientRun):
    def __init__(self, image, case, patches=None):
        self.image = image
        self.m = Machine(image, patches)
        self.cursor = W.BUMP
        self.errors = {}
        self.events = []
        self.elapse = None
        self.offered = []
        self.written = bytearray()
        self.observer = []
        self.durations = []
        self.timer_polls = 0
        self.clock = 0
        self.frees = []
        self.case = case
        self.setup()

    def setup(self):
        W.Run.setup(self)
        m, mem = self.m, self.m.memory
        rel = self.image.relative()
        for slot, target in SLOTS.items():
            if rel.get(slot) != target:
                raise X.EvidenceError("slot %#x resolves to %#x" % (slot, rel.get(slot, 0)))
        m.real = frozenset(REAL)
        m.on_write_call = self.write_call
        self.formats, self.timers, self.items, self.item = [], [], [], None
        self.worker_clock = 0       # milliseconds after BASE_SECS
        self.payloads = {}
        m.calls.update({
            C.STREAM_DROP: self.drop_stream, W.INSTANT_NOW: self.now, RECV: self.recv, SEM_ADD: self.sem_add,
            CONNECT: self.connect, CONNECT_DROP: self.note("connect future drop"),
            STREAM_DROP_CLOSE: self.note("stream drop"), DRAIN: self.note("drain"),
        })
        m.slots.update({
            0x5CE91B0: self.note("waker register"), 0x5CF3B90: self.unexpected("budget exhausted"),
            0x5CA0D20: self.unexpected("tls register"), 0x5BB59D0: self.unexpected("byte lock contended"),
            0x5A8E7C0: self.payload_release, 0x5A8BD00: self.note("channel release"),
            0x5C87D50: self.once, ERR_DROP: self.error_drop,
        })
        mem.statics[ONCE_STATE] = 1   # never complete: every call-site check reaches Once::call
        mem.put_bytes(FUTURE, bytes(0x1000))
        mem.put_bytes(CHAN, bytes(0x800))
        desc = DESCRIPTION.encode()
        mem.put_bytes(DESC, desc)
        mem.write(ERR_VTABLE, 8, ERR_DROP)
        mem.write(RTRAFFIC, 8, 1 << 32)
        # Initial (state 0) layout: description String at +0, SocketAddr at +0x18, receiver at +0x38.
        mem.put_bytes(FUTURE, struct.pack("<QQQ", len(desc), DESC, len(desc)))
        ip, port = ADDRESS
        mem.put_bytes(FUTURE + 0x18, struct.pack("<H", 0) + ip + struct.pack("<H", port))
        mem.write(FUTURE + 0x38, 8, CHAN)
        mem.write(FUTURE + STATE, 1, 0)
        mem.write(CHAN, 8, 2)          # channel strong count: the worker's release never reaches zero
        mem.write(CHAN + 0x1B8, 1, 0)  # receiver side not closed
        self.events_log = []

    # --- helpers --------------------------------------------------------------
    def token(self, *detail):
        obj = self.alloc(16)
        self.m.memory.write(obj, 8, ERR_VTABLE)
        self.errors[obj] = detail
        return obj

    def note(self, what):
        def hook(m):
            self.log(what)
        return hook

    def log(self, what):
        (self.item["events"] if self.item is not None else self.events_log).append(what)

    def take(self, channel):
        if not self.events or self.events[0][0] != channel:
            raise X.Halt("script expects %s, worker called %s" % (self.events[0][0] if self.events else "nothing",
                                                                  channel))
        return self.events.pop(0)[1]

    def instant(self, ms):
        return BASE_SECS + ms // 1000, (ms % 1000) * 1_000_000

    # --- scripted boundaries -------------------------------------------------
    def now(self, m):
        ret = m.memory.read(m.regs[X.RSP], 8)
        m.keep_rdx = True
        if self.item is None:
            raise X.Halt("clock read outside an item")
        if WORKER <= ret < WORKER_END:
            secs, nanos = self.instant(self.worker_clock)
            self.item["now"] += 1
        else:
            secs, nanos = self.instant(self.worker_clock)   # inner deadline measurement: same instant
        m.regs[X.RAX], m.regs[X.RDX] = secs, nanos

    def close_item(self):
        if self.item is None:
            return
        mem = self.m.memory
        f = FUTURE

        def instant(at):
            nanos = mem.read(f + at + 8, 4)
            if nanos == NANOS_NONE:
                return None
            secs = mem.read(f + at, 8)
            return (secs - BASE_SECS) * 1000 + nanos // 1_000_000
        self.item.update({
            "dropped": mem.read(f + 0x160, 8),
            "failed_at": instant(0x138),
            "reject_before": instant(0x148),
            "connected_before": mem.read(f + 0x158, 1),
            "connected": int(mem.read(f + CLIENT, 8) != 2),
            "marks": list(self.m.marks),
        })
        self.items.append(self.item)
        self.item = None

    def recv(self, m):
        out = m.regs[X.RDI]
        if m.regs[X.RSI] != CHAN + 0x1A0 or m.regs[X.RDX] != CHAN + 0x80:
            raise X.Halt("queue read with unexpected channel pointers")
        if self.events and self.events[0][0] == "q":
            self.close_item()
            size, queued, clock = self.events.pop(0)[1]
            data = W.payload(size, len(self.items))
            buf = self.alloc(len(data))
            m.memory.put_bytes(buf, data)
            arc = self.alloc(40)
            m.memory.put_bytes(arc, struct.pack("<QQQQQ", 1, 1, len(data), buf, len(data)))
            self.payloads[arc] = len(self.items)
            secs, nanos = self.instant(queued)
            m.memory.put_bytes(out, struct.pack("<QQII", arc, secs, nanos, 0))
            self.worker_clock = clock
            self.m.marks = []
            self.item = {"size": size, "queued": queued, "clock": clock, "now": 0, "connects": [], "writes": [],
                         "arguments": 0, "released": 0, "permits": 0, "events": [], "payload_hex": data.hex(),
                         "payload_sha256": hashlib.sha256(data).hexdigest()}
        elif self.events and self.events[0][0] == "Z":
            self.events.pop(0)
            self.close_item()
            m.memory.put_bytes(out, struct.pack("<QQII", 0, 0, NANOS_NONE, 0))
            self.events_log.append("closed")
        else:
            self.close_item()
            m.memory.put_bytes(out, struct.pack("<QQII", 0, 0, EMPTY, 0))
            self.events_log.append("empty")

    def sem_add(self, m):
        if m.regs[X.RDI] != CHAN + 0x1C0 or m.regs[X.RSI] != 1:
            raise X.Halt("permit release with unexpected arguments")
        if m.memory.read(CHAN + 0x1C0, 1) != 1:
            raise X.Halt("permit release without the byte lock held")
        m.memory.write(CHAN + 0x1C0, 1, 0)    # the release path unlocks
        self.item["permits"] += 1

    def connect(self, m):
        fut = m.regs[X.RDI]
        client = m.memory.read(fut, 8)
        if fut != FUTURE + CONNECT_FUT or client != FUTURE + CLIENT:
            raise X.Halt("connect future at an unexpected place")
        seconds = R.f64(m.memory.read(fut + 8, 8))
        outcome = self.take("c")
        m.keep_rdx = True
        kind, after = outcome
        self.item["connects"].append([seconds, kind])
        if kind == "p":
            m.regs[X.RAX], m.regs[X.RDX] = 1, 0
            return
        if after is not None:
            self.worker_clock = after
        if kind == "x":
            m.regs[X.RAX], m.regs[X.RDX] = 0, self.token("connect", "scripted")
        else:
            mem = m.memory
            port = mem.read(client + 0xB6, 2)
            mem.write(client + 0x00, 8, 0)
            mem.write(client + 0x60, 8, RTRAFFIC)
            mem.write(client + 0x78, 8, W.TRAFFIC)
            mem.write(client + 0x90, 2, port)
            m.regs[X.RAX], m.regs[X.RDX] = 0, 0

    def once(self, m):
        if m.regs[X.RDI] != ONCE_STATE:
            raise X.Halt("Once::call on %#x" % m.regs[X.RDI])
        self.item["arguments"] += 1

    def error_drop(self, m):
        self.log("error drop: " + ":".join(str(x) for x in self.errors.get(m.regs[X.RDI], ("unknown",))))

    def payload_release(self, m):
        arc = m.memory.read(m.regs[X.RDI], 8)
        if self.payloads.get(arc) != len(self.items) or self.item is None:
            raise X.Halt("payload release of another item")
        self.item["released"] += 1

    def drop_stream(self, m):
        self.log("client stream dropped")

    def timer_poll(self, m):
        outer = m.regs[X.RSI] == FUTURE + WRITE_FUT + C.OUTER_TIMER
        self.timers.append("outer" if outer else "chunk")
        fire = self.elapse == "all" or (self.elapse == "outer" and outer)
        m.regs[X.RAX] = 0 if fire else 1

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
            if take:
                self.item["written"] = self.item.get("written", "") + m.memory.bytes_at(ptr, take).hex()
            m.regs[X.RAX], m.regs[X.RDX] = 0, take

    def write_call(self):
        mem = self.m.memory
        f = FUTURE + WRITE_FUT
        if mem.read(f + C.STATE, 1) == 0:
            if mem.read(f, 8) != FUTURE + CLIENT:
                raise X.Halt("write future for another client")
            payload = mem.bytes_at(mem.read(f + 8, 8), mem.read(f + 0x10, 8))
            if hashlib.sha256(payload).hexdigest() != self.item["payload_sha256"]:
                raise X.Halt("write of another payload")
            self.item["writes"].append(R.f64(mem.read(f + 0x18, 8)))

    # --- driver --------------------------------------------------------------
    def poll(self, events, elapse):
        self.events = list(events)
        self.elapse = elapse
        self.offered = []
        self.m.marks = self.m.marks if self.item is not None else []
        before = len(self.events_log)
        mem = self.m.memory
        rax = self.m.run(WORKER, {X.RDI: FUTURE, X.RSI: W.CX})
        if self.events:
            raise X.Halt("poll left scripted events unconsumed: %r" % self.events)
        status = "P" if rax & 1 else "R"
        state = mem.read(FUTURE + STATE, 1)
        if status == "R":
            self.close_item()
        return {"status": status, "state": state, "writes": self.offered,
                "queue": self.events_log[before:],
                "open_item": None if self.item is None else len(self.items)}


def parse_script(script):
    """Polls separated by `|`. A leading O fires the Client::write outer deadline, T every timer.
    Tokens: q<len>@<queued ms>/<clock ms> queue item (the clock is what the worker reads while handling it),
    c / cx / cp connect ok / error / Pending (optional @<ms> moves the clock when it completes),
    w<N> / wp / wx socket write, Z the queue reports closed."""
    polls = []
    for chunk in script.split("|"):
        elapse = {"O": "outer", "T": "all"}.get(chunk[:1])
        body = chunk[1:] if elapse else chunk
        events = []
        for tok in filter(None, body.split(";")):
            kind, rest = tok[0], tok[1:]
            if kind == "q":
                size, times = rest.split("@")
                queued, clock = times.split("/")
                events.append(("q", (int(size), int(queued), int(clock))))
            elif kind == "c":
                state, _, after = rest.partition("@")
                events.append(("c", ({"": "ok", "x": "x", "p": "p"}[state], int(after) if after else None)))
            elif kind == "w":
                events.append(("w", rest if rest in ("p", "x") else int(rest)))
            elif kind == "Z":
                events.append(("Z", None))
            else:
                raise ValueError(tok)
        polls.append((events, elapse))
    return polls


def frame_len(n):
    return 4 + 1 + n


CASES = [
    # name, script
    ("send_one", "q10@0/1000;c;w%d" % frame_len(10)),
    ("send_two_one_connect", "q10@0/1000;c;w15;q7@500/1200;w12"),
    ("stale_first_gate", "q10@0/5001"),
    ("age_exactly_5_passes", "q10@0/5000;c;w15"),
    ("queued_in_future_age_zero", "q10@3000/1000;c;w15"),
    ("connect_error_then_cooldown", "q10@0/1000;cx;q10@1500/2999"),
    ("cooldown_exactly_2_admits", "q10@0/1000;cx;q10@3000/3000;c;w15"),
    ("repeat_failure_restarts_timer", "q10@0/1000;cx;q10@3000/3000;cx;q10@4000/4500;q10@5000/5000;c;w15"),
    ("reconnect_fence", "q10@0/1000;c;w15;q10@1100/1100;wx;q10@3200/3200;c;w15;q10@3100/3300;q10@3200/3300;w15"),
    ("fence_equality_accepted", "q10@0/1000;c;wx;q10@3000/3000;c;w15;q10@3000/3100;w15"),
    ("connect_slow_makes_item_stale", "q10@0/1000;c@5001"),
    ("connect_pending_then_ok", "q10@0/1000;cp|c;w15"),
    ("write_pending_then_ok", "q10@0/1000;c;w3;wp|w12"),
    ("write_io_error", "q10@0/1000;c;w2;wx"),
    ("write_deadline", "q10@0/1000;c;wp|Twp"),
    ("drops_reset_on_connect", "q10@0/9000;q10@0/9000;q10@8000/9000;c;w15"),
    ("first_success_no_fence", "q10@0/1000;c;w15;q10@500/1500;w15"),
    ("empty_then_closed", "|q10@0/1000;c;w15|Z"),
    ("closed_with_stream", "q10@0/1000;c;w15;Z"),
]


def run_case(image, case, patches=None):
    name, script = case
    run = WorkerRun(image, {"payload": b"", "port": 0, "seconds": 0.0, "desc": "", "disconnected": True},
                    patches)
    polls = []
    for events, elapse in parse_script(script):
        polls.append(run.poll(events, elapse))
        if polls[-1]["status"] == "R":
            break
    if run.item is not None:
        run.item["pending"] = True
        run.close_item()
    return {"case": name, "script": script, "polls": polls, "items": run.items, "durations": run.durations,
            "timers": run.timers, "formats": run.formats, "seen": run.m.seen}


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
    ("stale_equality_drops", [(0x5A7FAE4, "7632", "7232")]),               # jbe -> jb: age 5.0 is stale
    ("cooldown_equality_waits", [(0x5A7FBB7, "0f92c0", "0f96c0")]),         # setb -> setbe: 2.0 still cools
    ("connect_seconds", [(0x5A7FBF3, "48b80000000000000040", "48b80000000000000840")]),   # 2.0 -> 3.0
    ("write_seconds", [(0x5A7FDF3, "48b80000000000003440", "48b80000000000003540")]),     # 20.0 -> 21.0
    ("fence_on_first_connect", [(0x5A7FC93, "741a", "9090")]),            # first success also sets the cutoff
    ("drops_not_reset", [(0x5A7FCC0, "48c7836001000000000000", "48c7836001000005000000")]),  # reset to 5
    ("fence_equality_rejects", [(0x5A7FDB5, "400f92c7", "400f96c7")]),      # setb -> setbe on equal seconds
    ("write_error_as_success", [(0x5A7FE66, "7455", "eb55")]),             # je -> jmp after the write
]


def tsv_rows(records):
    rows = ["case\tscript\tpolls\titems"]
    # items: `;`-separated; fields: payload_hex queued clock connects(seconds:kind/...) writes(seconds/...)
    # written_hex now_calls argument_checks dropped failed_at reject_before connected_before connected sent
    for rec in records:
        polls = ",".join("%s%d" % (p["status"], p["state"]) for p in rec["polls"])
        items = []
        for it in rec["items"]:
            sent = "write" in it["marks"] and "write_err" not in it["marks"] and "drop" not in it["marks"]
            if it.get("pending"):
                raise X.EvidenceError("%s: an item is still pending at the end of the script" % rec["case"])
            fields = [it["payload_hex"], str(it["queued"]), str(it["clock"]),
                      "/".join("%g:%s" % (sec, k) for sec, k in it["connects"]) or "-",
                      "/".join("%g" % sec for sec in it["writes"]) or "-",
                      it.get("written", "") or "-", str(it["now"]), str(it["arguments"]), str(it["dropped"]),
                      "-" if it["failed_at"] is None else str(it["failed_at"]),
                      "-" if it["reject_before"] is None else str(it["reject_before"]),
                      str(it["connected_before"]), str(it["connected"]), str(int(sent))]
            items.append(" ".join(fields))
        rows.append("\t".join([rec["case"], rec["script"], polls, ";".join(items)]))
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
    for va in (WORKER, C.CLIENT_WRITE):
        start, end = image.exact_fde(va)
        listing = R.linear(image, start, end) if va != WORKER else linear(image, start, end)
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
        "entry": "%#x" % WORKER,
        "coverage": coverage,
        "real_functions": ["%#x" % va for va in sorted(REAL)],
        "scripted_boundaries": {
            "direct": ["%#x" % va for va in sorted({W.POLL_WRITE, W.INSTANT_NOW, W.IO_TO_ERROR, W.LEN_TO_ERROR,
                                                    0x4ECE230, C.STREAM_DROP, RECV, SEM_ADD, CONNECT, CONNECT_DROP,
                                                    STREAM_DROP_CLOSE, DRAIN})],
            "slots": {"%#x" % s: "%#x" % t for s, t in sorted({**W.SLOT_TARGETS, **SLOTS}.items())}},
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
        retained = json.loads((HERE / "records.json").read_text(), object_pairs_hook=_strict_object_pairs_212_2034)
        if retained["cases"] != json.loads(json.dumps(records)):
            raise SystemExit("records.json cases differ from the replay")
        if controls and retained["controls"] != controls:
            raise SystemExit("records.json controls differ")
    for name, c in coverage.items():
        print("%s executed %d/%d instructions" % (name, c["instructions_executed"], c["instructions"]))
    print("cases=%d controls=%d vectors_sha256=%s" % (len(records), len(controls), doc["vectors_sha256"]))


def linear(image, start, end):
    """Instruction starts by capstone (the worker holds byte cmpxchg forms outside the interpreter's decoder)."""
    import capstone
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    code = image.blob[image.offset(start):image.offset(start) + end - start]
    rows = list(md.disasm(code, start))
    if not rows or rows[-1].address + rows[-1].size != end:
        raise X.EvidenceError("capstone listing of %#x incomplete" % start)
    return [r.address for r in rows]


if __name__ == "__main__":
    main()
