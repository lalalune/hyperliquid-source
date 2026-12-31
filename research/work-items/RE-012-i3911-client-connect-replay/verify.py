#!/usr/bin/env python3
"""RE-012 #3911: replay the #115 `Client::connect` poll 0x5ab2680 with scripted socket and timer results.

The pinned node #115 bytes are interpreted offline by tools/x86_115.py; the binary is never executed.
0x5ab2680 runs as #115 code with the connector it awaits (`Stream::connect` 0x5ab3b90, which inlines
tokio's connect), the drops of the connect future and timer, the timeout error builder 0x5aa9050 and
the Instant subtraction 0x5c84210. Creating the socket (0x475b2e0), registering it (0x5cf24b0), its
readiness poll (0x5cf22f0), getsockopt, close, the deregistration and registration drops, the Stream
constructor and drop, the clock, the timer entry poll, allocation, `fmt::format` and the error
converters are scripted boundaries. Every boundary call is logged in order.

    python3 verify.py               # replay, compare with vectors.tsv and records.json
    python3 verify.py --self-test   # also require every byte-patch control to change the observations
    python3 verify.py --write       # rewrite the retained copies
"""

import hashlib
import importlib.util
import ipaddress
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

CONNECT = 0x5AB2680
DIAL = 0x5AB3B90
SOCKET_CONNECT, REGISTER, POLL_READY = 0x475B2E0, 0x5CF24B0, 0x5CF22F0
STREAM_NEW, STREAM_DROP = 0x4784D00, 0x5A50650
DEREGISTER, REGISTRATION_DROP = 0x4EE5320, 0x5A518E0
STATIC_TO_ERROR = 0x4ECE1F0
REAL = {CONNECT, DIAL, 0x5A419F0, 0x5A41F10, 0x5A5BE00, 0x5A4B8F0, 0x5A52490, 0x5A423A0, 0x5AA9050, 0x5C84210}
SLOTS = {0x64E7788: SOCKET_CONNECT, 0x64E14D8: POLL_READY, 0x64E7540: STREAM_NEW, 0x64E0848: 0x5CF2B50}
IMPORTS = {0x64DFE78: "close", 0x64E14E0: "getsockopt", 0x64DFFC8: "__errno_location"}

FUT = X.HEAP_BASE + 0x3000      # 0x3e0-byte Client::connect future
CLIENT = X.HEAP_BASE + 0x4000   # Option<Stream> +0x00 (tag 2 = None), description +0x98, address +0xb0
DESC = X.HEAP_BASE + 0x4800
ERRNO = X.HEAP_BASE + 0x4A00
STATE = 0x3D8
TIMER = 0x138
FD = 37


def _strict_object_pairs_225_0304(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def address_bytes(text):
    """SocketAddr: tag 0, octets +2, port +6; or tag 1 and a 28-byte V6 body only the boundaries read."""
    host, port = text.rsplit(":", 1)
    address = ipaddress.ip_address(host.strip("[]"))
    if address.version == 4:
        return struct.pack("<H4sH", 0, address.packed, int(port)) + bytes(24)
    return struct.pack("<HH16sIII", 1, int(port), address.packed, 0, 0, 0)[:32]


class ConnectRun(C.ClientRun):
    def setup(self):
        W.Run.setup(self)
        m, mem = self.m, self.m.memory
        rel = self.image.relative()
        for slot, target in SLOTS.items():
            if rel.get(slot) != target:
                raise X.EvidenceError("slot %#x resolves to %#x" % (slot, rel.get(slot, 0)))
        names = dict(R.Run.glob_names(self))
        for slot, name in IMPORTS.items():
            if names.get(slot) != name:
                raise X.EvidenceError("slot %#x is %r" % (slot, names.get(slot)))
            mem.statics[slot] = 0xF0000000 + slot
        m.real = frozenset(REAL)
        m.calls.update({
            REGISTER: self.register, DEREGISTER: self.logged("deregister"),
            REGISTRATION_DROP: self.logged("registration_drop"), STREAM_DROP: self.stream_drop,
            STATIC_TO_ERROR: self.static_to_error,
        })
        m.slots.update({
            SOCKET_CONNECT: self.socket_connect, POLL_READY: self.poll_ready, STREAM_NEW: self.stream_new,
            0xF0000000 + 0x64DFE78: self.close, 0xF0000000 + 0x64E14E0: self.getsockopt,
            0xF0000000 + 0x64DFFC8: self.errno,
        })
        step = m.step

        def tail(row):      # 0x5a5be34 leaves through `jmp 0x5a518e0`; end a scripted tail call like `ret`
            if row.op == "jmp" and row.target in m.calls:
                m.stub(m.calls[row.target])
                return m.pop()
            return step(row)
        m.step = tail
        for va in (0x1680BD0, 0x5C700A0, 0x1680C10):
            m.slots[va] = self.unexpected("%#x" % va)
        self.log = []
        desc = self.case["desc"].encode()
        mem.put_bytes(DESC, desc)
        mem.put_bytes(CLIENT, bytes(0xD0))
        mem.write(CLIENT, 8, 0 if self.case["connected"] else 2)
        mem.write(CLIENT + 8, 8, 0x01D)
        mem.put_bytes(CLIENT + 0x98, struct.pack("<QQQ", len(desc), DESC, len(desc)))
        mem.put_bytes(CLIENT + 0xB0, address_bytes(self.case["address"]))
        mem.write(FUT, 8, CLIENT)
        mem.write(FUT + 8, 8, struct.unpack("<Q", struct.pack("<d", self.case["seconds"]))[0])
        mem.write(FUT + STATE, 1, 0)

    def event(self, kind):
        if not self.events or self.events[0][0] != kind:
            raise X.Halt("%s against script %r" % (kind, self.events[:1]))
        return self.events.pop(0)[1]

    def os_error(self, code):
        return code << 32 | 2   # io::Error::from_raw_os_error, stored inline

    def logged(self, name):
        def hook(m):
            self.log.append(name)
        return hook

    def socket_connect(self, m):
        out, addr = m.regs[X.RDI], m.regs[X.RSI]
        if m.memory.bytes_at(addr, 32)[:8] != address_bytes(self.case["address"])[:8]:
            raise X.EvidenceError("connector received another address")
        code = self.event("c")
        self.log.append("socket")
        m.memory.put_bytes(out, struct.pack("<IIQ", 1 if code else 0, 0 if code else FD, self.os_error(code)))

    def register(self, m):
        out, fd, interest = m.regs[X.RDI], m.memory.read(m.regs[X.RSI], 4), m.regs[X.RDX]
        code = self.event("g")
        self.log.append("register(%d,%d)" % (fd, interest))
        m.memory.put_bytes(out, struct.pack("<QQQ", 2 if code else 0, self.os_error(code) if code else 0x5E0, 0x5E1))

    def poll_ready(self, m):
        out = m.regs[X.RDI]
        kind, value = self.events.pop(0) if self.events else ("exhausted", 0)
        if kind not in ("p", "r", "x", "k"):
            raise X.Halt("readiness against script %r" % kind)
        self.log.append("ready(%d)" % m.regs[X.RCX])
        self.so_error = (kind, value)
        m.memory.put_bytes(out, bytes(0x20))
        if kind == "x":
            m.memory.write(out, 8, self.os_error(value))
        m.memory.write(out + 9, 1, {"p": 3, "x": 2}.get(kind, 0))

    def getsockopt(self, m):
        level, name, value, size = (m.regs[r] for r in (X.RSI, X.RDX, X.RCX, X.R8))
        self.log.append("getsockopt(%d,%d,%d,%d)" % (m.regs[X.RDI], level, name, m.memory.read(size, 4)))
        kind, code = self.so_error
        if kind == "k":     # the call itself fails with errno
            m.memory.write(ERRNO, 4, code)
            m.regs[X.RAX] = 0xFFFFFFFF
        else:
            m.memory.write(value, 4, code)
            m.regs[X.RAX] = 0

    def errno(self, m):
        m.regs[X.RAX] = ERRNO

    def close(self, m):
        self.log.append("close(%d)" % (m.regs[X.RDI] & 0xFFFFFFFF))
        m.regs[X.RAX] = 0

    def stream_new(self, m):
        out, sock = m.regs[X.RDI], m.regs[X.RSI]
        ip, port = m.regs[X.RDX] & 0xFFFFFFFF, m.regs[X.RCX] & 0xFFFF
        if m.memory.read(sock + 0x18, 4) != FD:
            raise X.EvidenceError("stream built from another socket")
        self.log.append("stream_new(%s:%d)" % (ipaddress.IPv4Address(struct.pack("<I", ip)), port))
        m.memory.put_bytes(out, struct.pack("<QQ", 1, 0x2E3) + bytes(range(0x88)))

    def stream_drop(self, m):
        ptr = m.regs[X.RDI]
        self.log.append("stream_drop(%s)" % ("client" if ptr == CLIENT else hex(ptr)))

    def static_to_error(self, m):
        text = m.memory.bytes_at(m.regs[X.RDI], m.regs[X.RSI]).decode()
        m.regs[X.RAX] = self.token("message", text)

    def io_to_error(self, m):
        word = m.regs[X.RDI]
        if word & 3 != 2:
            raise X.EvidenceError("io error word %#x" % word)
        m.regs[X.RAX] = self.token("os", str(word >> 32))

    def now(self, m):
        super().now(m)
        self.log.append("clock")

    def timer_poll(self, m):
        if m.regs[X.RSI] != FUT + TIMER:
            raise X.EvidenceError("another timer")
        self.log.append("timer")
        m.regs[X.RAX] = 0 if self.elapse else 1

    def free(self, m):
        self.log.append("free(%d)" % m.regs[X.RSI])

    def poll(self, events, elapse):
        self.events, self.elapse, self.log = list(events), elapse, []
        rax = self.m.run(CONNECT, {X.RDI: FUT, X.RSI: W.CX}) & 0xFF
        if self.events:
            raise X.Halt("poll left scripted results unconsumed: %r" % self.events)
        rdx = self.m.regs[X.RDX]
        result = None
        if not rax:
            result = ("ok",) if rdx == 0 else self.errors.get(rdx, ("unknown", hex(rdx)))
        return {"status": "P" if rax else "R", "log": self.log, "result": result,
                "state": self.m.memory.read(FUT + STATE, 1)}


def parse_script(script):
    """Polls separated by `|`; `T` fires the deadline timer when polled. Results in order:
    c/c<errno> socket creation, g/g<errno> registration, then p (not ready), r<SO_ERROR>,
    k<errno> (getsockopt fails) or x<errno> (readiness poll fails)."""
    polls = []
    for chunk in script.split("|"):
        elapse = chunk.startswith("T")
        body = chunk[1:] if elapse else chunk
        polls.append(([(t[0], int(t[1:] or 0)) for t in body.split(";")], elapse))
    return polls


V4, V6, MAPPED = "127.0.0.1:4001", "[::1]:4001", "[::ffff:127.0.0.1]:4001"
CASES = [
    # name, address, seconds, description, already connected, script
    ("ok_first_poll", V4, 2.0, "peer-a", False, "c;g;r0"),
    ("ok_after_pending", V4, 2.0, "peer-a", False, "c;g;p|p|r0"),
    ("ok_replaces_stream", V4, 2.0, "peer-a", True, "c;g;p|r0"),
    ("refused", V4, 2.0, "peer-a", False, "c;g;p|r111"),
    ("refused_keeps_stream", V4, 2.0, "peer-a", True, "c;g;p|r111"),
    ("deadline", V4, 2.0, "rpc 192.0.2.7:4001", False, "c;g;p|Tp"),
    ("deadline_keeps_stream", V4, 0.5, "peer-a", True, "c;g;p|p|Tp"),
    ("deadline_label_is_display", V4, 2.0, 'a"b', False, "c;g;p|Tp"),
    ("deadline_zero_first_poll", V4, 0.0, "peer-a", False, "Tc;g;p"),
    ("ready_beats_zero_deadline", V4, 0.0, "peer-a", False, "Tc;g;r0"),
    ("ready_beats_fired_deadline", V4, 2.0, "peer-a", False, "c;g;p|Tr0"),
    ("refused_beats_fired_deadline", V4, 2.0, "peer-a", False, "c;g;p|Tr111"),
    ("v6", V6, 2.0, "peer-a", False, "c;g;r0"),
    ("v6_keeps_stream", V6, 2.0, "peer-a", True, "c;g;r0"),
    ("v6_refused", V6, 2.0, "peer-a", False, "c;g;r111"),
    ("v6_mapped", MAPPED, 2.0, "peer-a", False, "c;g;r0"),
    ("socket_error", V4, 2.0, "peer-a", False, "c101"),
    ("register_error", V4, 2.0, "peer-a", False, "c;g28"),
    ("readiness_error", V4, 2.0, "peer-a", True, "c;g;p|x5"),
    ("getsockopt_error", V4, 2.0, "peer-a", False, "c;g;k88"),
]

CONTROLS = [
    ("timer_pending_inverted", [(0x5AB2AB6, "7442", "7542")]),
    ("connector_pending_tag", [(0x5AB2A92, "4983fe03", "4983fe02")]),
    ("replace_test_skips_drop", [(0x5AB2C18, "833f02", "833f00")]),
    ("result_tag_bound", [(0x5AB2BF9, "4183fe02", "4183fe01")]),
    ("v6_tag_test", [(0x5AB414D, "807b2000", "807b2001")]),
    ("so_error_name", [(0x5AB4021, "ba04000000", "ba03000000")]),
    ("so_error_zero_test", [(0x5AB4036, "4885ed", "4885e4")]),
    ("readiness_pending_tag", [(0x5AB3FE0, "3c03", "3c02")]),
]


def run_case(image, case, patches=None):
    name, address, seconds, desc, connected, script = case
    run = ConnectRun(image, {"payload": b"", "port": 0, "seconds": seconds, "address": address,
                             "desc": desc, "connected": connected}, patches)
    run.formats = []
    polls = []
    for events, elapse in parse_script(script):
        polls.append(run.poll(events, elapse))
        if polls[-1]["status"] == "R":
            break
    mem = run.m.memory
    tag, word = mem.read(CLIENT, 8), mem.read(CLIENT + 8, 8)
    stream = {(2, 0x1D): "none", (0, 0x1D): "old", (1, 0x2E3): "new"}.get((tag, word), "tag %d word %#x" % (tag, word))
    if stream == "new" and mem.bytes_at(CLIENT + 0x10, 0x88) != bytes(range(0x88)):
        raise X.EvidenceError("%s: stream body differs from the constructor output" % name)
    return {"case": name, "address": address, "seconds": seconds, "desc": desc, "connected": connected,
            "script": script, "polls": polls, "stream_after": stream, "durations": run.durations,
            "formats": run.formats, "seen": run.m.seen}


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
    rows = ["case\taddress\tseconds\tdesc\tconnected\tscript\tpolls\tresult\tstream_after\tlabel\tlog"]
    for r in records:
        rows.append("\t".join([
            r["case"], r["address"], repr(r["seconds"]), r["desc"], str(int(r["connected"])), r["script"],
            "".join(p["status"] for p in r["polls"]), " ".join(r["polls"][-1]["result"] or ("pending",)),
            r["stream_after"], r["formats"][0], " | ".join(" ".join(p["log"]) for p in r["polls"])]))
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
    for entry in (CONNECT, DIAL):
        start, end = image.exact_fde(entry)
        listing = R.linear(image, start, end)
        coverage["%#x" % entry] = {"end": "%#x" % end, "bytes": end - start, "instructions": len(listing),
                                   "instructions_executed": sum(1 for x in listing if x in seen)}
    records = comparable(rows)
    controls = []
    if "--self-test" in sys.argv or "--write" in sys.argv:
        for name, sites in CONTROLS:
            patches = {}
            for va, old, new in sites:
                old_b, new_b = bytes.fromhex(old), bytes.fromhex(new)
                at = image.offset(va)
                if bytes(image.blob[at:at + len(old_b)]) != old_b:
                    raise SystemExit("control %s: bytes at %#x are %s" % (name, va, image.blob[at:at + len(old_b)].hex()))
                patches.update({va + i: b for i, b in enumerate(new_b)})
            mutated = comparable(observations(image, patches))
            changed = [b["case"] for b, m in zip(records, mutated) if b != m]
            controls.append({"name": name, "sites": [{"va": "%#x" % va, "old": o, "new": n} for va, o, n in sites],
                             "changed_cases": changed})
            print("control %-24s changed %d/%d cases" % (name, len(changed), len(records)))
            if not changed:
                raise SystemExit("control %s changed nothing" % name)
    tsv = tsv_rows(records)
    doc = {
        "target": {"path": "artifacts/node/115/hl-node", "sha256": X.SHA256},
        "coverage": coverage,
        "real_functions": ["%#x" % va for va in sorted(REAL)],
        "scripted_boundaries": ["%#x" % va for va in (SOCKET_CONNECT, REGISTER, POLL_READY, DEREGISTER,
                                REGISTRATION_DROP, STREAM_NEW, STREAM_DROP, W.INSTANT_NOW, 0x5CE94C0, 0x5CF2B50,
                                W.IO_TO_ERROR, STATIC_TO_ERROR, 0x4ECE230, 0x141E3A0)] + sorted(IMPORTS.values()),
        "cases": records, "controls": controls, "vectors_sha256": hashlib.sha256(tsv.encode()).hexdigest(),
    }
    text = json.dumps(doc, indent=1, sort_keys=True) + "\n"
    if "--write" in sys.argv:
        (HERE / "vectors.tsv").write_text(tsv)
        (HERE / "records.json").write_text(text)
    else:
        if (HERE / "vectors.tsv").read_text() != tsv:
            raise SystemExit("vectors.tsv differs from the replay")
        retained = json.loads((HERE / "records.json").read_text(), object_pairs_hook=_strict_object_pairs_225_0304)
        if retained["cases"] != json.loads(json.dumps(records)):
            raise SystemExit("records.json cases differ from the replay")
        if controls and retained["controls"] != controls:
            raise SystemExit("records.json controls differ")
    for name, c in coverage.items():
        print("%s executed %d/%d instructions" % (name, c["instructions_executed"], c["instructions"]))
    print("cases=%d controls=%d vectors_sha256=%s" % (len(records), len(controls), doc["vectors_sha256"]))


if __name__ == "__main__":
    main()
