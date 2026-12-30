#!/usr/bin/env python3
"""RE-012 #3911: replay the #115 `Client::write` poll 0x5ab2e60 with scripted socket and timer results.

The pinned node #115 bytes are interpreted offline by tools/x86_115.py; the binary is never executed.
0x5ab2e60 runs as #115 code together with the frame writer it awaits (shell 0x5ab6ce0, body poll
0x5ab5be0 and their callees, as in RE-012-i3911-frame-writer-replay), its own deadline and drop helpers
(0x5a47f20, 0x5a44d30, 0x5a419b0, 0x5a483f0, 0x5a3bb10) and the Instant subtraction 0x5c84210. The
socket write, the clock, the timer entry poll, the runtime handle, allocation, `fmt::format`, the
string/io error converters and the `Option<Stream>` drop 0x5b26b00 are scripted boundaries whose inputs
are recorded. `fmt::format` renders the observed template with the observed arguments, so labels and
error messages are the strings #115 builds.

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
    "frame_writer_replay", HERE.parent / "RE-012-i3911-frame-writer-replay" / "verify.py")
W = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(W)
R = W.R

CLIENT_WRITE = 0x5AB2E60
STREAM_DROP = 0x5B26B00     # drop of the client's Option<Stream>, called before the tag is set to 2
FUT = X.HEAP_BASE + 0x3000  # 0xb08-byte Client::write future
DESC = X.HEAP_BASE + 0x4000
CLIENT = W.STREAM           # Option<Stream> is inline at client +0x00 (tag 2 = None)
STATE = 0xB00
OUTER_TIMER = 0x710         # rsi of the outer timer poll at 0x5ab35f0 is the future's +0x710
REAL = set(W.REAL) | {CLIENT_WRITE, 0x5A47F20, 0x5A44D30, 0x5A419B0, 0x5A483F0, 0x5A3BB10}
FMT_STRING_DISPLAY = 0x59DBFB0  # rdi = &String: pad(ptr = [+8], len = [+0x10])
FMT_LIMITED_STRING_DEBUG = 0x5829EA0  # 10,000-byte limited adapter over 0x4f0d8d0, <&String as Debug>


def _strict_object_pairs_214_2134(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


class Renderer(R.Run):
    def argument(self, ptr, fmt):
        mem = self.m.memory
        if fmt == FMT_STRING_DISPLAY:
            return mem.bytes_at(mem.read(ptr + 8, 8), mem.read(ptr + 16, 8)).decode()
        if fmt == FMT_LIMITED_STRING_DEBUG:
            s = mem.read(ptr, 8)
            text = mem.bytes_at(mem.read(s + 8, 8), mem.read(s + 16, 8)).decode()
            if any(c in text for c in '\\"\n') or len(text) >= 10_000:
                raise X.EvidenceError("description needs escaping or truncation, which is not modelled")
            return '"%s"' % text
        return super().argument(ptr, fmt)


class ClientRun(W.Run):
    def setup(self):
        super().setup()
        m, mem = self.m, self.m.memory
        m.real = frozenset(REAL)
        m.calls[STREAM_DROP] = self.drop_stream
        self.drops = []
        self.timers = []
        desc = self.case["desc"].encode()
        mem.put_bytes(DESC, desc)
        mem.write(CLIENT + 0x00, 8, 2 if self.case["disconnected"] else 0)
        mem.write(CLIENT + 0x98, 8, len(desc))
        mem.write(CLIENT + 0xA0, 8, DESC)
        mem.write(CLIENT + 0xA8, 8, len(desc))
        mem.write(FUT + 0x00, 8, CLIENT)
        mem.write(FUT + 0x08, 8, W.PAYLOAD)
        mem.write(FUT + 0x10, 8, len(self.case["payload"]))
        mem.write(FUT + 0x18, 8, struct.unpack("<Q", struct.pack("<d", self.case["seconds"]))[0])
        mem.write(FUT + STATE, 1, 0)

    def drop_stream(self, m):
        self.drops.append({"client": m.regs[X.RDI] - CLIENT, "tag": m.memory.read(m.regs[X.RDI], 8)})

    def timer_poll(self, m):
        outer = m.regs[X.RSI] == FUT + OUTER_TIMER
        self.timers.append("outer" if outer else "chunk")
        self.timer_polls += 1
        fire = self.elapse == "all" or (self.elapse == "outer" and outer)
        m.regs[X.RAX] = 0 if fire else 1

    def render(self, tpl, args):
        renderer = Renderer.__new__(Renderer)
        renderer.image, renderer.m = self.image, self.m
        return renderer.render(tpl, args)

    def format(self, m):
        out, tpl, args = m.regs[X.RDI], m.regs[X.RSI], m.regs[X.RDX]
        text = self.render(tpl, args).encode()
        ptr = self.alloc(len(text))
        m.memory.put_bytes(ptr, text)
        m.memory.put_bytes(out, struct.pack("<QQQ", len(text), ptr, len(text)))
        self.formats.append(text.decode())

    def format_to_error(self, m):
        s = m.regs[X.RDI]
        text = m.memory.bytes_at(m.memory.read(s + 8, 8), m.memory.read(s + 16, 8)).decode()
        m.regs[X.RAX] = self.token("message", text)

    def poll(self, events, elapse):
        self.events = list(events)
        self.elapse = elapse
        self.offered = []
        before = self.m.memory.read(W.TRAFFIC + 0x10, 8)
        rax = self.m.run(CLIENT_WRITE, {X.RDI: FUT, X.RSI: W.CX})
        if self.events:
            raise X.Halt("poll left scripted writes unconsumed: %r" % self.events)
        rdx = self.m.regs[X.RDX]
        requested = self.m.memory.read(W.TRAFFIC + 0x10, 8) - before
        if rax & 1:
            return {"status": "P", "writes": self.offered, "requested": requested, "result": None}
        if rdx == 0:
            result = ("ok",)
        else:
            result = ("err",) + tuple(str(x) for x in self.errors.get(rdx, ("unknown", hex(rdx))))
        return {"status": "R", "writes": self.offered, "requested": requested, "result": result}


def parse_script(script):
    """Polls separated by `|`; prefix `T` fires every timer, `O` only the outer Client::write deadline."""
    polls = []
    for chunk in script.split("|"):
        elapse = {"T": "all", "O": "outer"}.get(chunk[:1])
        body = chunk[1:] if elapse else chunk
        events = [(t, 0) if t in ("p", "x") else ("w", int(t)) for t in filter(None, body.split(";"))]
        polls.append((events, elapse))
    return polls


BIG = 4_000_000
CASES = [
    # name, payload length, port, outer seconds, description, disconnected, script
    ("disconnected", 10, 4001, 2.0, "peer-a", True, ""),
    ("whole", 3, 4001, 2.0, "peer-a", False, "8"),
    ("short_and_pending", 10, 4001, 2.0, "peer-b", False, "2;p|3;p|10"),
    ("io_error", 10, 4001, 2.0, "peer-a", False, "4;x"),
    ("write_zero", 3, 4001, 2.0, "peer-a", False, "0"),
    ("outer_deadline", 10, 4001, 2.0, "rpc 192.0.2.7:4001", False, "p|Op"),
    ("outer_deadline_after_progress", 10, 4001, 0.5, "peer-c", False, "3;p|Op"),
    ("both_deadlines", 10, 4001, 2.0, "peer-a", False, "p|Tp"),
    ("compressed", 2000, 4001, 2.0, "peer-a", False, "%d" % BIG),
    ("raw_port_3999", 2000, 3999, 2.0, "peer-a", False, "%d" % BIG),
]

CONTROLS = [
    ("disconnected_niche", [(0x5AB2EF0, "02", "03")]),             # cmp dword [client],2 -> 3
    ("stream_invalidation", [(0x5AB3658, "49c70702000000", "49c70700000000")]),  # tag store 2 -> 0
    ("chunk_delay_tag", [(0x5AB354B, "48c783a807000000000000", "48c783a807000001000000")]),  # Default -> Explicit
    ("outer_timer_always_fires", [(0x5AB35F8, "74", "eb")]),        # Pending outer timer treated as fired
]


def run_case(image, case, patches=None):
    name, size, port, seconds, desc, disconnected, script = case
    data = W.payload(size, len(name))
    run = ClientRun(image, {"payload": data, "port": port, "seconds": seconds, "desc": desc,
                            "disconnected": disconnected}, patches)
    run.formats = []
    polls = []
    for events, elapse in parse_script(script):
        polls.append(run.poll(events, elapse))
        if polls[-1]["status"] == "R":
            break
    mem = run.m.memory
    return {
        "case": name, "size": size, "port": port, "seconds": seconds, "desc": desc,
        "disconnected": disconnected, "script": script,
        "payload_sha256": hashlib.sha256(data).hexdigest(), "polls": polls,
        "written_hex": bytes(run.written).hex(), "observer": run.observer,
        "durations": run.durations, "timers": run.timers, "formats": run.formats,
        "stream_drops": run.drops, "tag_after": mem.read(CLIENT, 8),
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
    rows = ["case\tsize\tport\tseconds\tdesc\tdisconnected\tscript\tpolls\tresult_hex\twritten_hex\tobserver\tinvalidated"]
    for rec in records:
        polls = ",".join("%s:%s:%d" % (p["status"], "+".join(map(str, p["writes"])), p["requested"])
                         for p in rec["polls"])
        result = rec["polls"][-1]["result"]
        result = "pending" if result is None else "\x1f".join(result)
        observer = "|".join("%d:%d" % (o[1], o[2]) for o in rec["observer"])
        rows.append("\t".join([rec["case"], str(rec["size"]), str(rec["port"]), repr(rec["seconds"]), rec["desc"],
                               str(int(rec["disconnected"])), rec["script"], polls, result.encode().hex(),
                               rec["written_hex"], observer, str(int(rec["tag_after"] == 2))]))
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
    start, end = image.exact_fde(CLIENT_WRITE)
    listing = R.linear(image, start, end)
    coverage = {"%#x" % CLIENT_WRITE: {"end": "%#x" % end, "bytes": end - start, "instructions": len(listing),
                                       "instructions_executed": sum(1 for x in listing if x in seen)}}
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
            print("control %-22s changed %d/%d cases" % (name, len(changed), len(records)))
            if not changed:
                raise SystemExit("control %s changed nothing" % name)
    tsv = tsv_rows(records)
    doc = {
        "target": {"path": "artifacts/node/115/hl-node", "sha256": X.SHA256},
        "entry": "%#x" % CLIENT_WRITE,
        "coverage": coverage,
        "real_functions": ["%#x" % va for va in sorted(REAL)],
        "scripted_boundaries": {"direct": ["%#x" % va for va in (W.POLL_WRITE, W.INSTANT_NOW, W.IO_TO_ERROR,
                                                                 W.LEN_TO_ERROR, 0x4ECE230, STREAM_DROP)],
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
        retained = json.loads((HERE / "records.json").read_text(), object_pairs_hook=_strict_object_pairs_214_2134)
        if retained["cases"] != json.loads(json.dumps(records)):
            raise SystemExit("records.json cases differ from the replay")
        if controls and retained["controls"] != controls:
            raise SystemExit("records.json controls differ")
    for name, c in coverage.items():
        print("%s executed %d/%d instructions" % (name, c["instructions_executed"], c["instructions"]))
    print("cases=%d controls=%d vectors_sha256=%s" % (len(records), len(controls), doc["vectors_sha256"]))


if __name__ == "__main__":
    main()
