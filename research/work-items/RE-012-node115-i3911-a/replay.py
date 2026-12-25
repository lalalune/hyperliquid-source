"""Static differential replay of raw bodies. Run from the repository root."""
from pathlib import Path
import gc
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "RE-012-i3911-frame-reader-replay"))
import verify as v

X = v.X
X.HEAP_SIZE = 10 * 1024**2
image = X.load_image()
assert image.relative()[0x64e0990] == 0x1629690
assert image.relative()[0x64e0ae8] == 0x5c9b830


class Probe(v.Run):
    def setup(self):
        super().setup()
        self.trace = []
        self.header = True
        # Initialized empty program name, deterministic UTC placeholder.
        self.m.memory.statics[0x64f01a8] = 0
        self.m.memory.statics[0x64f0198] = 0
        self.m.slots[0x1629690] = lambda m: m.memory.put_bytes(m.regs[X.RDI], bytes(12))
        self.m.slots[0x5c9b830] = self.warn

    def calloc(self, m):
        super().calloc(m)
        self.owner = m.regs[X.RAX]

    def free(self, m):
        assert m.regs[X.RDI] == self.owner
        super().free(m)

    def warn(self, m):
        def q(a):
            return m.memory.read(a, 8)
        inner = q(m.regs[X.RSI] + 32)
        args = q(inner + 8)
        assert v.template(image, m.regs[X.RDI]) == [None, " WARN >>> ", None, " @@ ", None, "\n\n"]
        assert v.template(image, q(inner)) == ["reading bytes for ", None, ": ", None, "/", None]
        assert m.memory.bytes_at(q(q(args)), q(q(args) + 8)) == b"peer"
        self.trace.append(f"warn{q(q(args+16))}/{q(q(args+32))}")

    def poll_read(self, m):
        super().poll_read(m)
        if self.header:
            assert self.reads == [5]
            self.header = False
        else:
            self.trace.append(f"read{self.reads[-1]}")

    def from_secs_f64(self, m):
        super().from_secs_f64(m)
        self.trace.append(f"arm{self.durations[-1]:g}")

    def timer_poll(self, m):
        self.trace.append("timer")
        super().timer_poll(m)


ERRORS = {
    ("err", "io", "kind37", "early eof"): "eof",
    ("err", "io", "scripted", ""): "io",
    ("err", "message", "lu::timeout tcp_read_exact: deadline has elapsed", ""): "timeout",
}


def native(reader, length, script, patches=None):
    run = Probe(image, reader, dict(time_header=0, desc="peer", limit=9000000), patches)
    data = bytearray()
    rows = []
    for i, step in enumerate(script):
        events = [] if i else [("d", bytes.fromhex(v.frame(length, 0)))]
        part = bytes([i + 1]) * int(step[:-1])
        data.extend(part)
        if part:
            events.append(("d", part))
        stop = step[-1]
        if stop in "pxe" or (stop == "t" and len(data) < length):
            events.append(("p" if stop == "t" else stop, None))
        poll = run.poll(events, stop == "t")
        result = poll["result"]
        if poll["status"] == "P":
            assert poll["state"] == 5 and not run.frees
            status = "pending"
        else:
            assert poll["state"] == 1 and i == len(script) - 1
            if result[0] == "ok":
                assert run.m.memory.read(v.OUT + 8, 8) == run.owner
                assert result[1] == data.hex() and not run.frees
                status = "ok"
            else:
                assert run.frees == [length]
                status = ERRORS[result]
        charged = poll["requested"] - (5 if i == 0 else 0)
        rows.append(f"{','.join(run.trace)} +{charged} {status}")
        run.trace.clear()
    assert run.allocs == [length] and status != "pending"
    return rows


CASES = [
    ("below", 3999999, "3999999s"),
    ("exact", 4000000, "4000000s"),
    ("tail", 4000001, "4000001s"),
    ("resume", 4000003, "3999999p 2p 0p 2s"),
    ("late_ready", 4000003, "4000001p 2t"),
    ("late_partial", 4000003, "4000000p 2t"),
    ("first_timeout", 4000003, "3999999p 0t"),
    ("tail_eof", 4000003, "4000001p 0e"),
    ("tail_io", 4000003, "4000000x"),
    ("third", 8000001, "8000000p 1s"),
]
print("RE-012 #3911 Linux x86-64 #115", X.SHA256)
print("bash research/work-items/RE-012-node115-i3911-a/replay.sh")
for name, length, steps in CASES:
    script = steps.split()
    rust = subprocess.check_output([sys.argv[1], str(length), *script], text=True).splitlines()
    for reader in ("rpc", "listener"):
        observed = native(reader, length, script)
        assert observed == rust, (name, reader, observed, rust)
        gc.collect()
    if name == "resume":
        mutant = subprocess.check_output([sys.argv[2], str(length), *script], text=True).splitlines()
        assert mutant != observed and mutant[2].startswith("arm20,read2,timer +2 ")
        print("Rust rearm on resume rejected", mutant[2])
    print(name, length, steps, "rpc=listener=rust", " | ".join(observed))

for reader, threshold, cap in [("rpc", 0x5ab555d, 0x5ab5700), ("listener", 0x2b79856, 0x2b799fc)]:
    for va, size, expected in [(threshold+3, 4000000, "arm20,read4000000 +4000000 ok"),
                               (cap+1, 4000002, "arm20,read4000001,warn4000001/4000002,arm20,read1,warn4000002/4000002 +4000002 ok")]:
        off = image.offset(va)
        assert int.from_bytes(image.blob[off:off+4], "little") == 4000000
        args = [str(size), f"{size}s"]
        changed = native(reader, size, args[1:], {va: 1})
        baseline = subprocess.check_output([sys.argv[1], *args], text=True).splitlines()
        assert changed == [expected] and changed != baseline
        print(reader, hex(va), "00->01 rejected", changed[0])
        gc.collect()
