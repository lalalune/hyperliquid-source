"""Offline node #115 monitor poll, wait, cancellation and LSDA cleanup traces."""
import argparse
from itertools import product
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[3]
sys.path.insert(0, str(ROOT / "tools"))
from abci_greeting_115 import parse_lsda
from byte_progress import digest, require
from x86_115 import (
    CALLEE_SAVED, HEAP_BASE, Machine, RAX, RCX, RDI, RDX, RSI, RSP, R8, R9,
    SHA256, eh_frame_records, load_image,
)

POLL, WAIT, CANCEL = 0x15D5B00, 0x15D5CB0, 0x15E04B0
SLEEP_DROP, WAIT_DROP, INNER_DROP = 0x15DDC80, 0x15DF2A0, 0x15E00C0
SPAWN, TIMER_DROP, IO_DROP, RESUME = 0x15B7A80, 0x15DF190, 0x15BE1A0, 0x63F0A50
BODIES = {POLL: 430, WAIT: 955, CANCEL: 135, SLEEP_DROP: 96, WAIT_DROP: 126, INNER_DROP: 114}
TASK, CONTEXT, THREAD, PACKET, OWNER = (HEAP_BASE + i * 256 for i in range(1, 6))
EXCEPTION, HANDLE, ERROR = 0xA723, 0x51C, 0xB002
SCRIPTS = "- P PP RP RRP PRP PPRRP RPRPP X PX C RC RX PRX D PD S".split()
# Relative GOT slots. pthread_detach uses a dynamic import instead.
SLOTS = {0x64DFE58: 0x5C98B40, 0x64DFE60: 0x5BC2A80,
         0x64DFDB8: 0x5CE86D0, 0x64DFDC8: 0x5CE8DA0,
         0x64E13A0: 0x5CF2150, 0x64E0858: 0x5CF2D30,
         0x64DF6A0: 0x1680C30, 0x64E1360: 0x1681E80, 0x64DF4C0: 0x1680CAB}


def inspect(im):
    refs = im.relative()
    require(all(refs.get(k) == v for k, v in SLOTS.items()), "GOT")
    require((refs[0x64012E8], refs[0x6401300], refs[0x64005F0]) ==
            (CANCEL, POLL, IO_DROP), "task and error tables")
    require(im.location(0x6401270, refs) == ("base/src/production.rs", 125, 61) and
            im.location(0x64004B8, refs) == ("library/std/src/thread/functions.rs", 131, 29),
            "panic locations")
    (kind, addend, sym), = [(k, a, s) for slot, k, a, s in im.relocations() if slot == 0x64DFE50]
    name, = struct.unpack_from("<I", im.blob, im.named[".dynsym"]["offset"] + 24 * sym)
    off = im.named[".dynstr"]["offset"] + name
    require((kind, addend, im.blob[off:off+15]) == (6, 0, b"pthread_detach\0"), "detach")
    bodies, sites = {}, []
    for f in eh_frame_records(im.blob, im.sections)[1]:
        start = f["start"]
        if start not in BODIES:
            continue
        require(im.exact_fde(start) == (start, f["end"]) and
                f["end"] - start == BODIES[start] and start not in bodies, "FDE")
        pos = im.offset(start)
        rows = parse_lsda(im.blob, im.sections, f)
        sites.extend(rows)
        bodies[start] = dict(f, sha256=digest(im.blob[pos:pos+BODIES[start]]),
                             regions=[[r[k] for k in ("start", "end", "landing", "action")]
                                      for r in rows])
    require(bodies.keys() == BODIES.keys() and bodies[POLL]["lsda"] == 0x18236C, "frames")
    return bodies, sites


class Fault(Exception):
    """A scripted external call unwound."""


class StopTrace(Exception):
    """An exception left the monitor or reached a non-returning diagnostic."""


class Monitor(Machine):
    def __init__(self, im, sites, patches=None):
        super().__init__(im, patches)
        self.sites = sites
        self.real = {WAIT, SLEEP_DROP, WAIT_DROP, INNER_DROP}
        self.calls = {SPAWN: Monitor.spawn, TIMER_DROP: Monitor.drop_timer,
                      IO_DROP: Monitor.drop_error}
        self.memory.statics.update(SLOTS)
        self.memory.statics[0x64DFE50] = 0x64DFE50
        self.slots = {0x64DFE50: Monitor.detach, 0x5CF2150: Monitor.timer,
                      0x5CF2D30: Monitor.poll_timer, 0x1680C30: Monitor.spawn_error,
                      0x1681E80: Monitor.guard, 0x1680CAB: Monitor.abort}
        for slot, addr, name in ((0x64DFE58, THREAD, "thread"), (0x64DFE60, PACKET, "packet"),
                                 (0x64DFDB8, OWNER, "owner0"), (0x64DFDC8, OWNER, "owner1")):
            self.slots[SLOTS[slot]] = lambda m, a=addr, n=name: m.slow(a, n)

    def reset_case(self, script, counts=(1, 1, 1), tag=0, fault=None):
        self.memory.reset(2048)
        self.memory.put_bytes(TASK, bytes(160))
        self.script = list(script.strip("-"))
        self.counts, self.tag, self.fault = counts, tag, fault
        self.events, self.detail, self.landings = [], [], []
        self.frame = None
        self.seen.clear()
        self.steps = 0

    def spawn(self):
        dst, name = self.regs[RDI], self.regs[RSI]
        require(self.memory.read(name, 8) == 1 << 63 and
                not (self.regs[RDX] | self.regs[R8] | self.regs[R9]), "spawn arguments")
        self.events.append("spawn")
        if self.fault == "spawn":
            raise Fault
        if self.script[0] == "S":
            self.script.pop(0)
            self.memory.put_bytes(dst, struct.pack("<QQ", 0, ERROR))
            return
        self.memory.put_bytes(dst, struct.pack("<QQQ", THREAD, PACKET, HANDLE))
        self.memory.write(THREAD, 8, self.counts[0])
        self.memory.write(PACKET, 8, self.counts[1])

    def detach(self):
        require(self.regs[RDI] == HANDLE, "native handle")
        self.detail.append("detach")
        self.regs[RAX] = 0

    def slow(self, addr, name):
        require(self.memory.read(self.regs[RDI], 8) == addr and
                self.memory.read(addr, 8) == 0, "last strong reference")
        self.detail.append(name)
        if self.fault == name:
            raise Fault

    def timer(self):
        require(self.regs[RDX] & 0xFFFFFFFF == 0 and self.regs[RCX] == 0x64012B8,
                "nanoseconds and timer location")
        self.events.append(f"wait{self.regs[RSI]}")
        if self.script[0] == "C":
            self.script.pop(0)
            raise Fault
        self.memory.write(OWNER, 8, self.counts[2])
        self.memory.put_bytes(self.regs[RDI], struct.pack("<QQ", self.tag, OWNER) + bytes(96))

    def poll_timer(self):
        require((self.regs[RDI], self.regs[RSI]) == (TASK + 24, CONTEXT), "timer and context")
        self.events.append("poll")
        self.result = self.script.pop(0)
        if self.result == "X":
            raise Fault
        require(self.result in "RPD", "timer input")
        self.regs[RAX] = int(self.result == "P")

    def drop_timer(self):
        require(self.regs[RDI] == TASK + 40, "optional timer")
        self.events.append("drop")
        if self.result == "D":
            raise Fault

    def spawn_error(self):
        require(self.memory.bytes_at(self.regs[RDI], self.regs[RSI]) == b"failed to spawn thread"
                and self.memory.read(self.regs[RDX], 8) == ERROR and self.regs[RCX] == 0x64005F0
                and self.regs[R8] == 0x64004B8, "spawn error and display")
        self.detail.append("expect")
        raise Fault

    def drop_error(self):
        require(self.memory.read(self.regs[RDI], 8) == ERROR, "error release")
        self.detail.append("error")
        if self.fault == "error":
            raise Fault

    def guard(self):
        require(self.regs[RDI] == 0x6401270, "outer guard")
        self.events.append("guard")
        raise StopTrace

    def abort(self):
        self.events.append("double panic")
        raise StopTrace

    def landing(self, call):
        row, = [e for e in self.sites if e["start"] < call.next <= e["end"]]
        require(row["landing"], "missing cleanup")
        self.landings.append([call.va, row["landing"], row["action"]])
        self.regs[RAX] = EXCEPTION
        return row["landing"]

    def step(self, row):
        # Model the unwinder ABI only for the nested wait -> monitor edge.
        if row.op == "call" and row.target == WAIT:
            self.frame = (row, {r: self.regs[r] for r in (*CALLEE_SAVED, RSP)})
        elif row.op == "ret" and WAIT <= row.va < WAIT + BODIES[WAIT]:
            self.frame = None
        elif row.op == "jmp" and row.target == TIMER_DROP:
            self.stub(Monitor.drop_timer)
            return self.pop()
        elif row.op == "call" and row.target == RESUME:
            require(self.regs[RDI] == EXCEPTION, "exception identity")
            if self.frame:
                call, saved = self.frame
                self.frame = None
                for reg, value in saved.items():
                    self.regs[reg] = value
                return self.landing(call)
            self.events.append("panic")
            raise StopTrace
        stack = self.regs[RSP]
        try:
            return super().step(row)
        except Fault:
            self.regs[RSP] = stack
            return self.landing(row)

    def exercise(self, script, **kwargs):
        self.reset_case(script, **kwargs)
        args = {RDI: TASK, RSI: CONTEXT}
        while self.script:
            try:
                result = self.run(POLL, args)
            except StopTrace:
                if self.events[-1] == "double panic":
                    return self.record()
                require(self.events[-1] == "panic" and self.memory.read(TASK + 152, 1) == 2,
                        "poisoned monitor")
                try:
                    self.run(POLL, args)
                except StopTrace:
                    require(self.events[-1] == "guard", "resume guard")
                    break
                raise ValueError("poisoned task resumed")
            require(result & 255 == 1 and self.memory.read(TASK + 152, 1) == 3, "pending")
            self.events.append("pending")
        require(not self.script or self.fault, "unused input")
        self.events.append("cancel")
        self.run(CANCEL, {RDI: TASK})
        return self.record()

    def record(self):
        return dict(trace=self.events, releases=self.detail, unwind=self.landings,
                    states=[self.memory.read(TASK + i, 1) for i in (152, 144, 136)],
                    instructions=self.steps)


def controls(m):
    # These exercise injected storage states. They do not assert reachability
    # from well-formed Tokio handles or an actual race between threads.
    counts = (1, 2, (1 << 32) + 1)
    references = []
    for a, b, c, tag in product(counts, counts, counts, range(2)):
        out = m.exercise("RP", counts=(a, b, c), tag=tag)
        release = ["detach"]
        if a == 1:
            release.append("thread")
        if b == 1:
            release.append("packet")
        if c == 1:
            release.append(f"owner{tag}")
        remaining = [m.memory.read(x, 8) for x in (THREAD, PACKET, OWNER)]
        require(out["releases"] == release * 2 and remaining == [a-1, b-1, c-1],
                "ordered release on completion and cancel")
        references.append([a, b, c, tag, remaining, out["releases"]])

    tags = []
    for states in product((0, 1, 2, 3, 255), repeat=3):
        m.reset_case("")
        m.result = "P"
        for i, state in zip((152, 144, 136), states, strict=True):
            m.memory.write(TASK + i, 1, state)
        m.memory.write(TASK + 32, 8, OWNER)
        m.memory.write(OWNER, 8, 1)
        m.run(CANCEL, {RDI: TASK})
        live = states == (3, 3, 3)
        require(m.events == (["drop"] if live else []) and
                m.memory.read(OWNER, 8) == int(not live), "cancellation guard")
        tags.append([states, m.events, m.detail])

    faults = {}
    for name, script, tag in (("spawn", "P", 0), ("thread", "P", 0), ("packet", "P", 0),
                              ("owner0", "RP", 0), ("owner1", "RP", 1), ("error", "S", 0)):
        result = m.exercise(script, tag=tag, fault=name)
        if name == "error":
            require(result["trace"] == ["spawn", "double panic"] and
                    result["unwind"][-1] == [0x15D5C8F, 0x15D5C96, 1], "second panic")
        else:
            require(result["trace"][-3:] == ["panic", "guard", "cancel"], "unwind")
            if name in ("spawn", "thread", "packet"):
                require(result["unwind"][0][1] == 0x15D5C9C, "shared landing pad")
        faults[name] = result
    return dict(references=references, cancellation=tags, faults=faults)


def compare_native(records, log):
    expected = [f"{script} {','.join(records[script]['trace'])}" for script in SCRIPTS]
    require(log.splitlines() == expected, "native event trace")


def capture(im, sites):
    m = Monitor(im, sites)
    traces, reached = {}, set()
    for script in SCRIPTS:
        row = m.exercise(script)
        if script == "S":
            require(row["releases"] == ["expect", "error"], "spawn failure ownership")
        traces[script] = row
        reached.update(m.seen)
    covered = {hex(a): sorted(p-a for p in reached if a <= p < a+n) for a, n in BODIES.items()}
    require(sum(map(len, covered.values())) == len(reached), "unaccounted instruction")
    return dict(traces=traces, offsets=covered, controls=controls(m))


EXPECTED_OFFLINE_LOG_EXACT = ['RE-001 #3906, Linux x86-64 #115', 'bash research/work-items/RE-001-node115-foundation-periodic-monitor/behavior/check.sh', 'rustc 1.95.0 (59807616e 2026-04-14)', 'binary: rustc', 'commit-hash: 59807616e1fa2540724bfbac14d7976d7e4a3860', 'commit-date: 2026-04-14', 'host: x86_64-unknown-linux-gnu', 'release: 1.95.0', 'LLVM version: 22.1.2', 'Python 3.14.10', 'bf049363deeb59aad16152f304ebb911c78c51b5f583a152e421043757581d29  src/node115-base/src/production.rs', 'd4eaff06311268f20274110301e863e9875ea0c822996edfc54d23aa481629ed  src/node115-base/src/scheduled.rs', 'opt-level 0 agrees with native.log', 'opt-level 3 agrees with native.log', 'node #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301', '17 traces, 5289 instructions, 281 distinct addresses', '54 references, 125 cancellation, 6 faults', 'test_committed_traces (tests.test_foundation_periodic_behavior_115.PeriodicBehavior.test_committed_traces) ... ok', 'test_delay_and_pending_state (tests.test_foundation_periodic_behavior_115.PeriodicBehavior.test_delay_and_pending_state) ... ok', 'test_error_cleanup_and_shared_landing (tests.test_foundation_periodic_behavior_115.PeriodicBehavior.test_error_cleanup_and_shared_landing) ... ok', 'test_ownership (tests.test_foundation_periodic_behavior_115.PeriodicBehavior.test_ownership) ... ok', '', '----------------------------------------------------------------------', 'Ran 4 tests in 0.770s', '', 'OK']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'


def main():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
        raise AssertionError('offline.log exact mismatch')
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true")
    parser.add_argument("logs", nargs="*", type=Path)
    args = parser.parse_args()
    im = load_image()
    bodies, sites = inspect(im)
    results = capture(im, sites)
    for path in args.logs or [HERE / "native.log"]:
        compare_native(results["traces"], path.read_text())
    result = dict(target_sha256=SHA256, bodies=bodies, **results)
    serialized = json.dumps(result, sort_keys=True, separators=(",", ":")) + "\n"
    path = HERE / "records.json"
    if args.write:
        path.write_text(serialized)
    require(path.read_text() == serialized, "record drift")
    print("node #115", SHA256)
    print(len(SCRIPTS), "traces,", sum(r["instructions"] for r in results["traces"].values()),
          "instructions,", sum(map(len, results["offsets"].values())), "distinct addresses")
    print(", ".join(f"{len(v)} {k}" for k, v in results["controls"].items()))


if __name__ == "__main__":
    main()
