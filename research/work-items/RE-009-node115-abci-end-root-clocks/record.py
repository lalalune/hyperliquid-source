#!/usr/bin/env python3
"""Observe separate clock reads in both #115 end-of-block root selectors offline."""

import argparse
import importlib.util
from pathlib import Path
import struct

HERE = Path(__file__).resolve().parent
SOURCE = HERE.parent / "RE-009-i3923-eob-root-selector-emulation-115/verify.py"
SPEC = importlib.util.spec_from_file_location("eob", SOURCE)
eob = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(eob)
X = eob.X
require = eob.require

# These are synthetic opaque date words. The date conversion and previous-day callee
# are stubs. The selector really compares these words for equality at 0x5a08395.
D = (2026 << 13) | (2 << 4) | 11
NEW = D + 16
LAST = (D, 3600, 500)
CLOCK = 0x64E0990
BASE = 0x5A07EC0
TARGETS = (BASE, 0x5A08720)
READS = {0x5A080C1: "hour", 0x5A08135: "path", 0x5A08218: "visor", 0x5A08384: "maintenance"}
HEADER = "case mode height freeze chain aws daily last samples trace outcome cleanup path visor after dispatch raw linked"


def cases():
    defaults = next(c for c in eob.build_cases() if c["id"] == "a_fixed_10000_hit")

    def make(name, *seconds, **kw):
        times = [(D, t, i + 1) if isinstance(t, int) else (*t, i + 1) for i, t in enumerate(seconds)]
        row = dict(defaults, id=name, chain_tag=2, aws_name=21, daily_flag=1, last=LAST,
                   payload_kind="one", now=LAST)
        row.update(kw)
        return row, times

    yield make("mode2", mode=2)
    yield make("past_freeze", height=17, freeze_tag=1, freeze_height=16)
    yield make("skip", 10800, height=8)
    yield make("raw", 10799, height=14)
    yield make("before_two", 7199, 7200, 10799)
    yield make("at_two", 7200, 7201, 10799, 10800)
    yield make("exempt", 7200, 7202, 10800, 10799, aws_name=33)
    yield make("other_chain", 7201, 7202, 10800, 10801, chain_tag=3, daily_flag=0)
    yield make("midnight_before_path", 86399, (NEW, 0), (NEW, 1), (NEW, 2))
    yield make("midnight_before_visor", 86398, 86399, (NEW, 0), (NEW, 1))
    yield make("midnight_before_maintenance", 86397, 86398, 86399, (NEW, 0))
    yield make("freeze", 0, 10799, 10800, height=17, freeze_tag=1, freeze_height=17)
    yield make("backward", 10801, 10800, 10799, 10798, last=(D, 10800, 1))
    yield make("bad_hour", 90000)
    yield make("bad_maintenance", 7200, 7201, 10799, 90000)
    yield make("bad_last", 0, 10, 11, last=(D, 90000, 0))
    yield make("different_date_bypass", 0, 10, (NEW, 90000))


class Sequenced(eob.TracingMachine):
    """Replace only the existing fixed-time import and read its consumers' arguments."""

    def begin(self, entry, samples):
        self.shift = entry - BASE
        self.samples = samples
        self.seen_times = []
        self.helper_reads = []
        self.trace = []
        self.path = None
        self.visor = None
        self.day_delta = None

    def now(self, machine):
        call = self.last_va - self.shift
        if self.last_va == 0x457D25A:
            self.helper_reads.append(self.last_va)
            return self.helper_time(machine)
        require(call in READS, f"unexpected clock call {self.last_va:#x}")
        i = len(self.seen_times)
        require(i < len(self.samples), f"unexpected clock read {i} at {self.last_va:#x}")
        sample = self.samples[i]
        self.seen_times.append(sample)
        self.trace.append(READS[call])
        machine.memory.put_bytes(machine.regs[X.RDI], struct.pack("<III", *sample))

    def step(self, row):
        call = row.va - self.shift
        if call == BASE:
            self.helper_time = self.slots[self.memory.statics[CLOCK]]
            self.slots[self.memory.statics[CLOCK]] = self.now
        elif call == 0x5A07FCE:
            self.trace.append("raw")
        elif call == 0x5A0801E:
            self.trace.append("save")
        elif call == 0x5A08148:
            self.path = struct.unpack("<III", self.memory.bytes_at(self.regs[X.RSI], 12))
        elif call == 0x5A0815F:
            self.day_delta = (self.regs[X.RDI] & 0xffffffff, self.regs[X.RSI] & 0xffffffff)
        elif call == 0x5A08250:
            self.visor = struct.unpack("<III", self.memory.bytes_at(self.regs[X.RSI] + 0x34, 12))
        return super().step(row)


def clock(c):
    return "-" if c is None else ",".join(map(str, c))


def observe(image, rel, slots, machine, entry, case, samples):
    machine.begin(entry, samples)
    result = eob.run_case(image, rel, slots, entry, case, machine=machine)
    require(result["outcome"] != "trap", str(result))
    dispatch = result.get("spawn_daily_flag", "-")
    trace = machine.trace
    cleanup = "-"
    if machine.path is not None:
        cleanup = "eligible" if "is_dir" in result["events"] else "skipped"
    elif machine.visor is not None:
        cleanup = "early"
    outcome = result["outcome"]
    if outcome == "panic":
        p = result["panic"]
        if p.get("bad_hour") == 25:
            outcome = "hour25"
        elif "freeze_height" in p["msg"]:
            outcome = "past_freeze"
        else:
            raise ValueError(p)
    row = (case["id"], case["mode"], case["height"], case["freeze_height"] or "-",
           case["chain_tag"], case["aws_name"], case["daily_flag"], clock(case["last"]),
           "/".join(map(clock, machine.seen_times)) or "-", ",".join(trace) or "-", outcome, cleanup,
           clock(machine.path), clock(machine.visor), clock(result["last_after"]), dispatch,
           result["raw_history_len"], result["linked_history_len"])
    return "\t".join(map(str, row)), machine.day_delta


def record():
    image = X.load_image()
    rel = image.relative()
    slots = eob.build_real_slots(image)
    require(rel[CLOCK] == 0x1629690, "wrong clock destination")
    print(f"artifacts/node/115/hl-node sha256={X.SHA256}")
    eob.verify_fdes_and_twins(image)
    samples = list(cases())
    records = [HEADER.replace(" ", "\t")]
    for entry in TARGETS:
        rows = X.decode_range(image, *image.exact_fde(entry))
        sites = [r.va for r in rows if r.op == "calli" and r.data[:2] == b"\xff\x15"
                 and r.next + struct.unpack("<i", r.data[2:])[0] == CLOCK]
        require(sites == [a + entry - BASE for a in READS], str(sites))
        print(f"{entry:#x} GOT {CLOCK:#x} -> {rel[CLOCK]:#x} at", *(hex(a) for a in sites))
        machine = Sequenced(image)
        vectors = {}
        for case, times in samples:
            row, delta = observe(image, rel, slots, machine, entry, case, times)
            require(len(machine.helper_reads) == int("save" in machine.trace), "linked digest time hook")
            require(machine.seen_times == times, f"unconsumed samples for {case['id']}")
            require(delta == (None if machine.path is None else (machine.path[0], 0xffffffff)), str(delta))
            vectors[case["id"]] = (row, delta)
        if entry == BASE:
            records.extend(row for row, _ in vectors.values())
        else:
            require(records[1:] == [row for row, _ in vectors.values()], "twin effects differ")
        print(f"{entry:#x} {len(vectors)} vectors, {sum(len(t) for _, t in samples)} reads")

        # Change target operands only in the interpreter's private byte view.
        case, times = next((c, t) for c, t in samples if c["id"] == "at_two")
        for name, va, old, new in (
            ("hour threshold", 0x5A080D1, 2, 3),
            ("previous day", 0x5A0815B, 0xff, 0xfe),
            ("visor output", 0x5A08217, 0x34, 0x30),
            ("maintenance nanos", 0x5A084E5, 0x5c, 0x58),
        ):
            at = va + entry - BASE
            require(image.blob[image.offset(at)] == old, f"{at:#x} expected {old:#x}")
            modified = eob.PatchedImage(image, {at: new})
            mutant = Sequenced(modified, patches={at: new})
            actual = observe(modified, rel, slots, mutant, entry, case, times)
            require(actual != vectors["at_two"], f"missed {name} mutation")
            print(f"detected {name} at {at:#x} {old:02x}->{new:02x}")
    return "\n".join(records) + "\n"


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    data = record()
    target = HERE / "clocks.tsv"
    if args.write:
        target.write_text(data)
    else:
        require(target.read_text() == data, "clock records differ")
        print("clocks.tsv matches")
