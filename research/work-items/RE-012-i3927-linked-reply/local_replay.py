# SPDX-License-Identifier: MIT
"""Interpret the final link at its own addresses, including the linked GOT."""
from importlib.util import module_from_spec, spec_from_file_location
import json
import struct

from stage import OLD, need
from links import relative


def local_map(p, start, report, prior):
    # compare() and check_site() independently verified the role, extent,
    # order, symbol, addend and resolved destination of each reference.
    direct, slots, trace = {}, {}, {}
    label = None
    for off, kind, address in report["model_fields"]:
        field = relative(p.elf, start + off)
        if kind == 4:
            role, = [key for key, val in prior["DIRECT"].items() if val == address]
            direct[role] = field
            trace[field] = address
        elif kind == 9:
            role, = [key for key, val in prior["SLOTS"].items() if val[0] == address]
            dest = p.slots[field]
            need(slots.setdefault(role, (field, dest)) == (field, dest), "two local slots")
            trace[dest] = prior["SLOTS"][role][1]
        elif prior["DATA"][address] == b"reset_counters":
            label = field
    need(label and set(direct) == set(prior["DIRECT"]) and set(slots) == set(prior["SLOTS"]),
         "missing local hook")
    need(len(trace) == len(direct) + len(slots), "aliased helper")
    return direct, slots, trace, label


def replay(p, start, report, prior):
    # Load an independent instance so the original target hooks stay intact.
    spec = spec_from_file_location("local_reply", OLD / "verify.py")
    local = module_from_spec(spec)
    spec.loader.exec_module(local)
    direct, slots, trace, label = local_map(p, start, report, prior)
    local.DIRECT, local.SLOTS = direct, slots

    class Reset:
        def reset(self, machine):
            event, counter, _, _ = self.args()
            addr, length, a, b, advanced = struct.unpack("<QQddB", self.memory.bytes_at(event, 33))
            need(self.held == "counter" and counter == local.COUNT + 24, "wrong counter")
            need(addr == label and (length, a, b) == (14, 0.01, 0.05), "local reset parameters")
            need(p.elf.read(addr, length) == b"reset_counters", "local reset label")
            self.trace.append(["reset", advanced, self.memory.read(local.COUNT + 376, 8)])

    class Normal(Reset, local.Reply):
        pass

    class Failure(Reset, local.Cleanup):
        pass

    # The data here are exactly the bytes read in the final probe.
    elf = local.X.Image(p.elf.b)
    code = p.elf.read(start, 1729)
    normal = Normal(elf, start, code)
    fail = Failure(elf, start, code, p.image.frame(start)["sites"])
    cases = (OLD / "cases.jsonl").read_bytes().splitlines()
    for line in cases:
        sample, expected = json.loads(line)
        need(normal.reply(**sample) == expected, f"linked reply {sample}")
    faults = json.loads((OLD / "records.json").read_bytes())["replay"]["faults"]
    fault_addresses = {v: k for k, v in trace.items()}
    for address, contention, double, expected in faults:
        actual = fail.fault(fault_addresses[address], contention, double)
        # Only the exception trace labels refer to different addresses.
        # No instruction, operand, table or data byte is patched.
        for event in actual[1]:
            if event[0] == "throw":
                event[1] = trace[event[1]]
        need(actual == expected, "linked cleanup")
    _, lengths = local.decode(start, code)
    need(len(cases) == 928 and len(faults) == 30, "case count")
    need(normal.seen | fail.seen == set(lengths) and len(lengths) == 410,
         "uncovered linked instruction")
    print("linked image", len(cases), "normal", len(faults), "faults", len(lengths), "instructions")

    # Exercise unsigned comparisons crossing the two common narrowing
    # boundaries. No output from the candidate supplies an expectation.
    source = prior["X"].load_image()
    address = prior["ENTRY"]
    original = prior["Reply"](source, address, p.native.read(address, 1729))
    total = 0
    for middle in (1 << 32, 1 << 63):
        first, last = middle - 50, middle + 49
        vectors = [
            (first, last, [3, 0, *local.VECTOR]),
            (first - 1, last, [3, 1, 2]),
            (first - 1, first, [3, 1, 5, first - 1, first - 1]),
            (middle, last + 1, [3, 1, 6, last + 1, last]),
            (middle, middle - 1, [3, 1, 1, middle, middle - 1]),
        ]
        for shape in ("wrap", 9):
            for parent in range(3):
                for wait in range(4):
                    for begin, end, expected in vectors:
                        case = dict(begin=begin, end=end, lower=first - 1, upper=last,
                                    shape=shape, parent=parent, contention=wait)
                        observed = original.reply(**case)
                        prior["evidence"](case, expected, observed)
                        need(observed == normal.reply(**case), "unsigned boundary")
                        total += 1
    need(total == 240, "boundary count")
    print(total, "additional unsigned boundary cases")

    # Apply the six established boundary controls to the linked probe too.
    for off, old, new, case in (
            (0x59, 0x7f, 0x7e, {}),
            (0x11a, 99, 98, dict(begin=11, end=110, upper=110)),
            (0x272, 0x10, 0x11, {}),
            (0x59c, 0x76, 0x72, dict(begin=10)),
            (0x5a6, 0x76, 0x72, {}),
            (0x593, 0x44, 0x45, dict(parent=1))):
        bad = bytearray(code)
        need(bad[off] == old, "mutation anchor")
        bad[off] = new
        wrong = Normal(elf, start, bytes(bad))
        need(original.reply(**case) != wrong.reply(**case), "mutated reply passed")
    print("six linked instruction controls rejected")
