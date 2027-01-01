"""RE-001 #3914. Replay both standalone quote objects with their own drop glue."""
import argparse
from collections import Counter
from itertools import product
import json
from pathlib import Path
import struct

from composed import CHILD, DIRECT, PARENT, ProbeCode, extract
from leg import HELPERS
from outflow import HEALTH, cases, fixture, setup
from paired import LIMIT, SECOND, Other, Trace
from verify import END, ENTRY, HERE, MAX, ROW, SHA, cases as deposits, cpu, require


def inputs():
    for case in deposits():
        for mode in (0, 1):
            yield case, mode, None
    for case in cases():
        yield fixture(*case)


def linked(image, cls, records):
    class Linked(ProbeCode, cls):
        copies = cls.copies + (160, 168, 224, 256)

    trial = setup(Linked(image))
    roles = dict(HELPERS if cls is Trace else DIRECT)
    # Each object has five calls to the same registry search, including
    # the initial membership test. The position lookup uses another key.
    roles["binary_search_by17h4c72fa76da2cf495"] = 0x4556410
    roles["health6health"] = HEALTH[cls.entry]
    roles[".text." + records["drop"]["symbol"]] = PARENT
    trial.link(image, records, roles)
    trial.real.add(PARENT)
    trial.entry = CHILD
    return trial


def observe(machine, args):
    fields, state, updates = machine.trial(*args)
    # The two internal cap/scale PCs in Quote belong to the node only.
    # Compare all returned fields, update arguments, and the whole clone.
    tail = None
    if state:
        output, clone = state
        tail = output[172:176]
        state = (output[:172], output[176:], clone)
    return (fields[4:], state, updates), tail


def controls(image, cls, records, target, build, cleanup_case):
    for fill, value in product((0xA5, 0xC3), (0, 0x12345678)):
        def prepare(mem):
            mem.write(ROW + 8 + 172, 4, value)

        args = (list(deposits())[3], 0, prepare)
        for m in (target, build):
            m.memory.fresh = (bytes([fill]) * cpu.STACK_SIZE, m.memory.fresh[1])
        a, x = observe(target, args)
        b, y = observe(build, args)
        require(a == b and x == bytes([fill]) * 4 and y == value.to_bytes(4, "little"),
                f"timestamp tail {x} {y}")
        print("fill", hex(fill), "input", hex(value), "node", x.hex(), "compiled", y.hex())

    case = next(c for c in deposits() if c[:2] == (1, 100) and c[9] == MAX - 95)
    before = target.trial(case, 0)[0][-1]
    for factor in (0.99, 0.90):
        changed = linked(image, cls, records)
        raw = changed.raw[CHILD]
        key = b"\x48\xb8" + struct.pack("<d", factor)
        require(raw.count(key) == 1, "retry immediate")
        changed.raw[CHILD] = raw.replace(key, key[:-1] + b"\x3e")
        after = changed.trial(case, 0)[0][-1]
        require(before != after, "missed retry corruption")
        print("changed factor at", hex(raw.index(key) + 2), before, "to", after)

    changed = linked(image, cls, records)
    changed.raw[PARENT] = b"\xc3" + changed.raw[PARENT][1:]
    try:
        changed.trial(*cleanup_case)
    except cpu.EvidenceError as exc:
        require(str(exc) in ("clone ownership", "clone allocation"), "wrong failure")
        print("skipped drop detected", str(exc))
    else:
        raise cpu.EvidenceError("missed skipped drop")


def compare(image, cls, end, records):
    target = setup(cls(image))
    build = linked(image, cls, records)
    print(hex(cls.entry), "bytes, node and compiled", end - cls.entry, len(build.raw[CHILD]),
          "drop", len(build.raw[PARENT]), "unresolved fields", len(build.unresolved))
    results, tails = Counter(), Counter()
    visits = drops = 0
    cleanup_case = None
    for index, args in enumerate(inputs()):
        a, x = observe(target, args)
        b, y = observe(build, args)
        require(a == b, f"output or update mismatch at {index}")
        if x is not None:
            tails[x.hex(), y.hex()] += 1
        results[args[0][0], a[0][1]] += 1
        require(target.visits == [v for v in build.visits if v != PARENT],
                f"helper order mismatch at {index}")
        visits += len(target.visits)
        if PARENT in build.visits:
            drops += build.visits.count(PARENT)
            cleanup_case = args
    require(target.real <= target.seen and build.real <= build.seen, "missing helpers")
    require(sum(results.values()) == 1272 and drops, "missing scenarios")
    print("matched (operation, result tag)", sorted(results.items()))
    print("helper visits", visits, "out-of-line compiled drops", drops)
    print("timestamp tails (node, compiled)", sorted(tails.items()))
    controls(image, cls, records, target, build, cleanup_case)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--deps", type=Path, nargs=2, metavar=("FLAG", "POLICY"))
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    image = cpu.load_image(expected=SHA)
    print("node #115", SHA)
    for i, (cls, end) in enumerate(((Trace, END), (Other, LIMIT))):
        require(image.exact_fde(cls.entry) == (cls.entry, end), "quote FDE")
        path = HERE / f"quote-{cls.entry:x}.json"
        if args.deps:
            records = extract(args.deps[i], quote=cls.entry)
            if args.write:
                path.write_text(json.dumps(records, indent=2, sort_keys=True) + "\n")
            require(records == json.loads(path.read_text()), "compiled quote records")
        compare(image, cls, end, json.loads(path.read_text()))
