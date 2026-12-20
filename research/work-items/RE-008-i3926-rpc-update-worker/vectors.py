"""Record target events across arbitrary suspensions, input batches and gate boundaries."""
import hashlib
import itertools
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from interpret import (BINDINGS, GATE, HERE, LENGTHS, OBJECTS, OWNER,
                       S, Stopped, Worker, demand, x)

TRACE = HERE / "polls.tsv"
HEADER = "case\tpoll\tinput\treturn\tstates\tevents\ttx\tblocks"
PENDING, CLOSED = (3, 0, 0), (2, 0, 0)
LABELS = {0x9199CE: b"Rpc store size stats", 0x9199A7: b"tx_hash_to_tx",
          0x9199B4: b"block_hash_to_signed_block", 0x432E8E: b"node/src/consensus/rpc.rs"}


def image_checks(image):
    rel = image.relative()
    for slot, dest in BINDINGS.items():
        demand(rel[slot] == dest and image.exact_fde(dest)[0] == dest, f"slot {slot:#x}")
    for addr, size in LENGTHS.items():
        demand(image.exact_fde(addr) == (addr, addr+size), "function extent")
        x.decode_range(image, addr, addr+size)
    for addr, value in LABELS.items():
        offset = image.offset(addr)
        demand(image.blob[offset:offset+len(value)] == value, "literal")
    for slot, line, column in [(0x649FA88, 108, 60), (0x649FAA0, 112, 71),
                               (0x649FAB8, 113, 97), (0x649F9D8, 172, 22), (0x649F9F0, 175, 36)]:
        demand(image.location(slot, rel) == ("node/src/consensus/rpc.rs", line, column), "site")


def cases():
    yield "empty", [[CLOSED]]
    yield "pending", [[PENDING], [PENDING], [CLOSED]]
    yield "edges", [[PENDING], [(1, 1, 0), (0, 1, 60*S), (1, 1, 60*S+1), PENDING],
                    [(0, 2, 1), (1, 3, 120*S+1), (0, 1, 120*S+2), CLOSED]]
    yield "midnight", [[(0, 257, 86390*S), PENDING],
                        [(1, 1, 86400*S), (1, 257, 86450*S), (0, 1, 86450*S+1), CLOSED]]
    # Vary both the item types and every boundary between adjacent queue entries.
    for n in range(1, 5):
        for tags in itertools.product((0, 1), repeat=n):
            for pauses in range(1 << (n-1)):
                code = "".join(map(str, tags)) + f"-{pauses}"
                batches = [[]]
                for i, tag in enumerate(tags):
                    if i and pauses & (1 << (i-1)):
                        batches[-1].append(PENDING)
                        batches.append([])
                    batches[-1].append((tag, (1, 257, 1, 2)[i], (5*S, 65*S, 65*S+1, S)[i]))
                batches[-1].append(CLOSED)
                yield code, batches


def line(items):
    return ",".join(":".join(map(str, i)) for i in items) or "-"


def snapshot(store):
    return line((int.from_bytes(k[-8:], "big"), v) for k, v in store.items())


def replay(image, patches=None, verbose=True):
    w = Worker(image, patches)
    seen = set()
    records = [HEADER]
    for label, batches in cases():
        w.reset(cold=label == "edges", contended=label == "edges")
        for j, inputs in enumerate(batches):
            initial_lock = w.mem.read(OWNER + 16, 1)
            status, states, events = w.poll(inputs)
            pending = inputs[-1] == PENDING
            demand(status == int(pending) and states == ((3, 3, 3) if pending else (1, 1, 1)),
                   "three suspension states")
            reported = any(event[0] == "report" for event in events)
            demand(w.mem.read(OWNER + 16, 1) == (0 if reported else initial_lock), "writer lock")
            demand(all(w.mem.read(ptr, 8) == 1 + pending for ptr in OBJECTS), "reference counts")
            records.append("\t".join([label, str(j), line(inputs), str(status), "".join(map(str, states)),
                                      line(events), snapshot(w.stores[1]), snapshot(w.stores[0])]))
        seen.update(w.m.seen)
    # Drop slow paths are hooks. The decisions to invoke them come from the worker and receiver.
    for refs in itertools.product((1, 2), repeat=5):
        w.reset(refs=refs)
        _, _, events = w.poll([CLOSED])
        demand([e[1] for e in events if e[0] == "drop"] ==
               [off for off, n in zip((0, 8, 32, 40, 48), refs, strict=True) if n == 1], "last-reference releases")
        demand([w.mem.read(p, 8) for p in OBJECTS] == [n-1 for n in refs], "remaining references")
        try:
            w.poll([])
        except Stopped as stop:
            demand(stop.args == (0x1681E60, 0x649FA88), "completed poll location")
        else:
            raise ValueError("completed future resumed")
        seen.update(w.m.seen)
    if verbose:
        print(len(list(cases())), "schedules", len(records)-1, "polls, 32 ownership combinations")
        for start, size in LENGTHS.items():
            ops = x.decode_range(image, start, start+size)
            print(f"{start:#x}: {sum(i.va in seen for i in ops)}/{len(ops)} instructions reached")
    return "\n".join(records) + "\n"


def branch_controls(image):
    # Exercise the byte tested at 0x4fafbba independently of calendar arithmetic.
    # Noncanonical return bytes are machine-level controls, never Rust bool values.
    w = Worker(image)
    w.m.real = w.m.real - {GATE}
    for tag, gate in itertools.product(range(4), range(256)):
        w.reset()
        w.m.slots[GATE] = lambda m: m.regs.__setitem__(x.RAX, gate)
        data = [(tag, 1, 0), PENDING] if tag < 2 else [(tag, 0, 0)]
        status, _, actual = w.poll(data)
        expected = [("rx", tag)]
        if tag < 2:
            expected.append(("time", 0, 0))
            if gate:
                expected.extend([("size", 1, 0), ("size", 0, 0), ("report", 0, 0)])
            expected.extend([("put", tag, 1), ("rx", 3)])
        elif tag == 2:
            expected.append(("closed",))
        demand(actual == expected and status == int(tag != 2), "tag/branch matrix")
    print("4 tags x 256 gate return bytes agree")


EDITS = [
    (0x4FAFAC2, 3, 2, "pending state"),
    (0x4FAFB02, 2, 1, "completed tag"),
    (0x4FAFB15, 16, 8, "meter offset"),
    (0x4FAFBBD, 0x84, 0x85, "statistics polarity"),
    (0x4FAFCAB, 1, 0, "store selector"),
]


def main():
    image = x.load_image()
    image_checks(image)
    trace = replay(image)
    branch_controls(image)
    for va, old, new, reason in EDITS:
        demand(image.blob[image.offset(va)] == old, "wrong mutation input")
        try:
            altered = replay(image, {va: new}, False)
        except ValueError as why:
            print(f"reject {va:#x} {reason}: {why}")
        else:
            demand(altered != trace, "surviving mutation")
            print(f"reject {va:#x} {reason}: different event sequence")
    if sys.argv[1:] == ["--write"]:
        TRACE.write_text(trace)
    demand(TRACE.read_text() == trace, "changed events")
    print(hashlib.sha256(trace.encode()).hexdigest(), TRACE.name)


if __name__ == "__main__":
    main()
