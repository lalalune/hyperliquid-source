#!/usr/bin/env python3
"""Interpret the node #115 deposit, pruning and threshold paths, then serialize the actual deque."""
import argparse
import hashlib
import importlib.util
from pathlib import Path
import struct

HERE = Path(__file__).resolve().parent
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


def packet(name, digest):
    path = Path("research/work-items") / name / "verify.py"
    if hashlib.sha256(path.read_bytes()).hexdigest() != digest:
        raise ValueError(f"input drift: {path}")
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


R = packet("RE-009-i3923-deposit-recheck-credit-115", "b1ecc96aec99897cab3f3c1e5ea2b55b66adf688eda7bb4f11a412f28cde13d7")
D = packet("RE-011-i3917-bridge-dvp-rmp", "c635c6c455c8ec5ddff05056501ea16c1757b6a69b31328773c2b9bb4783251c")
X, V = R.x, R.V
PRUNE = 0x44D7860
DAY = D.pack_date(2024, 2, 29)
STEPS = [
    # One validator and one eligible member. Open three reports straddling the future cutoff.
    ("V", 101, 1, 6_000_000, 1),
    ("V", 100, 1, 6_000_000, 2),
    ("V", 99, 1, 6_000_000, 3),
    ("V", 100, 3, 6_000_000, 4),
    ("M", 100, 3, 6_000_000, 5),
    ("V", 100, 3, 6_000_000, 6),
    ("V", 100, 3, 7_000_000, 7),
    ("prune", 0, 0, 0, 5),
    ("V", 100, 1, 6_000_000, 8),
    ("recheck", 0, 0, 0, 9),
    ("recheck", 0, 0, 0, 10),
    ("V", 102, 2, 4_999_999, 11),
    ("V", 103, 3, 5_000_000, 12),
    # Inconsistent-state control: the tracker is reopened while the finished map still has the event.
    ("reopen", 103, 3, 0, 13),
    ("prune", 0, 0, 0, 12),
]


def encode(image, ex, named):
    # Preserve the exact physical queue, header and heap pointers. Keep writer allocations separate.
    writer, heap = D.machine(image)
    heap.next = ex.next
    mem = writer.memory
    mem.reset()
    mem.heap[:] = ex.mem.heap
    buf = heap.take(16)
    mem.put_bytes(D.VEC, struct.pack("<3Q", 16, buf, 0))
    mem.put_bytes(D.SER, struct.pack("<QHBBB3x", D.VEC, 1024, 0, named, 0))
    writer.run(D.SEQ, {X.RDI: D.OUT, X.RSI: D.SER, X.RDX: ex.bridge + 0x60})
    cap, ptr, length = struct.unpack("<3Q", mem.bytes_at(D.VEC, 24))
    D.need(mem.read(D.OUT, 8) == D.OK and heap.live == {ptr: cap}, "serializer error or leak")
    return mem.bytes_at(ptr, length)


def scenario(image, layout, patches=None):
    ex = R.Exchange(image, image.relative(), layout, [100], [33], 0.5, (None, None), {}, patches)
    ex.mem.write(ex.bridge + 0x1A8, 8, 16)  # empty finished withdrawals map
    rows = []
    for op, block, index, amount, tick in STEPS:
        now = DAY, 3600 + tick, tick * 1001
        if op == "prune":
            ex.mem.put_bytes(V.TIME, struct.pack("<iII", *now))
            ex.m.run(PRUNE, {X.RDI: ex.bridge, X.RSI: V.TIME})
            result = "-"
        elif op in ("recheck", "reopen"):
            if op == "reopen":
                # Reuse the open marker read on step 1. No public vote resets a decision.
                row, = [p for p in ex.row_rings(ex.bridge + 0x30, 0x88)
                        if ex.mem.read(p, 8) == block and ex.mem.read(p + 16, 8) == index]
                ex.mem.put_bytes(row + 0x40, open_marker)
            D.need(not ex.set_fraction(0.0, now)["bad_free"], "incorrect deallocation")
            result = ",".join(str(item[3]) for item in ex.credit_log if item[0] == "credit") or "-"
        else:
            voter = 1 if op == "V" else 33
            event = block, 1000 + index, index, block + index, 0
            result = "/".join(ex.vote(op, voter, event, amount, 66, now))
        if not rows:
            first, = ex.row_rings(ex.bridge + 0x30, 0x88)
            open_marker = ex.mem.bytes_at(first + 0x40, 8)
        state = ex.parse()
        queue = ex.ring(ex.bridge + 0x60, 80)
        # Each record has a 12-byte time, 4 bytes of padding, the 57-byte event and 7 pad bytes.
        events = ",".join((row[:12] + row[16:73]).hex() for row in queue) or "-"
        finished = ",".join((row[:57] + row[64:104]).hex() for row in state["finished"]) or "-"
        decided = sum(not row["pending"] for row in state["rows"])
        rows.append((op, block, index, amount, *now, result, state["bal"], ex.mem.read(ex.bridge + 0x1D0, 8),
                     decided, finished, events))
    if patches is not None:
        return rows
    D.need({V.VOTE_FN, V.FINISH_FN, PRUNE, R.SCAN, ex.lay["credit"]} <= ex.m.seen, "unreached path")
    if ex.lay["setter"]:
        D.need(ex.lay["setter"] in ex.m.seen, "setter")
    print(f"layout={layout} instructions={ex.m.steps} steps={len(rows)} balance={rows[-1][8]} "
          f"pruned={rows[-1][9]} queue={len(queue)}")
    return rows, [encode(image, ex, named) for named in (False, True)]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    image = X.load_image(expected=SHA)
    print("RE-011-i3917-pair23-A-bridge-votes", SHA)
    D.caller_join(image)
    for address in (V.VOTE_FN, V.FINISH_FN, PRUNE, R.SCAN, D.SEQ):
        start, end = image.exact_fde(address)
        print(f"FDE {start:#x}..{end:#x} size={end-start}")
    rows, encoded = scenario(image, "B")
    for layout in ("A", "C"):
        D.need(scenario(image, layout) == (rows, encoded), "layout disagreement")
    for va, before, after in [(0x44D6922, 0x76, 0x72),     # jbe -> jb: equality is credited
                              (0x44D6935, 0x73, 0x77),     # jae -> ja: exact minimum is lost
                              (0x44D79F8, 0x77, 0x73),     # ja -> jae: miss equal prune time
                              (0x44D689F, 0x10, 0x20)]:    # event head copied to wrong offset
        D.need(image.blob[image.offset(va)] == before, "mutation preimage")
        mutant = scenario(image, "B", {va: after})
        changed = [i for i, (a, b) in enumerate(zip(rows, mutant), 1) if a != b]
        D.need(changed, "missed mutation")
        print(f"mutant {va:#x} {before:02x}->{after:02x} changed steps {changed}")
    header = "op block index amount day seconds nanos result balance cutoff decisions finished queue"
    table = header.replace(" ", "\t") + "\n" + "".join("\t".join(map(str, row)) + "\n" for row in rows)
    for name, data in (("oracle.tsv", table), ("queue.hex", "".join(row.hex() + "\n" for row in encoded))):
        path = HERE / name
        if args.write:
            path.write_text(data)
        D.need(path.read_text() == data, name + " drift")
        print(name, hashlib.sha256(data.encode()).hexdigest())


if __name__ == "__main__":
    main()
