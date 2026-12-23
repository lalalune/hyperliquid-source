#!/usr/bin/env python3
"""Interpret #115's perpetual fill writer. Run at the repository root with python3 -B."""
import hashlib
import importlib.util
import json
import pathlib
import sys

HERE = pathlib.Path(__file__).resolve().parent
BASE = pathlib.Path("research/work-items/RE-004-i3913-perp-fill-trial-ledger/verify.py")
spec = importlib.util.spec_from_file_location("fill_3913", BASE)
f = importlib.util.module_from_spec(spec)
spec.loader.exec_module(f)
x = f.x
require = f.require
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
MAX = (1 << 64) - 1
END = 0x448A362
# In program order, indexed by the addressed counter. The two daily windows
# have a wrapped head and hold the fixture's date at physical index zero.
WORDS = (f.ENTRY + 0x50, f.ENTRY + 0x58, f.ROWS + 8, f.ROWS + 16,
         f.ENTRY + 0x60, f.AGG_ROWS + 8, f.AGG_ROWS + 16)
CARRIES = (0x4489E99, 0x4489EAD, 0x4489F03, 0x4489F17, 0x448A17E, 0x448A191)
REPORTS = (0x448A200, 0x448A222, 0x448A24A, 0x448A277, 0x448A29C, 0x448A2C4)
CLAMPS = (0x448A210, 0x448A232, 0x448A265, 0x448A287, 0x448A2AF, 0x448A2D7)
MULS = (0x46A6876, 0x46A6888, 0x46A68AC, 0x46A68E0, 0x46A6918)
ERRORS = ("GrossOverflow", "RebateOverflow", "PrimaryOverflow",
          "SecondaryTotalOverflow", "ProtocolOverflow")
CASE = "RE-004-i3913-pair23-A-perp-volume"


def read_words(mem):
    return tuple(mem.read(at, 8) for at in WORDS)


def numbers(values):
    return ",".join(map(str, values))


def cases():
    # Columns are scaled total, raw total, day maker, day taker, third
    # counter, DEX day scaled and raw. Deltas are only used to seed edges.
    a, b = 925_925, 9_259_259
    deltas = (a, b, 0, a, a, a, b)
    fees = (700, 2, 3, 4, 5)
    initial = (101, 102, 103, 104, 105, 106, 107)
    for mask in range(64):
        lanes = (0, 1, 3, 4, 5, 6)
        row = list(initial)
        for bit, i in enumerate(lanes):
            row[i] = MAX - deltas[i] + ((mask >> bit) & 1)
        yield (f"carry_{mask:02d}", 1, 1, 1, 1, f.NOTIONAL, fees, 91, tuple(row))
    for side in (0, 1):
        for marker in (0, 1, 255):
            for tag in (0, 1, 2):
                yield (f"route_{side}_{marker}_{tag}", 1, side, marker, tag, f.NOTIONAL,
                       fees, MAX - a + 1, (MAX - 1,) * 7)
    for index, name in enumerate(ERRORS):
        # This field and all later fields overflow. Last multiply reached
        # identifies the first failure even when the panic slot is shared.
        amounts = fees[:index] + (MAX // 100 + 1,) * (5 - index)
        yield ("first_" + name, 1, 1, 1, 1, f.NOTIONAL, amounts, MAX - a + 1, initial)
    for i, notional in enumerate((0, 13_333, 13_334, 133_333, 133_334, (1 << 63) // 50,
                                  (1 << 63) // 50 + 1, (1 << 63) - 1)):
        for hip in (0, 1):
            yield (f"amount_{i}_{hip}", hip, 1, 0, 1, notional, fees, 0, initial)


def read_cell(state, user):
    rows = state[user][1]
    require(len(rows) == 1 and rows[0][0] == 0, "one ledger cell")
    return rows[0][1]


def run(image, case, patches=None):
    label, hip, side, marker, tag, notional, fees, extra, before = case
    gross, rebate, primary, secondary, trial = fees
    record = f.side_record(tag, gross, rebate, trial, (f.REF, primary), ([], secondary, f.BUILDER))
    book = f.with_words(f.deque([0], 4, 1), 0, (extra, 12, 13, 14, 15, 16))
    books = f.ledgers(**{"bob" if side else "alice": book})
    fill = f.Fill(image, side, 0, record, books, patches)
    m, mem = fill.m, fill.m.memory
    mem.write(f.FILL + 0x274, 1, marker)
    mem.write(f.FILL + 0x258, 8, notional)
    mem.write(f.DEX + 0x378, 8, 0 if hip else 1 << 63)
    guard = 7 if side == marker else 0
    mem.write(f.ENTRY + 0x20, 8, guard)
    for at, value in zip(WORDS, before, strict=True):
        mem.write(at, 8, value)
    windows = (f.ENTRY + 0x28, f.DEX + 0x2F8)
    previous = [f.lane.read_window(mem, w)[2] for w in windows]
    require(all(rows[-1][0] == f.lane.DATE for rows in previous), "present date")
    require(previous[0][-1][1:] == before[2:4] and previous[1][-1][1:] == before[5:], "row offsets")
    traces = []
    step = m.step

    def observe(row):
        if row.va in REPORTS:
            traces.append((row.va, read_words(mem)))
        return step(row)

    m.step = observe
    out = fill.run()
    status = "ok"
    if out["outcome"] == "panic":
        require(any(pc in m.seen for pc in (0x46A6973, 0x46A6982, 0x46A6991)), label + ": scaler panic")
        status = ERRORS[max(i for i, pc in enumerate(MULS) if pc in m.seen)]
        require(0x4489DBD not in m.seen and f.DIST not in m.seen, label + ": failure order")
    require(mem.read(f.ENTRY + 0x20, 8) == guard, "membership guard unchanged")
    require(all(va not in m.seen for va in [0x4489F47, 0x4489F5A]), "no user-set update")
    for w, old in zip(windows, previous):
        require(f.lane.read_window(mem, w)[2][:-1] == old[:-1], label + ": other dates")
    after = read_words(mem)
    cell = read_cell(out["after"], f.USERS[side])
    recipient = []
    for user in (f.REF, f.BUILDER):
        cells = out["after"][user][1]
        recipient.append(read_cell(out["after"], user)[1] if cells else 0)
    require(not any(out["after"][who][1] for who in (f.USERS[1 - side], f.S1, f.S2)), "other users")
    second = ((f.BUILDER.hex(), ((0, recipient[1]),)),) if recipient[1] else ()
    require(out["second"] == second, "builder second map")
    require(all(loc == 0x6493948 for loc in out["reports"]), "report Location")
    if patches is None:
        require(len(traces) == len(out["reports"]) - int(extra == MAX - 925_925 + 1 and tag != 2),
                label + ": volume reports and previous extra credit")
        for va, snapshot in traces:
            site = REPORTS.index(va)
            word = (0, 1, 2 + int(side == marker), 4, 5, 6)[site]
            require(snapshot == after[:word] + before[word:], label + ": report precedes store")
        if label.startswith("carry_"):
            mask = int(label[6:])
            require([va for va, _ in traces] == [p for i, p in enumerate(REPORTS) if mask >> i & 1],
                    label + ": carry sites")
            require(after == (MAX, MAX, before[2], MAX, MAX, MAX, MAX), label + ": boundary saturation")
    row = [label, hip, side, marker, tag, notional, numbers(fees), extra, numbers(before), status,
           numbers(cell), numbers(recipient), numbers(after), len(out["reports"])]
    raw = [(hex(va), snapshot) for va, snapshot in traces]
    return "\t".join(map(str, row)), raw, m.seen


def check(image):
    require(image.exact_fde(f.WRITER) == (f.WRITER, END), "writer FDE")
    for start, stop in f.FDES.items():
        require(image.exact_fde(start) == (start, stop), "callee FDE")
    rel = image.relative()
    require(rel[0x64E5B40] == f.WRITER and rel[0x64E4EA8] == 0x4524E40, "writer and reporter GOT")
    require(rel[0x64DF830] == 0x1680C10, "scaler panic GOT")
    require(image.location(0x6493948, rel) == ("l1/src/qtys/impl_ntl.rs", 682, 1), "overflow Location")
    require(image.location(0x6493610, rel) == ("l1/src/fees/compute.rs", 45, 42), "scaler Location")
    for caller in (0x2419EE5, 0x593AE60, 0x593B9B0):
        data = f.raw(image, caller, 6)
        require(data[:2] == b"\xff\x15" and caller + 6 + int.from_bytes(data[2:], "little", signed=True)
                == 0x64E5B40, "indirect caller")
    for at in REPORTS:
        data = f.raw(image, at, 6)
        require(data[:2] == b"\xff\x15" and at + 6 + int.from_bytes(data[2:], "little", signed=True)
                == 0x64E4EA8, "reporter call")
    for at, data in [(0x4489B71, "e87a0879ff"), (0x4489D52, "e809cb2100"),
                     (0x4489D83, "e8c81079ff"), (0x4489E86, "488b4020"),
                     (0x4489F21, "498b4620"), (0x4489F25, "48837c240800")]:
        require(f.raw(image, at, len(data)//2).hex() == data, f"instruction at {at:#x}")
    return x.decode_range(image, f.WRITER, END)


def legacy_failure_cases(image):
    """Check the two inputs of settle_fill_fee_atomicity.rs and both tag controls."""
    key = bytes([0x11]) * 20

    class Legacy(f.Fill):
        def user_at(self, address):
            require(self.m.memory.bytes_at(address, 20) == key, "legacy user")
            return 0  # first occupied fixture entry

    results = []
    for tag in (0, 1, 2):
        for seeded in (False, True):
            state = f.with_words(f.deque([0], 4, 1), 0, (MAX, 0, 0, 0, 0, 0)) if seeded else f.EMPTY
            record = f.side_record(tag, MAX // 100 + 1, 0, 0, (bytes(20), 0) if tag == 1 else None)
            fill = Legacy(image, 0, 0, record, f.ledgers(alice=state))
            m = fill.m
            m.memory.put_bytes(f.FILL + 0xF8, key)
            # Main DEX, 5,000,000 * 1.0 / 10,000 = 500.
            m.memory.write(f.FILL + 0x258, 8, 5_000_000)
            m.memory.write(f.DEX + 0x4E0, 8, f.lane.f64(1.0))
            before = read_words(m.memory)
            out = fill.run()
            rows = out["after"][f.ALICE][1]
            amount = MAX if seeded else 500
            expected = ((0, (amount, 0, 0, 0, 0, 0)),)
            require(not out["second"] and not any(out["after"][u][1] for u in f.USERS[1:]),
                    "no other ledger effect")
            if tag == 2:
                require(out["outcome"] == "ok" and not out["reports"], "skip")
                require(rows == fill.before[f.ALICE][1] and f.EXTRA not in m.seen and f.SCALE not in m.seen,
                        "skip leaves fee state alone")
                require(m.memory.read(f.ENTRY + 0x50, 8) == 500, "tag 2 still writes volume")
            else:
                require(out["outcome"] == "panic" and 0x46A6973 in m.seen and MULS[0] in m.seen,
                        "gross overflow")
                require(not any(pc in m.seen for pc in MULS[1:]) and f.DIST not in m.seen,
                        "only first scaler multiply reached")
                require(read_words(m.memory) == before and 0x4489DBD not in m.seen, "no volume effect")
                require(rows == expected and out["reports"] == ((0x6493948,) if seeded else ()),
                        "ledger and reports before scaler failure")
            results.append(dict(tag=tag, seeded=seeded, output=rows, outcome=out["outcome"],
                                reports=[hex(loc) for loc in out["reports"]]))
    return results


def main():
    image = x.load_image(x.BINARY, SHA)
    insns = check(image)
    vectors = list(cases())
    seen = set()
    lines = ["# " + CASE + " " + SHA,
             "# label hip side marker tag notional fees extra before status cell recipients after reports"]
    traces = {}
    reference = {}
    passed = 0
    for case in vectors:
        row, events, addresses = run(image, case)
        lines.append(row)
        reference[case[0]] = (row, events)
        if case[0] in ("carry_63", "route_0_1_2", "first_ProtocolOverflow"):
            traces[case[0]] = events
        seen.update(addresses)
        passed += len(events)
    controls = []
    mutations = [(pc + 1, 0x82, 0x83) for pc in CARRIES] + [(pc + 2, 0x43, 0x42) for pc in CLAMPS]
    mutations += [(0x4489ECE, 0xC3, 0xC2), (0x448A14D, 0x74, 0x75), (0x4489B37, 2, 3)]
    for at, old, new in mutations:
        require(f.raw(image, at, 1) == bytes([old]), "control original byte")
        # All carries in carry_63, no carries in carry_00. The last mutant
        # affects only tag 2 and must preserve the real input.
        sample = ("route_0_1_2",) if at == 0x4489B37 else ("carry_63", "carry_00", "route_0_0_0")
        for label in sample:
            case = next(c for c in vectors if c[0] == label)
            row, events, _ = run(image, case, {at: new})
            if (row, events) != reference[label]:
                controls.append((hex(at), hex(old), hex(new), label))
                break
        else:
            raise ValueError(f"undetected control {at:#x}")
    table = "\n".join(lines) + "\n"
    path = HERE / "vectors.tsv"
    if "--write" in sys.argv:
        path.write_text(table)
    require(path.read_text() == table, "stale vector file")
    tail = [r for r in insns if 0x448A1F7 <= r.va < 0x448A2E0]
    require(all(r.va in seen for r in tail), "unreached carry instruction")
    print(json.dumps(dict(item=CASE, target=SHA, vectors_sha256=hashlib.sha256(table.encode()).hexdigest(),
                          cases=len(vectors), volume_reports=passed, traces=traces,
                          atomicity_cases=legacy_failure_cases(image),
                          carry_instructions=len(tail), writer_seen=sum(r.va in seen for r in insns),
                          writer_instructions=len(insns), controls=controls), indent=2))


if __name__ == "__main__":
    main()
