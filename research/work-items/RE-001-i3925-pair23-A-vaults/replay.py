"""RE-001 #3925. Interpret #115 cap and gate, including arithmetic call order."""
import hashlib
import runpy
import sys
from pathlib import Path

import vault_withdraw_gate_115 as v

ledger = runpy.run_path("research/work-items/vaults-withdraw-gate-115/ledger-cap/replay.py")
CAP = ledger["CAP"]
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TOP = 2**63 - 1
BOTTOM = -(2**63)
SITES = {0x44AB752: "C", 0x44AC241: "C", 0x44AC5CD: "F", 0x44AC5F4: "R"}


def cases():
    for base, child in [(TOP, 1), (TOP, 0), (BOTTOM, -1), (BOTTOM, 0),
                        (400_000_000, 800_000_000), (400_000_000, -600_000_000),
                        (5_000_000_000, 1), (1, TOP), (0, 0)]:
        for share in (-1.0, -0.5, 0.5, 1.0, 2.0, float("nan")):
            for own in (0, 1):
                yield 2, base, child, own, 1, v.bits64(share)
    for tag in (0, 2, 2**32 + 2):
        for present in (0, 1):
            yield tag, TOP, 1, 1, present, v.bits64(-1.0)


def simulate(image, patches=None):
    h = ledger["connected"](image, patches)
    m = h.machine
    step = m.step
    events = []

    def watch(row):
        if row.va in SITES:
            events.append(SITES[row.va])
        return step(row)

    m.step = watch
    rows = []
    for tag, base, child, own, present, bits in cases():
        record = v.make_record(bits, (730000, 100, 5), bytes(28))
        h.converted = base
        case = v.good_case(tag=tag, set_keys=[v.key_n(3)], set_len=1,
                           self_key=v.key_n(50 if own else 2), entries=[(v.key_n(50), record)] * present,
                           fees={v.key_n(1): base, v.key_n(3): child})
        both = []
        for store in ("deque", "tree"):
            case.store = store
            before = h.fresh(case)
            events.clear()
            cap = m.run(CAP, {v.RDI: v.SELF, v.RSI: v.CTX, v.RDX: v.SEARCH})
            assert before == bytes(m.memory.heap[:v.USED])
            assert sum(e[0] == "overflow" for e in h.log) == len(events)
            assert sum(e[0] == "convert" for e in h.log) == present
            cap_trace = "".join(events) or "-"
            events.clear()
            result, log = h.run(case)[1]
            assert sum(e[0] == "overflow" for e in log) == len(events)
            gate = result[1] if result[0] == "err" else "ok"
            assert result[0] in ("err", "ok")
            both.append((cap, cap_trace, gate, "".join(events) or "-"))
        assert both[0] == both[1]
        rows.append((tag, base, child, own, present, bits, *both[0]))
    print("cap instructions visited", sum(CAP <= pc < 0x44ac60e for pc in m.seen), flush=True)
    return rows


def main():
    assert v.SHA256 == TARGET
    image = v.load_image()
    print(TARGET, flush=True)
    assert image.relative()[v.SLOT_OVERFLOW] == 0x4524E40
    for begin, end in [(CAP, 0x44ac60e), (v.GATE, 0x44abfaf)]:
        assert image.exact_fde(begin) == (begin, end)
        offset = image.offset(begin)
        print("FDE", hex(begin), hex(end), hashlib.sha256(image.blob[offset:offset+end-begin]).hexdigest(), flush=True)
    rows = simulate(image)
    table = "tag base child leader present share_bits cap cap_trace gate gate_trace\n"
    table += "".join(" ".join(map(str, row)) + "\n" for row in rows)
    output = Path(sys.argv[1])
    if sys.argv[2:] == ["--write"]:
        output.write_text(table)
    assert output.read_text() == table
    print(len(rows), "rows", hashlib.sha256(table.encode()).hexdigest(), flush=True)
    for col in (7, 9):
        print("diagnostic traces", col, sorted(set(r[col] for r in rows)), "nonempty", sum(r[col] != "-" for r in rows), flush=True)
    for va, old, new in [(0x44ac1e0, 0x70, 0x71), (0x44ac450, 0x80, 0x81), (0x44ac4d6, 0x80, 0x81)]:
        assert image.blob[image.offset(va)] == old
        switched = simulate(image, {va: new})
        changed = sum(a != b for a, b in zip(rows, switched, strict=True))
        assert changed
        print("JO to JNO", hex(va), changed, "rows changed", flush=True)


if __name__ == "__main__":
    main()
