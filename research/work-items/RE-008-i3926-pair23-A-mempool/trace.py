"""Node #115, RE-008 #3926. Statically interpret the broadcaster and post-commit paths."""
import argparse
import hashlib
import itertools
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
ROOT = Path.cwd()
sys.path.insert(0, str(ROOT / "research/work-items/RE-008-node115-consensus-multistep-trace"))
import verify as t
from verify import x, STATE, require

TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
CHECK = 0x57BBFD0
ENTRY, OR_INSERT, INSERT = 0x2DB2090, 0x2424A20, 0x24BB6E0
FDE = (CHECK, 0x2E1A120, 0x2E07A00, 0x2E157C0, 0x2E1F9B0, 0x23669D0,
       0x2DD4310, 0x2DCC970, ENTRY, OR_INSERT, INSERT, 0x2E210F0)


def action_cases():
    dc, dd, ok, bad = (0xDC, 0, 7), (0xDD, 0, 7), (0xC2, 2, 0), (0xC2, 1, 0)
    batches = [[], [dc], [dc, dc], [dc, (0xDC, 0, 8)], [dd], [dc, dd],
               [ok, dc, dd], [bad, dc], [dc, bad], [bad], [(0xDB, 0, 7)],
               [(0xDE, 0, 7)], [(0x1000000DC, 0, 7)], [(0x1000000C2, 2, 0)]]
    yield from itertools.product((0, 1), (0, 1), (0, 1), batches)
    for tag in range(0xE2):
        yield 0, 1, 0, [(tag, 2, 0)]
    for subtype in range(256):
        yield 0, 1, 0, [(0xC2, subtype, 0)]


def admission(image, patches=None):
    """Directly interpret the helper on synthetic records. Only memcmp is stubbed."""
    trace = t.Trace(image, patches)
    m, mem = trace.m, trace.m.memory
    trace.construct(t.LIMIT)
    out, key, batch, items = [trace.take(n) for n in (72, 32, 72, 3 * t.ACTION)]
    mem.put_bytes(key, bytes(range(32)))
    mem.put_bytes(batch, bytes(72))
    mem.put_bytes(batch + 0x20, t.BROADCASTERS["q"])
    mem.write(batch + 8, 8, items)
    policy = STATE + 0x300
    mem.write(policy + 0x30, 8, 7)
    # Both sets have at least one key, so a miss also exercises comparison.
    sets = {}
    for member in (0, 1):
        trace.allow(("p", "q") if member else ("p",))
        sets[member] = mem.bytes_at(policy, 24)
    results = ["primary\tsecondary\tfast\titems_hex\tresult"]
    for first, second, fast, items_in in action_cases():
        mem.put_bytes(policy, sets[first] + sets[second])
        mem.write(policy + 0x38, 1, 1 - fast)
        for off in (0, 0x10):
            mem.write(batch + off, 8, len(items_in))
        for i, (tag, subtype, word) in enumerate(items_in):
            at = items + t.ACTION * i
            mem.put_bytes(at, bytes(t.ACTION))
            mem.write(at + 0x10, 8, tag)
            mem.write(at + 0x18, 1, subtype)
            mem.write(at + 0x38, 8, word)
        mem.put_bytes(out, b"\xa5" * 72)
        result = m.run(CHECK, {x.RDI: out, x.RSI: policy, x.RDX: key, x.RCX: batch})
        tag = mem.read(out, 1)
        require(result == out and tag in (38, 46), "tag or output pointer")
        prefix = bytes([tag]) + (t.BROADCASTERS["q"] + bytes(range(32)) if tag == 38 else b"")
        require(mem.bytes_at(out, 72) == prefix.ljust(72, b"\xa5"), "output payload or canary")
        actions = ",".join(f"{a:x}/{b:x}/{c:x}" for a, b, c in items_in) or "-"
        results.append(f"{first}\t{second}\t{fast}\t{actions}\t{tag}")
    return results


def commit_trace(image, patches=None):
    trace = t.Trace(image, patches)
    trace.m.real |= {ENTRY, OR_INSERT, INSERT}
    mem = trace.m.memory
    table = []
    for ident, kind, arg in t.trace_i()[:19]:
        if ident == "I07":
            # A separate one-leaf BTreeSet for q, fast path disabled.
            primary = mem.bytes_at(STATE + 0x300, 24)
            trace.allow(("q",))
            mem.copy(STATE + 0x318, STATE + 0x300, 24)
            mem.put_bytes(STATE + 0x300, primary)
            mem.write(STATE + 0x338, 1, 1)
            trace.events = []
            row = list(trace.row("R00", "allow", ("q",), "-", None, None))
            row[1] = "restricted"
            table.append(row)
        if ident == "I17":
            # t5 collides with t1's nonce, t7 and t8 have no permitted actions.
            # t9 is authorized unconditionally. b3 carries only t5 and t8.
            table.append(trace.step("R01", "txbatch", ("first", (
                ("t5", 130, 1, 1, "p", t.t(100)), ("t7", 130, 1, 8, "q", t.t(100)),
                ("t8", 130, 1, 9, "q", t.t(100)), ("t9", 130, 1, 10, "p", t.t(100))))))
            arg += (("t5", "t8"),)
        table.append(trace.step(ident, kind, arg))
    table.append(trace.step("R02", "txbatch", ("second", (("t0", 180, 1, 9, "p"),))))
    table.append(trace.step("R03", "commit", None))
    return ["\t".join(t.COLUMNS)] + ["\t".join(row) for row in table], trace.m.seen


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    image = x.load_image(expected=TARGET)
    print(f"{HERE.name} Linux node #115 sha256={TARGET}")
    require(image.relative()[0x64E8688] == CHECK, "broadcaster slot")
    with t.local_forms():
        rows = admission(image)
        trace, seen = commit_trace(image)
        for va in FDE:
            start, end = image.exact_fde(va)
            data = image.blob[image.offset(start):image.offset(start) + end - start]
            require(start in seen, f"missed {start:#x}")
            print(f"reached {start:#x}..{end:#x} {len(data)} B sha256={hashlib.sha256(data).hexdigest()}")
        for filename, records in (("admission.tsv", rows), ("trace.tsv", trace)):
            data = ("\n".join(records) + "\n").encode()
            if args.write:
                (HERE / filename).write_bytes(data)
            require((HERE / filename).read_bytes() == data, f"drift: {filename}")
            print(f"{filename} {len(records)-1} rows sha256={hashlib.sha256(data).hexdigest()}")
        for va, before, after in ((0x2DD4437, 0x75, 0xEB), (0x2DD4489, 0x2E, 0x26)):
            require(image.blob[image.offset(va)] == before, f"control byte {va:#x}")
            mutant, _ = commit_trace(image, {va: after})
            require(trace[:-1] == mutant[:-1] and trace[-1] != mutant[-1], f"commit mutation {va:#x}")
            require(trace[-1].split("\t")[-1] != mutant[-1].split("\t")[-1], "unchanged batch view")
            print(f"detected {va:#x} {before:#x}->{after:#x} at R03: " + mutant[-1].split("\t")[-1])
        for va, before, after in ((0x57BC00C, 0xDC, 0xDD), (0x57BC1F3, 2, 1), (0x57BC200, 2, 1)):
            require(image.blob[image.offset(va)] == before, f"control byte {va:#x}")
            mutant = admission(image, {va: after})
            changed = sum(a != b for a, b in zip(rows, mutant, strict=True))
            require(changed, f"undetected mutation {va:#x}")
            print(f"detected {va:#x} {before:#x}->{after:#x} in {changed} rows")


if __name__ == "__main__":
    main()
