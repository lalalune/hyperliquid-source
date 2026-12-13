"""RE-010. Compare utilization and equity FDEs, calls and offline results."""
import argparse
from collections import Counter
from itertools import chain, product
import json
from pathlib import Path
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
WORK = ROOT / "work/exchange115"
sys.path[:0] = [str(ROOT / "tools"), str(HERE.parent / "RE-002-node115-std-census"),
                str(HERE.parent / "RE-001-node115-foundation-utc-time")]
import bole_rate115 as rate
from byte_progress import compare, digest, require
from census import object_functions
from compare import object_operands

TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
UTIL, EQUITY = 0x369ff10, 0x36a0040
DIV, REPORT, LOCATION = 0x63efec0, 0x4524e40, 0x6487478
SLOTS = {DIV: 0x64dfaf8, REPORT: 0x64e4ea8}
ENTRIES = {
    UTIL: (0x36a003e, 0x64e7850, "11utilization17h", (0x39, 0xa4, 0xf2)),
    EQUITY: (0x36a01f9, 0x64e7830, "6equity17h", (0x39, 0xa1)),
}
LOCATIONS, REPORTS = (0xf4, 0x123, 0x178, 0x19d), (0xff, 0x12e, 0x180, 0x1a5)
PROFILE = ["--edition=2021", "-Copt-level=3", "-Coverflow-checks=yes", "-Ccodegen-units=1"]


def compile_probe(name, unpaired=False):
    lib = WORK / "build/release"
    out = WORK / name
    out.mkdir(parents=True, exist_ok=True)
    rustc = ["rustc", "+1.95.0", *PROFILE]
    subprocess.run([*rustc, "--crate-type=rlib", HERE / "report.rs", "--out-dir", out],
                   check=True, cwd=ROOT)
    rustc.extend(["--extern", f"exchange={lib}/libexchange.rlib", "-L", f"dependency={lib}/deps",
                  "--extern", f"report={out}/libreport.rlib"])
    cfg = ["--cfg", "unpaired"] if unpaired else []
    probe = (HERE / "utilization.rs").relative_to(ROOT)
    subprocess.run([*rustc, "--crate-type=rlib", "--emit=obj,link", "--crate-name=utilization_probe",
                    *cfg, probe, "--out-dir", out], check=True, cwd=ROOT)
    obj = (out / "utilization_probe.o").read_bytes()
    bodies = {}
    for address in ([UTIL] if unpaired else ENTRIES):
        marker = ENTRIES[address][2]
        (symbols, body, relocs), = (item for item in object_functions(obj)
                                   if any(marker in sym for sym in item[0]))
        symbol, = symbols
        operands = object_operands(obj, symbol)
        require(len(operands) == len(relocs), "unexpected relocation count")
        bodies[address] = body, operands
    if name == "util-a":
        subprocess.run([*rustc, "-L", f"dependency={out}", "--extern", f"utilization_probe={out}/libutilization_probe.rlib",
                        HERE / "compare.rs", "-o", out / "compare"], check=True, cwd=ROOT)
    return bodies


def bind(start, body, operands, linked, relative):
    end, _, _, divisions = ENTRIES[start]
    require(len(body) == len(linked) == end - start, "wrong extent")
    expected = {off: DIV for off in divisions}
    if start == EQUITY:
        expected.update({off: REPORT for off in REPORTS})
        expected.update({off: LOCATION for off in LOCATIONS})
    bindings, masks = [], []
    for offset, operand in zip(sorted(expected), operands, strict=True):
        off, kind, addend, symbol, local = operand
        role = expected[offset]
        require((off, kind, addend) == (offset, 2 if role == LOCATION else 9, -4), "wrong relocation")
        dest = start + offset + 4 + struct.unpack_from("<i", linked, offset)[0]
        if role == LOCATION:
            require(linked[offset - 3:offset] == b'\x48\x8d\x35', "wrong opcode")
            require(dest == LOCATION, "wrong location")
            path = str((HERE / "utilization.rs").relative_to(ROOT))
            require(struct.unpack_from("<QII", local, 8) == (len(path), 72, 13), "probe location")
            bindings.append({"load": hex(start + offset - 3), "location": hex(dest),
                             "probe_location": [path, 72, 13], "same_source_location": False})
        else:
            require(symbol == "__udivti3" if role == DIV else "6report6report17h" in symbol, "wrong symbol")
            require(linked[offset - 2:offset] == b'\xff\x15', "wrong opcode")
            require(dest == SLOTS[role], "wrong slot")
            require(relative[dest] == role, "wrong callee")
            bindings.append({"symbol": "__udivti3" if role == DIV else "report::report",
                             "call": hex(start + offset - 2), "slot": hex(dest), "callee": hex(role)})
        masks.append({"offset": offset, "kind": kind, "addend": addend, "width": 4})
    metrics = compare(body, linked, masks)
    require(metrics["relocation_qualified"], "instruction mismatch")
    return masks, bindings, metrics


def controls(start, body, operands, linked, relative):
    checks = []
    fields = ([0x11, 0x18, 0x24, 0x85, 0x89, 0xbe, 0xdc, 0xff, 0x112, 0x11b]
              if start == UTIL else [0x11, 0x18, 0xcb, 0xd7, 0xe4, 0xf8, 0x157, 0x161])
    calls = ENTRIES[start][3] + (REPORTS if start == EQUITY else ())
    for off in [*fields, 0x37, *calls, *(LOCATIONS if start == EQUITY else ())]:
        changed = bytearray(linked)
        changed[off] ^= 1
        reason = "wrong slot" if off in calls else "instruction mismatch"
        if off == 0x37:
            reason = "wrong opcode"
        if off in LOCATIONS and start == EQUITY:
            reason = "wrong location"
        checks.append((hex(off), operands, changed, relative, reason))
    for role in ([DIV] if start == UTIL else [DIV, REPORT]):
        checks.append(("callee " + hex(role), operands, linked, relative | {SLOTS[role]: role + 1},
                       "wrong callee"))
    checks.append(("symbol", [(0x39, 9, -4, "__divti3", b""), *operands[1:]], linked, relative, "wrong symbol"))
    rejected = {}
    for key, rel, target, slots, reason in checks:
        try:
            bind(start, body, rel, target, slots)
        except ValueError as exc:
            require(str(exc) == reason, "unexpected rejection at " + key)
            rejected[key] = reason
        else:
            raise ValueError("accepted corruption " + key)
    return rejected


def body_at(image, start, end):
    require(image.exact_fde(start) == (start, end), "wrong FDE")
    at = image.offset(start)
    return image.blob[at:at + end - start]


def records(image):
    built = compile_probe("util-a")
    require(built == compile_probe("util-b"), "second compilation differs")
    relative = image.relative()
    slots = {slot: relative[slot] for slot in SLOTS.values()}
    location = image.location(LOCATION, relative)
    require(location == ("l1/src/qtys/impl_wei.rs", 6, 1), "wrong target location")
    rows, data = [], b""
    for start, (body, operands) in built.items():
        end, entry, _, _ = ENTRIES[start]
        linked = body_at(image, start, end)
        require(linked[-1] == 0xc3 if start == UTIL else linked[-2:] == b'\xeb\xa2', "function tail")
        require(relative[entry] == start, "entry pointer")
        masks, bindings, metrics = bind(start, body, operands, linked, slots)
        rows.append({"start": start, "end": end, "entry_pointer": hex(entry),
                     "source_offset": len(data), "source_body_sha256": digest(body),
                     "target_body_sha256": digest(linked), "target_hex": linked.hex(),
                     "relocations": masks, "bindings": bindings, "comparison": metrics,
                     "corruptions_rejected": controls(start, body, operands, linked, slots)})
        data += body
    negative, prior = compile_probe("util-negative", True)[UTIL]
    require(len(negative) == 299 and negative[:190] == data[:190] and
            negative[190] != data[190], "unpaired control changed")
    proof = {"target_sha256": TARGET, "rustc": "1.95.0", "profile": PROFILE,
             "division_helper_sha256": digest(body_at(image, DIV, DIV + 190)),
             "report_helper_sha256": digest(body_at(image, REPORT, 0x4524fb1)),
             "target_report_location": location, "records": rows,
             "unpaired_control": {"size": len(negative), "first_difference_from_paired": 190,
                                  "hex": negative.hex(), "operands": [op[:4] for op in prior]}}
    return proof, data


def inputs():
    seen = set()
    for case in chain(rate.named_cases(), rate.grid_cases(), rate.vector_cases(2000)):
        if case.faults or case.name in seen:
            continue
        seen.add(case.name)
        yield case, case.rec["bal"], 0, 0
    require(len(seen) == 2369, "changed vector set")
    top = (1 << 64) - 1
    for a, b, cash, paid, due in product((0, 1, top - 1, top), repeat=5):
        yield rate.Case("saturation", EQUITY, rate.record(a=a, b=b)), cash, paid, due


def differential(image):
    harness = rate.Harness(image)
    machine = harness.machine
    mem = machine.memory
    for slot in SLOTS.values():
        mem.statics[slot] = image.relative()[slot]
    machine.real = frozenset([DIV])
    machine.slots.clear()
    reports = []

    def on_report(m):
        require(m.regs[rate.RDI] == 0 and m.regs[rate.RSI] == LOCATION, "report arguments")
        reports.append(LOCATION)

    machine.slots[REPORT] = on_report
    rows, values, counts = [], [], Counter()
    for case, cash, paid, due in inputs():
        harness.fresh(case)
        for at, value in [(0x18, cash), (0x20, paid), (0x28, due)]:
            mem.write(rate.REC + at, 8, value)
        rows.append(mem.bytes_at(rate.REC, 0xb0).hex())
        results = []
        reports.clear()
        for start in ENTRIES:
            mem.put_bytes(rate.OUT, b'\xa5' * rate.OUT_SIZE)
            before = bytes(mem.heap[:rate.USED])
            result = machine.run(start, {rate.RDI: rate.OUT, rate.RSI: rate.REC})
            require(result == rate.OUT, "wrong return buffer")
            require(start == EQUITY or not reports, "report on utilization")
            tag = mem.read(rate.OUT, 1)
            require(tag in (0, 1), "wrong result tag")
            if tag:
                value = "E%d" % mem.read(rate.OUT + 1, 1)
                written, category = {0, 1}, value
            else:
                result = mem.read(rate.OUT + 8, 8)
                value = str(result)
                written = {0, *range(8, 16)}
                category = "zero" if not result else "scale" if result == rate.E14 else "positive"
            after = bytearray(mem.heap[:rate.USED])
            for off in written:
                index = rate.OUT - rate.HEAP_BASE + off
                after[index] = before[index]
            require(after == before, "unexpected write")
            counts[hex(start) + " " + category] += 1
            results.append(value)
        counts["reports " + str(len(reports))] += 1
        values.append(" ".join([*results, str(len(reports))]))
    require(DIV in machine.seen and not harness.log, "division was not decoded")
    require(len(rows) == 3393 and all(counts["reports " + str(i)] for i in range(4)), "case coverage")
    raw, expected = ("\n".join(lines).encode() + b"\n" for lines in (rows, values))
    output = subprocess.run([WORK / "util-a/compare"], input=raw, stdout=subprocess.PIPE, check=True).stdout
    require(output == expected, "Rust result differs from decoded instructions")
    return {"target_sha256": TARGET, "cases_per_function": len(rows), "categories": dict(counts),
            "inputs_sha256": digest(raw), "decoded_sha256": digest(expected),
            "rust_sha256": digest(output), "steps": machine.steps, "mismatches": 0}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--save", action="store_true")
    args = parser.parse_args()
    image = rate.load_image(expected=TARGET)
    subprocess.run(["cargo", "+1.95.0", "build", "--offline", "--locked", "--release",
                    "--manifest-path", "src/exchange/Cargo.toml", "--target-dir", WORK / "build", "-j3"],
                   check=True, cwd=ROOT)
    proof, code = records(image)
    for row in proof["records"]:
        print(hex(row["start"]), row["comparison"], "rejected", len(row["corruptions_rejected"]))
    print("Two builds agree. Unpaired control 299 bytes.")
    results = differential(image)
    print(results)
    for name, data in (("bindings.json", json.dumps(proof, indent=2)), ("rebuilt.hex", code.hex()),
                       ("differential.json", json.dumps(results, indent=2))):
        if args.save:
            (HERE / name).write_text(data + "\n")
        require((HERE / name).read_text() == data + "\n", "archive differs: " + name)


if __name__ == "__main__":
    main()
