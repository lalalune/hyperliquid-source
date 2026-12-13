"""Compare both ReserveRecord yearly-rate methods in the release exchange rlib."""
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
LIB = WORK / "build/release"
sys.path[:0] = [str(ROOT / "tools"), str(HERE.parent / "RE-002-node115-std-census"),
                str(HERE.parent / "RE-001-node115-foundation-utc-time")]
import bole_rate115 as rate
from byte_progress import compare, digest, require
from census import ar_members, object_functions
from compare import object_operands

TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
BPS, FLOAT = 0x36a0b30, 0x36a0d80
NAMES = {BPS: "yearly_borrow_rate_bps", FLOAT: "yearly_borrow_rate_f64"}
ENDS = {BPS: 0x36a0d72, FLOAT: 0x36a0fd6}
DIV, SLOT = 0x63efec0, 0x64dfaf8
CALLS = {BPS: (0x36, 0x9e, 0xf3, 0x15a, 0x197, 0x1f0, 0x22d),
         FLOAT: (0x36, 0xa0, 0xf5, 0x15c, 0x199, 0x204, 0x241)}
CONSTANTS = {0x1bc: (0x451210, 16), 0x1c4: (0x450170, 16), 0x1d8: (0x459378, 8)}


def build(single):
    command = ["cargo", "+1.95.0", "rustc" if single else "build", "--offline", "--locked",
               "--release", "--manifest-path", "src/exchange/Cargo.toml",
               "--target-dir", WORK / "build", "-j", "3"]
    if single:
        command += ["--lib", "--", "-Ccodegen-units=1"]
    result = subprocess.run([*command[:3], "--message-format=json", *command[3:]], cwd=ROOT,
                            check=True, stdout=subprocess.PIPE)
    artifacts = [json.loads(line) for line in result.stdout.splitlines()]
    shared, = (Path(path) for row in artifacts if row.get("reason") == "compiler-artifact"
               and row["target"]["name"] == "l1_shared"
               for path in row["filenames"] if path.endswith(".rlib"))
    library = LIB / "libexchange.rlib"
    found = {}
    for name, obj in ar_members(library.read_bytes()):
        if not name.endswith(".o"):
            continue
        for symbols, body, rel in object_functions(obj):
            for start, method in NAMES.items():
                marker = f"13ReserveRecord{len(method)}{method}17h"
                hits = [s for s in symbols if marker in s]
                if not hits:
                    continue
                symbol, = hits
                require(start not in found, "duplicate symbol")
                operands = []
                for off, kind, addend, label, local in object_operands(obj, symbol):
                    if kind == 2:
                        require(start == FLOAT and off in CONSTANTS and label.startswith(".LCPI"), "pool")
                        width = CONSTANTS[off][1]
                        operands.append((off, kind, addend, "constant", local[:width]))
                    else:
                        operands.append((off, kind, addend, label, b""))
                require(len(operands) == len(rel), "missing object operands")
                found[start] = body, operands
    require(found.keys() == NAMES.keys(), "missing ReserveRecord methods")
    if not single:
        subprocess.run(["rustc", "+1.95.0", "--edition=2021", "-O", HERE / "compare.rs",
                        "--extern", f"exchange={library}", "-L", f"dependency={LIB}/deps",
                        "-o", WORK / "year-compare"], cwd=ROOT, check=True)
    return found, shared


def no_hints(shared):
    # Compile a temporary source copy only. Keep failed extents out of the registry.
    src = (ROOT / "src/exchange/src/bole_reserve.rs").read_text()
    hint = "std::hint::cold_path();"
    require(src.count(hint) == 3, "branch hints changed")
    control = WORK / "year_control.rs"
    control.write_text(src.replace(hint, ""))
    obj = control.with_suffix(".o")
    subprocess.run(["rustc", "+1.95.0", "--crate-type=lib", "--edition=2021", "-O", "--emit=obj",
                    "--extern", f"l1_shared={shared}", "-L", f"dependency={LIB}/deps",
                    control, "-o", obj], cwd=ROOT, check=True)
    rows = []
    for symbols, body, _ in object_functions(obj.read_bytes()):
        for start, method in NAMES.items():
            if any(f"13ReserveRecord{len(method)}{method}17h" in sym for sym in symbols):
                require(len(body) != ENDS[start] - start, "negative matched extent")
                rows.append({"start": start, "size": len(body), "body_hex": body.hex()})
    require(len(rows) == 2, "missing control")
    return sorted(rows, key=lambda row: row["start"])


def capture(image, va, size):
    off = image.offset(va)
    return image.blob[off:off + size]


def destination(start, linked, offset):
    return start + offset + 4 + struct.unpack_from("<i", linked, offset)[0]


def references(image):
    direct = 0x38e6830
    call = capture(image, direct, 5)
    require(call[0] == 0xe8 and destination(direct, call, 1) == BPS, "direct call")
    require(image.fde(direct)[0] == 0x38e64b0, "integer caller")
    indirect = [0x2a89978, 0x2f0f6cc, 0x55a0c58, 0x55a1758]
    for site in indirect:
        call = capture(image, site, 6)
        require(call[:2] == b'\xff\x15' and destination(site, call, 2) == 0x64e7198, "rate call")
    require(image.relative()[0x64e7198] == FLOAT, "floating point rate slot")
    return {"direct": hex(direct), "indirect": list(map(hex, indirect)), "slot": "0x64e7198"}


def bind(image, start, linked, body, operands, callee):
    require(len(linked) == len(body) == ENDS[start] - start, "extent mismatch")
    require(callee == DIV, "wrong division helper")
    fields = sorted([*CALLS[start], *(CONSTANTS if start == FLOAT else ())])
    masks, bindings = [], []
    for offset, operand in zip(fields, operands, strict=True):
        off, kind, addend, label, data = operand
        require((off, addend) == (offset, -4), "unexpected operand")
        dest = destination(start, linked, off)
        if off in CALLS[start]:
            require(kind == 9 and label == "__udivti3", "wrong symbol")
            require(linked[off - 2:off] == b'\xff\x15', "not an indirect call")
            require(dest == SLOT, "division slot")
            bindings.append({"offset": off, "symbol": label, "slot": hex(dest), "callee": hex(callee)})
        else:
            addr, width = CONSTANTS[off]
            require(kind == 2 and label == "constant" and dest == addr, "constant address")
            require(data == capture(image, dest, width), "constant value")
            bindings.append({"offset": off, "address": hex(addr), "width": width, "hex": data.hex()})
        masks.append({"offset": off, "kind": kind, "addend": addend, "width": 4})
    metrics = compare(body, linked, masks)
    require(metrics["relocation_qualified"], "instruction mismatch")
    return masks, bindings, metrics


def controls(image, start, linked, body, operands):
    attempts = []
    for off in [0x11, 0x21, 0x7c, 0x80, 0x13e, *CALLS[start], *(CONSTANTS if start == FLOAT else ())]:
        changed = bytearray(linked)
        changed[off] ^= 1
        reason = "division slot" if off in CALLS[start] else "instruction mismatch"
        if start == FLOAT and off in CONSTANTS:
            reason = "constant address"
        attempts.append((hex(off), changed, operands, DIV, reason))
    for i, (off, kind, addend, label, value) in enumerate(operands):
        if kind == 2:
            changed = operands.copy()
            changed[i] = (off, kind, addend, label, value[:-1] + bytes([value[-1] ^ 1]))
            attempts.append(("pool " + hex(off), linked, changed, DIV, "constant value"))
    attempts.append(("callee", linked, operands, DIV + 1, "wrong division helper"))
    attempts.append(("symbol", linked, [(0x36, 9, -4, "__divti3", b""), *operands[1:]], DIV, "wrong symbol"))
    rejected = {}
    for key, target, ops, helper, expected in attempts:
        try:
            bind(image, start, target, body, ops, helper)
        except ValueError as exc:
            require(str(exc) == expected, "unexpected control rejection at " + key)
            rejected[key] = expected
        else:
            raise ValueError("accepted corruption at " + key)
    return rejected


def identity(image):
    incoming = references(image)
    require(image.exact_fde(DIV) == (DIV, DIV + 190), "division extent")
    single, _ = build(True)
    default, shared = build(False)
    require(single == default, "release and single-codegen-unit methods differ")
    rows, rebuilt = [], b""
    for start, method in NAMES.items():
        _, end = image.exact_fde(start)
        linked = capture(image, start, end - start)
        ret, tail = (0x36a0d06, 0x36a0cde) if start == BPS else (0x36a0f6a, 0x36a0f30)
        require(end == ENDS[start] and linked[ret - start] == 0xc3, "FDE and return")
        require(linked[-5] == 0xe9 and destination(start, linked, len(linked) - 4) == tail, "tail jump")
        body, operands = default[start]
        masks, bindings, metrics = bind(image, start, linked, body, operands, image.relative()[SLOT])
        rows.append({"start": start, "end": end, "method": "ReserveRecord::" + method,
                     "source_offset": len(rebuilt), "source_body_sha256": digest(body),
                     "target_body_sha256": digest(linked), "target_hex": linked.hex(),
                     "relocations": masks, "bindings": bindings, "comparison": metrics,
                     "rejected": controls(image, start, linked, body, operands)})
        rebuilt += body
    return {"target_sha256": TARGET, "rustc": "1.95.0", "incoming": incoming,
            "unhinted_control": no_hints(shared),
            "division_sha256": digest(capture(image, DIV, 190)), "records": rows}, rebuilt


def vectors():
    seen = set()
    for case in chain(rate.named_cases(), rate.grid_cases(), rate.vector_cases(2000)):
        if case.faults or case.name in seen:
            continue
        seen.add(case.name)
        yield case
    require(len(seen) == 2369, "original vector set")
    s = rate.E14
    ends = (0, 1, s // 2 - 1, s // 2, s // 2 + 1, s - 1, s, rate.TOP)
    rates = (0, 1, s, (1 << 53) + 1, rate.TOP)
    for a, k, low, mid, high in product(ends, ends, rates, rates, rates):
        rec = rate.record(a=a, b=s, mn=low, kr=mid, mx=high, k=k)
        yield rate.Case("edge", BPS, rec)


def differential(image):
    harness = rate.Harness(image)
    machine = harness.machine
    mem = machine.memory
    mem.statics[SLOT] = image.relative()[SLOT]
    machine.real = frozenset([DIV])
    machine.slots.clear()
    inputs, results, counts = [], [], Counter()
    for case in vectors():
        before = harness.fresh(case)
        inputs.append(mem.bytes_at(rate.REC, 0xb0).hex())
        bps = machine.run(BPS, {rate.RDI: rate.REC})
        require(mem.heap[:rate.USED] == before, "integer reader wrote state")
        machine.run(FLOAT, {rate.RDI: rate.REC})
        bits = machine.xmm[0] & rate.TOP
        require(mem.heap[:rate.USED] == before, "floating point reader wrote state")
        results.append(f"{bps} {bits}")
        if case.name == "edge":
            rec = case.rec
            util = min(rec["a"], rate.E14)
            counts["below" if util < rec["k"] else "above" if util > rec["k"] else "equal"] += 1
    require(DIV in machine.seen and not harness.log and len(inputs) == 10369, "decoder coverage")
    raw, expected = ("\n".join(lines).encode() + b"\n" for lines in (inputs, results))
    output = subprocess.run([WORK / "year-compare"], input=raw, stdout=subprocess.PIPE, check=True).stdout
    require(output == expected, "yearly rate output mismatch")
    return {"target_sha256": TARGET, "cases_per_function": len(inputs), "extra_grid": dict(counts),
            "inputs_sha256": digest(raw), "decoded_sha256": digest(expected), "rust_sha256": digest(output),
            "steps": machine.steps, "mismatches": 0}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--save", action="store_true")
    args = parser.parse_args()
    image = rate.load_image(expected=TARGET)
    proof, rebuilt = identity(image)
    for row in proof["records"]:
        print(hex(row["start"]), row["comparison"], "rejected", len(row["rejected"]))
    print("Unhinted sizes", [row["size"] for row in proof["unhinted_control"]])
    print("Both release codegen settings agree on methods, operands and constants.")
    results = differential(image)
    print(results)
    for name, data in (("bindings.json", json.dumps(proof, indent=2)), ("rebuilt.hex", rebuilt.hex()),
                       ("differential.json", json.dumps(results, indent=2))):
        if args.save:
            (HERE / name).write_text(data + "\n")
        require((HERE / name).read_text() == data + "\n", "archive differs: " + name)


if __name__ == "__main__":
    main()
