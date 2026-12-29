"""Three additional #3910 callers. Run at repository root. Read the captured ELF as data only."""
import argparse
import copy
import json
from pathlib import Path
import struct
import sys

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
WI = Path.cwd() / "research/work-items"
sys.path.insert(0, str(WI / "RE-009-i3910-journal-reference"))
from check import NODE, audit, digest, field, objects, refs, require  # noqa: E402

SLOT, ACCOUNT, DECODE = 0x38dcca0, 0x38dd130, 0x3916520
PRIMARY = {"slot": SLOT, "account": ACCOUNT, "decode": DECODE}
SHARED = {0x38f6c90, 0x14c37f0, 0x3d40850, 0x43be570}
HELPERS = {
    "slot": SHARED | {0x5c54780},
    "account": SHARED | {0x465c560, 0x4661d50, 0x4652d10, 0x46ef580, 0x5c54800},
    "decode": {0x31a0a10, 0x5bde030, 0x3046600, 0x38fe850},
}
CONTROL = {
    "compact-only": (ACCOUNT, 0x2a3, 668), "single": (DECODE, 0x19, 2126),
    "default": (DECODE, 0xff, 1346), "both": (DECODE, 0x19, 2137),
}
CELL = 0x64fdfc0
DEFAULT = "_ZN13revm_bytecode8bytecode8Bytecode11default_ref7DEFAULT"
FILES = ("records.json", "helpers.json", "unplaced.json", "controls.json", "default.json")


def extract(folder, unit, rows, bodies):
    """Keep actual ET_REL bytes and relocation widths independently of the audit's placement."""
    initializer = []
    for obj in objects(folder):
        for name, kind, sec, off, length in obj.syms:
            if not (name and 0 < sec < len(obj.sh) and refs.plain(obj.text(name)) == DEFAULT):
                continue
            require(kind == 1 and not obj.relocations(sec), "default object kind or relocations")
            initializer.append({"name": DEFAULT, "start": hex(CELL),
                                "raw": obj.section(sec)[off:off + length].hex()})
        for names, sec, off, length in obj.functions():
            for row in rows:
                if length != row["bytes"] or refs.plain(sorted(names)[0]) != row["symbol"]:
                    continue
                raw, mask = obj.body(sec, off, length)
                if digest(raw) != row["sha256"]:
                    continue
                require(list(mask) == [(f["offset"], 4) for f in row["fields"]], "relocation widths")
                key = unit + "/" + row["start"]
                require(bodies.setdefault(key, raw.hex()) == raw.hex(), "ambiguous body")
    return initializer


def alternative_raw(folder, ref):
    bodies = set()
    for obj in objects(folder):
        for names, sec, off, length in obj.functions():
            if length == ref["size"] and refs.plain(sorted(names)[0]) == ref["function"]:
                raw, mask = obj.body(sec, off, length)
                if digest(raw) == ref["sha256"]:
                    require(list(mask) == [(i, 4) for i in ref["fields"]], "alternative fields")
                    bodies.add(raw.hex())
    body, = bodies
    return body


def check_alternative(target, unit, record):
    field = record["field"]
    start = int(field["to"], 16)
    size = target.elf.fdes[start]["end"] - start
    ref, raw = field["compiled"], bytes.fromhex(record["raw"])
    require(digest(raw) == ref["sha256"] and len(raw) == ref["size"], "alternative raw bytes")
    require(all(raw[i:i + 4] == bytes(4) for i in ref["fields"]), "alternative relocation")
    if len(raw) != size:
        print(f"Rejected {unit} {start:#x} compiler {len(raw)} B, node {size} B")
    else:
        code = refs.raw_equal.closure.masked(target.read(start, size), [(i, 4) for i in ref["fields"]])
        diff = [i for i in range(size) if raw[i] != code[i]]
        require(diff, "alternative matches")
        print(f"Rejected {unit} {start:#x} {len(diff)} B differ outside fields", *(hex(i) for i in diff))


def capture(target, build):
    library = refs.placer.library()
    top, children, bodies, controls, cells = [], [], {}, {}, []
    for name, start in PRIMARY.items():
        folder = build / name
        wanted = HELPERS[name] | {start}
        rows = refs.windows(folder, target, sorted(wanted), library)
        for row in rows:
            del row["body"]  # the audit may fill some operands, so retain the compiler bytes independently
            row["harness"] = "journal-more-" + name
        rows = refs.best(rows)
        require({int(r["start"], 16) for r in rows} == wanted, f"missing {name} body")
        for row in rows:
            (top if int(row["start"], 16) == start else children).append(row)
        cells.extend(extract(folder, name, rows, bodies))
    cell, = cells
    for unit, (start, off, size) in CONTROL.items():
        row, = refs.windows(build / unit, target, [start], library)
        other, = [f for f in row["fields"] if f["class"] not in refs.SAME + ("cell",)]
        require((other["offset"], other["compiled"]["size"]) == (off, size), unit)
        controls[unit] = {"start": hex(start), "caller": row["sha256"], "field": other,
                          "raw": alternative_raw(build / unit, other["compiled"])}
    return dict(zip(FILES, (top, children, bodies, controls, cell), strict=True))


def check_cell(target, row, cell):
    require(cell["name"] == DEFAULT and cell["start"] == hex(CELL), "default identity")
    data = bytes.fromhex(cell["raw"])
    require(target.section(CELL) == ".data" and len(data) == 16 and target.read(CELL, 16) == data,
            "default initial content")
    offsets = [f["offset"] for f in row["fields"] if f["class"] == "cell"]
    require(offsets == [0x81, 0x2cd], "default callers")
    for pos in offsets:
        ref = field(row, pos)
        require(ref["compiled"] == {"cell": DEFAULT} and ref["to"] == hex(CELL)
                and ref["kind"] in refs.GOT, "default symbol")
        addr = DECODE + pos
        slot = addr + struct.unpack("<i", target.read(addr, 4))[0] + 4
        require(slot == 0x64e6c78 and target.node.pointer[slot] == CELL, "default GOT alias")


def check_placement(target, rows, bodies):
    """Replay the disjoint addresses on the new unplaced inputs, without reading target operands."""
    raw = (WI / "RE-009-i3910-journal-placement/comparison.json").read_bytes()
    require(digest(raw) == "7e26b8ebcf1ba64134701ae781f89dd7151f35ce56e1a027d53c3610bf785f90", "prior evidence")
    old = {r["start"]: r for r in json.loads(raw)["records"]}
    for current in rows:
        ref = old[current["start"]]
        va = int(current["start"], 16)
        unit = current["harness"].removeprefix("journal-more-")
        out = bytearray.fromhex(bodies[unit + "/" + current["start"]])
        require(digest(out) == ref["raw_sha256"] == current["sha256"], "unplaced body changed")
        for before, now in zip(ref["fields"], current["fields"], strict=True):
            pos = now["offset"]
            require((before["offset"], before["type"], before["width"]) == (pos, now["kind"], 4), "field")
            require(now["delta"] == 0 and out[pos:pos + 4] == bytes(4), "operand addend")
            value = int(before["referent"], 16)
            dest = int(before["destination"], 16)
            require(target.plt.get(value, hex(value)) == now["to"], "referent changed")
            require((target.node.pointer[dest] if now["kind"] in refs.GOT else dest) == value, "wrong slot")
            struct.pack_into("<i", out, pos, dest - va - pos - 4)
        require(digest(out) == ref["placed_sha256"] and out == target.read(va, len(out)), "placement")
        print(f"PASS {va:#x} {len(current['fields'])} fields, {len(out)} B placed, sha256 {digest(out)}")


def reject(target, rows, label, replacement):
    row = copy.deepcopy(rows[replacement["start"]])
    bad = replacement["field"]
    site = field(row, bad["offset"])
    require(bad["to"] == site["to"] and bad["class"] == "other" and site["class"] == "code", label)
    require(refs.judge(target, int(row["start"], 16), bad) == "other", label)
    site["compiled"] = bad["compiled"]
    try:
        audit.check(target, row)
    except (AssertionError, ValueError, SystemExit):
        return
    raise ValueError("accepted incorrect callee " + label)


def verify(target, data):
    top, helpers, bodies, controls, cell = (data[f] for f in FILES)
    require([(int(r["start"], 16), len(r["fields"])) for r in top] ==
            [(SLOT, 32), (ACCOUNT, 27), (DECODE, 16)], "caller coverage")
    require(all(f["class"] in refs.SAME + ("cell",) for r in top for f in r["fields"]), "direct mismatch")
    require(sum(f["class"] == "cell" for r in top for f in r["fields"]) == 2, "writable fields")
    expected = {(u, addr) for u in PRIMARY for addr in HELPERS[u] | {PRIMARY[u]}}
    actual = {}
    for row in top + helpers:
        audit.check(target, row)
        unit = row["harness"].removeprefix("journal-more-")
        addr = int(row["start"], 16)
        actual[unit, addr] = row
        raw = bytes.fromhex(bodies[unit + "/" + row["start"]])
        require(digest(raw) == row["sha256"] and len(raw) == row["bytes"], "ET_REL body")
        require(all(raw[f["offset"]:f["offset"] + 4] == bytes(4) for f in row["fields"]), "filled field")
    require(set(actual) == expected and len(expected) == len(top + helpers) == len(bodies), "support coverage")
    for row in top:
        unit = row["harness"].removeprefix("journal-more-")
        for f in row["fields"]:
            if f["class"] == "code" and (unit, int(f["to"], 16)) in actual:
                child = actual[unit, int(f["to"], 16)]
                require(f["compiled"]["sha256"] == child["sha256"], "different compiled callee")
    check_cell(target, top[-1], cell)
    print("PASS", audit.summary(top))
    print("PASS default initializer", cell["raw"], "via GOT 0x64e6c78, runtime contents unknown")
    print("Supporting comparisons", audit.summary(helpers))
    check_placement(target, top, bodies)
    rows = {r["start"]: r for r in top}
    count = 0
    for record in json.loads((HERE / "legacy.json").read_text(encoding="utf-8")):
        for f in record["fields"]:
            reject(target, rows, record["harness"], {"start": record["start"], "field": f})
            count += 1
    require(count == 15, "legacy counterexamples")
    require(set(controls) == set(CONTROL), "compiler control coverage")
    for name, (start, pos, length) in CONTROL.items():
        c = controls[name]
        require(c["start"] == hex(start) and c["caller"] == rows[hex(start)]["sha256"], "caller changed")
        require((c["field"]["offset"], c["field"]["compiled"]["size"]) == (pos, length), name)
        check_alternative(target, name, c)
        reject(target, rows, name, c)
    for i in range(16):
        raw = bytearray.fromhex(cell["raw"])
        raw[i] ^= 1
        try:
            check_cell(target, top[-1], dict(cell, raw=raw.hex()))
        except (AssertionError, ValueError, SystemExit):
            continue
        raise ValueError("accepted initializer corruption")
    print("PASS 15 legacy references, 4 alternative builds and 16 corrupted initializer bytes rejected")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--objects", type=Path)
    parser.add_argument("--emit", type=Path)
    args = parser.parse_args()
    require(not args.emit or args.objects, "supply --objects for --emit")
    target = refs.Target()
    require(digest(target.elf.data) == NODE, "target digest")
    print("node #115", NODE)
    if args.objects:
        measured = capture(target, args.objects)
        if args.emit:
            verify(target, measured)
            args.emit.mkdir()
            for key, rows in measured.items():
                (args.emit / key).write_text(json.dumps(rows, indent=2, sort_keys=True) + "\n", encoding="utf-8")
            return
    data = {key: json.loads((HERE / key).read_text(encoding="utf-8")) for key in FILES}
    if args.objects:
        for key in FILES:
            require(data[key] == measured[key], f"new compilation differs in {key}")
        print("PASS all recompiled records, unplaced bodies, negative builds and default static")
    verify(target, data)


if __name__ == "__main__":
    main()
