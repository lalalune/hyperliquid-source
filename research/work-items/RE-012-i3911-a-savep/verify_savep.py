"""Static #115 IP config writer comparison. No target operand enters a build."""
import argparse
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-012-node115-pool-constructor"))
from proof import (Object, SHA256, Units, compare, displacement, eh_frame_records,
                   image, require, row, sections, sha, stable)

WRITER, JSON, RMP = 0x4773b90, 0x4773ef0, 0x4773fc0
PATH, IO, DROP, JSON_DROP, FORMAT = 0x47735c0, 0x4775060, 0x4775180, 0x47751d0, 0x4775f40
TEXT, FREE, RESUME, PANIC = 0x44e417, 0x64df4a0, 0x63f0a50, 0x64df4c0
TEMPLATE = b"\x06savep \xc0\x02: \xc0\x00"
EDGES = {
    RMP: [PATH, 0x64e0a48, TEXT, FORMAT, IO, FREE, DROP, RESUME, PANIC],
    DROP: [IO, FREE],
    JSON: [PATH, 0x64e01a8, TEXT, FORMAT, FREE, IO, FREE, FREE, RESUME, JSON_DROP, RESUME, PANIC],
    JSON_DROP: [FREE, IO, FREE, FREE, RESUME],
    PATH: [0x64df720],
    IO: [FREE, FREE, FREE, FREE, RESUME],
    FORMAT: [0x64df6e8, 0x4775b40, 0x4775bb0],
}
GOT = {
    0x64e0a48: ("rmp_serde..encode..Error$u20$as$u20$core..fmt..Display", 0x5c3f000),
    0x64e01a8: ("serde_json..error..Error$u20$as$u20$core..fmt..Display", 0x5c54b60),
    FREE: ("_rjem_sdallocx", 0x635de30),
    PANIC: ("16panic_in_cleanup", 0x1680cab),
    0x64df720: ("9Formatter3pad", 0x167fa70),
    0x64df6e8: ("12format_inner", 0x141e3a0),
}
LOCAL = {
    PATH: "Display$GT$3fmt", FORMAT: "anyhow9__private10format_err",
    IO: "drop_in_place$LT$std..io..error..Error", DROP: "drop_in_place$LT$rmp_serde..encode..Error",
    JSON_DROP: "drop_in_place$LT$serde_json..error..Error",
    0x4775b40: "anyhow..Error$GT$3msg", 0x4775bb0: "anyhow..Error$GT$3msg",
}


class Driver(Units):
    binary = "driver"

    def __init__(self, directory):
        self.all = {}
        for file in sorted(directory.glob("driver.*.o")):
            obj = Object(file)
            for name, sec, pos, size, kind in obj.symbols:
                if sec and name:
                    self.all.setdefault(name, []).append((obj, sec, pos, size, kind))

    def writer(self):
        name, = (n for n in self.all if n.startswith("_ZN5model5savep17h"))
        return self.func(None, (name, "", 0, 0, 2))


def check_edge(im, pc, code, edge, dest):
    off, kind, add, symbol = (edge[k] for k in ("offset", "kind", "addend", "symbol"))
    require(add == -4 and displacement(pc, code, off) == dest == edge["destination"], "redirect")
    if dest in GOT:
        name, target = GOT[dest]
        require(kind == 9 and name in symbol and im.relative()[dest] == target == edge["target"], "GOT")
    elif dest == TEXT:
        require(kind == 2 and bytes.fromhex(edge["literal"]) == TEMPLATE == im.read(TEXT, len(TEMPLATE)),
                "diagnostic template")
    elif dest == RESUME:
        stub = im.read(RESUME, 6)
        require(kind == 4 and stub[:2] == b"\xff\x25" and displacement(RESUME, stub, 2) == 0x64ee178
                and im.imports[0x64ee178] == symbol == "_Unwind_Resume", "unwind stub")
    else:
        require(kind == (2 if dest == PATH else 4) and LOCAL[dest] in symbol, "direct callee")


def bind(im, units, functions, pc, fn, field, dest):
    off, kind, add, sym = field
    edge = dict(offset=off, kind=kind, addend=add, symbol=stable(sym[0]), destination=dest)
    if dest in GOT:
        edge["target"] = im.relative()[dest]
    elif dest == TEXT:
        obj, sec, pos = units.data(fn[0], sym)
        edge["literal"] = obj.data[sec][pos:pos+len(TEMPLATE)].hex()
    elif dest in LOCAL:
        child = units.func(fn[0], sym)
        require(functions.setdefault(dest, child) == child, "inconsistent child")
    check_edge(im, pc, im.read(pc, len(fn[3])), edge, dest)
    return edge


def check_writer(im):
    require(im.exact_fde(WRITER) == (WRITER, 0x4773eee), "writer FDE")
    data = im.read(WRITER, 862)
    require(sha(data) == "5d8f064c10af4366e8db2cc525bd89c9297f3f4990e2844d3b207997dd6d455f", "writer")
    for pc, dest in [(0x4773c94, 0x159fca0), (0x4773cde, 0x477be60), (0x4773d08, 0x4778560),
                     (0x4773d22, 0x47789c0), (0x4773e39, JSON), (0x4773e8e, RMP)]:
        require(im.read(pc, 1) == b"\xe8" and displacement(pc, im.read(pc, 5), 1) == dest, "writer call")
    for field, addr, raw in [(0x4773c8b, 0x4659e5, b"rmp"), (0x4773cfc, 0x7e1c4f, b"bucket_limit_mult_threshold"),
                             (0x4773d7a, 0x7e1594, b"  ")]:
        require(displacement(field, im.read(field, 4), 0) == addr and im.read(addr, len(raw)) == raw, "schema")
    for pc, slot, target in [(0x4773dcc, 0x64e0028, 0x15020f0), (0x4773de6, 0x64e09e8, 0x15024a0)]:
        require(displacement(pc, im.read(pc, 6), 2) == slot and im.relative()[slot] == target, "stage")


def run(work):
    im = image()
    check_writer(im)
    units = Driver(work / "valid")
    writer = units.writer()
    functions = {RMP: units.child(writer, 1406, "5savep28"), JSON: units.child(writer, 1122, "5savep28")}
    fdes = {f["start"]: f for f in eh_frame_records(im.blob, sections(im.blob))[1] if f["start"] in EDGES}
    records, bodies = [], []
    for pc, expected in EDGES.items():
        fn = functions[pc]
        obj, name, sec, data = fn
        rec = row(im, units, pc, fn, sum(map(len, bodies)))
        require(rec["comparison"] and rec["comparison"]["relocation_qualified"], f"body {pc:#x}")
        rec["bindings"] = [bind(im, units, functions, pc, fn, field, dest)
                           for field, dest in zip(obj.rela(sec), expected, strict=True)]
        section = ".gcc_except_table." + name
        raw = obj.data.get(section, b"")
        addr = fdes[pc]["lsda"]
        require(not list(obj.rela(section)) and len(raw) == {RMP: 32, JSON: 36, IO: 16, JSON_DROP: 12}.get(pc, 0)
                and ((addr is None and not raw) or (addr and im.read(addr, len(raw)) == raw)), "LSDA")
        rec["lsda"] = dict(address=addr, raw=raw.hex())
        bodies.append(data)
        records.append(rec)
    require(functions[0x4775b40] != functions[0x4775bb0], "distinct anyhow conversions")
    bad = Driver(work / "control")
    for pc, off in [(RMP, 1406), (JSON, 1122)]:
        altered = bad.child(bad.writer(), off, "5savep28")
        require(altered[3] == functions[pc][3], "control instructions")
        field = list(altered[0].rela(altered[2]))[2]
        try:
            bind(im, bad, {}, pc, altered, field, TEXT)
        except ValueError as exc:
            require(str(exc) == "diagnostic template", "wrong rejection")
        else:
            raise ValueError("saveX accepted")
    parent = row(im, units, WRITER, writer, sum(map(len, bodies)))
    require(parent["comparison"] is None, "revisit parent")
    return dict(target_sha256=SHA256, records=records, unmatched_writer=parent), b"".join(bodies + [writer[3]])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("work", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    result, binary = run(args.work)
    print(HERE.name, result["target_sha256"])
    for rec in result["records"]:
        print(hex(rec["start"]), rec["source_size"], "bytes,", len(rec["bindings"]), "fields,",
              rec["comparison"]["raw_equal_bytes"], "raw equal,", rec["comparison"]["equal_non_relocation_bytes"], "outside fields")
    for name, content in [("records.json", json.dumps(result, indent=2, sort_keys=True) + "\n"), ("rebuilt.hex", binary.hex() + "\n")]:
        if args.write:
            (HERE / name).write_text(content)
        else:
            require((HERE / name).read_text() == content, name)
    print("Both changed templates rejected. Writer extent unmatched.")
