"""RE-012 #3911. Follow the actual IP registry entry into the promoted tree."""
import argparse
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-012-node115-pool-constructor"))
from proof import (Object, PoolUnits, Units, SHA256, displacement, eh_frame_records,
                   image, require, row, sections, select, stable)

COLLECT = 0x4765e70
BULK = 0x475f320
PENDING = 0x475cab0
DEDUP = 0x475cb90
# Each entry specifies the destination of one compiler relocation, in order.
EDGES = {
    COLLECT: [0x477d6e0, 0x64df480, BULK, 0x64df4a0, 0x4767d70, 0x64df490, 0x64eb158,
              0x47660a0, 0x64df4c0, 0x47660a0, 0x63f0a50, 0x64df4c0],
    BULK: [0x64e21f8, 0x64df480, 0x64df480, 0x64df480, 0x476bbb0, 0x64e21f8, 0x475ed00,
           0x64df490, 0x7e0470, 0x6496110, 0x64df730, 0x64df490, 0x4585c0, 0x6496188,
           0x64df730, 0x64df490, 0x64961a0, 0x64df830, PENDING, 0x64df4c0, 0x64df4a0,
           0x64e21f8, 0x64df4c0, 0x64e21f8, DEDUP, 0x63f0a50, 0x64df4c0],
    PENDING: [0x64e21f8],
    DEDUP: [0x476bbb0, 0x64e21f8, PENDING, 0x63f0a50, 0x64df4c0],
}
GOT = {
    0x64df480: ("_rjem_malloc", 0x6355830),
    0x64df4a0: ("_rjem_sdallocx", 0x635de30),
    0x64df490: ("18handle_alloc_error", 0x141e251),
    0x64df4c0: ("16panic_in_cleanup", 0x1680cab),
    0x64df730: ("9panicking5panic", 0x1680e60),
    0x64df830: ("13unwrap_failed", 0x1680c10),
    0x64e21f8: ("9drop_slow", 0x5ce88c0),
    0x64eb158: ("14driftsort_main", 0x476c860),
}
DIRECT = {
    0x477d6e0: "SpecFromIter", 0x4767d70: "11insert_tail",
    0x47660a0: "drop_in_place$LT$alloc..vec..Vec$LT$$LP$core..net..ip_addr..IpAddr",
    BULK: "9bulk_push", 0x475ed00: "15bulk_steal_left",
    0x476bbb0: "alloc..vec..into_iter..IntoIter",
    PENDING: "option..Option$LT$core..option..Option", DEDUP: "DedupSortedIter",
}
LOCATIONS = {0x6496110: (367, 9), 0x6496188: (698, 9), 0x64961a0: (240, 77)}
LITERALS = {0x7e0470: b"assertion failed: len > 0", 0x4585c0: b"assertion failed: idx < CAPACITY"}


class Library(Units):
    binary = "probe"

    def __init__(self, path):
        self.all, self.group = {}, []
        for file in sorted(path.glob("probe.*.o")):
            obj = Object(file)
            if file.name.startswith("probe.ip_admission."):
                self.group.append(obj)
            for name, sec, pos, size, kind in obj.symbols:
                if name and sec:
                    self.all.setdefault(name, []).append((obj, sec, pos, size, kind))


def check_operand(im, code, pc, field, dest):
    off, kind, add, symbol = field
    require(add == -4 and displacement(pc, code, off) == dest, "redirected operand")
    name = stable(symbol[0])
    binding = dict(offset=off, symbol=name, operand=dest)
    if dest in DIRECT:
        require(kind == 4 and DIRECT[dest] in name, "local function")
    elif dest in GOT:
        fragment, address = GOT[dest]
        require(kind == 9 and fragment in name and im.relative()[dest] == address, "GOT")
        binding["resolved"] = address
    elif dest == 0x63f0a50:
        stub = im.read(dest, 6)
        slot = displacement(dest, stub, 2)
        require(kind == 4 and stub[:2] == b"\xff\x25" and slot == 0x64ee178 and
                im.imports[slot] == name == "_Unwind_Resume", "unwind")
        binding["slot"] = slot
    else:
        require(kind == 2 and (dest in LOCATIONS or dest in LITERALS), "unexpected data")
    return binding


def data_reference(im, units, owner, symbol, dest):
    obj, sec, start = units.data(owner, symbol)
    raw = obj.data[sec][start:]
    require(raw == im.read(dest, len(raw)), "data differs")
    if dest in LITERALS:
        require(raw == LITERALS[dest], "panic literal")
        return dict(text=raw.decode())
    zero, n, line, col = struct.unpack("<QQII", raw)
    (off, kind, add, path), = obj.rela(sec)
    require((zero, off, kind) == (0, 0, 1) and (line, col) == LOCATIONS[dest], "Location")
    child, name, pos = units.data(obj, path)
    source = child.data[name][pos+add:pos+add+n]
    va = im.relative()[dest]
    require(source == im.read(va, n) and source.endswith(b"/alloc/src/collections/btree/node.rs"),
            "source path differs")
    return dict(file=source.decode(), address=va, line=line, column=col)


def run(work):
    im = image()
    units = Library(work / "tree")
    entry = select(units.group, "6l1_map18L1Map$LT$K$C$V$GT$5entry", 0)
    entry_pc = 0x476bf70
    anchor = row(im, units, entry_pc, entry, 0)
    require(anchor["comparison"]["relocation_qualified"] and
            im.read(0x476c061, 12).hex() == "4885c0745349837f183f764c" and
            im.read(0x476c0a5, 1) == b"\xe8" and
            displacement(entry_pc, bytes.fromhex(anchor["target"]), 310) == COLLECT,
            "promotion guard and call")
    functions = {COLLECT: units.child(entry, 310, "FromIterator")}
    fdes = {f["start"]: f for f in eh_frame_records(im.blob, sections(im.blob))[1]
            if f["start"] in EDGES}
    records, bodies = [], []
    for pc, edges in EDGES.items():
        fn = functions[pc]
        obj, name, sec, src = fn
        record = row(im, units, pc, fn, sum(map(len, bodies)))
        require(record["comparison"]["relocation_qualified"], "body")
        target = bytes.fromhex(record["target"])
        record["bindings"] = []
        for rel, dest in zip(obj.rela(sec), edges, strict=True):
            binding = check_operand(im, target, pc, rel, dest)
            if dest in DIRECT or dest in (0x64e21f8, 0x64eb158):
                address = binding.get("resolved", dest)
                child = units.func(obj, rel[3])
                require(functions.setdefault(address, child) == child, "inconsistent child")
                if dest in (PENDING, DEDUP):
                    require("ip_addr..IpAddr" in child[1] and "tokio..sync..semaphore..Semaphore" in child[1],
                            "incorrect row type")
            elif dest in LOCATIONS or dest in LITERALS:
                binding.update(data_reference(im, units, obj, rel[3], dest))
            record["bindings"].append(binding)
        lsda = fdes[pc]["lsda"]
        section = ".gcc_except_table." + name
        raw = obj.data.get(section, b"")
        require(len(raw) == {COLLECT: 48, BULK: 88, PENDING: 0, DEDUP: 28}[pc]
                and not list(obj.rela(section)), "exception table extent")
        require((lsda is None and not raw) or (lsda and im.read(lsda, len(raw)) == raw), "LSDA")
        record["lsda"] = dict(address=lsda, raw=raw.hex())
        bodies.append(src)
        records.append(record)

    support = []
    for pc in sorted(functions.keys() - EDGES.keys()):
        fn = functions[pc]
        r = row(im, units, pc, fn, sum(map(len, bodies)))
        require(r["comparison"]["relocation_qualified"], f"supporting extent or body {pc:#x}")
        bodies.append(fn[3])
        support.append(r)
    old = PoolUnits(work / "named")
    control = select(old.group, "BTreeMap$LT$K$C$V$GT$$u20$as$u20$core..iter..traits..collect..FromIterator", 0)
    mismatch = row(im, old, COLLECT, control, sum(map(len, bodies)))
    require(mismatch["comparison"] is None and len(control[3]) == 419 and
            any(r[:3] == (362, 4, -4) and "driftsort_main" in r[3][0]
                for r in control[0].rela(control[2])), "direct sort control")
    bodies.append(control[3])
    return dict(target_sha256=SHA256, caller=entry_pc, caller_hash=anchor["target_body_sha256"],
                records=records, uncredited_support=support, control=mismatch), bodies


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("work", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    result, bodies = run(args.work)
    for name, text in [("records.json", json.dumps(result, indent=2, sort_keys=True)+"\n"),
                       ("rebuilt.hex", "".join(b.hex()+"\n" for b in bodies))]:
        if args.write:
            (HERE / name).write_text(text)
        else:
            require((HERE / name).read_text() == text, name)
    print(HERE.name, SHA256)
    for r in result["records"]:
        print(hex(r["start"]), r["source_size"], "raw", r["comparison"]["raw_equal_bytes"],
              "bindings", len(r["bindings"]), "LSDA", len(r["lsda"]["raw"])//2)
