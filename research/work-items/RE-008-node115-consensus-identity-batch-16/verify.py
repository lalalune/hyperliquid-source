"""RE-008 #3926. Rebuild the drop code of consensus messages and block records and compare whole #115 FDEs."""
import importlib.util
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location(
    "channel_ends", HERE.parent / "RE-008-node115-consensus-identity-batch-15/verify.py")
ends = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ends)
from verify import Object, Target, SHA, ROOT, check, sha

FLAGS = ["rustc", "+1.95.0", "--target=x86_64-unknown-linux-gnu", "--edition=2021", "-Copt-level=3",
         "-Coverflow-checks=yes", "-Clto=thin"]
BUILD = [FLAGS+["-Ccodegen-units=5", "--crate-type=rlib", "--crate-name=messages", "messages.rs"],
         FLAGS+["-Ccodegen-units=4", "--crate-type=cdylib", "--crate-name=node", "-Csave-temps",
                "--extern=messages=libmessages.rlib", "-Clink-arg=-Wl,--unresolved-symbols=ignore-all",
                "--out-dir=thin", "node.rs"]]
PC32, PLT32 = 2, 4
FREE, UNWIND, PANIC = ends.FREE, ends.UNWIND, ends.PANIC
BODY, ROWS, BUFFER = map(ends.arc, (ends.BODY, ends.ROWS, ends.BUFFER))
SLOTS = {s: ends.ARCS[s] for s in (ends.BODY, ends.ROWS, ends.BUFFER)} | ends.SLOTS
# BTreeMap::IntoIter::dying_next by value type, and the jump tables with their entry counts.
NEXT_SET, NEXT_U64 = 0x51dc470, 0x51dcbd0
TABLES = {0x2ab4690: (0x603c00, 8), 0x2c99f50: (0x60b684, 8), 0x2df9a70: (0x615c34, 8), 0x5a4cfe0: (0x9393a0, 8),
          0x2ab6d40: (0x603c40, 6), 0x5a4bfb0: (0x939388, 6)}


def call(role, dest):
    return role, PLT32, dest


def glue(name, dest):
    return call(f"drop_in_place$LT${name}$GT$", dest)


def parent(dest):
    return glue("messages..Parent", dest)


def step(dest):
    return call("IntoIter$LT$K$C$V$C$A$GT$10dying_next", dest)


def vec_drop(dest):
    return call("Vec$LT$T$C$A$GT$$u20$as$u20$core..ops..drop..Drop$GT$4drop", dest)


def set_drop(dest):
    return call("BTreeMap$LT$K$C$V$C$A$GT$$u20$as$u20$core..ops..drop..Drop$GT$4drop", dest)


BUFFERS = "alloc..vec..Vec$LT$alloc..sync..Arc$LT$alloc..vec..Vec$LT$u8$GT$$GT$$GT$"
RECORDS = {"Loaded": (0x5b50990, 0x5b16900, BUFFERS, 0x5b231b0, [0x4f30e10, 0x57dd6f0, 0x5a4f080]),
           "Committed": (0x5b4db60, 0x5b1f430, "alloc..vec..Vec$LT$messages..Row$GT$", 0x5b0dd90,
                         [0x4f34be0, 0x59572b0, 0x5a54100]),
           "Timeout": (0x5b4e8d0, None, None, None, [0x5947390])}


def units():
    """(role, symbol pattern, #115 address, size, one edge per relocation in offset order)."""
    def named(name):
        return rf"drop_in_place\$LT\${name}\$GT\$"
    for name, (each, one, tail, tail_drop, lists) in RECORDS.items():
        vec = rf"alloc\.\.vec\.\.Vec\$LT\$messages\.\.{name}\$GT\$"
        for start in lists:
            yield f"drop Vec<{name}>", named(vec), start, 92, [vec_drop(each), FREE, FREE, UNWIND]
        if one is None:
            continue
        rest = glue(tail, tail_drop)
        yield f"drop {name}", named(rf"messages\.\.{name}"), one, 94, [
            FREE, parent(0x5b1fc50), rest, rest, UNWIND, PANIC]
        yield f"<Vec<{name}> as Drop>::drop", r"Vec\$LT\$T\$C\$A\$GT\$.*Drop\$GT\$4drop", each, 183, [
            FREE, parent(0x5b1fc50), rest, rest, PANIC, glue(f"messages..{name}", one), UNWIND, PANIC]
    for start in (0x57e5130, 0x5a55ef0):
        yield "drop Option<Vec<Loaded>>", r"Option\$LT\$alloc\.\.vec\.\.Vec\$LT\$messages\.\.Loaded", start, 94, [
            vec_drop(0x5b50990), FREE, FREE, UNWIND]
    yield "drop Loaded, list inlined", named(r"messages\.\.Loaded"), 0x4f306e0, 304, [
        FREE, parent(0x4f34080), BUFFER, FREE, glue(BUFFERS, 0x4f34540), PANIC, FREE, UNWIND, PANIC]
    yield "drop Committed, list inlined", named(r"messages\.\.Committed"), 0x4f335c0, 336, [
        FREE, parent(0x4f34080), BUFFER, FREE, glue("alloc..vec..Vec$LT$messages..Row$GT$", 0x4f2d8f0), PANIC,
        FREE, UNWIND, PANIC]
    for start in (0x5a3cfc0, 0x5a51340):
        yield "drop Split", named(r"messages\.\.Split"), start, 97, [BODY, ROWS, ROWS, UNWIND]
    for start, size, last in ((0x5a516f0, 132, []), (0x2dfe3e0, 138, [PANIC])):
        yield "drop Frame", named(r"messages\.\.Frame"), start, size, [BODY, ROWS, BUFFER, ROWS, UNWIND, *last]
    for start, block in ((0x2c9b1b0, 0x2c9cbf0), (0x5a4e770, 0x5a4fc50)):
        yield "drop Stored", named(r"messages\.\.Stored"), start, 132, [
            BUFFER, FREE, parent(block), FREE, FREE, UNWIND]
    for start, rest in ((0x4c34520, 0x5242510), (0x51c68d0, 0x51afb10), (0x57e4580, 0x5242510),
                        (0x5b24e80, 0x5242510)):
        yield "drop Stakes", named(r"messages\.\.Stakes"), start, 314, [
            FREE, step(NEXT_U64), step(NEXT_SET), set_drop(rest), UNWIND, PANIC]
    yield "drop Status", named(r"messages\.\.Status"), 0x2ac8920, 405, [
        glue("messages..Stakes", 0x2abd2a0), step(0x2447f90), FREE, step(0x2445350), set_drop(0x246e3a0), PANIC,
        ("drop_in_place$LT$messages..L1Map$LT$$u5b$u8$u3b$$u20$20$u5d$$C$u64", PLT32, 0x2a9c190), UNWIND, PANIC]
    # Parent, Tc, Status and the signature map step of each copy.
    for start, block, tc, status, after in ((0x2ab6d40, 0x2ab8e20, 0x2ab37b0, 0x2ac8920, 0x2448aa0),
                                            (0x5a4bfb0, 0x5a4fc50, 0x5a4c3b0, 0x5a5bad0, 0x51dda90)):
        yield "drop Outbound", named(r"messages\.\.Outbound"), start, 347, [
            (".rodata._ZN4core3ptr39drop_in_place$LT$messages..Outbound$GT$", PC32, TABLES[start][0]), BUFFER, FREE,
            parent(block), glue("messages..Tc", tc), glue("messages..Status", status), FREE, step(after)]
    for start, size, block, tc, status, after in (
            (0x5a4cfe0, 445, 0x5a4fc50, 0x5a4c3b0, 0x5a5bad0, 0x51dda90),
            (0x2ab4690, 451, 0x2ab8e20, 0x2ab37b0, 0x2ac8920, 0x2448aa0),
            (0x2c99f50, 451, 0x2c9cbf0, 0x2c98b20, 0x2cab640, 0x2448aa0),
            (0x2df9a70, 451, 0x2dfc290, 0x2df8f70, 0x2dfc880, 0x2448aa0)):
        yield "drop Message", named(r"messages\.\.Message"), start, size, [
            (".rodata._ZN4core3ptr38drop_in_place$LT$messages..Message$GT$", PC32, TABLES[start][0]), FREE,
            parent(block), BUFFER, BODY, ROWS, glue("messages..Tc", tc), glue("messages..Status", status), FREE,
            step(after), ROWS, UNWIND, *([PANIC] if size == 451 else [])]


# One call path from each function up to a function of the consensus closure packet.
PATHS = {0x2ab4690: [0x2af77f0], 0x2ab6d40: [0x2af8be0], 0x2ac8920: [0x2ab4690], 0x2c99f50: [0x2af77f0],
         0x2c9b1b0: [0x2cedf60, 0x2e098e0], 0x2df9a70: [0x2e098e0], 0x2dfe3e0: [0x2ddfd00, 0x2e06e40, 0x2af0660],
         0x4c34520: [0x51ed5b0, 0x5ad0110, 0x2e098e0], 0x51c68d0: [0x51ed5b0, 0x5ad0110, 0x2e098e0],
         0x4f306e0: [0x4faef80], 0x4f30e10: [0x4faef80], 0x4f335c0: [0x4fae2f0, 0x59f73d0],
         0x4f34be0: [0x4fae2f0, 0x59f73d0], 0x57dd6f0: [0x5824570, 0x4e05020, 0x4e48760, 0x5860e10, 0x59f73d0],
         0x57e4580: [0x57eec30, 0x5ad0110, 0x2e098e0], 0x57e5130: [0x4e48760, 0x5860e10, 0x59f73d0],
         0x5947390: [0x5960010, 0x2e112f0], 0x59572b0: [0x5862980, 0x5a79730],
         0x5a3cfc0: [0x5a49fd0, 0x5a5c610, 0x5a81ed0, 0x2af45f0, 0x2af0660], 0x5a4bfb0: [0x5a7c4d0],
         0x5a4cfe0: [0x5a572a0, 0x5a7b2c0], 0x5a4e770: [0x5a8d490, 0x2ac3360, 0x2af0660], 0x5a4f080: [0x5a77350],
         0x5a51340: [0x5a7b2c0], 0x5a516f0: [0x5a7b2c0], 0x5a54100: [0x5a79730], 0x5a55ef0: [0x5a77350],
         0x5b16900: [0x5b50990], 0x5b1f430: [0x5b4db60], 0x5b24e80: [0x5ad0110, 0x2e098e0],
         0x5b4db60: [0x4fae2f0, 0x59f73d0], 0x5b50990: [0x4faef80]}


def uses(target, user):
    """Destinations of direct calls and jumps, and of calls and jumps through relocated slots."""
    body, found = target.body(user), set()
    for at in range(len(body)-4):
        near, far = body[at] in (0xe8, 0xe9), body[at:at+2] in (b"\xff\x15", b"\xff\x25")
        field = at+1 if near else at+2
        if (near or far) and field+4 <= len(body):
            dest = user+field+4+struct.unpack_from("<i", body, field)[0]
            found.add(target.relative.get(dest) if far else dest)
    return found


def paths(target, starts):
    packet = json.loads((HERE.parent / "RE-008-node115-consensus-closure/records.json").read_text())
    closure = {int(f["start_va"], 16) for row in packet["files"] for f in row["fdes"]}
    check(set(PATHS) == set(starts), "paths")
    for start, users in PATHS.items():
        for dest, user in zip([start, *users], users):
            check(dest in uses(target, user), ("call path", hex(dest), hex(user)))
        last = users[-1]
        check(last in closure or last in PATHS, ("closure", hex(last)))
    return {hex(start): [hex(u) for u in users] for start, users in sorted(PATHS.items())}


def tables(target, objects, records):
    """Each jump table must lead to the same offsets in the rebuilt and the #115 function."""
    out = {}
    for record in records:
        if record["start"] not in TABLES:
            continue
        start, (table, count) = record["start"], TABLES[record["start"]]
        found = set()
        for obj in objects:
            for name, kind, index, value, size in obj.syms:
                if kind != 2 or not index or value or sha(obj.body(index)) != record["source_body_sha256"]:
                    continue
                (off, _, _, _, data, _) = next(iter(obj.relocs(index)))
                check(off == record["relocations"][0]["offset"], "table reference")
                rows = list(obj.relocs(data))
                check(len(obj.body(data)) == 4*count == 4*len(rows), "table size")
                check(all(o == 4*i and typ == PC32 and ndx == index for i, (o, typ, _, _, ndx, _) in enumerate(rows)),
                      "table entries")
                found.add(tuple(add+val-4*i for i, (_, _, add, _, _, val) in enumerate(rows)))
        raw = struct.unpack(f"<{count}i", target.read(".rodata", table, 4*count))
        check(found == {tuple(table+delta-start for delta in raw)}, ("jump table", hex(start)))
        out[hex(start)] = dict(table=hex(table), offsets=[table+delta-start for delta in raw])
    check(len(out) == len(TABLES), "all tables")
    return out


def rebuild(target):
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        for name in ("messages.rs", "node.rs"):
            (Path(tmp) / name).write_bytes((HERE / "source" / name).read_bytes())
        for args in BUILD:
            subprocess.run(args, check=True, cwd=tmp)
        objects = [Object(f.read_bytes()) for crate in ("messages", "node")
                   for f in sorted((Path(tmp) / "thin").glob(f"node.{crate}.*.rcgu.o"))]
    records, code, seen = [], b"", {}
    for unit in units():
        record, body = ends.analyze(target, objects, *unit)
        # Functions with the same body share one excerpt.
        record["source_offset"] = seen.setdefault(body, len(code))
        if record["source_offset"] == len(code):
            code += body
        records.append(record)
    return records, code, tables(target, objects, records)


def main():
    (ROOT / "work").mkdir(exist_ok=True)
    target = Target()
    for slot, dest in SLOTS.items():
        check(target.relative[slot] == dest and dest in target.ends, f"slot {slot:#x}")
    records, code, jumps = rebuild(target)
    check((records, code, jumps) == rebuild(target), "two fresh builds")
    result = dict(target_sha256=SHA, build=BUILD,
                  source_sha256={p.name: sha(p.read_bytes()) for p in sorted((HERE / "source").iterdir())},
                  got={hex(s): hex(d) for s, d in sorted(SLOTS.items())}, jump_tables=jumps,
                  call_paths=paths(target, [r["start"] for r in records]), records=records)
    for name, text in (("records.json", json.dumps(result, indent=1, sort_keys=True)), ("rebuilt.hex", code.hex())):
        if sys.argv[1:] == ["--write"]:
            (HERE / name).write_text(text+"\n")
        check((HERE / name).read_text() == text+"\n", name)
    for r in records:
        print(hex(r["start"]), r["role"], r["end"]-r["start"], "bytes,", r["comparison"]["raw_equal_bytes"], "raw,",
              len(r["relocations"]), "edges")
    total = sum(r["end"]-r["start"] for r in records)
    print(f"PASS #115 consensus message drops, {len(records)} FDEs, {total} bytes, {total} corruption controls,",
          f"{len(jumps)} jump tables, two builds")


if __name__ == "__main__":
    main()
