"""RE-006 #3915. Compare the destructors called by the cursor vector cleanups."""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

ROOT = Path.cwd()
HERE = Path(__file__).resolve().parent
BASE = ROOT / "research/work-items/RE-006-i3915-book-event-release"
PACKET = "research/work-items/" + HERE.name
PREFIX = "node115-i3915-cursor-events-"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
sys.path.insert(0, str(BASE))
import release as r

check = r.check
CASES = {
    0x5b0cb20: (8, 0x93d328, 0x5b118c0, (0x5947b60, 0x56238f0)),
    0x5b0f5c0: (0, 0x93d348, 0x5b13310, (0x5949320, 0x56265a0)),
}


def digest(b):
    return hashlib.sha256(b).hexdigest()


def rebuild(delta):
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        d = Path(tmp)
        probe = r.flush.prepare(d, delta)
        src = (BASE / "consumer.rs").read_text()
        src = src.replace("DELTA: usize = 8", f"DELTA: usize = {delta}")
        src = src.replace("    Whole(Owned<Entry>", "    Another(Owned<Entry>),\n    Whole(Owned<Entry>")
        src = src.replace("pub fn consume(_owner: *mut (), _record: Record) {}",
                          "pub fn record() -> unsafe fn(*mut Record) { std::ptr::drop_in_place::<Record> }")
        (probe / "exch/src/lib.rs").write_text(src)
        result = r.build(d/"first", probe)
        check(result == r.build(d/"second", probe), "two builds")
        return result, digest(src.encode())


def destinations(table, entry):
    item = (4, "exch..Owned$LT$T", entry)
    free = [0x94, 0xa9, 0xbe, 0xe9, 0x219, 0x267, 0x27c, 0x291, 0x2f1, 0x392]
    rows = [(0x2e, 2, ".rodata.", table), (0x51, *item), (0x124, *item),
            (0x166, 4, "exch..Data$GT$", r.NICHE), (0x3ab, *r.event.RESUME), (0x3b1, *r.event.PANIC)]
    rows += [(o, *r.FREE) for o in free]
    rows += [(o, 4, "BTreeMap", r.TREE) for o in (0x29a, 0x2b4, 0x3a3)]
    rows += [(o, 4, "10dying_next17", r.CURSOR) for o in (0x2d6, 0x307)]
    return sorted(rows)


def main():
    parser = argparse.ArgumentParser()
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--write", action="store_true")
    mode.add_argument("--register", action="store_true")
    args = parser.parse_args()
    check(digest((BASE/"consumer.rs").read_bytes()) ==
          "2480911fba171fa50adada5581c2dc5847ab7413c874d7b073cc291c938a2116", "consumer")
    check(digest((BASE/"release.py").read_bytes()) ==
          "b8778e113b9e58a11d1d77ea6dd4a5b35bc373d6c04a3f2876a02694473f2065", "release")
    im = r.c.load_image(expected=SHA)
    print(HERE.name, SHA, sys.version.split()[0], r.capstone.__version__)
    print(subprocess.check_output(["rustc", "+1.95.0", "-vV"], text=True).strip())
    frames = {row["start"]: row for row in r.c.eh_frame_records(im.blob)[1]}
    rel = im.relative()
    check(all(rel[a] == dest for a, dest in r.SLOTS.items()), "runtime slots")
    windows, records, bodies, placed = [], [], bytearray(), bytearray()
    decoder = r.capstone.Cs(r.capstone.CS_ARCH_X86, r.capstone.CS_MODE_64)
    for a, (delta, table, entry, parents) in CASES.items():
        for parent in parents:
            check(frames[parent]["end"] == parent+194, "vector FDE")
            ins = {i-parent: (op, arg) for i, n, op, arg in decoder.disasm_lite(r.read(im, parent, 194), parent)}
            check(ins[0x30] == ins[0x90] == ("call", hex(a)), "normal and cleanup calls")
            check(ins[0x42] == ins[0xa2] == ("imul", f"rsi, rax, {712-2*delta:#x}"), "stride")
        obj, src = rebuild(delta)
        func, unwind, jumps = obj["Record"]
        name, raw, rows = func
        check(len(raw) == 949 and len(rows) == 21 and len(jumps) == 8, "object shape")
        labels = {o: sym.removeprefix(".text.") for o, _, _, sym in rows}
        check(labels[0x2e] == ".rodata."+name and labels[0x51] == labels[0x124] == obj["owned"][0][0]
              and labels[0x166] == obj["Data"][0][0], "dispatch bindings")
        for key, offsets in (("tree", (0x29a, 0x2b4, 0x3a3)), ("cursor", (0x2d6, 0x307))):
            check(all(labels[o] == obj[key][0] for o in offsets), key)
        fields = destinations(table, entry)
        rec = r.event.check(im, a, {a: func}, [frames[a]], {a: fields})
        mask = {i for o, *_ in rows for i in range(o, o+4)}
        matches = []
        for start, frame in frames.items():
            if frame["end"]-start != len(raw):
                continue
            candidate = r.read(im, start, len(raw))
            if all(x == y or i in mask for i, (x, y) in enumerate(zip(raw, candidate))):
                matches.append(start)
        print("all equal shapes", list(map(hex, matches)))
        check(matches == [a], "unexpected twin")
        rec["all_shape_matches"] = matches
        rec["unwind"] = r.frame(im, frames[a], unwind)
        r.flush.CASES[a] = (table, delta, "extra_case", None, None)
        rec["table"] = r.flush.jump_table(im, a, name, jumps)
        rec["parents"] = parents
        rec["derived_source"] = src
        rec["source_offset"] = len(bodies)
        rec["helpers"] = {}
        for dest, key in ((entry, "owned"), (r.NICHE, "Data")):
            fn = obj[key][0]
            rec["helpers"][hex(dest)] = r.event.check(im, dest, {dest: fn}, [frames[dest]],
                                                        {dest: r.fields(dest)})
        linked = bytearray(raw)
        for off, kind, role, dest in fields:
            struct.pack_into("<i", linked, off, dest-4-a-off)
        check(linked == r.read(im, a, 949), "placement")
        for off, kind, role, dest in fields:
            bad = linked.copy()
            struct.pack_into("<i", bad, off, dest+8-4-a-off)
            check(bad != r.read(im, a, 949), "shift")
        evidence = PACKET + "/windows.json"
        windows.append(dict(id=PREFIX+format(a,"x"), target="node115", component="orderbook",
            dependency="rust-core", start=a, end=a+len(raw),
            label=f"Book cursor journal element drop, {712-2*delta} bytes, eight dispatch slots",
            boundary_basis="Complete #115 FDE and rustc 1.95.0 STT_FUNC, four calls from two vector drops",
            source_kind="Rust 1.95.0 drop glue, two clean release builds",
            source=dict(path=PACKET+"/bodies.bin", encoding="binary", offset=len(bodies),
                        length=len(raw), body_sha256=digest(raw)), evidence=evidence,
            target_body_sha256=digest(linked),
            relocations=dict(path=evidence, pointer=["records", len(records), "relocations"])))
        records.append(rec)
        bodies.extend(raw)
        placed.extend(linked)
    diff = [i for i in range(949) if bodies[i] != bodies[949+i]]
    print("width differences", diff)
    check(len(diff) == 2 and all(not any(o <= i < o+4 for o, *_ in rows) for i in diff), "width swap")
    doc = dict(windows=windows, records=records, target=dict(sha256=SHA), width_differences=diff)
    files = {"windows.json": (json.dumps(doc, indent=2, sort_keys=True)+"\n").encode(), "bodies.bin": bodies,
             "placed.bin": placed}
    for key, content in files.items():
        if args.write:
            (HERE/key).write_bytes(content)
        check((HERE/key).read_bytes() == content, key)
    if args.register:
        check(HERE == ROOT/PACKET, "packet path")
        sys.path.insert(0, str(BASE.parent/"RE-006-node115-orderbook-fde-rebuild"))
        import register
        register.PACKET, register.PREFIX = PACKET, PREFIX
        register.PINNED = (*files, "README.md", "verify.py", "offline.log")
        register.main()


if __name__ == "__main__":
    main()
