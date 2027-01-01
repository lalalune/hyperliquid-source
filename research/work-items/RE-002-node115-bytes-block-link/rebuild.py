"""Reconstruct the complete bytes crate block on the static Linux x86-64 node 115 ELF."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import re
import runpy
import tempfile
from types import SimpleNamespace

HERE = Path(__file__).resolve().parent
SCRIPT = HERE.parent / "RE-002-node115-tokio-codec-link/rebuild.py"
if sha256(SCRIPT.read_bytes()).hexdigest() != "bcc8bb97f5d9b2fd8a14447d12a03b5ef908111034813c3bae8e31400afe93bd":
    raise ValueError("changed codec linker")
codec = SimpleNamespace(**runpy.run_path(str(SCRIPT)))
db, url, uw, digest, require = codec.db, codec.url, codec.uw, codec.digest, codec.require
START, END = 0x161b860, 0x161dcf0
LOCK = "075c09c85fc79aebe7e027a46309fb82b95db688b58a43f3ab084bc8321a62d8"
TRACE = "b7e5218d1179f4869529023372c5e04713f272a3267292b6e64969caf3dd70a5"
A, B, C, D = ("bytes-"+str(n) for n in range(4))


def load(args):
    db.checked(HERE / "probe/Cargo.lock", LOCK)
    # Reuse the authenticated archive, .eh_frame, registry and dynamic data readers.
    e = codec.load(args)
    e.objects.clear()
    e.definitions.clear()
    d = args.target_dir / "x86_64-unknown-linux-gnu/release/deps"
    for path in sorted(d.glob("bytesprobe-*.rcgu.o.rcgu.o")):
        crate = path.name.split(".")[1].split("-")[0]
        if crate not in ("bytes", "rustc_demangle", "core", "std", "tokio_util", "alloc"):
            continue
        unit = crate+"-"+path.name.split("-cgu.")[-1].split(".")[0]
        require(unit not in e.objects, "mixed builds")
        o = e.objects[unit] = db.Object(path.read_bytes())
        for name, _, i, v in o.syms:
            if i and i < len(o.names) and name:
                e.definitions[name] = unit, i, v
    e.merged = {}
    e.methods = []
    cursor = START
    for unit in (A, B, C, D):
        o = e.objects[unit]
        for i, name in enumerate(o.names):
            if not name.startswith(".text."):
                continue
            if i in {A: [3, 6, 12, 13], B: [59], C: [5, 7, 19, 34], D: [5, 7, 17]}[unit]:
                continue
            require(o.sec[i][8] == 16 and cursor in url.candidates(e, o, i, [cursor]),
                    "source alignment and FDE shape "+unit+" "+str(i)+" "+hex(cursor))
            e.placed[unit, i] = cursor
            e.methods.append((unit, i))
            cursor = (cursor+len(o.data(i))+15) & -16
    require(cursor == END, "end of bytes block")
    return e


def tables(e):
    # Source section order groups every vtable and source location across three units.
    pieces = [(B, i) for i in [72, 74, 77, *range(80, 104, 2)]]
    pieces += [(C, 78)] + [(C, i) for i in [*range(37, 59, 2), *range(60, 78, 2)]]
    pieces += [(D, 20), (D, 22)]
    block = bytearray()
    starts, pointers, sources = {}, [], []
    for u, i in pieces:
        o = e.objects[u]
        data = o.data(i)
        starts[u, i] = len(block)
        if len(data) == 24:
            info = codec.location(e, u, i)
            data, file = codec.vendor(e, *info)
            pointers.append([len(block), file])
            sources.append([len(block), *info])
        else:
            for p, kind, (name, _, j, v), add in o.relocations(i):
                unit, sec, offset = (u, j, v) if j else e.definitions[name]
                require(kind == 1 and add == offset == 0, "table pointer")
                pointers.append([len(block)+p, e.placed[unit, sec]])
        block += data
    require(e.tables.count(block) == 1, "unique table group")
    first = e.tb + e.tables.index(block)
    for key, offset in starts.items():
        e.placed[key] = first+offset
    for p, dest in pointers:
        require(e.relative[first+p] == dest, "RELATIVE pointer "+hex(first+p))
    for p, *_ in sources:
        require(first+p in e.relative, "location pointer")
    e.report["tables"] = dict(first=first, stop=first+len(block), sha256=digest(block),
                              pointers=pointers, sources=sources)


def literals(e):
    # The 35-entry RELA jump table ends exactly at the first unmerged literal.
    pieces = [(A, n) for n in (14, 15, 16, 17, 19, 20, 21)] + [(B, 71), (B, 76)]
    block = b"".join(e.objects[u].data(i) for u, i in pieces)
    require(e.ro.count(block) == 1, "byte formatting literals")
    cursor = first = e.rb+e.ro.index(block)
    for u, i in pieces:
        e.placed[u, i] = cursor
        cursor += len(e.objects[u].data(i))
    o = e.objects[A]
    jump = o.data(10)
    start = e.placed[A, 10] = first-len(jump)
    fields = []
    for p, k, (_, _, j, v), add in o.relocations(10):
        require(j == 8 and k == 2 and v == 0, "debug jump table")
        fields.append((p, e.placed[A, 8], add))
    linked = db.prior.apply_pc32(jump, start, fields)
    require(len(fields) == 35 and e.ro[start-e.rb:first-e.rb] == linked, "complete debug table")
    e.report["literals"] = dict(first=first, length=len(block), sha256=digest(block),
                                jump=dict(first=start, fields=fields, sha256=digest(linked)))
    # The bounds are independent .rodata.cst8 witnesses from two other crates.
    anchors = []
    for unit, sec, v in [("rustc_demangle-0", 141, 0), ("std-0", 823, 16)]:
        o = e.objects[unit]
        require(o.names[sec] == ".rodata.cst8", "witness section")
        word = o.data(sec)[v:v+8]
        require(len(word) == 8 and e.ro.count(word) == 1, "cst8 anchor")
        anchors.append(e.rb+e.ro.index(word))
    o = e.objects[C]
    require(o.names[59] == ".rodata.cst8", "overflow constant")
    word = o.data(59)
    bounds = e.ro[anchors[0]-e.rb:anchors[1]-e.rb]
    require(bounds.count(word) == 1, "one merged overflow")
    e.placed[C, 59] = anchors[0]+bounds.index(word)
    merged = []
    for u, i in e.methods:
        o = e.objects[u]
        for _, _, (_, _, j, v), _ in o.relocations(i):
            if not j or o.names[j] != ".rodata.str1.1":
                continue
            string = o.data(j)[v:].split(b"\0", 1)[0]+b"\0"
            if e.ro.count(string) == 1:
                pos = e.rb+e.ro.index(string)
            else:
                # A separately merged string begins at a C-string boundary preceding .cst8.
                area = e.ro[:anchors[0]-e.rb]
                require(string == b"\xc0\0" and area.count(b"\0"+string) == 1, "short literal")
                pos = e.rb+area.index(b"\0"+string)+1
            e.merged[u, j, v] = pos
            merged.append([u, i, pos, string.hex()])
    e.report["merged"] = dict(bounds=anchors, occurrences=e.ro.count(word),
                              overflow=e.placed[C, 59], strings=merged)


def external(e):
    records = json.loads(db.checked(HERE.parent / "RE-002-node115-jemalloc-source-link/linked-comparison.json",
                                    url.JEM))["records"]
    jem = {r["builds"][0]["symbol"]: r for r in records}
    trace = json.loads(db.checked(HERE.parent / "RE-002-node115-tracing-subscriber-link/linked-comparison.json", TRACE))
    codec.digits(e)
    used = {name for unit, i in e.methods for _, k, (name, _, _, _), _ in e.objects[unit].relocations(i) if k == 9}
    for name in sorted(used):
        key = url.symbol(name)
        if name.startswith("_rjem_"):
            r = jem[name]
            va = r["start"]
            require(digest(codec.expected(e, va)) == r["sha256"], "jemalloc helper")
            slot, = e.slots[va]
            e.helpers[key] = dict(chosen=va, dest=slot)
        elif name.endswith("7process5abort"):
            va = trace["abort"]["caller"]
            slot, = e.slots[va]
            require(slot == trace["abort"]["got"], "tracing abort witness")
            e.helpers[key] = dict(chosen=va, dest=slot)
        elif name.endswith("12handle_error"):
            io_proof = json.loads(db.checked(HERE.parent / "RE-002-node115-openssl-io-link/linked-comparison.json", codec.IO))
            va = io_proof["allocation_error"]["next_va"]
            slot, = e.slots[va]
            u, i, _ = e.definitions[name]
            require(va in url.candidates(e, e.objects[u], i, e.slots), "allocation pair")
            e.helpers[key] = dict(chosen=va, dest=slot)
        elif "panic_const" in name and name.endswith("_overflow"):
            unit, i, _ = e.definitions[name]
            o = e.objects[unit]
            (p, _, (_, _, j, _), add), (q, _, (fn, _, _, _), add2) = o.relocations(i)
            literal = o.data(j)
            require(e.ro.count(literal) == 1, "overflow message")
            fields = [(p, e.rb+e.ro.index(literal), add), (q, codec.helper(e, fn, 9), add2)]
            options = url.candidates(e, o, i, e.slots)
            va, = [x for x in options if db.prior.apply_pc32(o.data(i), x, fields) == codec.expected(e, x)]
            slot, = e.slots[va]
            e.helpers[key] = dict(choices=options, chosen=va, dest=slot, fields=fields)
        elif "num3impjNtB9_7Display3fmt" in name:
            proof = json.loads(db.checked(HERE.parent / "RE-002-node115-url-text-link/linked-comparison.json",
                                          codec.DIGITS))
            witnesses = [[r["start"], f[3]] for r in proof["records"] for build in r["builds"]
                         for f in build["fields"] if f[1] == 9 and f[2] == name]
            slot, = {s for _, s in witnesses}
            u, i, _ = e.definitions[name]
            va, = url.candidates(e, e.objects[u], i, e.slots)
            require(slot in e.slots[va] and len(e.slots[va]) == 2, "usize Display GOT alias")
            e.helpers[key] = dict(chosen=va, dest=slot, choices=e.slots[va], witnesses=witnesses)
        elif "numhNtB7_8LowerHex3fmt" in name:
            u, i, _ = e.definitions[name]
            o = e.objects[u]
            options = url.candidates(e, o, i, e.slots)
            fields = [(p, e.digits[n], add) for (p, _, _, add), n in zip(o.relocations(i), (2, 4, 5), strict=True)]
            va, = [x for x in options if db.prior.apply_pc32(o.data(i), x, fields) == codec.expected(e, x)]
            slot, = e.slots[va]
            e.helpers[key] = dict(choices=options, chosen=va, dest=slot, fields=fields)


def link(e, unit, i):
    o = e.objects[unit]
    va, raw = e.placed[unit, i], o.data(i)
    fields, details = [], []
    for index, (p, kind, (name, _, j, v), add) in enumerate(o.relocations(i)):
        require(kind in (2, 4, 9) and add == -4, "source field")
        if unit in (B, C) and i == 3:
            dest = e.digits[index]
        elif (unit, j, v) in e.merged:
            dest = e.merged[unit, j, v]
        else:
            u, sec, value = (unit, j, v) if j else e.definitions.get(name, (None, None, 0))
            if (u, sec) in e.placed:
                dest = e.placed[u, sec]+value
                if kind == 9:
                    dest, = e.slots[dest]
            else:
                dest = codec.helper(e, name, kind)
        fields.append((p, dest, add))
        details.append([p, kind, url.symbol(name or o.names[j]), dest, add])
    code = db.prior.apply_pc32(raw, va, fields)
    require(code == codec.expected(e, va), "raw comparison "+unit+" "+str(i)+" "+hex(va))
    controls = []
    for n, (p, dest, add) in enumerate(fields):
        altered = fields.copy()
        altered[n] = p, dest+1, add
        wrong = db.prior.apply_pc32(raw, va, altered)
        require(wrong != codec.expected(e, va), "shifted destination")
        controls.append([p, digest(wrong)])
    if not fields:
        wrong = bytes([code[0]^1])+code[1:]
        require(wrong != codec.expected(e, va), "bit")
        controls.append([0, digest(wrong)])
    build = dict(unit=unit, symbol=url.symbol(o.names[i][6:].removeprefix("unlikely.")),
                 section_index=i, fields=details, controls=controls,
                 control_offset=controls[0][0], control_sha256=controls[0][1])
    dependency = ("rust-core" if unit in (B, C) and i in (3, 5) else
                  "rust-alloc" if unit == D and i in (3, 9) else "vendored-crates")
    rec = dict(start=va, component="foundation", dependency=dependency, fde=e.frames[va]["fde"],
               unlinked_sha256=digest(raw), sha256=digest(code), builds=[build],
               before_raw_equal_bytes=sum(a == b for a, b in zip(raw, code)))
    return rec, code


def rebuild(args, tmp):
    e = load(args)
    tables(e)
    literals(e)
    external(e)
    records, existing, image = [], [], bytearray()
    layout, tail = [], bytearray()
    for unit, i in e.methods:
        va = e.placed[unit, i]
        rec, code = link(e, unit, i)
        end = e.frames[va]["end"]
        layout.append(dict(start=va, end=end, offset=len(tail)))
        tail.extend(code)
        overlaps = [r for r in e.old if r["start"] < end and r["end"] > va]
        if overlaps:
            old, = overlaps
            require(old["start"] == va and old["end"] == end and old["target_body_sha256"] == digest(code), "prior")
            rec.update(id=old["id"], length=end-va)
            if old["source"]["body_sha256"] == digest(code):
                existing.append(rec)
                continue
            rec["status"] = "upgrade"
        else:
            rec.update(id=f"node115-bytes-block-{va:x}", end=end, status="new")
        rec["offset"] = len(image)
        image.extend(code)
        records.append(rec)
    full = uw.z.align_text(tmp, layout, tail, START)
    require(full == e.text[START-e.base:END-e.base], "whole bytes block")
    e.report.update(target_sha256=db.prior.TARGET, lock_sha256=LOCK, registry_sha256=codec.REGISTRY,
                    archives=codec.ARCHIVES, io_sha256=codec.IO, digits_sha256=codec.DIGITS,
                    jemalloc_sha256=url.JEM, trace_sha256=TRACE, records=records,
                    previously_covered=existing, code_sha256=digest(image), code_bytes=len(image),
                    helpers=e.helpers, text_layout=dict(first=START, stop=END, bytes=len(full),
                                                       padding=len(full)-len(tail), methods=len(layout), sha256=digest(full)))
    return {"linked-code.bin": image, "linked-text.bin": full,
            "linked-comparison.json": (json.dumps(e.report, indent=2, sort_keys=True)+"\n").encode()}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target-dir", required=True, type=Path)
    parser.add_argument("--registry", required=True, type=Path)
    parser.add_argument("--cache", required=True, type=Path)
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        outputs = rebuild(args, Path(tmp))
    for name, data in outputs.items():
        if args.output_dir:
            (args.output_dir / name).write_bytes(data)
        else:
            require((HERE / name).read_bytes() == data, "changed "+name)
        print(digest(data), name)
