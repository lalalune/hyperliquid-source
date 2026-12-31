"""Verify the parking_lot lock group and parking_lot_core text on Linux x86-64 node 115."""
import argparse
from hashlib import sha256
import io
from itertools import product
import json
from pathlib import Path
import re
import runpy
import struct
import tarfile
import tempfile
import tomllib
from types import SimpleNamespace

HERE = Path(__file__).resolve().parent
BASE = HERE.parent/"RE-002-node115-tokio-runtime-link"
SCRIPT = BASE/"rebuild.py"
if sha256(SCRIPT.read_bytes()).hexdigest() != "f628128b2a58c209e60de58bafc97a3f492664b1d499327a744b636455401629":
    raise ValueError("changed runtime proof")
base = SimpleNamespace(**runpy.run_path(str(SCRIPT)))
db, url, digest, require = base.db, base.url, base.digest, base.require
WORKER = "8ddda01c8648860b5a2828b642e6072eb2a37ca1aaa91b7e4460519976f42341"
WORKER_DIR = HERE.parent/"RE-002-node115-tokio-worker-link"
U, V, W, X, C = ("parking_lot-0", "parking_lot-1", "parking_lot-2", "parking_lot-4", "parking_lot_core-0")
LO, CORE, STOP = 0x5bb2440, 0x5bb6070, 0x5bb6a60
BLOCK = [(U, 9), (V, 3), (V, 5), (V, 10), (W, 5), (W, 7), (W, 9), (W, 11), (W, 13), (X, 3)]
BLOCK += [(C, i) for i in (3, 6, 8, 11, 13, 15, 17, 19, 21)]


def load(args):
    e = base.load(args)
    base.place(e)
    e.worker = json.loads(db.checked(WORKER_DIR/"linked-comparison.json", WORKER))
    e.old = [r for r in json.loads(db.checked(args.registry, base.REGISTRY))["windows"]
             if r["target"] == "node115" and LO < r["end"] and r["start"] < STOP]
    lock = tomllib.loads(db.checked(BASE/"probe/Cargo.lock", base.LOCK).decode())
    e.sources = {}
    e.report = dict(archives={}, locations=[], literals=[], swaps=[], negatives=[])
    for package in ("parking_lot", "parking_lot_core", "smallvec"):
        pkg, = [p for p in lock["package"] if p["name"] == package]
        stem = package+"-"+pkg["version"]
        binary = db.checked(args.crate.parent/(stem+".crate"), pkg["checksum"])
        e.report["archives"][stem] = digest(binary)
        with tarfile.open(fileobj=io.BytesIO(binary)) as arch:
            for name in ("LICENSE-MIT", "LICENSE-APACHE"):
                copy = "SMALLVEC-"+name if package == "smallvec" and name == "LICENSE-MIT" else name
                require(arch.extractfile(stem+"/"+name).read() == (HERE/copy).read_bytes(), name)
            for member in arch.getmembers():
                if member.name.startswith(stem+"/src/") and member.name.endswith(".rs"):
                    e.sources[member.name] = arch.extractfile(member).read().splitlines()
    for u, i in BLOCK+[(W, 3)]:
        va, = [a for a in base.options(e, u, i) if LO <= a < STOP]
        require(e.frames[va]["end"] == va+len(e.objects[u].data(i)) and not va%16, "source extent")
        e.placed[u, i] = va
    require(sorted(a for a in e.frames if CORE <= a < STOP) == [e.placed[k] for k in BLOCK if k[0] == C],
            "complete core span")
    for key in ((V, 7), (X, 5)):
        va = e.placed[key]
        obj = e.objects[key[0]]
        raw, body = obj.data(key[1]), base.expected(e, va)
        omitted = set()
        for p, k, _, _ in obj.relocations(key[1]):
            require(k in (2, 4, 9, 22), "width")
            omitted.update(range(p-(3 if k == 22 else 0), p+4))
        diff = [j for j, (a, b) in enumerate(zip(raw, body)) if j not in omitted and a != b]
        require(diff, "unresolved helper")
        e.report["negatives"].append(dict(va=va, symbol=url.symbol(obj.names[key[1]]), source_sha256=digest(raw),
                                          target_sha256=digest(body), source_bytes=len(raw), target_bytes=len(body),
                                          nonfield_differences=len(diff), first_differences=diff[:20]))
    return e


def locations(e):
    runs = [(U, [17, 19, 21, 23]), (V, [13, 16, 18, 20, 22, 24, 26, 28, 30, 32, 34]),
            (W, [32]), (X, [9, 11, 13, 15]), (C, [24, 27, 30, 32, 34, 37, 39, 41]), ("std-0", [1434])]
    positions = []
    for unit, items in runs:
        obj = e.objects[unit]
        options = []
        for slot, i in enumerate(items):
            size, line, col = struct.unpack_from("<QII", obj.data(i), 8)
            (p, k, (_, _, j, v), add), = obj.relocations(i)
            require((p, k) == (0, 1), "location relocation")
            path = obj.data(j)[v+add:v+add+size]
            if not path.startswith(b"/rustc/"):
                pack, = [x for x in e.report["archives"] if ("/"+x+"/").encode() in path]
                suffix = path.decode().split("/"+pack+"/")[1]
                require(len(e.sources[pack+"/"+suffix][line-1]) >= col, "source coordinates")
                path = ("/home/ubuntu/hl/code_Mainnet/z_vendor/"+pack.split("-")[0]+"/"+suffix).encode()
            ptr = base.literal(e, path)
            payload = struct.pack("<QQII", 0, len(path), line, col)
            found = sorted(a for a, dest in e.relative.items() if dest == ptr and
                           e.tables[a-e.tb:a-e.tb+24] == payload)
            e.report["locations"].append([unit, i, path.decode(), line, col, ptr, found])
            options.append({p-24*slot for p in found})
        positions.append(sorted(set.intersection(*options)))
    starts, = [row for row in product(*positions) if all(a+24*len(items) <= b
               for a, b, (_, items) in zip(row, row[1:-1], runs))]
    e.report["groups"] = dict(options=positions, ordered=starts)
    for (unit, items), start in zip(runs, starts):
        for n, i in enumerate(items):
            e.data[unit, i] = start+24*n
    obj = e.objects[W]
    # The location in lazy.rs immediately follows the two Debug vtables.
    # Each pointer identifies a separately surveyed FDE.
    tables = []
    for i, off, method in [(23, -64, 3), (25, -32, 9), (38, 56, 11)]:
        addr = starts[2]+off
        (p, k, (_, _, j, v), add), = obj.relocations(i)
        require((p, k, j, v, add) == (24, 1, method, 0, 0), "Debug method")
        require(e.tables[addr-e.tb:addr-e.tb+32] == obj.data(i) and e.relative[addr+24] == e.placed[W, method],
                "Debug vtable")
        e.data[W, i] = addr
        tables.append([i, addr, e.relative[addr+24], digest(obj.data(i))])
    require(e.relative[starts[2]+48] == e.placed[W, 13], "smallvec Debug pointer")
    e.report["debug_tables"] = tables
    # The following five vendor locations use the locked smallvec source.
    source = e.sources["smallvec-1.13.2/src/lib.rs"]
    path = b"/home/ubuntu/hl/code_Mainnet/z_vendor/smallvec/src/lib.rs"
    file = base.literal(e, path)
    coords = []
    for slot, (line, col, token) in enumerate([(2243, 17, b"self.current"), (338, 46, b"unwrap"),
            (321, 54, b"panic!"), (1230, 14, b"expect"), (1177, 13, b"assert!")]):
        loc = starts[2]+88+24*slot
        require(source[line-1][col-1:].startswith(token), "smallvec source "+str(line))
        require(e.relative[loc] == file and e.tables[loc-e.tb:loc-e.tb+24] ==
                struct.pack("<QQII", 0, len(path), line, col), "smallvec location")
        coords.append([loc, line, col, token.decode()])
    e.report["smallvec"] = coords
    parts = [(V, 15), (W, 27), (W, 29), (W, 30)]
    start = base.literal(e, b"".join(e.objects[u].data(i) for u, i in parts))
    for u, i in parts:
        e.data[u, i] = start
        start += len(e.objects[u].data(i))


def globals_and_slots(e):
    slots = []
    for i in (11, 6, 13, 3):
        slot, = e.slots[e.placed[C, i]]
        slots.append(slot)
    first = slots[0]-8
    require(slots == [first+n for n in (8, 16, 24, 40)], "WordLock and ThreadData slots")
    lo, hi = db.bounds(e.elf, ".bss")
    globals_ = sorted((e.relative[p], p) for p in (first, first+32))
    require(lo <= globals_[0][0] and globals_[0][0]+8 == globals_[1][0] <= hi-8, "adjacent BSS objects")
    obj = e.objects[C]
    data = [i for i, name in enumerate(obj.names) if name.startswith(".bss.")]
    require(data == [26, 36] and "NUM_THREADS" in obj.names[26] and "HASHTABLE" in obj.names[36], "BSS order")
    for i, (dest, slot) in zip(data, globals_):
        require(obj.sec[i][5] == obj.sec[i][8] == 8 and dest % 8 == 0, "BSS extent")
        e.data[C, i] = slot
    e.report["got"] = [[p, e.relative[p]] for p in range(first, first+48, 8)]


def formatting(e):
    obj = e.objects[W]
    # Layout and alignment names immediately follow the Condvar message.
    cursor = e.data[W, 30]+len(obj.data(30))
    suffix = b"called `Result::unwrap()` on an `Err` value"
    require(e.ro[cursor-e.rb:cursor-e.rb+len(suffix)] == suffix, "unwrap message")
    cursor += len(suffix)
    require(e.ro[cursor-e.rb:cursor-e.rb+6] == obj.data(41) == b"layout", "smallvec field")
    e.data[W, 41] = cursor
    # Restrict the .rodata.cst4 constant to the packed four-byte run.
    require(obj.names[28] == ".rodata.cst4" and obj.data(28) == b"size", "mergeable field name")
    start = base.literal(e, b"Uinthostnamelmpe")
    stop = base.literal(e, b"pendinghex string without 0x prefix")
    candidates = [a for a in range(start, stop, 4) if e.ro[a-e.rb:a-e.rb+4] == obj.data(28)]
    e.data[W, 28], = candidates
    e.report["merge4"] = [start, stop, candidates]
    # The NonZero helper jumps directly to the usize Debug formatter.
    c = "core-0"
    core = e.objects[c]
    (p, k, (_, _, j, v), add), = core.relocations(160)
    require((k, j, v) == (4, 164, 0), "direct usize Debug")
    fmt, = base.options(e, c, j)
    options = base.options(e, c, 160)
    raw = core.data(160)
    good, = [a for a in options if db.prior.apply_pc32(raw, a, [(p, fmt, add)]) == base.expected(e, a)]
    e.placed[c, 160] = good
    e.report["nonzero"] = dict(options=options, va=good, fmt=fmt, sha256=digest(base.expected(e, good)))
    # '}' has unique neighbors. The two-character close also appears
    # elsewhere, so resolve that one with a different sysroot method.
    seq = b"".join(core.data(i) for i in range(216, 220))
    close = base.literal(e, seq)+len(seq)-1
    e.data[c, 219] = close
    va, = base.options(e, c, 39)
    (p, k, (s, _, j, v), add), (q, _, (_, _, t, _), b), (r, _, (_, _, z, _), d) = core.relocations(39)
    require((j, t, z) == (13, 224, 219) and core.data(t) == b" }", "DebugStruct fields")
    field = base.address(e, c, s, j, v, k)
    choices = [x.start()+e.rb for x in re.finditer(re.escape(core.data(t)), e.ro)]
    matches = []
    for ptr in choices:
        fields = [(p, field, add), (q, ptr, b), (r, close, d)]
        if db.prior.apply_pc32(core.data(39), va, fields) == base.expected(e, va):
            matches.append(fields)
    fields, = matches
    e.data[c, 224] = fields[1][1]
    e.report["core_witness"] = dict(va=va, symbol=url.symbol(core.names[39]), choices=len(choices), fields=fields,
                                    sha256=digest(base.expected(e, va)))


def multiplication_panic(e):
    core = e.objects["core-0"]
    lit = base.literal(e, core.data(251))
    (p, _, (_, _, j, _), a), (q, k, (sym, _, z, v), b) = core.relocations(105)
    require(j == 251 and z == 84 and core.data(j) == b"attempt to multiply with overflow", "mul literal")
    fields = [(p, lit, a), (q, base.address(e, "core-0", sym, z, v, k), b)]
    choices = base.options(e, "core-0", 105, True)
    va, = [x for x in choices if db.prior.apply_pc32(core.data(105), x, fields) == base.expected(e, x)]
    e.placed["core-0", 105] = va
    e.report["multiply"] = dict(va=va, choices=choices, fields=fields, sha256=digest(base.expected(e, va)))


def link(e, u, i):
    obj = e.objects[u]
    va = e.placed[u, i]
    raw = obj.data(i)
    details, fields = [], []
    for p, k, (name, _, j, v), add in obj.relocations(i):
        require(k in (2, 4, 9), "ordinary linkage")
        if name in e.worker["jemalloc"]:
            helper, dest, sha = e.worker["jemalloc"][name]
            require(k == 9 and e.slots[helper] == [dest] and digest(base.expected(e, helper)) == sha, "jemalloc")
        else:
            dest = base.address(e, u, name, j, v, k)
        fields.append((p, dest, add))
        details.append([p, k, url.symbol(name or obj.names[j]), dest, add])
    code = db.prior.apply_pc32(raw, va, fields)
    require(code == base.expected(e, va), "complete method "+hex(va))
    controls = []
    for n, (p, dest, add) in enumerate(fields):
        alt = fields.copy()
        alt[n] = p, dest+1, add
        wrong = db.prior.apply_pc32(raw, va, alt)
        require(wrong != code, "shifted field")
        controls.append([p, digest(wrong)])

    for label, a, b in [("globals", e.data[C, 26], e.data[C, 36]),
                        ("location", e.data[U, 17], e.data[X, 9]),
                        ("vtable", e.data[W, 23], e.data[W, 25])]:
        if any(dest in (a, b) for _, dest, _ in fields):
            alt = [(p, {a:b, b:a}.get(dest, dest), add) for p, dest, add in fields]
            wrong = db.prior.apply_pc32(raw, va, alt)
            require(wrong != code, "interchanged "+label)
            e.report["swaps"].append([label, va, a, b, digest(wrong)])
    name = url.symbol(obj.names[i][6:].removeprefix("unlikely."))
    build = dict(unit=u, section_index=i, symbol=name, fields=details, controls=controls,
                 control_offset=controls[0][0], control_sha256=controls[0][1])
    dep = {(W, 5): "rust-std", (W, 7): "rust-std", (W, 9): "rust-core", (W, 11): "rust-core",
           (C, 17): "rust-alloc"}.get((u, i), "vendored-crates")
    return dict(start=va, fde=e.frames[va]["fde"], component="foundation", dependency=dep, builds=[build],
                unlinked_sha256=digest(raw), sha256=digest(code),
                before_raw_equal_bytes=sum(a == b for a, b in zip(raw, code))), code


def rebuild(args, tmp):
    e = load(args)
    locations(e)
    globals_and_slots(e)
    formatting(e)
    multiplication_panic(e)
    rows, old_rows, pieces = [], [], {}
    image = bytearray()
    for u, i in BLOCK:
        rec, code = link(e, u, i)
        va = e.placed[u, i]
        end = e.frames[va]["end"]
        pieces[va] = code
        overlaps = [r for r in e.old if r["start"] < end and r["end"] > va]
        if overlaps:
            old, = overlaps
            require(old["start"] == va and old["end"] == end and old["target_body_sha256"] == digest(code),
                    "prior interval")
            rec.update(id=old["id"], length=end-va, component=old["component"], dependency=old["dependency"],
                       prior_sha256=old["source"]["body_sha256"])
            if rec["prior_sha256"] == digest(code):
                old_rows.append(rec)
                continue
            require(rec["prior_sha256"] == rec["unlinked_sha256"], "prior section")
            rec["status"] = "upgrade"
        else:
            rec.update(id=f"node115-parking-lot-{va:x}", end=end, status="new")
        rec["offset"] = len(image)
        image.extend(code)
        rows.append(rec)
    text, runs = bytearray(), []
    intervals = [(0x5bb3ca0, 0x5bb4670), (0x5bb4d00, 0x5bb4f80), (0x5bb5130, 0x5bb5450),
                 (0x5bb5650, 0x5bb59d0), (CORE, STOP)]
    for first, stop in intervals:
        joined, layouts = bytearray(), []
        for va in sorted(a for a in e.frames if first <= a < stop):
            layouts.append(dict(start=va, end=e.frames[va]["end"], offset=len(joined)))
            joined.extend(pieces.pop(va))
        block = base.codec.uw.z.align_text(tmp, layouts, joined, first)
        require(block == e.text[first-e.base:stop-e.base], "full interval "+hex(first))
        runs.append(dict(first=first, stop=stop, methods=len(layouts), padding=len(block)-len(joined),
                         offset=len(text), bytes=len(block), sha256=digest(block)))
        text.extend(block)
    require(not pieces, "all FDEs linked")
    report = e.report
    report.update(target_sha256=db.prior.TARGET, registry_sha256=base.REGISTRY, lock_sha256=base.LOCK,
                  worker_sha256=WORKER, records=rows, previously_covered=old_rows, helpers=e.helpers,
                  code_sha256=digest(image), code_bytes=len(image), text_sha256=digest(text), runs=runs)
    return {"linked-code.bin": image, "linked-text.bin": text,
            "linked-comparison.json": (json.dumps(report, indent=2, sort_keys=True)+"\n").encode()}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--registry", type=Path, required=True)
    parser.add_argument("--target-dir", type=Path, required=True)
    parser.add_argument("--crate", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        outputs = rebuild(args, Path(tmp))
    for name, content in outputs.items():
        if args.output_dir:
            (args.output_dir/name).write_bytes(content)
        else:
            require((HERE/name).read_bytes() == content, "changed "+name)
        print(digest(content), name)
