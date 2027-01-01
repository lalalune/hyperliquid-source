"""Rebuild Tokio timers, queue operations and I/O adapters for Linux x86-64 node 115."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import runpy
import struct
import tempfile
from types import SimpleNamespace

HERE = Path(__file__).resolve().parent
BASE = HERE.parent/"RE-002-node115-tokio-runtime-link"
SCRIPT = BASE/"rebuild.py"
if sha256(SCRIPT.read_bytes()).hexdigest() != "f628128b2a58c209e60de58bafc97a3f492664b1d499327a744b636455401629":
    raise ValueError("changed runtime proof")
base = SimpleNamespace(**runpy.run_path(str(SCRIPT)))
db, url, digest, require = base.db, base.url, base.digest, base.require
WORKER = "8ddda01c8648860b5a2828b642e6072eb2a37ca1aaa91b7e4460519976f42341"
CONTEXT = "ebf5f92a94594be4b205b0d706d0ead66c1f9d88396de8892a3b7606c37debf7"
RUNTIME = "65e6e920f51aff990a7693558350d9bfd7c3e6b5a3efa280d6cd2b3390f90961"
CONTEXT_DIR = HERE.parent/"RE-002-node115-tokio-context-link"
WORKER_DIR = HERE.parent/"RE-002-node115-tokio-worker-link"
P, Q, A, B, C = "timer12-02", "timer12-03", "timer12-05", "timer12-07", "timer12-08"
F = "timer8-2"
JOBS = [
    (B, 103, 0x5cdea10), (Q, 196, 0x5ce0850), ("tokio-07", 97, 0x5ce08e0),
    ("tokio-07", 105, 0x5ce09a0), ("timer4-1", 385, 0x5ce0ab0), ("timer12-11", 33, 0x5ce12a0),
    ("tokio-13", 41, 0x5ce2a80), ("timer4-3", 347, 0x5ce3670), (A, 102, 0x5ce3920),
    ("tokio-08", 120, 0x5ce3ab0), ("tokio-08", 123, 0x5ce3c60), (C, 96, 0x5ceaa20),
    ("timer12-09", 85, 0x5cead40), ("timer12-09", 87, 0x5ceae80),
    (C, 9, 0x5cee190), (F, 5, 0x5cee210), (C, 44, 0x5cee2a0), (C, 47, 0x5cee390),
    (C, 50, 0x5cee460), (C, 53, 0x5cee540), (P, 78, 0x5cee570), (P, 80, 0x5cee590),
    (P, 82, 0x5cee5a0), (C, 73, 0x5cee650), (C, 76, 0x5cee900), (C, 79, 0x5ceeae0),
    (F, 23, 0x5cf1940), (F, 33, 0x5cf1a20), (F, 65, 0x5cf1e40),
    ("tokio-04", 85, 0x5cf6390), (P, 125, 0x5cfdd00)]


def load(args):
    e = base.load(args)
    base.place(e)
    base.borrowed(e)
    base.constants(e)
    e.worker = json.loads(db.checked(WORKER_DIR/"linked-comparison.json", WORKER))
    e.context = json.loads(db.checked(CONTEXT_DIR/"linked-comparison.json", CONTEXT))
    e.runtime = json.loads(db.checked(BASE/"linked-comparison.json", RUNTIME))
    e.old = [r for r in json.loads(db.checked(args.registry, base.REGISTRY))["windows"] if r["target"] == "node115"
             and 0x5cd0000 <= r["start"] < base.STOP]
    d = args.target_dir/"x86_64-unknown-linux-gnu/release/deps"
    for units in (12, 4, 8):
        paths = sorted(d.glob(f"timeguard{units}-*.tokio-*.rcgu.o.rcgu.o"))
        require(len(paths) == units, "missing or mixed builds")
        for path in paths:
            u = f"timer{units}-"+path.name.split("-cgu.")[1].split(".")[0]
            obj = e.objects[u] = db.Object(path.read_bytes())
            for s, _, i, v in obj.syms:
                if s and i and i < len(obj.names):
                    e.definitions.setdefault(s, (u, i, v))
    for u, i, a in JOBS:
        obj = e.objects[u]
        require(e.frames[a]["end"]-a == len(obj.data(i)), "complete extent")
        require(obj.sec[i][8] in (1, 16) and not a%16, "alignment")
        e.placed[u, i] = a
    ledger = []
    for unit, i, token in [(C, 82, "io6driver6Driver4turn"), (C, 111, "signal6Driver7process"),
                           ("tokio-04", 77, "io6driver6Driver8shutdown"), (P, 233, "util..wake..Wake$GT$4wake")]:
        name = e.objects[unit].names[i]
        rows = [r for r in e.old if token in r["label"]]
        if i == 233:
            rows = [r for r in e.old if "current_thread..Handle" in r["label"] and "util..wake..Wake" in r["label"]]
        row, = rows
        va = row["start"]
        require(token in name and row["target_body_sha256"] == digest(base.expected(e, va)), "ledger anchor")
        e.placed[unit, i] = va
        ledger.append([url.symbol(name), row["id"], va, len(e.objects[unit].data(i)), row["end"]-va])
    e.report["ledger_helpers"] = ledger
    # The sole intervening FDE between task wakeups and process_at_time
    # has a distinct non-relocated fingerprint from reregister.
    first = e.worker["runs"][0]["stop"]
    stop = e.placed[C, 96]
    candidate, = [x for x in e.frames if first <= x < stop]
    raw = e.objects[C].data(90)
    omit = {j for p, _, _, _ in e.objects[C].relocations(90) for j in range(p, p+4)}
    samples = [raw[n:n+10] for n in range(len(raw)-9) if not any(j in omit for j in range(n, n+10))]
    scores = []
    for va, frame in e.frames.items():
        if 0x5cd0000 <= va < base.STOP and abs(frame["end"]-va-len(raw)) <= 500:
            target = base.expected(e, va)
            scores.append((sum(chunk in target for chunk in samples), va))
    scores.sort(reverse=True)
    require(scores[0][1] == candidate and scores[0][0] > 5*scores[1][0], "unique reregister placement")
    e.placed[C, 90] = candidate
    e.report["reregister"] = dict(va=candidate, source_sha256=digest(raw), source_bytes=len(raw),
                                  target_sha256=digest(base.expected(e, candidate)), samples=len(samples),
                                  target_bytes=len(base.expected(e, candidate)), best=scores[:5], omitted=sorted(omit))
    return e


def location(e, u, i, pos=None):
    o = e.objects[u]
    n, line, column = struct.unpack_from("<QII", o.data(i), 8)
    (p, kind, (_, _, j, v), add), = o.relocations(i)
    path = o.data(j)[v+add:v+add+n]
    if b"/tokio-1.53.1/" in path:
        path = b"/home/ubuntu/hl/code_Mainnet/z_vendor/tokio/"+path.split(b"/tokio-1.53.1/")[1]
    require(not p and kind == 1, "Location pointer")
    file = base.literal(e, path)
    raw = struct.pack("<QQII", 0, len(path), line, column)
    choices = [a for a, value in e.relative.items() if value == file and e.tables[a-e.tb:a-e.tb+24] == raw]
    if pos is None:
        pos, = choices
    require(pos in choices, "Location placement")
    e.report["locations"].append([path.decode(), line, column, file, pos, len(choices)])
    e.data[u, i] = pos
    return pos


def tables(e):
    # Adjacent writable Tokio statics immediately precede tracing GLOBAL.
    data = e.elf.get_section_by_name(".data")
    left = data["sh_addr"]
    end = e.dispatch["state"]["global_va"]
    raw = data.data()
    keys = [(B, 208), (C, 164), (B, 163), (C, 163), (A, 194)]
    group = bytearray()
    for u, i in keys:
        o = e.objects[u]
        section = o.data(i)
        require(not o.relocations(i) and len(group)%o.sec[i][8] == 0, "static symbols")
        e.data[u, i] = len(group)
        group.extend(section)
        group.extend(bytes((-len(group))%8))
    begin = end-len(group)
    require(raw[begin-left:end-left] == group and raw.count(group) == 1, "unique static group")
    for key in keys:
        e.data[key] += begin
    require(e.slots[e.data[A, 194]] and not e.slots.get(e.data[B, 208]), "NEXT_ID uses GOT")
    e.report["statics"] = dict(first=begin, stop=end, sha256=digest(group),
                                symbols=[[u, i, e.data[u, i]] for u, i in keys])
    # Repeated Locations are selected by neighboring data anchors.
    table = e.worker["waker"]["pos"]
    location(e, C, 182, table+32)
    location(e, C, 184, table+56)
    location(e, "std-0", 1434)
    location(e, B, 181, location(e, B, 183)-24)
    location(e, "tokio-13", 59, location(e, "tokio-13", 71)-72)
    location(e, "tokio-04", 161, location(e, "tokio-04", 158)+24)
    # Disambiguate repeated literals by exact concatenations.
    o = e.objects[A]
    e.data[A, 184] = base.literal(e, o.data(181)+o.data(184))+len(o.data(181))
    prefix = e.objects["tokio-15"].data(109)+e.objects["tokio-15"].data(122)
    e.data[C, 141] = base.literal(e, prefix+e.objects[C].data(141))+len(prefix)
    tag = b"waker missing"
    tail = b"A Tokio 1.x context was found, but it is being shutdown."
    for text in (tag, tail):
        require(any(o.data(j) == text for u, o in e.objects.items() for j, name in enumerate(o.names)
                    if name.startswith(".rodata.")), "adjacent source literal")
    e.data["tokio-04", 160] = base.literal(e, tag+e.objects["tokio-04"].data(160))+len(tag)
    e.data[F, 147] = base.literal(e, e.objects[F].data(147)+tail)
    # Use the two independently located .cst8 entries from Context::run
    # to limit the identical eight-byte 256 occurrences to its merged pool.
    o = e.objects["tokio-15"]
    lo, hi = sorted(base.literal(e, o.data(78)[v:v+8]) for v in (0, 8))
    const = e.objects["timer4-3"].data(379)[32:40]
    require(int.from_bytes(const, "little") == 256, "queue capacity")
    choices = [e.rb+x for x in range(0, len(e.ro)-7, 8) if e.ro[x:x+8] == const]
    e.capacity, = [x for x in choices if lo < x < hi]
    e.report["capacity"] = dict(bounds=[lo, hi], choices=choices, chosen=e.capacity)
    # A complete Error vtable binds the unpark adapter and precedes
    # the four RawWaker entries directly.
    debug_options = base.options(e, "std-0", 727)
    drop = e.placed[C, 50]
    (pos, debug), = [(p, e.relative[p+24]) for p, x in e.relative.items()
                     if x == drop and e.relative.get(p+24) in debug_options]
    require(e.tables[pos-e.tb:pos-e.tb+32] == e.objects["tokio-04"].data(130), "Error table")
    e.data["tokio-04", 130] = pos
    wake = next(r for r in e.context["records"] if r["start"] == 0x5cee5c0)
    require(wake["sha256"] == digest(base.expected(e, wake["start"])), "by-ref wake")
    e.placed[P, 84] = wake["start"]
    pointers = [e.placed[P, j] for _, _, (_, _, j, _), _ in e.objects[P].relocations(251)]
    require(pointers == [e.relative[pos+32+x*8] for x in range(4)] and len(pointers) == 4, "RawWaker")
    e.data[P, 251] = pos+32
    e.report["io"] = dict(error=pos, debug=debug, drop=drop, waker=pos+32, methods=pointers)
    # The std formatting table shares its destructor with the 14-byte
    # adapter and points back to the 19-byte method. Both are replayed.
    obj = e.objects[F]
    fmt, = [p for p, x in e.relative.items() if x == e.placed[F, 65] and e.relative.get(p+40) == e.placed[F, 23]]
    require(e.tables[fmt-e.tb:fmt+48-e.tb] == obj.data(145), "formatter table")
    e.data[F, 145] = fmt
    location(e, F, 149, fmt+48)
    e.report["fmt_table"] = dict(pos=fmt, slots=[e.relative[fmt+j] for j in (0, 24, 32, 40)])


def assertions(e):
    core = e.objects["core-0"]
    # Two adjacent Debug reference tables resolve two consecutive
    # assert_failed functions, in source order, out of six same-size FDEs.
    table_raw = core.data(204)
    require(table_raw == core.data(206) and len(table_raw) == 32, "Debug records")
    fmt, = base.options(e, "core-0", 136)
    second, = [p-24 for p, x in e.relative.items() if x == fmt and e.tables[p-e.tb-24:p-e.tb+8] == table_raw]
    first = second-32
    require(e.tables[first-e.tb:second-e.tb] == table_raw and
            e.relative[first+24] in base.options(e, "core-0", 134), "adjacent Debug references")
    support = []
    for i, j, table in [(3, 204, first), (5, 206, second)]:
        (p, _, (_, _, z, _), add), (q, _, (name, _, sec, v), delta) = core.relocations(i)
        require((z, sec, v) == (j, 76, 0), "assertion fields")
        fields = [(p, table, add), (q, e.dispatch["got"][name], delta)]
        options = base.options(e, "core-0", i, True)
        matches = [a for a in options if db.prior.apply_pc32(core.data(i), a, fields) == base.expected(e, a)]
        va, = matches
        e.placed["core-0", i] = va
        support.append(dict(va=va, choices=options, fields=fields, sha256=digest(base.expected(e, va))))
    require(e.frames[support[0]["va"]]["end"] == support[1]["va"], "consecutive assertions")
    lit = base.literal(e, core.data(251))
    (p, _, (_, _, j, _), a), (q, k, (sym, _, z, v), b) = core.relocations(105)
    require(j == 251 and z == 84 and core.data(j) == b"attempt to multiply with overflow", "mul literal")
    fields = [(p, lit, a), (q, base.address(e, "core-0", sym, z, v, k), b)]
    choices = base.options(e, "core-0", 105, True)
    va, = [x for x in choices if db.prior.apply_pc32(core.data(105), x, fields) == base.expected(e, x)]
    e.placed["core-0", 105] = va
    support.append(dict(va=va, choices=choices, fields=fields, sha256=digest(base.expected(e, va))))
    e.report["assertions"] = support


def link(e, u, i, va):
    obj = e.objects[u]
    raw = obj.data(i)
    fields, details = [], []
    for p, k, (s, _, j, v), add in obj.relocations(i):
        require(k in (2, 4, 9) and (add == -4 or (u == C and i in (73, 76) and j == 164)), "source field")
        if (u, j, v) == ("timer4-3", 379, 32):
            dest = e.capacity
        else:
            dest = base.address(e, u, s, j, v, k)
        fields.append((p, dest, add))
        details.append([p, k, url.symbol(s or obj.names[j]), dest, add])
    code = db.prior.apply_pc32(raw, va, fields)
    require(code == base.expected(e, va), "complete FDE "+hex(va))
    controls = []
    for n, (p, dest, add) in enumerate(fields):
        alt = fields.copy()
        alt[n] = p, dest+1, add
        wrong = db.prior.apply_pc32(raw, va, alt)
        require(wrong != code, "shifted field")
        controls.append([p, digest(wrong)])
    reject = []
    if (u, i) == ("timer4-3", 347):
        reject = [(401, x) for x in e.report["capacity"]["choices"] if x != e.capacity]
    if (u, i) == (B, 103):
        reject = [(122, e.data[B, 163]), (122, e.data[A, 194])]
    if (u, i) == (F, 5):
        reject = [(71, e.placed[C, 50]), (124, e.placed[C, 50])]
    if (u, i) == (C, 96):
        reject = [(609, e.data["tokio-06", 188]-72), (624, e.data["tokio-06", 188]-96)]
    negatives = []
    for p, dest in reject:
        alt = [(x, dest if p == x else d, ad) for x, d, ad in fields]
        wrong = db.prior.apply_pc32(raw, va, alt)
        require(wrong != code, "alternative location")
        negatives.append([p, dest, digest(wrong)])
    symbol = url.symbol(obj.names[i][6:].removeprefix("unlikely."))
    build = dict(unit=u, symbol=symbol, section_index=i, fields=details, controls=controls,
                 control_offset=controls[0][0], control_sha256=controls[0][1], alternatives=negatives)
    dep = "rust-core" if symbol.startswith("_ZN4core") or "4core3fmt" in symbol else "vendored-crates"
    return dict(start=va, fde=e.frames[va]["fde"], component="foundation", dependency=dep, builds=[build],
                unlinked_sha256=digest(raw), sha256=digest(code),
                before_raw_equal_bytes=sum(a == b for a, b in zip(raw, code))), code


def rebuild(args, tmp):
    e = load(args)
    tables(e)
    assertions(e)
    image, rows, prior, pieces = bytearray(), [], [], {}
    for u, i, va in JOBS:
        rec, code = link(e, u, i, va)
        if (u, i) == (B, 103):
            alt, other = link(e, B, 105, va)
            require(other == code and alt["unlinked_sha256"] == rec["unlinked_sha256"], "OwnedTasks aliases")
            rec["builds"].extend(alt["builds"])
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
                prior.append(rec)
                continue
            require(rec["prior_sha256"] == rec["unlinked_sha256"], "old raw section")
            rec["status"] = "upgrade"
        else:
            rec.update(id=f"node115-tokio-timer-{va:x}", end=end, status="new")
        rec["offset"] = len(image)
        image.extend(code)
        rows.append(rec)
    old = db.checked(CONTEXT_DIR/"linked-code.bin", e.context["code_sha256"])
    wake, = [r for r in e.context["records"] if r["start"] == 0x5cee5c0]
    va = wake["start"]
    pieces[va] = old[wake["offset"]:wake["offset"]+e.frames[va]["end"]-va]
    require(digest(pieces[va]) == wake["sha256"], "context wake image")
    runs, text = [], bytearray()
    for va in sorted(pieces):
        if not runs or runs[-1]["stop"] != va:
            runs.append(dict(first=va, parts=[]))
        runs[-1]["parts"].append(va)
        runs[-1]["stop"] = (e.frames[va]["end"]+15) & -16
    for run in runs:
        layout, joined = [], bytearray()
        for va in run.pop("parts"):
            layout.append(dict(start=va, end=e.frames[va]["end"], offset=len(joined)))
            joined.extend(pieces[va])
        first, stop = run["first"], run["stop"]
        require([row["start"] for row in layout] == sorted(x for x in e.frames if first <= x < stop), "all FDEs")
        full = base.codec.uw.z.align_text(tmp, layout, joined, first)
        require(full == e.text[first-e.base:stop-e.base], "raw aligned run "+hex(first))
        run.update(offset=len(text), methods=len(layout), padding=len(full)-len(joined), sha256=digest(full))
        text.extend(full)
    # Exactly one intervening time driver between the context and readiness runs.
    left = e.context["text_layout"]
    middle, = [r for r in runs if r["first"] == left["stop"]]
    right, = [r for r in e.runtime["runs"] if r["first"] == middle["stop"]]
    runtime = db.checked(BASE/"linked-text.bin", e.runtime["text_sha256"])
    full = (db.checked(CONTEXT_DIR/"linked-text.bin", left["sha256"]) +
            text[middle["offset"]:middle["offset"]+middle["stop"]-middle["first"]] +
            runtime[right["offset"]:right["offset"]+right["stop"]-right["first"]])
    require(full == e.text[left["first"]-e.base:right["stop"]-e.base], "joined context and driver")
    bridge = dict(first=left["first"], stop=right["stop"], bytes=len(full), sha256=digest(full),
                  methods=sum(r["methods"] for r in (left, middle, right)),
                  padding=sum(r["padding"] for r in (left, middle, right)))
    e.report.update(target_sha256=db.prior.TARGET, registry_sha256=base.REGISTRY, lock_sha256=base.LOCK,
                    context_sha256=CONTEXT, worker_sha256=WORKER, runtime_sha256=RUNTIME,
                    records=rows, previously_covered=prior, helpers=e.helpers, code_bytes=len(image),
                    code_sha256=digest(image), runs=runs, text_bytes=len(text), text_sha256=digest(text),
                    context_bridge=bridge)
    return {"linked-code.bin": image, "linked-text.bin": text,
            "linked-comparison.json": (json.dumps(e.report, indent=2, sort_keys=True)+"\n").encode()}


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
