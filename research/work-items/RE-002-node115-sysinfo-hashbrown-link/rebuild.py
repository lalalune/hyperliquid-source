"""Rebuild the sysinfo hashbrown, string trim and hash units in Linux node #115."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import re
import runpy
import tempfile
from types import SimpleNamespace

HERE = Path(__file__).resolve().parent
SYSTEM = HERE.parent/"RE-002-node115-sysinfo-system-link"
SCRIPT = SYSTEM/"rebuild.py"
if sha256(SCRIPT.read_bytes()).hexdigest() != "f38ea99bbef794e77371ce44d7edc10a855a7deb2b93d5eb375ea4e5a48cb34b":
    raise ValueError("changed system proof")
prior = SimpleNamespace(**runpy.run_path(str(SCRIPT)))
ray, base, db, digest, require = prior.ray, prior.base, prior.db, prior.digest, prior.require
PREFIX = "49964134de063210ceaecc0196b13939ba61d34013d9f7bbd7a4c362622aab88"
A, B = "sysinfo-06", "sysinfo-08"
GROUPS = ((A, prior.STOP, 0x5cc3500, (3, 5, 6, 8, 11, 13, 18, 20, 16, 22, 27, 42, 37, 39)),
          (B, 0x5cc65b0, 0x5cc7520, (9, 11, 14, 16, 21, 19, 23, 25, 27, 29, 31, 37)))


def load(args):
    e = prior.load(args)
    prior.helpers(e)
    prior.data(e)
    path, = sorted((args.target_dir/"x86_64-unknown-linux-gnu/release/deps").glob("systemmethods-*.hashbrown-*.rcgu.o.rcgu.o"))
    obj = e.objects["sys-hashbrown"] = db.Object(path.read_bytes())
    for s, _, i, v in obj.syms:
        if s and i:
            e.definitions.setdefault(s, ("sys-hashbrown", i, v))
    e.system = e.report
    e.report = dict(target_sha256=db.prior.TARGET, registry_sha256=prior.prior.prior.SNAPSHOT,
                    earlier_registry_sha256=ray.LEDGER, base_registry_sha256=base.REGISTRY,
                    lock_sha256=prior.prior.prior.LOCK, archive=e.cpu["archive"], alternatives=[], locations=[],
                    tables=[], literals=[], placements=[], merged=[])
    e.helpers, e.alts = {}, {}
    for u, first, stop, indices in GROUPS:
        cursor = first
        for i in indices:
            obj = e.objects[u]
            opts = base.options(e, u, i)
            require(cursor in opts and e.frames[cursor]["end"] == cursor+len(obj.data(i)) and
                    e.placed.setdefault((u, i), cursor) == cursor, "section extent "+hex(cursor))
            e.alts[cursor] = [x for x in opts if x != cursor]
            cursor = (e.frames[cursor]["end"]+15)&-16
        require(cursor == stop and sorted(x for x in e.frames if first <= x < stop) ==
                [e.placed[u, i] for i in indices], "adjacent FDEs")
    return e


def data(e):
    capacity(e)
    obj = e.objects[A]
    pos = e.data[prior.D, 54]+24
    raw = obj.data(58)
    (p, k, (_, _, j, v), add), = obj.relocations(58)
    require((p, k, j, v+add) == (0, 1, 32, 80) and len(raw) == 32 and
            raw == e.tables[pos-e.tb:pos-e.tb+32] and obj.data(32)[80:] == e.objects[prior.prior.A].data(131),
            "empty group")
    dest = e.data[prior.prior.A, 131]
    opts = [a for a, d in e.relative.items() if d == dest and e.tables[a-e.tb:a-e.tb+len(raw)] == raw]
    require(pos in opts and not any(pos < a < pos+len(raw) for a in e.relative), "complete pointer table")
    e.data[A, 58] = pos
    e.alts[pos] = [a for a in opts if a != pos]
    e.report["tables"].append([A, 58, pos, digest(raw), [[0, 32, 80, dest]]])
    for u, i, offsets in ((A, 32, (32, 48, 64)), (B, 18, (0, 16, 32, 48))):
        o = e.objects[u]
        require(o.names[i] == ".rodata.cst16", "merged word")
        for v in offsets:
            word = o.data(i)[v:v+16]
            addr, = [e.rb+h.start() for h in re.finditer(b"(?="+re.escape(word)+b")", e.ro)
                     if (e.rb+h.start())%16 == 0]
            e.extra[u, i, v] = addr
            e.report["merged"].append([u, i, v, addr, word.hex()])
    first, second = e.extra[B, 18, 0], e.extra[B, 18, 16]
    e.alts[first], e.alts[second] = [second], [first]
    pos = e.data["sysinfo-07", 120]+24
    for i in (68, 70, 72, 74):
        ray.location(e, B, i, pos)
        e.alts[pos] = [x for x in e.report["locations"][-1][-1] if x != pos]
        pos += 24
    opts = base.options(e, B, 41)
    left, = [x for x in opts if 0x5cc7520 <= x < 0x5cc7cd0]
    va = (e.frames[left]["end"]+15)&-16
    options = base.options(e, B, 48)
    require(va in options and e.old[va]["source"]["body_sha256"] ==
            digest(base.expected(e, va)), "previously linked write helper")
    e.placed[B, 48] = va
    e.alts[va] = [x for x in options if x != va]
    e.helpers["write"] = dict(previous=left, previous_options=opts, chosen=va, choices=options)


def link(e, u, i):
    if (u, i) != (A, 5):
        return prior.link(e, u, i)
    obj = e.objects[u]
    va = e.placed[u, i]
    raw = obj.data(i)
    require(not obj.relocations(i) and raw == base.expected(e, va), "raw scope guard")
    wrong = bytes([raw[0]^1])+raw[1:]
    require(wrong != raw, "first byte control")
    build = dict(unit=u, section_index=i, symbol=base.url.symbol(obj.names[i][6:]), fields=[],
                 controls=[[0, digest(wrong)]], mutation="xor_first_byte", control_offset=0, control_sha256=digest(wrong))
    return dict(start=va, fde=e.frames[va]["fde"], component="foundation", dependency="rust-core", builds=[build],
                unlinked_sha256=digest(raw), sha256=digest(raw), before_raw_equal_bytes=len(raw)), raw


def capacity(e):
    unit = "sys-hashbrown"
    obj = e.objects[unit]
    literal = obj.data(7)
    options = [e.rb+h.start() for h in re.finditer(re.escape(literal), e.ro)]
    require(len(options) == 7, "capacity literal candidates")
    addr = base.literal(e, obj.data(8))
    loc, = [x for x, d in e.relative.items() if d == addr and e.tables[x-e.tb:x-e.tb+24] == obj.data(9)]
    e.data[unit, 9] = loc
    raw = obj.data(3)[11:]
    fmt, path, panic = obj.relocations(3)
    require(len(raw) == 25 and [(p-11, k, j, v, a) for p, k, (_, _, j, v), a in (fmt, path, panic)] ==
            [(3, 2, 7, 0, -4), (10, 2, 9, 0, -4), (21, 9, 0, 0, -4)], "capacity compiler fields")
    name = panic[2][0]
    slot = base.address(e, unit, name, 0, 0, 9)
    sites = []
    for va in sorted(v for v in e.frames if 0x1430000 <= v < 0x1460000):
        body = base.expected(e, va)
        for hit in re.finditer(re.escape(raw[:3]), body):
            p = hit.start()
            for option in options:
                fields = [[3, 2, "literal", option, -4], [10, 2, "Location", loc, -4], [21, 9, name, slot, -4]]
                if ray.apply(e, raw, va+p, fields) == body[p:p+len(raw)]:
                    sites.append([va, p, option, digest(body)])
    selected, = {x[2] for x in sites}
    require(len({x[0] for x in sites}) >= 3, "independent disjoint witnesses")
    e.data[unit, 7] = selected
    e.alts[selected] = [x for x in options if x != selected]
    e.report["capacity"] = dict(path=obj.data(8).decode(), location=loc, descriptor_hex=obj.data(9).hex(),
                                text=literal.decode(), options=options, selected=selected, panic_slot=slot,
                                inline_sha256=digest(raw), witnesses=sites)


def rebuild(args, tmp):
    e = load(args)
    data(e)
    proof = json.loads(db.checked(SYSTEM/"linked-comparison.json", PREFIX))
    prefix, *_ = proof["runs"]
    head = db.checked(SYSTEM/"linked-text.bin", proof["text_sha256"])[:prefix["bytes"]]
    start = prefix["first"]
    FIRST = prior.STOP
    require(start == 0x5caca20 and prefix["stop"] == FIRST and len(head) == FIRST-start, "adjacent system image")
    rows, covered, runs, code, text = [], [], [], bytearray(), bytearray()
    for unit, first, stop, indices in GROUPS:
        jobs = [(unit, i) for i in indices]
        layout, joined = [], bytearray()
        for u, i in jobs:
            row, body = link(e, u, i)
            va = row["start"]
            end = e.frames[va]["end"]
            layout.append(dict(start=va, end=end, offset=len(joined)))
            joined.extend(body)
            old = [r for r in e.old.values() if r["start"] < end and r["end"] > va]
            if old:
                r, = old
                require(r["start"] == va and r["end"] == end and
                        r["target_body_sha256"] == row["sha256"], "registry extent")
                before = r["source"]["body_sha256"]
                row.update(id=r["id"], length=len(body), component=r["component"], dependency=r["dependency"],
                           prior_sha256=before)
                if before == row["sha256"]:
                    require((u, i) in ((A, 11), (B, 23), (B, 25), (B, 27), (B, 29), (B, 31), (B, 37)), "prior reference")
                    row.update(status="previously_covered", offset=len(text)+va-(start if first == FIRST else first))
                    covered.append(row)
                    continue
                require(before == row["unlinked_sha256"], "original unlinked section "+str((u, i)))
                row.update(status="upgrade")
            else:
                sym = row["builds"][0]["symbol"]
                require("core" in sym, "new core method")
                row.update(id=f"node115-sysinfo-hash-{va:x}", end=end, status="new")
            row["offset"] = len(code)
            code.extend(body)
            rows.append(row)
        require([r["start"] for r in layout] == sorted(x for x in e.frames if first <= x < stop),
                "local FDE coverage")
        local = base.codec.uw.z.align_text(tmp, layout, joined, first)
        require(len(local) == stop-first and local == e.text[first-e.base:stop-e.base], "aligned local image")
        image = head+local if first == FIRST else local
        left = stop-len(image)
        methods = [x for x in e.frames if left <= x < stop]
        padding = len(image)-sum(e.frames[x]["end"]-x for x in methods)
        require(image == e.text[left-e.base:stop-e.base] and len(methods) ==
                len(layout)+(prefix["methods"] if first == FIRST else 0), "unmasked contiguous image")
        runs.append(dict(first=left, stop=stop, methods=len(methods), offset=len(text), bytes=len(image),
                         padding=padding, sha256=digest(image)))
        text.extend(image)
    require(len(rows) == 19 and len(covered) == 7, "complete cohort")
    aliases = []
    first = rows[0]
    build = first["builds"][0]
    raw = e.objects[A].data(3)
    for unit, obj in sorted(e.objects.items()):
        if not unit.startswith("sysinfo-"):
            continue
        for i, name in enumerate(obj.names):
            if name.startswith(".text.") and obj.data(i) == raw and obj.relocations(i) == e.objects[A].relocations(3):
                require(digest(ray.apply(e, raw, first["start"], build["fields"])) == first["sha256"],
                        "equivalent alias")
                aliases.append([unit, i, base.url.symbol(name[6:])])
    require(len(aliases) == 11, "equivalent deallocation helpers")
    aliases = dict(id=first["id"], start=first["start"], length=len(raw), offset=first["offset"],
                   linked_sha256=first["sha256"], possibilities=aliases)
    e.report.update(helpers=e.helpers, records=rows, previously_covered=covered, runs=runs,
                    aliases=aliases, prefix_sha256=PREFIX, code_bytes=len(code),
                    code_sha256=digest(code), text_sha256=digest(text))
    return {"linked-code.bin": code, "linked-text.bin": text,
            "linked-comparison.json": (json.dumps(e.report, separators=(",", ":"))+"\n").encode()}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ("registry", "latest", "target-dir", "crate", "snapshot"):
        parser.add_argument("--"+key, type=Path, required=True)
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
