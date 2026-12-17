"""Rebuild the Tokio signal driver group, including its ErrorKind jump table, for node 115."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import runpy
import struct
import tempfile
from types import SimpleNamespace

HERE = Path(__file__).resolve().parent
TIMER = HERE.parent/"RE-002-node115-tokio-timer-link"
SCRIPT = TIMER/"rebuild.py"
if sha256(SCRIPT.read_bytes()).hexdigest() != "514bbd2fb326de414ce6bde694e5117d5d17a18f7c5d2c4768b72d6e077e1fcd":
    raise ValueError("changed timer proof")
prior = SimpleNamespace(**runpy.run_path(str(SCRIPT)))
base, db, url, digest, require = prior.base, prior.db, prior.url, prior.digest, prior.require
TIMER_REPORT = "fbccd20257ae79f60182d38f521671737ace055c51d07ec1897f6044995f9588"
U, V, W = "timer8-3", "tokio-02", "parking_lot-0"
BLOCK = [(U, 3), (U, 19), (U, 26), (V, 42), (V, 44), (V, 46), (V, 48), (U, 97), (U, 102)]


def placement(e):
    record = json.loads(db.checked(TIMER/"linked-comparison.json", TIMER_REPORT))
    require(e.report["statics"] == record["statics"], "same static data")
    e.data["timer8-1", 349] = e.data[prior.C, 163]
    require(e.objects["timer8-1"].data(349) == e.objects[prior.C].data(163), "signal GLOBALS")
    o = e.objects[U]
    require(o.names[207] == ".rodata.cst16" and o.data(207)[:16] == b"EOF on self-pipe", "signal constant")
    e.data[U, 207] = base.literal(e, o.data(207)[:16])
    before = 0x5ce6df0
    for unit, i in BLOCK:
        obj = e.objects[unit]
        require(obj.sec[i][8] == 16 and before in base.options(e, unit, i), "contiguous object shapes")
        e.placed[unit, i] = before
        before = (before+len(obj.data(i))+15) & -16
    require(before == 0x5ce75b0 and sorted(a for a in e.frames if 0x5ce6df0 <= a < before)
            == [e.placed[key] for key in BLOCK], "all FDEs")
    # Bound the two slow RwLock methods by the following lock_bucket_checked.
    park = e.objects[W]
    source_order = [i for i, name in enumerate(park.names) if name.startswith(".text.")]
    require(source_order[:3] == [3, 6, 9], "parking_lot source order")
    top, = base.options(e, W, 9)
    witnesses = []
    for i in (6, 3):
        va, = [x for x in e.frames if (e.frames[x]["end"]+15) & -16 == top]
        raw = park.data(i)
        records = park.relocations(i)
        require(all(k in (2, 4, 9, 19, 22, 23) for _, k, _, _ in records), "lock relocation widths")
        skip = {x for p, k, _, _ in records for x in range(p-(4 if k == 19 else 3 if k == 22 else 0),
                                                          p+(12 if k == 19 else 4))}
        parts = [raw[j:j+10] for j in range(0, len(raw)-9, 11) if not any(k in skip for k in range(j, j+10))]
        scores = []
        for x in e.slots:
            if x in e.frames and abs(e.frames[x]["end"]-x-len(raw)) <= 1550:
                body = base.expected(e, x)
                score = sum(part in body for part in parts)
                if score:
                    scores.append((score, x))
        scores.sort(reverse=True)
        require(scores[0][1] == va and scores[0][0] > 2*scores[1][0], "RwLock fingerprint")
        slot, = e.slots[va]
        witnesses.append(dict(symbol=url.symbol(park.names[i]), va=va, next_va=top, slot=slot,
                              input_bytes=len(raw), target_bytes=e.frames[va]["end"]-va,
                              input_sha256=digest(raw), target_sha256=digest(base.expected(e, va)),
                              scores=scores[:6], samples=len(parts), omitted=sorted(skip)))
        e.placed[W, i] = top = va
    e.report["rwlocks"] = witnesses


def jump_table(e):
    obj = e.objects[U]
    raw = obj.data(5)
    require(len(raw) == 504 and raw == bytes(504), "source jump table")
    fields = []
    method = e.placed[U, 3]
    for n, (p, k, (_, _, j, v), add) in enumerate(obj.relocations(5)):
        require((p, k, j, v) == (4*n, 2, 3, 0), "PC32 .text fixup")
        fields.append((p, method, add))
    require(len(fields) == 126 and all(0 <= add-p < len(obj.data(3)) for p, _, add in fields),
            "jump table geometry")
    # Compare each independently generated first displacement in the
    # local Tokio literal region, then require every remaining field.
    choices = []
    lo, hi = 0x94c000, 0x94de00
    for a in range(lo, hi-len(raw)+1, 4):
        start = a-e.rb
        if struct.pack("<i", method+fields[0][2]-a) == e.ro[start:start+4]:
            table = db.prior.apply_pc32(raw, a, fields)
            if table == e.ro[start:start+len(raw)]:
                choices.append((a, table))
    (va, table), = choices
    controls = []
    for n, (p, dest, add) in enumerate(fields):
        alt = fields.copy()
        alt[n] = p, dest+1, add
        wrong = db.prior.apply_pc32(raw, va, alt)
        require(wrong != table, "changed switch target")
        controls.append([p, digest(wrong)])
    e.report["jump_table"] = dict(va=va, scope=[lo, hi], method=method, fields=fields, controls=controls,
                                  raw_sha256=digest(raw), sha256=digest(table))
    e.data[U, 5] = va
    return table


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
    if u == U and i == 102:
        a, b = [r["slot"] for r in e.report["rwlocks"]]
        swapped = [(p, {a:b, b:a}.get(dest, dest), add) for p, dest, add in fields]
        wrong = db.prior.apply_pc32(raw, va, swapped)
        require(wrong != code, "interchanged RwLock helpers")
        e.report["swap_sha256"] = digest(wrong)
    name = url.symbol(obj.names[i][6:].removeprefix("unlikely."))
    build = dict(unit=u, section_index=i, symbol=name, fields=details, controls=controls,
                 control_offset=controls[0][0], control_sha256=controls[0][1])
    dep = "rust-std" if i == 3 else "rust-core" if i == 26 else "vendored-crates"
    return dict(start=va, fde=e.frames[va]["fde"], component="foundation", dependency=dep, builds=[build],
                unlinked_sha256=digest(raw), sha256=digest(code),
                before_raw_equal_bytes=sum(a == b for a, b in zip(raw, code))), code


def rebuild(args, tmp):
    e = prior.load(args)
    prior.tables(e)
    placement(e)
    table = jump_table(e)
    rows, old_rows, layouts = [], [], []
    joined, image = bytearray(), bytearray()
    for u, i in BLOCK:
        rec, code = link(e, u, i)
        va = e.placed[u, i]
        end = e.frames[va]["end"]
        layouts.append(dict(start=va, end=end, offset=len(joined)))
        joined.extend(code)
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
            rec.update(id=f"node115-tokio-signal-{va:x}", end=end, status="new")
        rec["offset"] = len(image)
        image.extend(code)
        rows.append(rec)
    first, stop = 0x5ce6df0, 0x5ce75b0
    text = base.codec.uw.z.align_text(tmp, layouts, joined, first)
    require(text == e.text[first-e.base:stop-e.base], "full interval")
    report = {k:e.report[k] for k in ("statics", "jump_table", "rwlocks", "swap_sha256", "locations", "literals")}
    report.update(target_sha256=db.prior.TARGET, registry_sha256=base.REGISTRY, lock_sha256=base.LOCK,
                  timer_sha256=TIMER_REPORT, records=rows, previously_covered=old_rows, helpers=e.helpers,
                  code_sha256=digest(image), code_bytes=len(image), text_sha256=digest(text),
                  text_layout=dict(first=first, stop=stop, bytes=len(text), methods=len(BLOCK),
                                   padding=len(text)-len(joined), sha256=digest(text)))
    return {"linked-code.bin": image, "linked-text.bin": text, "jump-table.bin": table,
            "linked-comparison.json": (json.dumps(report, indent=2)+"\n").encode()}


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
