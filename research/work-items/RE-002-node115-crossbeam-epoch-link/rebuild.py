"""Link Crossbeam epoch reclamation, panic_unwind and std panic entries on Linux x86-64 node 115."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import re
import runpy
import struct
import tempfile
from types import SimpleNamespace

HERE = Path(__file__).resolve().parent
RAYON = HERE.parent/"RE-002-node115-rayon-link"
SCRIPT = RAYON/"rebuild.py"
if sha256(SCRIPT.read_bytes()).hexdigest() != "8b12e65a48e6285001a58e32eae584c7cd3c22c82c03969497c370ce89c2d597":
    raise ValueError("changed Rayon proof")
ray = SimpleNamespace(**runpy.run_path(str(SCRIPT)))
base, db, url, digest, require = ray.base, ray.db, ray.url, ray.digest, ray.require
PARKING = ray.rand.REPORTS["percent-parking"]
A, B, P, S = "crossbeam_epoch-0", "crossbeam_epoch-1", "panic_unwind-0", "std-0"
GROUPS = [
    (0x168aa30, 0x168be60, [(A, i) for i in (8, 16, 19, 21, 26, 28, 31, 34, 36, 38, 40, 42, 44, 51, 53)] +
     [(B, i) for i in (10, 7, 12, 25, 28, 30, 33)]),
    (0x5bb1800, 0x5bb1a60, [(P, i) for i in (3, 6, 9, 12, 14)]),
    (0x5c731f0, 0x5c73200, [(S, 74)]),
    (0x5c78360, 0x5c78390, [(S, i) for i in (218, 220, 222)]),
    (0x5c825b0, 0x5c827c0, [(S, i) for i in (372, 374, 377, 379, 382)]),
]


def load(args):
    e = ray.load(args)
    ray.globals_and_sysroot(e)
    e.report = dict(target_sha256=db.prior.TARGET, registry_sha256=ray.LEDGER, base_registry_sha256=base.REGISTRY,
                    lock_sha256=ray.LOCK, earlier_sha256=ray.EARLY, parking_sha256=PARKING,
                    archives=e.report["archives"], locations=[], literals=[], tables=[], alternatives=[])
    e.helpers = {}
    for first, stop, keys in GROUPS:
        cur = first
        starts = []
        for u, i in keys:
            obj = e.objects[u]
            require(obj.names[i].startswith(".text.") and obj.sec[i][8] == 16 and cur in base.options(e, u, i),
                    "complete source shape "+hex(cur))
            e.placed[u, i] = cur
            starts.append(cur)
            cur = (e.frames[cur]["end"]+15) & -16
        require(cur == stop and starts == sorted(x for x in e.frames if first <= x < stop), "full span")
    return e


def epoch(e):
    a, b = e.objects[A], e.objects[B]
    # Start from NO_OP's unique RELATIVE pointer, then validate every
    # byte and relocation of the adjacent source records in order.
    mark, = [p for p, value in e.relative.items() if value == e.placed[A, 21]]
    pos = mark-4*24
    for u, i in [(A, 56), (A, 60), (A, 62), (A, 64), (A, 66), (A, 68), (A, 70), (A, 72), (B, 51)]:
        if i in (66, 68):
            ray.rand.table(e, u, i, pos)
        else:
            ray.location(e, u, i, pos)
        pos += len(e.objects[u].data(i))
    lo, hi = e.openssl["openssl-probe"]["merge"]["bounds"]
    for u, i in ((A, 58), (B, 50)):
        obj = e.objects[u]
        require(obj.names[i] == ".rodata.cst8", "merged word")
        e.data[u, i], = [x for x in range(lo, hi+1, 8) if e.ro[x-e.rb:x-e.rb+8] == obj.data(i)]
    assertion = e.openssl["openssl-probe"]["assertion"]
    require(assertion["helper"] in base.options(e, "core-0", 3, True) and
            e.slots[assertion["helper"]] == [assertion["slot"]], "assertion formatter")
    e.placed["core-0", 3] = assertion["helper"]
    literal = base.literal(e, a.data(59))
    left = literal+len(a.data(59))
    pos = (left+7)&-8
    require("UNPROTECTED" in b.names[53] and b.sec[53][8] == 8 and
            e.ro[left-e.rb:pos-e.rb+8] == bytes(pos-left)+b.data(53), "aligned guard")
    slot, = e.slots[pos]
    neighbors = [e.placed[A, 36], e.placed[A, 28], e.placed[B, 30], e.placed[B, 33], pos, e.placed[B, 12]]
    require([e.relative[x] for x in range(slot-32, slot+16, 8)] == neighbors, "adjacent epoch GOT")
    e.data[B, 53] = slot
    e.report["epoch"] = dict(guard=pos, slot=slot, neighbors=neighbors, assertion=assertion,
                             words=[e.data[A, 58], e.data[B, 50]])


def panic(e):
    parking = json.loads(db.checked(ray.rand.packet("percent-parking")/"linked-comparison.json", PARKING))
    mark = b"RwLock reader count overflow"
    after, = [p for p, width, sha in parking["literals"] if width == len(mark) and sha == digest(mark)]
    obj = e.objects[P]
    require(obj.data(17) == bytes(1) and "CANARY" in obj.names[17] and
            e.ro[after-e.rb-1:after-e.rb+len(mark)] == obj.data(17)+mark, "pre-lock panic canary")
    e.data[P, 17] = after-1
    e.report["canary"] = [after-1, after, mark.decode()]
    # The three identical nine-byte wrapper shapes are distinguished by
    # the observed rust_oom slot in the middle and by source section order.
    old = {r["start"]: r for r in e.old}
    std = e.objects[S]
    center = e.placed[S, 220]
    require(old[center]["id"] == "node115-reserve-failure-5c78370" and "rust_oom" in old[center]["label"] and
            all(t in std.names[i] for i, t in ((218, "begin_panic"), (220, "rust_oom"), (222, "panic_handler"))),
            "three short backtraces")
    require(e.slots[center-16][0]+8 == e.slots[center][0] == e.slots[center+16][0]-8, "three consecutive slots")
    # Among two raw write_fmt candidates choose only the method after
    # the adjacent write_all_vectored and write_all sections for Stderr.
    writers = [0x5cad2d0, 0x5cad4a0]
    for i, va in zip((902, 904), writers):
        require(va in base.options(e, S, i) and "Stderr" in std.names[i] and "Stderr" in old[va]["label"],
                "stderr predecessor")
    write_opts = base.options(e, S, 906)
    write, = [x for x in write_opts if x == (old[writers[-1]]["end"]+15)&-16]
    e.placed[S, 906] = write
    next_va, = base.options(e, S, 76)
    drop_opts = base.options(e, S, 74)
    drop, = [x for x in drop_opts if (e.frames[x]["end"]+15)&-16 == next_va]
    require(drop == e.placed[S, 74] and old[next_va]["target_body_sha256"] ==
            old[next_va]["source"]["body_sha256"] == digest(base.expected(e, next_va)), "drop placement")
    e.report["helpers_by_order"] = dict(writers=writers, write=write, write_options=write_opts,
                                        drop=drop, drop_options=drop_opts, following=next_va)


def errors(e):
    std = e.objects[S]
    options = {}
    for i in (1280, 1501):
        source = std.data(i)
        (p, kind, (_, _, j, v), add), = std.relocations(i)
        require((p, kind) == (0, 1) and len(source) == 24, "error record")
        length, = struct.unpack_from("<Q", source, 8)
        word = std.data(j)[v+add:v+add+length]
        addresses = {m.start()+e.rb for m in re.finditer(re.escape(word), e.ro)}
        options[i] = sorted(a for a, ptr in e.relative.items() if ptr in addresses and
                            e.tables[a-e.tb:a-e.tb+24] == source)
    require([len(x) for x in options.values()] == [21, 17], "all source records")
    results = []
    for i in (374, 379):
        va = e.placed[S, i]
        for error in options[1280]:
            for loc in options[1501]:
                e.data[S, 1280], e.data[S, 1501] = error, loc
                fields = ray.fields_for(e, S, i)
                code = ray.apply(e, std.data(i), va, fields)
                results.append([i, error, loc, digest(code), code == base.expected(e, va)])
    e.choices = {}
    for i in (374, 379):
        chosen, = [(x, y) for j, x, y, _, ok in results if j != i and ok]
        e.choices[i] = chosen
    require(e.choices[374] == e.choices[379], "cross-check only against disjoint method")
    e.report["error_trials"] = results


def link(e, u, i):
    va = e.placed[u, i]
    obj = e.objects[u]
    raw = obj.data(i)
    if u == S and i in e.choices:
        e.data[S, 1280], e.data[S, 1501] = e.choices[i]
    fields = ray.fields_for(e, u, i)
    linked = ray.apply(e, raw, va, fields)
    require(linked == base.expected(e, va), "complete FDE "+hex(va))
    controls = []
    for n, (p, _, _, _, _) in enumerate(fields):
        moved = [x.copy() for x in fields]
        moved[n][3] += 1
        wrong = ray.apply(e, raw, va, moved)
        require(wrong != linked, "shifted field")
        controls.append([p, digest(wrong)])
    if not controls:
        require((u, i) == (A, 21) and len(raw) == 1, "NO_OP")
        wrong = bytes([raw[0]^1])
        require(wrong != linked, "byte mutation")
        controls.append([0, digest(wrong)])
    alternatives = []
    if u == P and i in (9, 12):
        canary = e.data[P, 17]
        alternatives += [(canary, canary+x) for x in (-1, 2)]
    if (u, i) == (S, 372):
        helpers = e.report["helpers_by_order"]
        for key in ("drop", "write"):
            alternatives.extend((helpers[key], x) for x in helpers[key+"_options"] if x != helpers[key])
    if (u, i) == (S, 377):
        current = e.slots[e.placed[S, 222]][0]
        alternatives.extend((current, e.slots[e.placed[S, j]][0]) for j in (218, 220))
    if any(f[3] == e.data[B, 53] for f in fields):
        alternatives.extend((e.data[B, 53], e.data[B, 53]+x) for x in (-8, 8))
    for selected, other in alternatives:
        trial = [[p, k, s, other if d == selected else d, add] for p, k, s, d, add in fields]
        wrong = ray.apply(e, raw, va, trial)
        require(wrong != linked, "alternate placement")
        e.report["alternatives"].append([va, selected, other, digest(wrong)])
    symbol = url.symbol(obj.names[i].removeprefix(".text.").removeprefix("unlikely."))
    build = dict(unit=u, section_index=i, symbol=symbol, fields=fields, controls=controls,
                 control_offset=controls[0][0], control_sha256=controls[0][1])
    dep = "rust-std" if u in (P, S) or (u, i) == (A, 40) else "vendored-crates"
    if (u, i) in ((A, 42), (S, 74)):
        dep = "rust-core"
    return dict(start=va, fde=e.frames[va]["fde"], component="foundation", dependency=dep, builds=[build],
                unlinked_sha256=digest(raw), sha256=digest(linked),
                before_raw_equal_bytes=sum(a == b for a, b in zip(raw, linked))), linked


def rebuild(args, tmp):
    e = load(args)
    epoch(e)
    panic(e)
    errors(e)
    rows, existing, linked = [], [], {}
    data, text = bytearray(), bytearray()
    for u, i in [key for _, _, keys in GROUPS for key in keys]:
        row, code = link(e, u, i)
        va = row["start"]
        end = e.frames[va]["end"]
        linked[va] = code
        matches = [r for r in e.old if r["start"] < end and r["end"] > va]
        if matches:
            prior, = matches
            require(prior["start"] == va and prior["end"] == end and prior["target_body_sha256"] == digest(code),
                    "ledger interval")
            row.update(id=prior["id"], length=end-va, component=prior["component"], dependency=prior["dependency"],
                       prior_sha256=prior["source"]["body_sha256"])
            if row["prior_sha256"] == row["sha256"]:
                existing.append(row)
                continue
            require(row["prior_sha256"] == row["unlinked_sha256"], "old section "+hex(va))
            row["status"] = "upgrade"
        else:
            label = "epoch" if u in (A, B) else "unwind"
            row.update(id=f"node115-{label}-{va:x}", end=end, status="new")
        row["offset"] = len(data)
        data.extend(code)
        rows.append(row)
    require(len(existing) == 5 and len(rows) == 31, "previously exact methods")
    runs = []
    for first, stop, _ in GROUPS:
        layout, joined = [], bytearray()
        for va in sorted(x for x in e.frames if first <= x < stop):
            end = e.frames[va]["end"]
            require(len(linked[va]) == end-va and not va%16, "adjacent FDE")
            layout.append(dict(start=va, end=end, offset=len(joined)))
            joined.extend(linked[va])
        block = base.codec.uw.z.align_text(tmp, layout, joined, first)
        require(block == e.text[first-e.base:stop-e.base], "aligned text")
        runs.append(dict(first=first, stop=stop, methods=len(layout), offset=len(text), bytes=len(block),
                         padding=len(block)-len(joined), sha256=digest(block)))
        text.extend(block)
    report = e.report
    report.update(helpers=e.helpers, records=rows, previously_covered=existing, runs=runs,
                  code_bytes=len(data), code_sha256=digest(data), text_sha256=digest(text))
    return {"linked-code.bin": data, "linked-text.bin": text,
            "linked-comparison.json": (json.dumps(report, indent=2)+"\n").encode()}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ("registry", "latest", "target-dir", "crate"):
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
