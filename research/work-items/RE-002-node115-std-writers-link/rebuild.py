"""Link std I/O formatters, error methods and filesystem closures on Linux x86-64 node 115."""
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
ROOT = HERE.parents[2]
EPOCH = HERE.parent/"RE-002-node115-crossbeam-epoch-link"
PROOF = "c93a9571d8e91fd5674f7fedef35f863d3e4f3371efe67a12de9e126e1027cf5"
S, L = "std-0", "libstd"
FIRST, STOP = 0x5caca20, 0x5cad7b0
SOURCE_SECTIONS = [873, 876, 877, 878, 882, 885, 887, 889, 2675, 2678, 2680, 2683, 891, 893,
                   896, 898, 900, 902, 904, 906, 895, 909, 911, 912, 913, 2723, 2725, 2731, 2733, 2735]
JOBS = [(L if i >= 2000 else S, i) for i in SOURCE_SECTIONS]
PRIOR = {
    "std-census/bodies.bin": "bd37a3ea1e0b98ab9ca75862409dd3daea9ca29e63f926626ab5e9e316eeed39",
    "std-table-link/linked-code.bin": "074980d774c10686c5fe9cd0ae4f32e78f282aa8309f3fcb39a66d0fd3127984",
    "sysroot-shared-bindings-link/linked-code.bin": "3bfb54bfff909dc5d36784f9dc81f39c548c35c673fb79b5024e7fa52d0bbfa1",
    "sysroot-call-link/linked-code.bin": "3640827d96640e850cd5d3241c4a2b445f15973bd514fe70bdf77f0c848d867c",
}


def load(args):
    e = ray.load(args)
    ray.globals_and_sysroot(e)
    e.old = {r["start"]: r for r in e.old}
    e.report = dict(target_sha256=db.prior.TARGET, registry_sha256=ray.LEDGER, base_registry_sha256=base.REGISTRY,
                    libstd_sha256=ray.LIBSTD, lock_sha256=ray.LOCK, previous_images=PRIOR,
                    prior_io_sha256=PROOF, locations=[], literals=[], tables=[], alternatives=[], closures=[])
    e.helpers = {}
    starts = sorted(a for a in e.frames if FIRST <= a < STOP)
    require(len(starts) == len(JOBS) == 30, "complete unwind sequence")
    cur = FIRST
    for (u, i), va in zip(JOBS, starts):
        obj = e.objects[u]
        require(obj.names[i].startswith(".text.") and obj.sec[i][8] == 16 and va in base.options(e, u, i)
                and cur == va, "candidate "+hex(va))
        e.placed[u, i] = va
        cur = (e.frames[va]["end"]+15)&-16
    require(cur == STOP, "entire interval")
    return e


def table(e, u, i, companion):
    # Resolve each formatter table through the write_char and write_fmt
    # method pair and verify all four dynamic relocations and the header.
    obj = e.objects[u]
    rel = obj.relocations(i)
    require([p for p, *_ in rel] == [0, 24, 32, 40] and rel[-1][2][2] == companion, "formatter table")
    char = rel[2][2][2]
    va = e.placed[u, companion]
    ptr, = [a-40 for a, dest in e.relative.items() if dest == va and
            e.relative.get(a-8) in base.options(e, u, char)]
    for p, k, (_, _, j, v), add in rel:
        method = e.relative[ptr+p]
        require((k, v, add) == (1, 0, 0) and method in base.options(e, u, j) and
                e.placed.setdefault((u, j), method) == method, "vtable helper")
    ray.rand.table(e, u, i, ptr)
    return ptr


def tables(e):
    positions = [table(e, u, i, c) for u, i, c in [(S, 976, 885), (S, 981, 889), (L, 2833, 2678),
                                                   (L, 2835, 2683), (S, 983, 893), (S, 1033, 900)]]
    require(positions[1:5] == [positions[0]+72+48*k for k in range(4)], "vtable order")
    ray.location(e, S, 979, positions[0]+48)
    # StringError and the writer dispatch slots independently distinguish
    # the tiny inherited methods and the same-size Vec and Stderr bodies.
    ptr, = [a for a, dest in e.relative.items() if dest == e.placed[S, 913]]
    order = [911, 913, 909, 911, 912]
    require([e.relative[ptr-8+8*n] for n in range(5)] == [e.placed[S, i] for i in order], "error methods")
    write, = [a for a, dest in e.relative.items() if dest == e.placed[S, 906]]
    require([e.relative[write-16+8*n] for n in range(3)] == [e.placed[S, i] for i in (904, 902, 906)]
            and e.relative[write+80] == e.placed[S, 873] and e.relative[write+136] == e.placed[S, 895],
            "writer ordering")
    e.report["dispatch"] = dict(error=ptr, stderr=write, vector=write+80, as_str=write+136)


def constants(e):
    std, lib = e.objects[S], e.objects[L]
    for keys in [[(S, 973), (S, 978), (S, 985)], [(S, i) for i in (1061, 1062, 1063, 1064)],
                 [(S, 1195), (L, 3153), (S, 1198), (S, 1201)]]:
        pos = base.literal(e, b"".join(e.objects[u].data(i) for u, i in keys))
        for u, i in keys:
            e.data[u, i] = pos
            pos += len(e.objects[u].data(i))
    # The default description ends just before an aligned length table.
    message = std.data(1503)
    after = base.literal(e, std.data(1504))
    pos, = [x for x in range(after-len(message)-7, after-len(message)+1) if
            e.ro[x-e.rb:after-e.rb] == message+bytes(after-x-len(message))]
    require(std.sec[1504][8] == 8 and pos+len(message) <= after and
            e.ro[pos-e.rb-6:pos-e.rb] == lib.data(3903) == b"status", "description and status")
    e.data[S, 1503] = pos
    # The three I/O locations appear four times. Only the group inside
    # this unit's table block, before stderr, follows the reentrant lock.
    write = e.report["dispatch"]["stderr"]
    left = e.data[S, 1033]
    word = std.data(1199)
    size = struct.unpack_from("<Q", word, 8)[0]
    (p, k, (_, _, j, v), add), = std.relocations(1199)
    path = base.literal(e, std.data(j)[v+add:v+add+size])
    start, = [x for x, y in e.relative.items() if left < x < write and y == path and
              e.tables[x-e.tb:x-e.tb+24] == word]
    for n, i in enumerate((1199, 1202, 1204)):
        ray.location(e, S, i, start+24*n)
    # Independent error handlers in the panic packet selected both shared
    # records in separate all-pairs trials.
    proof = json.loads(db.checked(EPOCH/"linked-comparison.json", PROOF))
    used = [(i, a, b) for i, a, b, _, ok in proof["error_trials"] if ok]
    require([i for i, _, _ in used] == [374, 379], "two panic consumers")
    (a, b), = {(a, b) for _, a, b in used}
    for i, x in ((1280, a), (1501, b)):
        (p, k, (_, _, j, v), add), = std.relocations(i)
        size = struct.unpack_from("<Q", std.data(i), 8)[0]
        ptr = e.relative[x]
        require(std.data(i) == e.tables[x-e.tb:x-e.tb+24] and
                std.data(j)[v+add:v+add+size] == e.ro[ptr-e.rb:ptr-e.rb+size], "panic I/O records")
        e.data[S, i] = x
    e.report["error_witnesses"] = used


def closures(e):
    lib = e.objects[L]
    for i, va in [(1478, 0x5c9f510), (1495, 0x5c9f5c0), (1541, 0x5ca0ef0)]:
        row = e.old[va]
        expected = row["source"]["body_sha256"]
        if i == 1541:
            require(base.options(e, L, i) == [va] and digest(lib.data(i)) == expected, "unique helper")
        else:
            require(expected == row["target_body_sha256"], "linked helper")
        require(lib.names[i].removeprefix(".text.") in row["label"] and
                row["target_body_sha256"] == digest(base.expected(e, va)),
                "previous sysroot function")
        e.placed[L, i] = va
        e.report["closures"].append([i, row["id"], va, row["target_body_sha256"]])
    # The three original sysroot methods have identical code outside
    # relocation data, including the old chroot candidate's raw hash.
    trials = []
    va = e.placed[L, 2731]
    for i in (515, 2729, 2731):
        require(lib.data(i) == lib.data(2731), "identical source skeleton")
        name = lib.relocations(i)[0][2][0]
        row = dict(section=i, symbol=url.symbol(lib.names[i]), import_name=name)
        if name in e.dynamic:
            fields = ray.fields_for(e, L, i)
            code = ray.apply(e, lib.data(i), va, fields)
            row.update(fields=fields, sha256=digest(code), equal=code == base.expected(e, va))
        else:
            row.update(absent_import=True, equal=False)
        trials.append(row)
    require([t["import_name"] for t in trials if t["equal"]] == ["unlink"], "unique Unix closure")
    e.report["same_shape"] = trials


def link(e, u, i):
    va = e.placed[u, i]
    obj = e.objects[u]
    raw = obj.data(i)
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
        require(i in (895, 911, 912), "short unrelocated methods")
        wrong = bytes([raw[0]^1])+raw[1:]
        require(wrong != linked, "byte mutation")
        controls.append([0, digest(wrong)])
    alternatives = []
    for _, _, _, _, _, _, selected, choices in e.report["locations"]:
        if any(x[3] == selected for x in fields):
            alternatives.extend((selected, x) for x in choices if x != selected)
    for _, _, selected, _, _ in e.report["tables"]:
        if any(x[3] == selected for x in fields):
            alternatives.extend((selected, x) for _, _, x, _, _ in e.report["tables"] if x != selected)
    if i in (2723, 2733):
        a, b = e.placed[L, 1478], e.placed[L, 1495]
        alternatives.append((a, b) if i == 2723 else (b, a))
    if u == S:
        for j in (978, 1061, 1198, 1201, 1503):
            selected = e.data[u, j]
            if not any(x[3] == selected for x in fields):
                continue
            options = [x.start()+e.rb for x in re.finditer(re.escape(obj.data(j)), e.ro)]
            alternatives.extend((selected, x) for x in options if x != selected)
    for selected, other in alternatives:
        trial = [[p, k, s, other if d == selected else d, add] for p, k, s, d, add in fields]
        wrong = ray.apply(e, raw, va, trial)
        require(wrong != linked, "alternate placement")
        e.report["alternatives"].append([va, selected, other, digest(wrong)])
    symbol = url.symbol(obj.names[i].removeprefix(".text.").removeprefix("unlikely."))
    build = dict(unit=u, section_index=i, symbol=symbol, fields=fields, controls=controls,
                 control_offset=controls[0][0], control_sha256=controls[0][1])
    dep = "rust-alloc" if i in (900, 909, 911, 912, 913) else "rust-std"
    return dict(start=va, fde=e.frames[va]["fde"], component="foundation", dependency=dep, builds=[build],
                unlinked_sha256=digest(raw), sha256=digest(linked),
                before_raw_equal_bytes=sum(a == b for a, b in zip(raw, linked))), linked


def rebuild(args, tmp):
    e = load(args)
    tables(e)
    constants(e)
    closures(e)
    rows, existing, linked = [], [], {}
    data, text = bytearray(), bytearray()
    inputs = {"research/work-items/RE-002-node115-"+p: db.checked(ROOT/("research/work-items/RE-002-node115-"+p), h)
              for p, h in PRIOR.items()}
    for u, i in JOBS:
        va = e.placed[u, i]
        end = e.frames[va]["end"]
        matches = [r for r in e.old.values() if r["start"] < end and r["end"] > va]
        if matches:
            old, = matches
            require(old["start"] == va and old["end"] == end and
                    old["target_body_sha256"] == digest(base.expected(e, va)), "ledger interval")
            source = old["source"]
            if source["body_sha256"] == old["target_body_sha256"]:
                offset = source["offset"]
                code = inputs[source["path"]][offset:offset+end-va]
                require(digest(code) == source["body_sha256"] and code == base.expected(e, va), "prior body")
                existing.append(dict(id=old["id"], start=va, length=end-va, sha256=digest(code),
                                     path=source["path"], offset=offset))
                linked[va] = code
                continue
        row, code = link(e, u, i)
        linked[va] = code
        if matches:
            require(source["body_sha256"] == row["unlinked_sha256"], "prior unlinked section")
            row.update(id=old["id"], length=end-va, component=old["component"], dependency=old["dependency"],
                       prior_sha256=source["body_sha256"], status="upgrade")
        else:
            row.update(id=f"node115-writer-{va:x}", end=end, status="new")
        row["offset"] = len(data)
        data.extend(code)
        rows.append(row)
    require(len(existing) == 11 and len(rows) == 19, "previously exact methods")
    runs = []
    for first, stop in [(FIRST, STOP)]:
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
