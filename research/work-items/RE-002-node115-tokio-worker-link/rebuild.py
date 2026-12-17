"""Link source-built Tokio worker methods against Linux x86-64 node 115."""
import argparse
from hashlib import sha256
import io
import itertools
import json
from pathlib import Path
import runpy
import struct
import subprocess
import tempfile
from types import SimpleNamespace

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
BASE = HERE.parent / "RE-002-node115-tokio-context-link"
SCRIPT = BASE / "rebuild.py"
CONTEXT = "ebf5f92a94594be4b205b0d706d0ead66c1f9d88396de8892a3b7606c37debf7"
if sha256(SCRIPT.read_bytes()).hexdigest() != "3882e9cddabc5ec7e36379d2fd9fe53ec671241f63de3ed98a49c6a50f509081":
    raise ValueError("changed context proof")
ctx = SimpleNamespace(**runpy.run_path(str(SCRIPT)))
db, prior, url, digest, require = ctx.db, ctx.prior, ctx.url, ctx.digest, ctx.require
U = "tokio-15"
FIRST = [3, 6, 9, 12, 15, 18, 21, 24, 27, 29, 32, 35, 38, 41, 44, 49, 51, 53, 55]
SECOND = [63, 66, 69, 72, 75, 79, 84]
SPECIAL = {(U, 63), (U, 84)}


def shape(e, u, i):
    obj = e.objects[u]
    raw = obj.data(i)
    fields = obj.relocations(i)
    require(all(k in (2, 4, 9, 22, 23) for p, k, sym, add in fields), "shape widths")
    skip = {j for p, k, sym, add in fields for j in range(p-(3 if k == 22 else 0), p+4)}
    choices = [a for a in e.by_length[len(raw)] if all(x == y or j in skip for j, (x, y) in
               enumerate(zip(raw, prior.expected(e, a))))]
    va, = choices
    e.report["tls_helpers"].append(dict(unit=u, section_index=i, va=va, input_sha256=digest(raw),
                                        target_sha256=digest(prior.expected(e, va)), omitted=sorted(skip)))
    e.placed[u, i] = va


def near(e, u, i, before):
    # Choose the best complete FDE by relocation-free 10-byte source fragments.
    # Require the unique best also to abut its independently placed source neighbor.
    obj = e.objects[u]
    raw = obj.data(i)
    require(all(k in (2, 4, 9) for _, k, _, _ in obj.relocations(i)), "chunk widths")
    skip = {x for p, _, _, _ in obj.relocations(i) for x in range(p, p+4)}
    parts = [raw[j:j+10] for j in range(len(raw)-9) if not any(x in skip for x in range(j, j+10))]
    hits = []
    for x, frame in e.frames.items():
        if 0x5cd0000 <= x < prior.STOP and abs(frame["end"]-x-len(raw)) < 320:
            body = prior.expected(e, x)
            score = sum(part in body for part in parts)
            if score:
                hits.append((score, x))
    hits.sort(reverse=True)
    score, va = hits[0]
    require(score > 30 and score > hits[1][0], "distinct fragments")
    text = [j for j, name in enumerate(obj.names) if name.startswith(".text.")]
    index = text.index(i)
    other = text[index-1 if before else index+1]
    neighbor, = prior.options(e, u, other)
    left, right = (neighbor, va) if before else (va, neighbor)
    require((e.frames[left]["end"]+15) & -16 == right, "adjacent source helper")
    e.placed[u, i] = va
    e.report["different_helpers"].append(dict(unit=u, section_index=i, va=va, neighbor=neighbor,
                              input_sha256=digest(raw), target_sha256=digest(prior.expected(e, va)),
                              input_bytes=len(raw), target_bytes=len(prior.expected(e, va)), scores=hits,
                              samples=len(parts), omitted=sorted(skip)))


def prepare(e):
    obj = e.objects[U]
    e.report.update(finite=[], tls_helpers=[], different_helpers=[], aliases={}, jemalloc={})
    e.alias = {}
    for first, seq in ((0x5ce9aa0, FIRST), (0x5ceb1b0, SECOND)):
        a = first
        for i in seq:
            require(obj.sec[i][8] == 16 and e.frames[a]["end"] == a+len(obj.data(i)), "worker extents")
            if (U, i) in SPECIAL:
                shape(e, U, i)
                require(e.placed[U, i] == a, "worker TLS shape")
            else:
                require(a in prior.options(e, U, i), "worker shape")
            e.placed[U, i] = a
            a = (e.frames[a]["end"]+15) & -16
        require([e.placed[U, j] for j in seq] == sorted(x for x in e.frames if first <= x < a), "all FDEs")
    shape(e, "std-0", 636)
    shape(e, "tokio-05", 44)
    near(e, "tokio-06", 108, True)
    near(e, "tokio-07", 95, False)
    # Three independently located queue methods. The GOT-addressed helper
    # immediately before push_back is a placement hypothesis, not a body proof.
    u = "tokio-08"
    right, = prior.options(e, u, 120)
    queue, = [r for r in e.old if "queue14Local" in r["label"] and "9push_back" in r["label"]
              and (r["end"]+15) & -16 == right]
    require(queue["target_body_sha256"] == digest(prior.expected(e, queue["start"])), "queue ledger")
    before, = [x for x in e.frames if (e.frames[x]["end"]+15) & -16 == queue["start"] and x in e.slots]
    require("push_overflow" in e.objects[u].names[108] and "push_back" in e.objects[u].names[117]
            and "steal_into" in e.objects[u].names[120], "queue source order")
    e.placed[u, 117] = queue["start"]
    e.placed[u, 108] = before
    e.report["queue"] = dict(previous=before, previous_sha256=digest(prior.expected(e, before)),
                             previous_input_sha256=digest(e.objects[u].data(108)), got=e.slots[before],
                             push_back=queue["start"], id=queue["id"], steal_into=right)
    # RawWakerVTable, its four actual method pointers and the GOT entry pointing to it.
    desired = [e.placed[U, j] for _, _, (_, _, j, _), _ in obj.relocations(90)]
    table, = [p for p, value in e.relative.items() if value == desired[0]
              and [e.relative.get(p+8*j) for j in range(4)] == desired]
    require(obj.data(90) == e.tables[table-e.tb:table+32-e.tb], "RawWakerVTable")
    slot, = e.slots[table]
    e.report["waker"] = dict(pos=table, slot=slot, methods=desired)
    e.data[U, 90] = slot
    e.data[U, 122] = prior.literal(e, obj.data(109)+obj.data(122))+len(obj.data(109))
    # Worker Locations form one contiguous group in source order.
    records = [i for i in range(95, 148) if obj.names[i].startswith(".data.rel.ro.") and len(obj.data(i)) == 24]
    loc = prior.location(e, U, records[0])
    for n, i in enumerate(records):
        x = loc+24*n
        size, line, column = struct.unpack_from("<QII", obj.data(i), 8)
        (p, k, (_, _, j, v), add), = obj.relocations(i)
        path = obj.data(j)[v+add:v+add+size]
        if b"/tokio-1.53.1/" in path:
            path = b"/home/ubuntu/hl/code_Mainnet/z_vendor/tokio/"+path.split(b"/tokio-1.53.1/")[1]
        file = prior.literal(e, path)
        require(k == 1 and not p and file == e.relative[x] and
                e.tables[x-e.tb:x+24-e.tb] == struct.pack("<QQII", 0, len(path), line, column),
                "Location group "+str(i))
        e.data[U, i] = x
        e.report["locations"].append([path.decode(), line, column, file, x, i])
    # Jemalloc external symbols from an already linked source proof.
    jem = json.loads(db.checked(HERE.parent/"RE-002-node115-jemalloc-source-link/linked-comparison.json", url.JEM))
    for sym in ("_rjem_mallocx", "_rjem_realloc", "_rjem_rallocx"):
        row, = [r for r in jem["records"] if r["builds"][0]["symbol"] == sym]
        require(row["sha256"] == digest(prior.expected(e, row["start"])), "jemalloc")
        slot, = e.slots[row["start"]]
        e.alias[sym] = slot
        e.report["jemalloc"][sym] = [row["start"], slot, row["sha256"]]


def resolve(e, u, s, j, v, k):
    if s in e.alias:
        require(k == 9, "GOT alias")
        return e.alias[s]
    if s.endswith("process5abort"):
        item = e.dispatch["abort"]
        require(item["got"] in e.slots[item["caller"]] and item["caller"] in prior.options(e, "std-0", 615, True),
                "abort binding")
        return item["got"]
    if (u, j) == (U, 78):
        require(k == 2 and v in (0, 8) and e.objects[u].names[j] == ".rodata.cst8", "cst8")
        return prior.literal(e, e.objects[u].data(j)[v:v+8])
    return ctx.resolve(e, u, s, j, v, k)


def finite(e, u, i, ambiguous, export=True):
    # Never include a method used to select a candidate in the credited set.
    obj = e.objects[u]
    raw = obj.data(i)
    va, = [a for a in prior.options(e, u, i) if 0x5cd0000 <= a < prior.STOP]
    sets, offsets, fields = {}, {}, []
    for p, k, (s, _, j, v), add in obj.relocations(i):
        require(k in (2, 4, 9) and add == -4, "witness field")
        key = (u, j) if j else e.definitions.get(s, ())[:2]
        if key not in ambiguous:
            fields.append((p, resolve(e, u, s, j, v, k), add))
            continue
        candidates = prior.options(e, *key, k == 9)
        if key[0].startswith("tokio-"):
            candidates = [a for a in candidates if 0x5cd0000 <= a < prior.STOP]
        if k == 9:
            candidates = [g for a in candidates for g in e.slots[a]]
        require(len(candidates) > 1, "distinct witnesses")
        identity = s or obj.names[j]
        sets[identity] = candidates
        offsets.setdefault(identity, []).append(p)
    trials = []
    for choice in itertools.product(*sets.values()):
        selected = fields+[(p, x, -4) for s, x in zip(sets, choice) for p in offsets[s]]
        code = db.prior.apply_pc32(raw, va, selected)
        trials.append([choice, digest(code), code == prior.expected(e, va)])
    chosen, = [values for values, _, equal in trials if equal]
    require(len(set(chosen)) == len(chosen), "distinct symbols")
    winners = fields+[(p, x, -4) for s, x in zip(sets, chosen) for p in offsets[s]]
    controls = []
    for n, (p, dest, add) in enumerate(winners):
        other = winners.copy()
        other[n] = p, dest+1, add
        wrong = db.prior.apply_pc32(raw, va, other)
        require(wrong != prior.expected(e, va), "witness shift")
        controls.append([p, digest(wrong)])
    if export:
        for s, x in zip(sets, chosen):
            if s in e.definitions and 9 in [k for p, k, (name, _, _, _), _ in obj.relocations(i) if name == s]:
                require(s not in e.alias, "no duplicate assignment")
                e.alias[s] = x
                e.report["aliases"][s] = [va, x]
    e.report["finite"].append(dict(unit=u, section_index=i, va=va, symbol=url.symbol(obj.names[i]),
                                  length=len(raw), unlinked_sha256=digest(raw),
                                  target_sha256=digest(prior.expected(e, va)), candidates=list(sets.values()),
                                  positions=list(offsets.values()), symbols=[s.split(".llvm.")[0] for s in sets], trials=trials,
                                  fields=sorted(winners), controls=controls, credit=False))


def witnesses(e):
    # Keep the full Rust symbol hashes for aliases sharing one input section.
    arc = ("tokio-07", 45)
    small, large = ("tokio-02", 42), ("tokio-02", 44)
    finite(e, "tokio-04", 31, {arc})
    finite(e, "tokio-05", 88, {small, ("tokio-05", 35)})
    finite(e, "tokio-08", 84, {small, ("tokio-08", 24)})
    finite(e, "tokio-09", 33, {small})
    finite(e, "tokio-09", 35, {large})
    finite(e, U, 79, {small, ("std-0", 190)})
    finite(e, "tokio-10", 152, {large})
    finite(e, "tokio-04", 114, {("tokio-06", 36)}, False)
    for key, count in ((arc, 3), (small, 5), (large, 3)):
        unit, sec = key
        symbols = [s for s, _, j, v in e.objects[unit].syms if s and j == sec and not v]
        va, = [a for a in prior.options(e, *key, True) if 0x5cd0000 <= a < prior.STOP]
        assigned = {e.alias[s] for s in symbols if s in e.alias}
        require(len(symbols) == len(e.slots[va]) == count and assigned.issubset(e.slots[va]), "alias inventory")
        if key == arc:
            require(assigned == set(e.slots[va]), "Arc coverage")
            continue
        name, = [s for s in symbols if s not in e.alias]
        slot, = set(e.slots[va])-assigned
        require(any(name == sym for _, _, (sym, _, _, _), _ in e.objects[U].relocations(72)), "worker alias")
        e.alias[name] = slot
        e.report["aliases"][name] = ["elimination", slot]
    e.report["worker_slots"] = [[p, name, e.alias[name]] for p, _, (name, _, _, _), _ in
                                e.objects[U].relocations(72) if "grow_one" in name and name in e.alias]
    require(len(e.report["worker_slots"]) == 3, "worker slot list")


def thread_current(e, tmp):
    # Retain the one CONTEXT access from the earlier Tokio verifier.
    e.jobs = [(U, 84, e.placed[U, 84])]
    ctx.tls(e, tmp)
    proof = json.loads(db.checked(BASE/"linked-comparison.json", CONTEXT))
    require(all(proof["tls"][k] == v for k, v in e.report["tls"].items()), "context TLS")
    std, obj = e.objects["std-0"], e.objects[U]
    tail = [i for i, name in enumerate(std.names) if name.startswith(".tbss.")][-2:]
    require(tail == [1294, 1322] and all((std.sec[i][5], std.sec[i][8]) == (8, 8) for i in tail),
            "std TLS tail")
    require(std.names[1294].endswith("thread7current7CURRENT") and
            std.names[1322].endswith("thread7current2id2ID"), "CURRENT and ID")
    tls, = [s for s in e.elf.iter_segments() if s["p_type"] == "PT_TLS"]
    require(e.elf.get_section_by_name(".tdata").data().startswith(std.data(1333)), "std DTORS")
    current = proof["tls"]["parker"]-sum(std.sec[i][5] for i in tail)
    (p, k, (name, _, _, _), add), = [r for r in obj.relocations(63) if r[1] == 22]
    require(e.definitions[name] == ("std-0", 1294, 0) and add == -4, "std CURRENT relaxation")
    # Compile every aligned adjacent pair once. A disjoint std::thread
    # initializer witness tests both placements before the worker is compared.
    init = std.data(636)
    first, second, third = std.relocations(636)[:3]
    require([(at, kind, sec, off) for at, kind, (_, _, sec, _), off in (first, second)] ==
            [(25, 22, 1294, -4), (40, 22, 1322, -4)] and third[0] == 56, "thread prefix")
    start = e.placed["std-0", 636]
    raw = init[:53]
    require(tls["p_filesz"]%8 == tls["p_memsz"]%8 == 0, "standard TLS geometry")
    offsets = list(range(tls["p_filesz"], tls["p_memsz"], 8))
    asm = f"""
.section .tdata,"awT",@progbits
.balign {tls["p_align"]}
.zero {tls["p_filesz"]}
.section .tbss,"awT",@nobits
"""
    for x in offsets:
        asm += f".type tls{x},@tls_object\ntls{x}:\n.zero 8\n"
    asm += ".text\n.globl _start\n_start:\n"
    source = bytearray()
    for x in offsets[:-1]:
        for begin, value in ((25, x), (40, x+8)):
            asm += f".reloc _start+{len(source)+begin}, R_X86_64_GOTTPOFF, tls{value}-4\n"
        source.extend(raw)
    worker = obj.data(63)[p-3:p+4]
    for x in offsets:
        asm += f".reloc _start+{len(source)+3}, R_X86_64_GOTTPOFF, tls{x}-4\n"
        source.extend(worker)
    (tmp/"fields").write_bytes(source)
    asm += '.incbin "fields"\n'
    linker = Path(subprocess.check_output(["rustc", "+1.95.0", "--print", "sysroot"], text=True).strip()) / \
             "lib/rustlib/x86_64-unknown-linux-gnu/bin/rust-lld"
    subprocess.run(["as", "--64", "-o", "tls.o"], input=asm, text=True, cwd=tmp, check=True)
    subprocess.run([linker, "-flavor", "gnu", "-pie", "tls.o", "-o", "linked"], cwd=tmp, check=True)
    elf = ELFFile(io.BytesIO((tmp/"linked").read_bytes()))
    segment, = [s for s in elf.iter_segments() if s["p_type"] == "PT_TLS"]
    require(all(segment[key] == tls[key] for key in ("p_filesz", "p_memsz", "p_align")), "TLS geometry")
    image = elf.get_section_by_name(".text").data()
    trials = []
    for n, x in enumerate(offsets[:-1]):
        prefix = image[53*n:53*(n+1)]
        require(all(int.from_bytes(prefix[k:k+4], "little", signed=True) == value-tls["p_memsz"]
                    for k, value in ((25, x), (40, x+8))), "init_current relaxation")
        trials.append([x, digest(prefix), prefix == prior.expected(e, start)[:53]])
    require([x for x, _, ok in trials if ok] == [current], "independent thread placement")
    loads = image[53*len(trials):]
    e.tls[e.placed[U, 63], p] = []
    for x in (current, current+8):
        q = 7*offsets.index(x)
        field = loads[q:q+7]
        require(int.from_bytes(field[-4:], "little", signed=True) == x-tls["p_memsz"], "CURRENT offset")
        e.tls[e.placed[U, 63], p].append(field)
    e.report["tls"].update(std_current=current, init_current=start, prefix_bytes=len(raw),
                           prefix_unlinked_sha256=digest(raw), prefix_trials=trials)


def link(e, u, i, va):
    obj = e.objects[u]
    raw = obj.data(i)
    body = bytearray(raw)
    tls_fields, fields, details = [], [], []
    for p, k, (sym, _, j, v), add in obj.relocations(i):
        if k in (22, 23):
            normal, negative = e.tls[va, p]
            start = p+4-len(normal)
            body[start:p+4] = normal
            tls_fields.append([p, k, add, normal.hex(), negative.hex()])
            continue
        require(k in (2, 4, 9) and add == -4, "regular field")
        dest = resolve(e, u, sym, j, v, k)
        fields.append((p, dest, add))
        details.append([p, k, url.symbol(sym or obj.names[j]), dest, add])
    code = db.prior.apply_pc32(body, va, fields)
    require(code == prior.expected(e, va), "complete method "+hex(va))
    controls = []
    for n, (p, dest, add) in enumerate(fields):
        alt = fields.copy()
        alt[n] = p, dest+1, add
        wrong = db.prior.apply_pc32(body, va, alt)
        require(wrong != prior.expected(e, va), "ordinary control")
        controls.append([p, digest(wrong)])
    for p, k, _, _, _ in tls_fields:
        variant = body.copy()
        wrong_field = e.tls[va, p][1]
        variant[p+4-len(wrong_field):p+4] = wrong_field
        wrong = db.prior.apply_pc32(variant, va, fields)
        require(wrong != prior.expected(e, va), "TLS control")
        controls.append([p, digest(wrong)])
    if i == 72:
        # Explicitly reject the original guess that consecutive grow_one
        # references necessarily imply consecutive slots.
        assignment = dict((p, dest) for p, dest, _ in fields)
        adjacent = assignment[1325]-8
        defer, = [r for r in e.report["finite"] if r["unit"] == "tokio-10" and r["section_index"] == 152]
        require(adjacent == dict((p, x) for p, x, _ in defer["fields"])[98], "rejected adjacency")
        alternative = [(p, adjacent if p == 1250 else x, a) for p, x, a in fields]
        wrong = db.prior.apply_pc32(raw, va, alternative)
        require(wrong != code, "slot adjacency")
        e.report["rejected_adjacency"] = dict(va=va, offset=1250, wrong=adjacent,
                                              chosen=assignment[1250], sha256=digest(wrong))
    symbol = url.symbol(obj.names[i][6:].removeprefix("unlikely."))
    build = dict(unit=u, section_index=i, symbol=symbol, fields=details, tls_fields=tls_fields,
                 controls=controls, control_offset=controls[0][0], control_sha256=controls[0][1])
    rec = dict(start=va, fde=e.frames[va]["fde"], component="foundation",
               dependency="rust-core" if symbol.startswith("_ZN4core") else "vendored-crates",
               builds=[build], sha256=digest(code), unlinked_sha256=digest(raw),
               before_raw_equal_bytes=sum(a == b for a, b in zip(raw, code)))
    return rec, code


def rebuild(args, tmp):
    e = ctx.load(args)
    prepare(e)
    thread_current(e, tmp)
    witnesses(e)
    rows, image, pieces = [], bytearray(), {}
    finite = {r["va"] for r in e.report["finite"]}
    for i in FIRST+SECOND:
        u = U
        va = e.placed[u, i]
        if va in finite:
            require(i == 79, "witness only")
            continue
        rec, code = link(e, u, i, va)
        end = e.frames[va]["end"]
        pieces[va] = code
        overlaps = [r for r in e.old if r["start"] < end and r["end"] > va]
        if overlaps:
            old, = overlaps
            require(old["start"] == va and old["end"] == end and old["target_body_sha256"] == digest(code),
                    "prior interval")
            rec.update(id=old["id"], length=end-va, component=old["component"], dependency=old["dependency"],
                       prior_sha256=old["source"]["body_sha256"], status="upgrade")
            require(rec["prior_sha256"] == digest(e.objects[u].data(i)) != digest(code), "prior section")
        else:
            rec.update(id=f"node115-tokio-worker-{va:x}", end=end, status="new")
        rec["offset"] = len(image)
        image.extend(code)
        rows.append(rec)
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
        full = prior.codec.uw.z.align_text(tmp, layout, joined, first)
        require(full == e.text[first-e.base:stop-e.base], "raw aligned run "+hex(first))
        run.update(offset=len(text), methods=len(layout), padding=len(full)-len(joined), sha256=digest(full))
        text.extend(full)
    e.report.update(target_sha256=db.prior.TARGET, registry_sha256=prior.REGISTRY, lock_sha256=prior.LOCK,
                    context_sha256=CONTEXT, records=rows, helpers=e.helpers, code_bytes=len(image),
                    code_sha256=digest(image), runs=runs, text_bytes=len(text), text_sha256=digest(text))
    return {"linked-code.bin": image, "linked-text.bin": text,
            "linked-comparison.json": (json.dumps(e.report, indent=2)+"\n").encode()}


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
