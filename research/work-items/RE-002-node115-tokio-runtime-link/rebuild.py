"""Build the Tokio runtime probe and statically check complete methods on Linux x86-64 node 115."""
import argparse
from collections import defaultdict
from hashlib import sha256
import io
import json
from pathlib import Path
import runpy
import struct
import subprocess
import tempfile
import tarfile
import tomllib
from types import SimpleNamespace

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
CODEC = HERE.parent / "RE-002-node115-tokio-codec-link"
SCRIPT = CODEC/"rebuild.py"
if sha256(SCRIPT.read_bytes()).hexdigest() != "bcc8bb97f5d9b2fd8a14447d12a03b5ef908111034813c3bae8e31400afe93bd":
    raise ValueError("changed helper proof")
codec = SimpleNamespace(**runpy.run_path(str(SCRIPT)))
db, url, digest, require = codec.db, codec.url, codec.digest, codec.require
LOCK = "7d3680060754d3b9a01b74776e783735ea40f9cd25d6fcdcd687cc0f263626a5"
REGISTRY = "155cee5df4bcddae38c3948b17ba17ead1ed02f19f5b93f3b72230eea40a92b1"
DISPATCH = "0b5b2d76a515907555965888a83d899667dfde99a19167679af5d3cefc702af9"
START, STOP = 0x5cfc2a0, 0x5cfeea0
BLOCKS = [(START, [("10", 149), ("10", 152)]),
          (0x5cfc6f0, [("10", 9), ("06", 3), ("06", 6), ("06", 9), ("06", 12), ("06", 18),
                       ("06", 21), ("06", 24), ("06", 27), ("08", 69), ("06", 61), ("06", 66),
                       ("04", 61), ("04", 64), ("06", 80), ("06", 82), ("06", 92), ("06", 95),
                       ("06", 98), ("06", 101), ("06", 104)]),
          (0x5cfe0f0, [("04", 102), ("06", 140), ("06", 137), ("04", 110),
                       ("07", 128), ("04", 114), ("08", 129), ("06", 158)])]


def load(args):
    e = SimpleNamespace(objects={}, definitions={}, placed={}, report={}, slots=defaultdict(list), dynamic={},
                        helpers={}, by_length=defaultdict(list), data={}, files={}, methods={})
    lock = tomllib.loads(db.checked(HERE/"probe/Cargo.lock", LOCK).decode())
    e.dispatch = json.loads(db.checked(HERE.parent/"RE-002-node115-tracing-dispatch-link/linked-comparison.json", DISPATCH))
    pkg, = [p for p in lock["package"] if p["name"] == "tokio"]
    archive = db.checked(args.crate, pkg["checksum"])
    stem = pkg["name"]+"-"+pkg["version"]+"/"
    with tarfile.open(fileobj=io.BytesIO(archive)) as tar:
        require(tar.extractfile(stem+"LICENSE").read() == (HERE/"TOKIO-LICENSE").read_bytes(), "license")
        for member in tar.getmembers():
            if member.name.startswith(stem+"src/") and member.name.endswith(".rs"):
                e.files[member.name[len(stem):]] = tar.extractfile(member).read().splitlines()
    e.report["tokio_archive_sha256"] = digest(archive)
    rows = json.loads(db.checked(args.registry, REGISTRY))["windows"]
    e.old = [r for r in rows if r["target"] == "node115" and r["start"] < STOP and r["end"] > START]
    d = args.target_dir/"x86_64-unknown-linux-gnu/release/deps"
    for path in sorted(d.glob("parkprobe-*.rcgu.o.rcgu.o")):
        name = path.name.split(".")[1].split("-")[0]
        if name not in ("tokio", "std", "core", "alloc", "parking_lot", "parking_lot_core", "mio"):
            continue
        unit = name+"-"+path.name.split("-cgu.")[-1].split(".")[0]
        require(unit not in e.objects, "mixed builds")
        obj = e.objects[unit] = db.Object(path.read_bytes())
        for sym, _, i, v in obj.syms:
            if i and i < len(obj.names) and sym:
                e.definitions[sym] = unit, i, v
    node = db.checked(db.ROOT / "artifacts/node/115/hl-node", db.prior.TARGET)
    e.frames = {r["start"]: r for r in db.prior.fde_extents(node)[1] if r["section"] == ".text"}
    elf = e.elf = ELFFile(io.BytesIO(node))
    for name, area, base in [(".text", "text", "base"), (".rodata", "ro", "rb"), (".data.rel.ro", "tables", "tb")]:
        sec = elf.get_section_by_name(name)
        setattr(e, area, sec.data())
        setattr(e, base, sec["sh_addr"])
    lo, hi = db.bounds(elf, ".got")
    e.relative = {}
    dyn = elf.get_section_by_name(".dynsym")
    for r in elf.get_section_by_name(".rela.dyn").iter_relocations():
        p = r["r_offset"]
        if r["r_info_type"] == 8:
            e.relative[p] = r["r_addend"]
            if lo <= p < hi:
                e.slots[r["r_addend"]].append(p)
        elif r["r_info_type"] == 6:
            e.dynamic[dyn.get_symbol(r["r_info_sym"]).name] = p
    jumps = [dyn.get_symbol(r["r_info_sym"]).name for r in elf.get_section_by_name(".rela.plt").iter_relocations()]
    e.unwind = db.bounds(elf, ".plt")[0]+16*(jumps.index("_Unwind_Resume")+1)
    return e


def expected(e, va):
    return e.text[va-e.base:e.frames[va]["end"]-e.base]


def options(e, unit, i, via_got=False):
    obj = e.objects[unit]
    scope = e.by_length[len(obj.data(i))]
    return sorted(url.candidates(e, obj, i, (x for x in scope if not via_got or x in e.slots)))


def place(e):
    for va, r in e.frames.items():
        e.by_length[r["end"]-va].append(va)
    for start, sequence in BLOCKS:
        cursor = start
        for num, i in sequence:
            unit = "tokio-"+num
            obj = e.objects[unit]
            require(obj.sec[i][8] == 16 and obj.names[i].startswith(".text."), "source text")
            cursor = (cursor+15) & -16
            raw = obj.data(i)
            require(e.frames[cursor]["end"] == cursor+len(raw), "extent "+hex(cursor))
            if (unit, i) not in (("tokio-10", 9), ("tokio-06", 92)):
                require(cursor in options(e, unit, i), "source shape "+hex(cursor))
            e.methods[unit, i] = cursor
            cursor += len(raw)
    e.placed.update(e.methods)
    start = e.methods["tokio-06", 104]
    obj = e.objects["tokio-06"]
    desired = [e.methods["tokio-06", sym[2]] for _, _, sym, _ in obj.relocations(188)]
    table, = [p for p, x in e.relative.items() if x == start and
              [e.relative.get(p+8*n) for n in range(4)] == desired]
    require(len(obj.data(188)) == 32 and obj.data(188) == e.tables[table-e.tb:table-e.tb+32], "waker")
    e.data["tokio-06", 188] = table
    e.report["waker"] = [table, desired]
    # Bracket two helpers whose own input sections differ, independently of all Tokio calls.
    gaps = []
    for u, i, previous, following in [("parking_lot-4", 5, ("parking_lot-4", 3), ("parking_lot_core-0", 3)),
                                       ("parking_lot-1", 7, ("parking_lot-1", 5), ("parking_lot-1", 10))]:
        obj = e.objects[u]
        text = [j for j, name in enumerate(obj.names) if name.startswith(".text.")]
        require(text[text.index(i)-1] == previous[1] and
                (text[-1] == i if following[0] != u else text[text.index(i)+1] == following[1]), "source order")
        lo, = options(e, *previous)
        hi, = options(e, *following)
        va, = [a for a in e.frames if lo < a < hi]
        require((e.frames[lo]["end"]+15) & -16 == va and (e.frames[va]["end"]+15) & -16 == hi, "one FDE")
        slot, = e.slots[va]
        e.placed[u, i] = va
        gaps.append(dict(symbol=url.symbol(obj.names[i]), first=lo, next=hi, va=va, got=slot,
                         input_bytes=len(obj.data(i)), target_bytes=len(expected(e, va)),
                         input_sha256=digest(obj.data(i)), target_sha256=digest(expected(e, va))))
    e.report["bracketed_helpers"] = gaps
    e.report["locations"] = []
    e.report["literals"] = []
    # Check the target source coordinates against the independently archived source.
    metadata = []
    prefix = b"/home/ubuntu/hl/code_Mainnet/z_vendor/tokio/"
    for file, line, column, token in [
            ("src/runtime/scheduler/multi_thread/worker.rs", 557, 25, b"cx.expect_multi_thread"),
            ("src/runtime/scheduler/multi_thread/worker.rs", 1356, 49, b"borrow_mut"),
            ("src/runtime/scheduler/current_thread/mod.rs", 916, 36, b"expect_current_thread"),
            ("src/runtime/io/scheduled_io.rs", 524, 42, b"unwrap")]:
        path = prefix+file.encode()
        dest = literal(e, path)
        require(token in e.files[file][line-1], "source token")
        raw = struct.pack("<QQII", 0, len(path), line, column)
        choices = sorted(p for p, value in e.relative.items() if value == dest and
                         e.tables[p-e.tb:p-e.tb+24] == raw)
        require(choices, "source coordinate")
        metadata.append([file, line, column, choices])
    e.report["coordinates"] = metadata


def literal(e, data, unique=True):
    if unique:
        require(e.ro.count(data) == 1, "literal "+str(data[:37]))
    pos = e.rb+e.ro.index(data)
    e.report["literals"].append([pos, len(data), digest(data)])
    return pos


def location(e, u, i):
    obj = e.objects[u]
    n, line, col = struct.unpack_from("<QII", obj.data(i), 8)
    (p, k, (_, _, j, v), add), = obj.relocations(i)
    require(p == 0 and k == 1, "location pointer")
    path = obj.data(j)[v+add:v+add+n]
    if b"/tokio-1.53.1/" in path:
        source = path.split(b"/tokio-1.53.1/")[1]
        require(len(e.files[source.decode()][line-1]) >= col, "archive location")
        path = b"/home/ubuntu/hl/code_Mainnet/z_vendor/tokio/"+source
    else:
        require(path.startswith(b"/rustc/"), "sysroot")
    file = literal(e, path)
    fields = struct.pack("<QQII", 0, len(path), line, col)
    choices = [x for x, a in e.relative.items() if a == file and
               e.tables[x-e.tb:x-e.tb+24] == fields]
    table = e.data["tokio-06", 188]
    if path.endswith(b"/util/wake_list.rs"):
        # Two consecutive locations immediately precede the park.rs pair and RawWakerVTable.
        va = table-24*(39-line)
        require(line in (35, 36) and va in choices, "wake list group")
    else:
        va, = [x for x in choices if table-0x1f00 <= x < table+0x128]
    e.report["locations"].append([path.decode(), line, col, file, va, len(choices)])
    return va


def constants(e):
    # Anchor the last Tokio literals at the already authenticated codec group.
    left = json.loads(db.checked(CODEC/"linked-comparison.json",
                                "ca6ab45313741515ee0aaa886991833516bd8f4f5746bff161070f7dd6866097"))
    o = e.objects["tokio-06"]
    run = o.data(163)+o.data(196)+o.data(211)
    first = literal(e, run)
    last = left["literals"]["first"]-len(o.data(216))
    require(first+len(run)+25 == last and e.ro[last-e.rb:last-e.rb+len(o.data(216))] == o.data(216),
            "preceding literals")
    e.data["tokio-06", 196] = first+len(o.data(163))
    e.data["tokio-06", 216] = last
    row, = [r for r in left["previously_covered"] if r["start"] == left["text_layout"]["first"]]
    digits = row["builds"][0]["fields"][0][3]
    require(e.ro[digits-e.rb:digits-e.rb+200] == e.objects["core-0"].data(248), "digits")
    e.data["core-0", 248] = digits
    # Preserve the rejected table after the blocking-scheduler record.
    o = e.objects["tokio-13"]
    previous = location(e, "tokio-13", 64)
    pos = previous+72
    message = b"failed to write whole buffer"
    start = e.relative[previous+24]
    require(e.ro[start-e.rb:start-e.rb+len(message)] == message and
            e.tables[previous+24-e.tb:pos-e.tb] == struct.pack("<QQQQQII", 0, len(message), 23, 0, 73, 1881, 36),
            "intervening std io records")
    require(e.tables[pos-e.tb:pos-e.tb+32] == o.data(66), "error table")
    drop, debug = e.relative[pos], e.relative[pos+24]
    require(drop in options(e, "tokio-13", 25) and debug in options(e, "std-0", 727), "error methods")
    # The same error table was emitted repeatedly. Select the last instance
    # preceding the UnixStream failure location, in section order.
    alternate = pos, drop
    end = location(e, "tokio-13", 90)
    choices = sorted(p-24 for p, value in e.relative.items() if value == debug and
                     end-0x800 < p < end and e.relative.get(p-24) in options(e, "tokio-13", 25)
                     and e.tables[p-24-e.tb:p+8-e.tb] == o.data(66))
    pos = max(choices)
    drop = e.relative[pos]
    e.report["error_alternative"] = list(alternate)
    e.placed["tokio-13", 25] = drop
    e.data["tokio-13", 66] = pos
    e.report["error"] = dict(unix=end, candidates=choices, pos=pos, drop=drop, debug=debug)


def borrowed(e):
    core = e.objects["core-0"]
    require("panic_already_borrowed" in core.names[57] and core.data(223).startswith(b"\xc0\0"), "borrow panic")
    display, = options(e, "core-0", 191, True)
    panic, = options(e, "core-0", 84, True)
    display_slot, = e.slots[display]
    panic_slot, = e.slots[panic]
    tag = e.dispatch["borrow"]["fields"][1][1]
    require(e.ro[tag-e.rb:tag-e.rb+2] == b"\xc0\0", "formatter tag")
    fields = [(22, display_slot, -4), (33, tag, -4), (43, panic_slot, -4)]
    choices = options(e, "core-0", 57, True)
    va, = [x for x in choices if db.prior.apply_pc32(core.data(57), x, fields) == expected(e, x)]
    e.placed["core-0", 57] = va
    e.report["borrow"] = dict(choices=choices, chosen=va, fields=fields)


def address(e, unit, sym, j, v, k):
    if sym.endswith("linux_like8register"):
        record = e.dispatch["registration"]
        require(digest(expected(e, record["va"])) == record["sha256"] and
                e.relative[record["slot"]] == record["va"], "TLS registration")
        return record["slot"]
    if not j and sym in e.dynamic:
        return e.dynamic[sym]
    if sym == "_Unwind_Resume":
        return e.unwind
    if "num3impjNtB9_7Display3fmt" in sym:
        proof = json.loads(db.checked(HERE.parent/"RE-002-node115-url-text-link/linked-comparison.json", codec.DIGITS))
        witnesses = [[r["start"], f[3]] for r in proof["records"] for build in r["builds"]
                     for f in build["fields"] if f[1] == 9 and f[2] == sym]
        slot, = {s for _, s in witnesses}
        u, i, _ = e.definitions[sym]
        va, = options(e, u, i, True)
        require(slot in e.slots[va] and len(e.slots[va]) == 2, "usize Display GOT alias")
        e.helpers["usize_display"] = dict(chosen=va, dest=slot, choices=e.slots[va], witnesses=witnesses)
        return slot
    if sym == "_rjem_sdallocx":
        return e.dispatch["got"][sym]
    if sym == "_rjem_malloc" or sym.endswith(("18handle_alloc_error", "panic_const_sub_overflow")):
        return codec.helper(e, sym, k)
    u, i, value = (unit, j, v) if j else e.definitions[sym]
    key = u, i
    o = e.objects[u]
    if key in e.data:
        require(not value, "constant offset")
        return e.data[key]
    if o.names[i].startswith(".data.rel.ro."):
        e.data[key] = location(e, u, i)
        return e.data[key]
    if o.names[i].startswith(".rodata."):
        data = o.data(i)[value:]
        if o.names[i] == ".rodata.str1.1":
            data = data[:data.index(b"\0")+1]
        return literal(e, data)
    if key not in e.placed:
        choices = options(e, u, i, k == 9)
        selected = choices
        if len(choices) > 1 and u.startswith("tokio-"):
            selected = [x for x in choices if 0x5cdf000 <= x < 0x5cfeea0]
            if key == ("tokio-07", 124):
                selected = [x for x in selected if x not in e.slots]
        require(len(selected) == 1, f"helper {key} {selected}")
        e.placed[key] = selected[0]
        e.helpers[u+":"+str(i)] = dict(choices=choices, chosen=selected[0], symbol=url.symbol(o.names[i]))
    dest = e.placed[key]+value
    if k == 9:
        dest, = e.slots[dest]
    return dest


def grow(e):
    # Three GOT entries address the same body. A separate VecDeque::grow
    # instantiation uses this exact symbol and dynamic memmove and memcpy imports.
    obj = e.objects["tokio-09"]
    raw = obj.data(35)
    (p, k, (name, _, _, _), add), *other = obj.relocations(35)
    require(e.definitions[name] == ("tokio-02", 44, 0) and k == 9 and add == -4 and
            len(other) == 2 and [sym[0] for _, _, sym, _ in other] == ["memmove", "memcpy"], "grow witness")
    va, = [x for x in options(e, "tokio-02", 44, True) if 0x5cdf000 <= x < STOP]
    candidates = e.slots[va]
    require(len(candidates) == 3, "grow slots")
    trials = []
    for x in options(e, "tokio-09", 35):
        for slot in candidates:
            fields = [(p, slot, add)]+[(q, e.dynamic[sym[0]], delta) for q, _, sym, delta in other]
            if db.prior.apply_pc32(raw, x, fields) == expected(e, x):
                trials.append([x, slot])
    witness, = [[x, slot] for x, slot in trials if 0x5cdf000 <= x < STOP]
    other_name = e.objects["tokio-10"].relocations(152)[0][2][0]
    require(other_name != name and e.definitions[other_name] == e.definitions[name], "distinct aliases")
    e.report["grow"] = dict(helper=va, slots=candidates, matches=trials, witness=witness)


def tls(e, tmp):
    segment, = [s for s in e.elf.iter_segments() if s["p_type"] == "PT_TLS"]
    obj = e.objects["tokio-10"]
    data = e.elf.get_section_by_name(".tdata").data()
    value = obj.data(274)
    require(len(value) == 80 and data.count(value) == 1, "Tokio context")
    index = data.index(value)
    pos, kind, (name, _, j, v), delta = obj.relocations(9)[0]
    require((pos, kind, j, v, delta) == (7, 22, 274, 0, -4) and "CONTEXT" in name, "GOTTPOFF")
    source = obj.data(9)[pos-3:pos+4]
    (tmp/"value").write_bytes(value)
    (tmp/"load").write_bytes(source)
    linker = Path(subprocess.check_output(["rustc", "+1.95.0", "--print", "sysroot"], text=True).strip()) / \
             "lib/rustlib/x86_64-unknown-linux-gnu/bin/rust-lld"
    out = []
    for off in (index, index+8):
        asm = f"""
.section .tdata,"awT",@progbits
.balign {segment["p_align"]}
.zero {off}
.type context,@tls_object
context:
.incbin "value"
.zero {len(data)-off-len(value)}
.section .tbss,"awT",@nobits
.zero {segment["p_memsz"]-len(data)}
.text
.globl _start
_start:
.incbin "load"
.reloc _start+3,R_X86_64_GOTTPOFF,context-4
"""
        subprocess.run(["as", "--64", "-o", "context.o"], input=asm, text=True, cwd=tmp, check=True)
        subprocess.run([linker, "-flavor", "gnu", "-pie", "context.o", "-o", "linked"], cwd=tmp, check=True)
        elf = ELFFile(io.BytesIO((tmp/"linked").read_bytes()))
        seg, = [s for s in elf.iter_segments() if s["p_type"] == "PT_TLS"]
        require(all(seg[key] == segment[key] for key in ("p_filesz", "p_memsz", "p_align")), "TLS geometry")
        out.append(elf.get_section_by_name(".text").data()[:7])
    require(out[0] != out[1] and int.from_bytes(out[0][-4:], "little", signed=True) == index-segment["p_memsz"],
            "local exec")
    e.relaxed, e.control = out
    e.report["tls"] = dict(index=index, memsz=segment["p_memsz"], alignment=segment["p_align"],
                           value_sha256=digest(value), input=source.hex(), relaxed=out[0].hex(),
                           alternate=out[1].hex())


def assertion(e):
    obj = e.objects["tokio-11"]
    (p, k, (_, _, j, _), add), (q, kind, (name, _, _, _), delta) = obj.relocations(42)
    require((p, k, j, add, q, kind, delta) == (53, 2, 93, -4, 72, 9, -4) and
            e.definitions[name] == ("tokio-06", 36, 0), "linked list witness")
    const = location(e, "tokio-11", j)
    choices = options(e, "tokio-06", 36, True)
    trials = []
    for caller in options(e, "tokio-11", 42):
        for va in choices:
            for slot in e.slots[va]:
                fields = [(p, const, add), (q, slot, delta)]
                if db.prior.apply_pc32(obj.data(42), caller, fields) == expected(e, caller):
                    trials.append([caller, va, slot])
    e.report["assertion"] = dict(choices=choices, location=const, witnesses=trials)
    require(not trials and not options(e, "tokio-11", 42), "unmatched push_front")
    future = e.objects["tokio-06"].relocations(92)
    name, = [sym for _, _, (sym, _, _, _), _ in future if "Future" in sym and "poll" in sym]
    u, i, _ = e.definitions[name]
    source = e.objects[u].data(i)
    fields = e.objects[u].relocations(i)
    require(all(k in (2, 4, 9, 22, 23) for _, k, _, _ in fields), "poll widths")
    skip = {x for p, k, _, _ in fields for x in range(p-(3 if k == 22 else 0), p+4)}
    candidates = [va for va in e.by_length[len(source)] if all(x == y or j in skip for j, (x, y) in
                  enumerate(zip(expected(e, va), source)))]
    e.report["future"] = dict(unit=u, section=i, symbol=url.symbol(name), length=len(source),
                              sha256=digest(source), candidates=candidates, omitted=sorted(skip))


def link(e, u, i, va):
    obj = e.objects[u]
    raw = obj.data(i)
    special = (u, i) == ("tokio-10", 9)
    body = raw[:4]+e.relaxed+raw[11:] if special else raw
    fields, details, controls = [], [], []
    for p, k, (s, _, j, v), add in obj.relocations(i):
        if special and k == 22:
            continue
        require(k in (2, 4, 9) and add == -4, "ordinary field")
        dest = address(e, u, s, j, v, k)
        fields.append((p, dest, add))
        details.append([p, k, url.symbol(s or obj.names[j]), dest, add])
    code = db.prior.apply_pc32(body, va, fields)
    require(code == expected(e, va), "complete FDE "+hex(va))
    for n, (p, dest, add) in enumerate(fields):
        trial = fields.copy()
        trial[n] = p, dest+1, add
        wrong = db.prior.apply_pc32(body, va, trial)
        require(wrong != expected(e, va), "shift")
        controls.append([p, digest(wrong)])
    if special:
        wrong = db.prior.apply_pc32(raw[:4]+e.control+raw[11:], va, fields)
        require(wrong != expected(e, va), "shift TLS context")
        controls.append([4, digest(wrong)])
    if (u, i) == ("tokio-06", 61):
        alt = e.report["error_alternative"]
        wrong_fields = [(p, {103: alt[0], 182: alt[1]}.get(p, dest), add) for p, dest, add in fields]
        wrong = db.prior.apply_pc32(body, va, wrong_fields)
        require(wrong != expected(e, va), "wrong error table")
        e.report["error"]["alternative_sha256"] = digest(wrong)
        rejected = []
        for table in e.report["error"]["candidates"]:
            if table == e.report["error"]["pos"]:
                continue
            shifted = [(p, {103: table, 182: e.relative[table]}.get(p, dest), add) for p, dest, add in fields]
            wrong = db.prior.apply_pc32(body, va, shifted)
            require(wrong != expected(e, va), "earlier error table")
            rejected.append([table, e.relative[table], digest(wrong)])
        e.report["error"]["other_rejected"] = rejected
    symbol = url.symbol(obj.names[i][6:].removeprefix("unlikely."))
    build = dict(unit=u, section_index=i, symbol=symbol, fields=details, controls=controls,
                 control_offset=controls[0][0], control_sha256=controls[0][1])
    if special:
        build.update(tls_relaxation=True, tls_field=[7, 22, "CONTEXT", -4])
    dep = "rust-core" if symbol.startswith("_ZN4core") else "vendored-crates"
    if "$LT$alloc.." in symbol and "tokio.." not in symbol:
        dep = "rust-alloc"
    rec = dict(start=va, fde=e.frames[va]["fde"], component="foundation", dependency=dep, builds=[build],
               sha256=digest(code), unlinked_sha256=digest(raw),
               before_raw_equal_bytes=sum(a == b for a, b in zip(raw, code)))
    return rec, code


def rebuild(args, tmp):
    e = load(args)
    place(e)
    borrowed(e)
    constants(e)
    grow(e)
    assertion(e)
    tls(e, tmp)
    gaps = {("tokio-10", 152): "two unassigned grow_one GOT aliases",
            ("tokio-06", 92): "CURRENT_PARKER placement and future poll callee unresolved",
            ("tokio-04", 114): "ambiguous assert_failed instance, no matching push_front witness"}
    records, existing, unresolved = [], [], []
    image, pieces = bytearray(), {}
    for (u, i), va in e.methods.items():
        obj = e.objects[u]
        if (u, i) in gaps:
            unresolved.append(dict(va=va, length=len(obj.data(i)), reason=gaps[u, i], unit=u,
                                   section_index=i, target_sha256=digest(expected(e, va)),
                                   unlinked_sha256=digest(obj.data(i))))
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
                       prior_sha256=old["source"]["body_sha256"])
            if old["source"]["body_sha256"] == digest(code):
                existing.append(rec)
                continue
            require(rec["prior_sha256"] == digest(obj.data(i)), "prior section "+hex(va))
            rec["status"] = "upgrade"
        else:
            rec.update(id=f"node115-tokio-runtime-{va:x}", end=end, status="new")
        rec["offset"] = len(image)
        image.extend(code)
        records.append(rec)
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
        full = codec.uw.z.align_text(tmp, layout, joined, first)
        require(full == e.text[first-e.base:stop-e.base], "raw aligned run "+hex(first))
        run.update(offset=len(text), methods=len(layout), padding=len(full)-len(joined), sha256=digest(full))
        text.extend(full)
    e.report.update(target_sha256=db.prior.TARGET, registry_sha256=REGISTRY, lock_sha256=LOCK,
                    dispatch_sha256=DISPATCH, records=records, previously_covered=existing, unresolved=unresolved,
                    helpers=e.helpers, code_bytes=len(image), code_sha256=digest(image), runs=runs,
                    text_bytes=len(text), text_sha256=digest(text))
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
