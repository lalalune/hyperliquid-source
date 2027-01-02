"""Rebuild the tracing front end and connect two verified spans of Linux x86-64 node 115."""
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
DISPATCH = HERE.parent / "RE-002-node115-tracing-dispatch-link"
CODEC = HERE.parent / "RE-002-node115-tokio-codec-link"
SCRIPT = DISPATCH / "rebuild.py"
if sha256(SCRIPT.read_bytes()).hexdigest() != "f9772e77b920d7cd36e62cbcb9dae7f14ad4437ed22f28376f62a2dca640e294":
    raise ValueError("changed dispatcher proof")
prev = SimpleNamespace(**runpy.run_path(str(SCRIPT)))
db, url, trace, digest, require = prev.db, prev.url, prev.trace, prev.digest, prev.require
LOCK = "a86ae55db6c97b9430aad09c78725a76ded49d69bc1ac61ff65f311d12e1ba9b"
REGISTRY = "155cee5df4bcddae38c3948b17ba17ead1ed02f19f5b93f3b72230eea40a92b1"
LEFT = "ca6ab45313741515ee0aaa886991833516bd8f4f5746bff161070f7dd6866097"
RIGHT = "0b5b2d76a515907555965888a83d899667dfde99a19167679af5d3cefc702af9"
START, STOP = 0x5cff6a0, 0x5cfff60


def load(args):
    e = SimpleNamespace(objects={}, definitions={}, placed={}, report={}, slots=defaultdict(list), dynamic={})
    e.left = json.loads(db.checked(CODEC/"linked-comparison.json", LEFT))
    e.right = json.loads(db.checked(DISPATCH/"linked-comparison.json", RIGHT))
    lock = tomllib.loads(db.checked(HERE/"probe/Cargo.lock", LOCK).decode())
    for pkg in lock["package"]:
        name = pkg["name"]
        if name not in ("tracing", "tracing-core", "log"):
            continue
        stem = name+"-"+pkg["version"]
        archive = db.checked(args.cache/(stem+".crate"), pkg["checksum"])
        with tarfile.open(fileobj=io.BytesIO(archive)) as tar:
            if name == "tracing":
                require(tar.extractfile(stem+"/LICENSE").read() == (HERE/"LICENSE-tracing").read_bytes(), "license")
            elif name == "tracing-core":
                e.lines = tar.extractfile(stem+"/src/dispatcher.rs").read().splitlines()
    rows = json.loads(db.checked(args.registry, REGISTRY))["windows"]
    e.old = [r for r in rows if r["target"] == "node115" and r["start"] < STOP and r["end"] > START]
    d = args.target_dir/"x86_64-unknown-linux-gnu/release/deps"
    for unit in ("tracing-0", "tracing-1", "tracing_core-2", "tracing_core-6", "arc_witness-0"):
        name, num = unit.split("-")
        f, = sorted(d.glob(f"traceoff.{name}-*-cgu.{num}.rcgu.o.rcgu.o"))
        obj = e.objects[unit] = db.Object(f.read_bytes())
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


def place(e):
    cursor = START
    for unit, indices in (("arc_witness-0", [5]), ("tracing-0", [3, 6, 8, 10, 13, 20]),
                          ("tracing-1", [3, 5, 11, 14, 17])):
        obj = e.objects[unit]
        for i in indices:
            require(obj.names[i].startswith(".text.") and obj.sec[i][8] == 16, "source text")
            cursor = (cursor+15) & -16
            require(e.frames[cursor]["end"] == cursor+len(obj.data(i)), "FDE extent")
            e.placed[unit, i] = cursor
            cursor += len(obj.data(i))
    require((cursor+15) & -16 == STOP and list(e.placed.values()) ==
            sorted(va for va in e.frames if START <= va < STOP), "all FDEs")
    e.methods = dict(e.placed)
    path = b"/home/ubuntu/hl/code_Mainnet/z_vendor/tracing-core/src/dispatcher.rs"
    line, = [i+1 for i, text in enumerate(e.lines) if b"let default = self.0.default.borrow();" in text]
    column = e.lines[line-1].index(b"borrow()")+1
    a, b = e.objects["tracing-0"], e.objects["tracing-1"]
    require(b.data(21)[:-1].endswith(b"tracing-core-0.1.34/src/dispatcher.rs"), "dispatcher path")
    require(b.data(22) == struct.pack("<QQII", 0, len(b.data(21))-1, line, column), "dispatcher location")
    data = b"".join(a.data(i) for i in (23, 27, 30, 32))+struct.pack("<QQII", 0, len(path), line, column)
    require(e.tables.count(data) == 1, "unique RELRO block")
    table = e.tb+e.tables.index(data)
    require(table == e.left["relro"]["stop"] and table+len(data) == e.right["relro"]["first"], "data edges")
    literal = a.data(25)+a.data(29)+b.data(20)
    lit = e.left["literals"]["first"]+e.left["literals"]["length"]
    require(e.ro[lit-e.rb:lit-e.rb+len(literal)] == literal, "joined literal run")
    e.placed["tracing-0", 25] = lit
    e.placed["tracing-0", 29] = lit+len(a.data(25))
    e.placed["tracing-1", 20] = lit+len(a.data(25))+len(a.data(29))
    e.placed["tracing-1", 21] = prev.unique(e, path)
    rust_file = a.data(26)[:-1]
    file = e.relative[table+48]
    require(e.ro[file-e.rb:file-e.rb+len(rust_file)] == rust_file, "std path")
    e.placed["tracing-0", 26] = file
    cursor, fields = table, []
    for unit, i in (("tracing-0", 23), ("tracing-0", 27), ("tracing-0", 30), ("tracing-0", 32), ("tracing-1", 22)):
        obj = e.objects[unit]
        e.placed[unit, i] = cursor
        for p, kind, (_, _, j, v), add in obj.relocations(i):
            value = e.placed[unit, j]
            require(kind == 1 and v == add == 0 and e.relative[cursor+p] == value, "RELATIVE")
            fields.append([cursor+p, value, unit, j])
        cursor += len(obj.data(i))
    require(cursor == table+len(data) and len(fields) == 8, "RELRO size")
    e.report["relro"] = dict(first=table, stop=cursor, sha256=digest(data), fields=fields)
    e.report["literals"] = dict(first=lit, length=len(literal), sha256=digest(literal))


def state(e):
    state = e.right["state"]
    t = state["table"]
    o = e.objects["tracing_core-2"]
    table = o.data(19)
    require(len(table) == 152 and e.tables[t-e.tb:t-e.tb+len(table)] == table, "NoSubscriber table")
    e.placed["tracing_core-2", 19] = t
    methods = []
    for (p, k, (name, _, j, v), add), (pos, _, target) in zip(o.relocations(19), e.right["relro"]["methods"], strict=True):
        require(p == pos and k == 1 and add == v == 0 and e.relative[t+p] == target, "vtable")
        if "NoSubscriber" in name and ("enabled" in name or "new_span" in name):
            u, i, value = e.definitions[name]
            require(value == 0 and expected(e, target) == e.objects[u].data(i), "NoSubscriber method")
            e.placed[u, i] = target
            methods.append([url.symbol(name), p, target])
    require(len(methods) == 2, "both subscriber functions")
    e.report["subscriber"] = methods
    subscriber, glob, none = state["got"]
    (initial, init_got), (scoped, scope_got) = state["bss"]
    require(e.relative[subscriber] == state["subscriber"] and e.relative[glob] == state["global_va"]
            and e.relative[none] == state["none"] and e.relative[init_got] == initial
            and e.relative[scope_got] == scoped and scoped == initial+8, "dispatcher state")
    for key in ("none", "global_va"):
        require(e.relative[state[key]+8] == state["subscriber"] and e.relative[state[key]+16] == t,
                "Dispatch pointers")
    e.extra = {"NO_SUBSCRIBER": subscriber, "GLOBAL_DISPATCH": glob, "4NONE": none,
               "GLOBAL_INIT": init_got, "SCOPED_COUNT": scope_got,
               "linux_like8register": e.right["registration"]["slot"],
               "panic_already_mutably_borrowed": e.right["borrow"]["slot"]}
    e.std = json.loads(db.checked(HERE.parent/"RE-002-node115-std-census/census.json", trace.uw.z.CENSUS))["records"]


def external(e, name, k):
    if name == "_Unwind_Resume":
        require(k == 4, "PLT")
        return e.unwind
    require(k == 9, "external GOT")
    if name in e.dynamic:
        return e.dynamic[name]
    if url.symbol(name) in e.right["got"]:
        slot = e.right["got"][url.symbol(name)]
        require(slot in e.relative, "helper GOT")
        return slot
    if any(key in name for key in e.extra):
        slot, = [value for key, value in e.extra.items() if key in name]
        return slot
    row, = [r for r in e.std if r["symbol"] == name or name in r.get("aliases", [])]
    require(digest(expected(e, row["start"])) == row["target_body_sha256"], "external helper")
    slot, = e.slots[row["start"]]
    return slot


def relax(e, tmp):
    tls, = [s for s in e.elf.iter_segments() if s["p_type"] == "PT_TLS"]
    data = e.elf.get_section_by_name(".tdata").data()
    value = e.objects["tracing_core-2"].data(17)
    require(len(value) == 48 and data.count(value) == 1, "CURRENT_STATE")
    index = data.index(value)
    obj = e.objects["tracing-1"]
    pairs = set()
    e.tls = {}
    for i in (5, 17):
        fields = obj.relocations(i)
        (p, k, (name, _, j, v), add), (q, alt, (symbol, _, n, w), delta) = fields[1:3]
        require((k, j, v, add, alt, n, w, delta) == (19, 0, 0, -4, 4, 0, 0, -4) and
                q == p+8 and symbol == "__tls_get_addr" and "CURRENT_STATE" in name and
                e.definitions[name] == ("tracing_core-2", 17, 0), "TLS pair")
        pairs.add(obj.data(i)[p-4:p+12])
        e.tls["tracing-1", i] = p-4
    source, = pairs
    (tmp/"pair").write_bytes(source)
    (tmp/"value").write_bytes(value)
    linker = Path(subprocess.check_output(["rustc", "+1.95.0", "--print", "sysroot"], text=True).strip()) / \
             "lib/rustlib/x86_64-unknown-linux-gnu/bin/rust-lld"
    results = []
    for pos in (index, index+8):
        asm = f"""
.section .tdata,"awT",@progbits
.balign {tls["p_align"]}
.zero {pos}
.type state,@tls_object
state:
.incbin "value"
.zero {len(data)-pos-len(value)}
.section .tbss,"awT",@nobits
.zero {tls["p_memsz"]-len(data)}
.text
.globl _start
_start:
.incbin "pair"
.reloc _start+4,R_X86_64_TLSGD,state-4
.reloc _start+12,R_X86_64_PLT32,__tls_get_addr-4
.globl __tls_get_addr
__tls_get_addr:
ret
"""
        subprocess.run(["as", "--64", "-o", "tls.o"], input=asm, text=True, cwd=tmp, check=True)
        subprocess.run([linker, "-flavor", "gnu", "-pie", "tls.o", "-o", "relaxed"], cwd=tmp, check=True)
        elf = ELFFile(io.BytesIO((tmp/"relaxed").read_bytes()))
        seg, = [s for s in elf.iter_segments() if s["p_type"] == "PT_TLS"]
        require(all(seg[k] == tls[k] for k in ("p_filesz", "p_memsz", "p_align")), "TLS segment")
        results.append(elf.get_section_by_name(".text").data()[:16])
    require(results[0] != results[1] and int.from_bytes(results[0][-4:], "little", signed=True) == index-tls["p_memsz"],
            "local-exec result")
    e.report["tls"] = dict(index=index, filesz=tls["p_filesz"], memsz=tls["p_memsz"], alignment=tls["p_align"],
                           value_sha256=digest(value), input=source.hex(), relaxed=results[0].hex(),
                           alternate=results[1].hex())
    e.relaxed, e.control = results
    require(e.report["tls"] == e.right["tls"], "shared TLS initializer and linkage")


def link(e, unit, i):
    obj = e.objects[unit]
    va = e.methods[unit, i]
    raw = body = obj.data(i)
    offset = e.tls.get((unit, i))
    if offset is not None:
        body = raw[:offset]+e.relaxed+raw[offset+16:]
    fields, details, pair = [], [], []
    for p, k, (sym, _, j, v), add in obj.relocations(i):
        name = sym or obj.names[j]
        if offset is not None and p in (offset+4, offset+12):
            pair.append([p, k, url.symbol(name), add])
            continue
        require(k in (2, 4, 9) and v == 0 and add == -4, "source relocation")
        u, sec, value = (unit, j, v) if j else e.definitions.get(name, (None, None, 0))
        if (u, sec) in e.placed:
            dest = e.placed[u, sec]+value
            if k == 9:
                dest, = e.slots[dest]
        else:
            require(not j, "all local sections")
            dest = external(e, name, k)
        fields.append((p, dest, add))
        details.append([p, k, url.symbol(name), dest, add])
    code = db.prior.apply_pc32(body, va, fields)
    require(code == expected(e, va), "whole FDE "+hex(va))
    controls = []
    for n, (p, dest, add) in enumerate(fields):
        trial = fields.copy()
        trial[n] = p, dest+1, add
        wrong = db.prior.apply_pc32(body, va, trial)
        require(wrong != expected(e, va), "shift")
        controls.append([p, digest(wrong)])
    if offset is not None:
        wrong = db.prior.apply_pc32(raw[:offset]+e.control+raw[offset+16:], va, fields)
        require(wrong != expected(e, va), "TLS shift")
        controls.append([offset, digest(wrong)])
    symbol = url.symbol(obj.names[i][6:].removeprefix("unlikely."))
    build = dict(unit=unit, section_index=i, symbol=symbol, fields=details, controls=controls,
                 control_offset=controls[0][0], control_sha256=controls[0][1])
    if pair:
        build.update(paired_fields=pair, tls_relaxation=True)
    if unit == "arc_witness-0":
        dependency = "rust-alloc"
    elif unit == "tracing-1" and i in (5, 17):
        dependency = "vendored-crates"
    elif unit == "tracing-0" and i in (6, 8, 10, 13) or unit == "tracing-1" and i == 14:
        dependency = "rust-core"
    else:
        dependency = "rust-std"
    rec = dict(start=va, fde=e.frames[va]["fde"], component="foundation", dependency=dependency,
               builds=[build], sha256=digest(code), unlinked_sha256=digest(raw),
               before_raw_equal_bytes=sum(x == y for x, y in zip(raw, code)))
    return rec, code


def rebuild(args, tmp):
    e = load(args)
    place(e)
    state(e)
    relax(e, tmp)
    layout, run = [], bytearray()
    records, existing, image = [], [], bytearray()
    for (unit, i), va in e.methods.items():
        rec, code = link(e, unit, i)
        end = e.frames[va]["end"]
        layout.append(dict(start=va, end=end, offset=len(run)))
        run.extend(code)
        overlaps = [r for r in e.old if r["start"] < end and r["end"] > va]
        if overlaps:
            old, = overlaps
            require(old["start"] == va and old["end"] == end and old["target_body_sha256"] == digest(code),
                    "prior interval")
            rec.update(id=old["id"], length=end-va, component=old["component"], dependency=old["dependency"])
            if old["source"]["body_sha256"] == digest(code):
                existing.append(rec)
                continue
            require(old["source"]["body_sha256"] == digest(e.objects[unit].data(i)), "prior section")
            rec["status"] = "upgrade"
        else:
            rec.update(id=f"node115-tracing-log-{va:x}", end=end, status="new")
        rec["offset"] = len(image)
        image.extend(code)
        records.append(rec)
    middle = trace.uw.z.align_text(tmp, layout, run, START)
    require(middle == e.text[START-e.base:STOP-e.base], "aligned block")
    left, right = e.left["text_layout"], e.right["text_layout"]
    require(left["stop"] == START and right["first"] == STOP, "adjacent ranges")
    full = db.checked(CODEC/"linked-text.bin", left["sha256"])+middle+db.checked(DISPATCH/"linked-text.bin", right["sha256"])
    first, stop = left["first"], right["stop"]
    require(full == e.text[first-e.base:stop-e.base], "contiguous raw text")
    padding = len(middle)-len(run)
    e.report.update(target_sha256=db.prior.TARGET, registry_sha256=REGISTRY, lock_sha256=LOCK,
                    codec_sha256=LEFT, dispatch_sha256=RIGHT, records=records, previously_covered=existing,
                    code_sha256=digest(image), code_bytes=len(image),
                    text_layout=dict(first=START, stop=STOP, bytes=len(middle), padding=padding,
                                     methods=len(layout), sha256=digest(middle)),
                    combined=dict(first=first, stop=stop, bytes=len(full), sha256=digest(full),
                                  methods=left["methods"]+len(layout)+right["methods"],
                                  padding=left["padding"]+padding+right["padding"]))
    return {"linked-code.bin": image, "linked-text.bin": middle,
            "linked-comparison.json": (json.dumps(e.report, indent=2)+"\n").encode()}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--registry", type=Path, required=True)
    parser.add_argument("--target-dir", type=Path, required=True)
    parser.add_argument("--cache", type=Path, required=True)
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
