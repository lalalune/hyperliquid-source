"""Place dispatcher TLS and callsite state independently on the static Linux x86-64 node 115."""
import argparse
from hashlib import sha256
import io
import json
from pathlib import Path
import runpy
import subprocess
import tempfile
from types import SimpleNamespace

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
SCRIPT = HERE.parent / "RE-002-node115-tracing-subscriber-link/rebuild.py"
if sha256(SCRIPT.read_bytes()).hexdigest() != "1db1501a446ee269b8fb67874fff660288a533f65f794ba3d58274be80d2205e":
    raise ValueError("changed tracing linker")
trace = SimpleNamespace(**runpy.run_path(str(SCRIPT)))
db, url, digest, require = trace.db, trace.prior.url, trace.digest, trace.require
TRACE = "b7e5218d1179f4869529023372c5e04713f272a3267292b6e64969caf3dd70a5"


def load(args):
    e = trace.load(args)
    trace.place(e)
    trace.helper_slots(e)
    e.objects = {}
    d = args.target_dir / "x86_64-unknown-linux-gnu/release/deps"
    for unit in ("1", "2", "core", "std"):
        crate, n = ("tracing_core", unit) if unit.isdigit() else (unit, "0")
        f, = sorted(d.glob(f"traceprobe-*.{crate}-*-cgu.{n}.rcgu.o.rcgu.o"))
        e.objects[unit] = db.Object(f.read_bytes())
    report = json.loads(db.checked(SCRIPT.parent / "linked-comparison.json", TRACE))
    for row in report["records"]:
        va = row["start"]
        require(row["sha256"] == digest(trace.expected(e, va)), "adjacent method")
    e.inputs = {}
    for unit, i, va in [("1", 3, 0x5d000d0), ("2", 6, 0x5d00300)]:
        o = e.objects[unit]
        fields = [(p, k, name or o.names[j], j, v, add) for p, k, (name, _, j, v), add in o.relocations(i)]
        e.inputs[va] = (unit, i, o.names[i], o.data(i), fields, "0.1.34")
    # Event::dispatch instantiates the distinct 448-byte get_default method using the same rlib.
    d2, = sorted(args.event_dir.glob("eventprobe.tracing_core-*-cgu.2.rcgu.o.rcgu.o"))
    d0, = sorted(args.event_dir.glob("eventprobe.tracing_core-*-cgu.0.rcgu.o.rcgu.o"))
    event, dispatch = db.Object(d0.read_bytes()), db.Object(d2.read_bytes())
    require("Event8dispatch" in event.names[5] and
            ".text."+event.relocations(5)[0][2][0] == dispatch.names[3], "Event::dispatch specialization")
    require(unit_name(d2) == unit_name(next(sorted(d.glob("traceprobe-*.tracing_core-*-cgu.2.rcgu.o.rcgu.o")))),
            "same tracing-core unit")
    fields = []
    for (p, k, (name, _, j, v), add), alt in zip(dispatch.relocations(3), e.inputs[0x5d00300][4], strict=True):
        _, kind, ref_name, ref_index, ref_value, ref_add = alt
        require((k, v, add) == (kind, ref_value, ref_add) and bool(j) == bool(ref_index), "RELA signature")
        if j:
            first = e.objects["2"]
            lhs = first.names[ref_index].split(".llvm.")[0].replace("..Lanon.", ".anon.")
            rhs = dispatch.names[j].split(".llvm.")[0].replace("..Lanon.", ".anon.")
            require(lhs == rhs, "same local symbol")
            require(first.sec[ref_index][5] == dispatch.sec[j][5], "section sizes")
            if not dispatch.names[j].startswith(".bss."):
                require(first.data(ref_index) == dispatch.data(j), "same data")
        else:
            require(name == ref_name, "external symbol")
        fields.append((p, k, name, ref_index, v, add))
    require(not url.candidates(e, event, 5), "standalone Event method remains unmatched")
    e.inputs[0x5d004c0] = ("2", 3, dispatch.names[3], dispatch.data(3), fields, "0.1.34")
    return e


def unit_name(path):
    return path.name.split(".tracing_core-")[1]


def unique(e, data):
    require(e.ro.count(data) == 1, "literal "+str(data[:36]))
    return e.rb+e.ro.index(data)


def helpers(e):
    # The full 255-byte std registration helper has direct and local-exec TLS fields.
    std, core = e.objects["std"], e.objects["core"]
    i = 551
    require(std.names[i].endswith("linux_like8register"), "TLS registration")
    spans = [p for p, *_ in std.relocations(i)]
    require(all(k in (2, 4, 9, 23) for _, k, *_ in std.relocations(i)), "registration field width")
    raw = std.data(i)
    chunks = list(zip([0]+[p+4 for p in spans], spans+[len(raw)]))
    va, = [x for x in e.by_length[len(raw)] if x in e.slots and
           all(raw[a:b] == e.text[x-e.base+a:x-e.base+b] for a, b in chunks)]
    require(digest(trace.expected(e, va)) == "b41b5cc834002de4b875118dffe3ede7cd50f595dd8e5103a0f08a9cedae254e",
            "registration digest")
    e.register, = e.slots[va]
    e.report["registration"] = dict(va=va, slot=e.register, sha256=digest(trace.expected(e, va)))
    # Link BorrowError's Display method to select the right panic function.
    pad, = url.candidates(e, core, 34, e.slots)
    panic, = url.candidates(e, core, 75, e.slots)
    pad_slot, = e.slots[pad]
    panic_slot, = e.slots[panic]
    literal = core.data(core.relocations(152)[0][2][2])
    fields = [(6, unique(e, literal), -4), (17, pad_slot, -4)]
    displays = url.candidates(e, core, 152, e.slots)
    display, = [v for v in displays if db.prior.apply_pc32(core.data(152), v, fields) == trace.expected(e, v)]
    display_slot, = e.slots[display]
    e.report["borrow_display"] = dict(va=display, choices=displays, fields=fields)
    require(core.data(182).startswith(b"\xc0\0") and core.relocations(50)[0][2][2] == 152, "BorrowError alias")
    boundary = unique(e, b'extern "')
    strings = e.ro[:boundary-e.rb]
    require(strings.count(b"\0\xc0\0") == 1, "merged panic literal")
    pos = e.rb+strings.index(b"\0\xc0\0")+1
    fields = [(22, display_slot, -4), (33, pos, -4), (43, panic_slot, -4)]
    choices = url.candidates(e, core, 50, e.slots)
    borrowed, = [v for v in choices if db.prior.apply_pc32(core.data(50), v, fields) == trace.expected(e, v)]
    e.borrow, = e.slots[borrowed]
    e.report["borrow"] = dict(va=borrowed, slot=e.borrow, choices=choices, fields=fields)


def static(e):
    a, b = e.objects["1"], e.objects["2"]
    none = e.placed["2:37"]
    subscriber = e.relative[none+8]
    table = e.placed["2:33"]
    lo, hi = db.bounds(e.elf, ".data")
    global_va, = [p-8 for p, va in e.relative.items() if va == subscriber and lo <= p-8 < hi-24
                  and e.relative.get(p+8) == table]
    require(b.data(35) == b.data(37) == bytes(24), "empty Dispatch slots")
    for j in (35, 37):
        require([(p, k, sym[2]) for p, k, sym, _ in b.relocations(j)] == [(8, 1, 32), (16, 1, 33)], "Dispatch fields")
    sub_slot, = e.slots[subscriber]
    global_slot, = e.slots[global_va]
    none_slot, = e.slots[none]
    # The local GOT cluster is delimited by the subscriber and the NONE object.
    lo, hi = db.bounds(e.elf, ".bss")
    bss = sorted((e.relative[p], p) for p in range(sub_slot-8, none_slot, 8) if lo <= e.relative.get(p, 0) < hi)
    (init, init_slot), (scoped, scoped_slot) = bss
    require(global_slot == none_slot-8 and none_slot == sub_slot+32 and
            a.sec[28][5] == 16 and b.sec[26][5] == b.sec[30][5] == 8 and
            b.sec[26][8] == b.sec[30][8] == a.sec[28][8] == 8 and
            init+8 == scoped and init%8 == 0, "BSS and GOT layout")
    calls = init-a.sec[28][5]
    require(calls >= lo and calls not in e.slots, "local-only CALLSITES")
    call_get = e.inputs[0x5d000d0][4][2][2]
    require(e.inputs[0x5d00300][2] == ".text."+call_get, "direct dispatcher instance")
    assertion, = e.slots[e.placed["0:16"]]
    e.addresses = {("1", 28): calls, ("1", 29): unique(e, a.data(29)), ("1", 30): e.placed["1:30"],
                   ("1", 22): e.placed["1:22"], ("2", 30): scoped_slot, ("2", 26): init_slot,
                   ("2", 32): sub_slot, ("2", 33): table, ("2", 35): global_slot, ("2", 37): none_slot,
                   ("2", 28): e.placed["2:28"]}
    e.external = {"get_default": 0x5d00300, "assert_failed": assertion, "destroy": e.placed["6:10"],
                  "linux_like8register": e.register, "panic_already_mutably_borrowed": e.borrow,
                  "_Unwind_Resume": e.unwind}
    e.external["panic_in_cleanup"], = {v for n, v in e.got.items() if n.endswith("panic_in_cleanup")}
    e.report["state"] = dict(subscriber=subscriber, none=none, global_va=global_va, table=table,
                             callsites=calls, bss=bss, got=[sub_slot, global_slot, none_slot])


def relax(e, tmp):
    # A real linker converts the paired source TLSGD and PLT32 records into local-exec.
    tls, = [s for s in e.elf.iter_segments() if s["p_type"] == "PT_TLS"]
    data = e.elf.get_section_by_name(".tdata").data()
    value = e.objects["2"].data(31)
    require(len(value) == 48 and data.count(value) == 1, "CURRENT_STATE")
    index = data.index(value)
    source, = {r[3][30:46] for r in e.inputs.values() if r[0] == "2"}
    for _, _, _, _, fields, _ in list(e.inputs.values())[1:]:
        require([(p, k, add) for p, k, _, _, _, add in fields[1:3]] == [(34, 19, -4), (42, 4, -4)],
                "paired TLS fields")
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


def link(e, va):
    unit, i, symbol, raw, source, version = e.inputs[va]
    fields, details = [], []
    body = raw if unit == "1" else raw[:30]+e.relaxed+raw[46:]
    for p, k, name, j, v, add in source:
        if unit == "2" and p in (34, 42):
            require(v == 0 and add == -4, "TLS relocation inputs")
            continue
        require(add == -4 and v == 0 and k in (2, 4, 9), "source field")
        if j:
            dest = e.addresses[unit, j]
        else:
            dest, = [d for key, d in e.external.items() if key in name]
        details.append([p, k, url.symbol(name), dest, add])
        fields.append((p, dest, add))
    code = db.prior.apply_pc32(body, va, fields)
    expected = trace.expected(e, va)
    require(code == expected, "complete method "+hex(va))
    controls = []
    for n, (p, dest, add) in enumerate(fields):
        shifted = fields.copy()
        shifted[n] = p, dest+1, add
        wrong = db.prior.apply_pc32(body, va, shifted)
        require(wrong != expected, "shift")
        controls.append([p, digest(wrong)])
    if unit == "2":
        wrong = db.prior.apply_pc32(raw[:30]+e.control+raw[46:], va, fields)
        require(wrong != expected, "TLS shift")
        controls.append([30, digest(wrong)])
    old, = [r for r in e.old if r["start"] == va and r["end"] == e.frames[va]["end"]]
    require(old["target_body_sha256"] == digest(code) and old["source"]["body_sha256"] == digest(raw),
            "prior hashes")
    build = dict(unit="tracing_core-"+unit, section_index=i, symbol=url.symbol(symbol.removeprefix(".text.").removeprefix("unlikely.")),
                 version=version, fields=details, controls=controls, control_offset=controls[0][0],
                 control_sha256=controls[0][1], tls_relaxation=(unit == "2"))
    if unit == "2":
        build["paired_fields"] = [[p, k, url.symbol(name), add] for p, k, name, _, _, add in source[1:3]]
    rec = dict(id=old["id"], start=va, length=len(raw), fde=e.frames[va]["fde"], status="upgrade",
               component=old["component"], dependency=old["dependency"], sha256=digest(code),
               unlinked_sha256=digest(raw), builds=[build], before_raw_equal_bytes=sum(x==y for x,y in zip(raw,code)))
    return rec, code


def rebuild(args, tmp):
    e = load(args)
    helpers(e)
    static(e)
    relax(e, tmp)
    records, image = [], bytearray()
    for va in e.inputs:
        rec, code = link(e, va)
        rec["offset"] = len(image)
        records.append(rec)
        image.extend(code)
    # Relink every previously covered body in the interval from the same source fixture.
    start, end = 0x5cfff60, 0x5d006a0
    pieces = {r["start"]: image[r["offset"]:r["offset"]+r["length"]] for r in records}
    for key, va in e.placed.items():
        if start <= va < end and e.sections[key]["name"].startswith(".text."):
            _, pieces[va] = trace.link(e, key, va)
    require(sorted(pieces) == sorted(x for x in e.frames if start <= x < end), "complete FDE coverage")
    run, layout = bytearray(), []
    for va in sorted(pieces):
        layout.append(dict(start=va, end=e.frames[va]["end"], offset=len(run)))
        run.extend(pieces[va])
    full = trace.uw.z.align_text(tmp, layout, run, start)
    require(full == e.text[start-e.base:end-e.base], "whole dispatch run")
    e.report["text_layout"] = dict(first=start, stop=end, methods=len(layout), bytes=len(full),
                                    padding=len(full)-len(run), sha256=digest(full))
    e.report.update(target_sha256=db.prior.TARGET, registry_sha256=trace.prior.REGISTRY, trace_sha256=TRACE,
                    lock_sha256=trace.LOCK, archive_sha256=trace.ARCHIVE, records=records, code_bytes=len(image),
                    code_sha256=digest(image))
    return {"linked-code.bin": image, "linked-text.bin": full, "linked-comparison.json": (json.dumps(e.report, indent=2)+"\n").encode()}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--registry", type=Path, required=True)
    parser.add_argument("--event-dir", type=Path, required=True)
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
