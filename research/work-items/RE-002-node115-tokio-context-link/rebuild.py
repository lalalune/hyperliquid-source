"""Independently link Tokio context, task guards and parker TLS on Linux x86-64 node 115."""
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
TOKIO = HERE.parent/"RE-002-node115-tokio-runtime-link"
SCRIPT = TOKIO/"rebuild.py"
if sha256(SCRIPT.read_bytes()).hexdigest() != "f628128b2a58c209e60de58bafc97a3f492664b1d499327a744b636455401629":
    raise ValueError("changed runtime proof")
prior = SimpleNamespace(**runpy.run_path(str(SCRIPT)))
db, url, require, digest = prior.db, prior.url, prior.require, prior.digest
ROCKS = "e5512774f5390273db6446ec9878f51a1933de71363f69be712caece5bbfbd83"
RUNTIME = "65e6e920f51aff990a7693558350d9bfd7c3e6b5a3efa280d6cd2b3390f90961"
LOCK = "4ee837c962e57bdd60fb6f82c87d1d18c2f37fc45beef1c8745c66e5d5dd084a"
ONE = "tokio-single"
SELECT = [
    ("12", 5, 0x5ce0b90), ("14", 56, 0x5ce95c0), ("X", 424, 0x5cee5c0),
    ("10", 9, 0x5cf1960), ("X", 98, 0x5cf19c0), ("X", 226, 0x5cf1d10),
    ("10", 159, 0x5cf2b50), ("X", 698, 0x5cf2ff0), ("X", 709, 0x5cf3190),
    ("10", 9, 0x5cf32b0), ("02", 68, 0x5cf3b30), ("10", 96, 0x5cf3b90),
    ("02", 73, 0x5cf62a0), ("02", 106, 0x5cf6e20), ("06", 92, 0x5cfd6a0)]


def load(args):
    e = prior.load(args)
    prior.place(e)
    prior.borrowed(e)
    prior.constants(e)
    e.proof = json.loads(db.checked(TOKIO/"linked-comparison.json", RUNTIME))
    e.report = {}
    e.report["locations"] = []
    e.report["literals"] = []
    e.rocks = json.loads(db.checked(HERE.parent/"RE-002-node115-rocksdb-snappy-text-tail/linked-comparison.json", ROCKS))
    lock = tomllib.loads(db.checked(HERE/"probe/Cargo.lock", LOCK).decode())
    old = tomllib.loads(db.checked(TOKIO/"probe/Cargo.lock", prior.LOCK).decode())
    require([p for p in lock["package"] if "source" in p] == [p for p in old["package"] if "source" in p],
            "same dependency lock")
    require((HERE/"probe/src/main.rs").read_bytes() == (TOKIO/"probe/src/main.rs").read_bytes(), "same source")
    d = args.target_dir/"x86_64-unknown-linux-gnu/release/deps"
    f, = d.glob("oneguard-*.tokio-*-cgu.0.rcgu.o.rcgu.o")
    single = e.objects[ONE] = db.Object(f.read_bytes())
    require(single.data(1231) == e.objects["tokio-10"].data(274), "same context")
    e.jobs = [(ONE if num == "X" else "tokio-"+num, i, a) for num, i, a in SELECT]
    for u, i, a in e.jobs:
        require(len(e.objects[u].data(i)) == e.frames[a]["end"]-a, "full extent")
        e.placed[u, i] = a
    e.placed["tokio-01", 30] = e.placed[ONE, 698]
    e.placed["tokio-01", 37] = e.placed[ONE, 709]
    for n, m in ((30, 698), (37, 709)):
        require(url.symbol(single.names[m]) == url.symbol(e.objects["tokio-01"].names[n]), "guard specialization")
    worker = e.objects["tokio-15"]
    raw = worker.data(63)
    records = worker.relocations(63)
    require(all(k in (2, 4, 9, 19, 22) for p, k, _, _ in records), "worker relocation kinds")
    skip = {z for p, k, _, _ in records for z in range(p-(4 if k == 19 else 3 if k == 22 else 0),
                                                       p+(12 if k == 19 else 4))}
    candidates = [a for a in e.by_length[len(raw)] if a in e.slots and
                  all(j in skip or x == y for j, (x, y) in enumerate(zip(raw, prior.expected(e, a))))]
    va, = candidates
    e.placed["tokio-15", 63] = va
    e.report["worker_witness"] = dict(va=va, length=len(raw), raw_sha256=digest(raw),
                                       target_sha256=digest(prior.expected(e, va)), omitted=sorted(skip))
    task = e.objects["tokio-10"]
    guard = e.objects["tokio-02"]
    require(task.data(94) == guard.data(68), "identical task id bodies")
    for left, right in zip(task.relocations(94), guard.relocations(68), strict=True):
        require(left[:2] == right[:2] and left[2][0] == right[2][0] and left[3] == right[3], "task id aliases")
    e.placed["tokio-10", 94] = e.placed["tokio-02", 68]
    e.tag = e.dispatch["borrow"]["fields"][1][1]
    require(e.ro[e.tag-e.rb:e.tag-e.rb+2] == b"\xc0\0", "format tag")
    file = b"/home/ubuntu/hl/code_Mainnet/z_vendor/tokio/src/runtime/context/current.rs"
    address = prior.literal(e, file)
    location = struct.pack("<QQII", 0, len(file), 41, 53)
    require(task.data(193)[16:] == location[16:], "current handle")
    candidates = sorted(p for p, a in e.relative.items() if a == address and 0x64c5000 <= p < 0x64c7020 and
                        e.tables[p-e.tb:p-e.tb+24] == location)
    require(len(candidates) == 2, "current handle copies")
    e.report["current"] = candidates
    e.data["tokio-10", 193] = candidates[0]
    e.data["tokio-06", 163] = e.data["tokio-06", 196]-len(e.objects["tokio-06"].data(163))
    waker = e.data["tokio-06", 188]
    access = waker-152
    tab = e.objects["tokio-06"].data(164)
    require(tab == e.tables[access-e.tb:access-e.tb+32] and
            e.relative[access+24] in prior.options(e, "std-0", 847), "access table")
    e.data["tokio-06", 164] = access
    report = json.loads(db.checked(args.registry, prior.REGISTRY))
    e.old = [r for r in report["windows"] if r["target"] == "node115" and
             0x5cd0000 <= r["start"] < prior.STOP]
    return e


def tls(e, tmp):
    tls, = [s for s in e.elf.iter_segments() if s["p_type"] == "PT_TLS"]
    values = e.elf.get_section_by_name(".tdata").data()
    context = e.objects["tokio-10"].data(274)
    require(len(context) == 80 and values.count(context) == 1, "context")
    index = values.index(context)
    rocks = e.rocks["tls"]
    require((rocks["filesz"], rocks["memsz"], rocks["alignment"]) ==
            (tls["p_filesz"], tls["p_memsz"], tls["p_align"]), "TLS geometry")
    sections = [s for s in rocks["sections"] if s["section"].startswith(".tbss.")]
    require(len(sections) == 11 and sections[0]["alignment"] == 8, "native TLS tail")
    parker = e.objects["tokio-06"].sec[183]
    require(parker[5] == 16 and parker[8] == 8, "parker")
    off = tls["p_memsz"]+sections[0]["chosen"]-parker[5]
    require(off%8 == 0 and off > len(values), "parker position")
    fields = []
    for u, i, a in e.jobs:
        obj = e.objects[u]
        for p, k, (name, _, _, _), add in obj.relocations(i):
            if k not in (22, 23):
                continue
            if k == 22:
                require("CONTEXT" in name and add == -4, "initial exec")
                raw = obj.data(i)[p-3:p+4]
            else:
                require("CURRENT_PARKER" in name and add in (0, 8), "local exec")
                raw = obj.data(i)[p:p+4]
            fields.append((a, p, k, raw, add))
    image = bytearray()
    script = []
    for a, p, k, raw, add in fields:
        if k == 22:
            script.append(f".reloc _start+{len(image)+3}, R_X86_64_GOTTPOFF, context-4")
        else:
            script.append(f".reloc _start+{len(image)}, R_X86_64_TPOFF32, parker+{add}")
        image.extend(raw)
    (tmp/"table").write_bytes(image)
    (tmp/"context").write_bytes(context)
    linker = Path(subprocess.check_output(["rustc", "+1.95.0", "--print", "sysroot"], text=True).strip()) / \
             "lib/rustlib/x86_64-unknown-linux-gnu/bin/rust-lld"
    trials = []
    for x, y in ((index, off), (index+8, off-8)):
        asm = f"""
.section .tdata,"awT",@progbits
.balign {tls["p_align"]}
.zero {x}
.type context,@tls_object
context:
.incbin "context"
.zero {len(values)-x-len(context)}
.section .tbss,"awT",@nobits
.zero {y-len(values)}
.type parker,@tls_object
parker:
.zero {tls["p_memsz"]-y}
.text
.globl _start
_start:
.incbin "table"
"""+"\n".join(script)+"\n"
        subprocess.run(["as", "--64", "-o", "tls.o"], input=asm, text=True, cwd=tmp, check=True)
        subprocess.run([linker, "-flavor", "gnu", "-pie", "tls.o", "-o", "linked"], cwd=tmp, check=True)
        result = ELFFile(io.BytesIO((tmp/"linked").read_bytes()))
        seg, = [s for s in result.iter_segments() if s["p_type"] == "PT_TLS"]
        require(all(seg[key] == tls[key] for key in ("p_filesz", "p_memsz", "p_align")), "TLS program header")
        trials.append(result.get_section_by_name(".text").data())
    pos = 0
    e.tls = {}
    for a, p, k, raw, add in fields:
        normal, negative = [b[pos:pos+len(raw)] for b in trials]
        expected = (index if k == 22 else off+add)-tls["p_memsz"]
        require(normal != negative and int.from_bytes(normal[-4:], "little", signed=True) == expected, "TPOFF")
        e.tls[a, p] = (normal, negative)
        pos += len(raw)
    e.report["tls"] = dict(context=index, parker=off, size=tls["p_memsz"], context_sha256=digest(context),
                           native_start=sections[0]["chosen"], native_alternate=sections[0]["alternate"])


def resolve(e, u, sym, j, v, k):
    if sym.endswith("panic_already_mutably_borrowed"):
        return e.dispatch["borrow"]["slot"]
    if not j and sym in e.definitions:
        unit, sec, value = e.definitions[sym]
    else:
        unit, sec, value = u, j, v
    key = unit, sec
    if key == ("tokio-10", 176) and e.objects[unit].data(sec)[value:value+2] == b"\xc0\0":
        return e.tag
    if key in (("tokio-14", 138), ("tokio-12", 82)):
        raw = e.objects[unit].data(sec)
        lo, hi = e.rb, e.data["tokio-06", 163]
        part = e.ro[0x94c000-lo:hi-lo]
        require(part.count(raw) == 1, "oneshot literal")
        return 0x94c000+part.index(raw)
    return prior.address(e, u, sym, j, v, k)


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
    if (u, i) == ("tokio-06", 92):
        variant = body.copy()
        for p, k, _, _, _ in tls_fields:
            if k == 23:
                variant[p:p+4] = e.tls[va, p][1]
        wrong = db.prior.apply_pc32(variant, va, fields)
        require(wrong != prior.expected(e, va), "alternate native TLS tail")
        e.report["tls"]["rejected_parker_sha256"] = digest(wrong)
    if (u, i) == ("tokio-10", 159):
        alt = [(p, e.report["current"][1] if dest == e.report["current"][0] else dest, add)
               for p, dest, add in fields]
        wrong = db.prior.apply_pc32(body, va, alt)
        require(wrong != prior.expected(e, va), "secondary current.rs location")
        e.report["rejected_current_sha256"] = digest(wrong)
    symbol = url.symbol(obj.names[i][6:].removeprefix("unlikely."))
    build = dict(unit=u, section_index=i, symbol=symbol, fields=details, tls_fields=tls_fields,
                 controls=controls, control_offset=controls[0][0], control_sha256=controls[0][1])
    rec = dict(start=va, fde=e.frames[va]["fde"], component="foundation",
               dependency="rust-core" if symbol.startswith("_ZN4core") else "vendored-crates",
               builds=[build], sha256=digest(code), unlinked_sha256=digest(raw),
               before_raw_equal_bytes=sum(a == b for a, b in zip(raw, code)))
    return rec, code


def rebuild(args, tmp):
    e = load(args)
    tls(e, tmp)
    existing, rows, image = [], [], bytearray()
    bodies = {}
    for u, i, va in e.jobs:
        rec, code = link(e, u, i, va)
        bodies[va] = code
        end = e.frames[va]["end"]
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
            require(rec["prior_sha256"] == digest(e.objects[u].data(i)), "prior section "+hex(va))
            rec["status"] = "upgrade"
        else:
            rec.update(id=f"node115-tokio-context-{va:x}", end=end, status="new")
        rec["offset"] = len(image)
        image.extend(code)
        rows.append(rec)
    old_image = db.checked(TOKIO/"linked-text.bin", e.proof["text_sha256"])
    left, right = e.proof["runs"][1:3]
    va = e.methods["tokio-06", 92]
    code = bodies[va]
    gap = prior.codec.uw.z.align_text(tmp, [dict(start=va, end=va+len(code), offset=0)], code, va)
    require(left["stop"] == va and va+len(gap) == right["first"], "context bridge")
    first, stop = left["first"], right["stop"]
    a, b = [old_image[r["offset"]:r["offset"]+r["stop"]-r["first"]] for r in (left, right)]
    full = a+gap+b
    require(full == e.text[first-e.base:stop-e.base], "combined interval")
    e.report.update(target_sha256=db.prior.TARGET, registry_sha256=prior.REGISTRY,
                    rocksdb_sha256=ROCKS, runtime_sha256=RUNTIME, lock_sha256=LOCK, records=rows,
                    previously_covered=existing, helpers=e.helpers, code_bytes=len(image), code_sha256=digest(image),
                    text_layout=dict(first=first, stop=stop, methods=left["methods"]+1+right["methods"],
                                     padding=left["padding"]+right["padding"]+len(gap)-len(code),
                                     bytes=len(full), sha256=digest(full)))
    return {"linked-code.bin": image, "linked-text.bin": full,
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
