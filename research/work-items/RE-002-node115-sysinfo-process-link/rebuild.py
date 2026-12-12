"""Link sysinfo Linux process and directory code in node #115."""
import argparse
from hashlib import sha256
import io
import json
from pathlib import Path
import re
import runpy
import struct
import subprocess
import tempfile
from types import SimpleNamespace

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
CPU = HERE.parent/"RE-002-node115-sysinfo-start-link"
SCRIPT = CPU/"rebuild.py"
if sha256(SCRIPT.read_bytes()).hexdigest() != "215253c4cf0beca2b811c21f36fcfcd5340565afeea18aacfaccaa89e322dd44":
    raise ValueError("changed CPU proof")
prior = SimpleNamespace(**runpy.run_path(str(SCRIPT)))
ray, base, db, digest, require = prior.ray, prior.base, prior.db, prior.digest, prior.require
CLAP = "4da540fe316627f2cffa3a678f11731231ac4db8a65b1e03c978e5321b92a3f6"
PREFIX = "c343f91953f3de50899a199342d14e883570462366b62e3ac6da1621c7b274f8"
FIRST, STOP = prior.STOP, 0x5cb89c0
A = "sysinfo-01"
METHODS = (3, 8, 5, 11, 16, 19, 22, 25, 27, 29, 32, 35, 37, 38, 40, 42, 44,
           46, 49, 51, 54, 57, 60, 62, 65, 71, 73, 75, 78, 81, 86)


def load(args):
    e = prior.load(args)
    prior.helpers(e)
    prior.data(e)
    e.cpu = e.report
    e.report = dict(target_sha256=db.prior.TARGET, registry_sha256=prior.SNAPSHOT,
                    earlier_registry_sha256=ray.LEDGER, base_registry_sha256=base.REGISTRY,
                    lock_sha256=prior.LOCK, archive=e.cpu["archive"], clap_sha256=CLAP,
                    alternatives=[], locations=[], tables=[], literals=[], placements=[], switches=[])
    e.helpers, e.alts = {}, {}
    obj = e.objects[A]
    cursor = FIRST
    for i in METHODS:
        size = len(obj.data(i))
        if i == 86:
            require(digest(obj.data(i)) == e.old[cursor]["source"]["body_sha256"], "prior TLS section")
        else:
            opts = base.options(e, A, i)
            require(cursor in opts, "candidate "+hex(cursor))
            e.alts[cursor] = [x for x in opts if x != cursor]
        require(e.frames[cursor]["end"] == cursor+size, "section extent")
        e.placed[A, i] = cursor
        cursor = (cursor+size+15)&-16
    require(cursor == STOP and sorted(x for x in e.frames if FIRST <= x < STOP) ==
            [e.placed[A, i] for i in METHODS], "complete process run")
    return e


def helpers(e):
    for u, sections in (("sysinfo-02", (33, 35)), ("sysinfo-06", (6, 8)),
                        ("sysinfo-07", (59, 61, 63, 66)),
                        ("sysinfo-08", (9, 11, 14, 16, 21, 19, 23, 25, 27, 29, 31, 37)),
                        ("sysinfo-10", (23, 42, 45, 48)),
                        ("sysinfo-13", (19, 21, 26, 29))):
        pos = None
        for i in sections:
            options = base.options(e, u, i)
            if pos is None:
                pos, = [x for x in options if FIRST <= x < 0x5cd1a30]
            require(pos in options, "cross-unit alignment "+str((u, i, hex(pos))))
            e.placed[u, i] = pos
            e.report["placements"].append([u, i, pos, options])
            e.alts[pos] = [x for x in options if x != pos]
            pos = (e.frames[pos]["end"]+15)&-16
    u, i = "sysinfo-15", 15
    options = base.options(e, u, i)
    va, = [x for x in options if FIRST <= x < 0x5cd1a30]
    e.placed[u, i] = va
    e.alts[va] = [x for x in options if x != va]
    e.report["placements"].append([u, i, va, options])
    obj = e.objects[A]
    sym, = {s for _, _, (s, _, _, _), _ in obj.relocations(5) if s.endswith("3sys2fs8metadata")}
    require(e.objects["sys-std"].names[654] == ".text."+sym, "metadata definition")
    e.definitions[sym] = "sys-std", 654, 0
    u, i = "sys-std", 985
    readlink = base.url.symbol(e.objects[u].names[i][6:])
    opts = base.options(e, u, i)
    selected, = [x for x in opts if readlink in e.old[x]["label"] and
                 digest(base.expected(e, x)) == e.old[x]["source"]["body_sha256"]]
    e.placed[u, i] = selected
    e.alts[selected] = [x for x in opts if x != selected]
    e.helpers["readlink"] = dict(symbol=readlink, choices=opts, chosen=selected)
    sym, = {s for _, _, (s, _, _, _), _ in obj.relocations(44) if s.endswith("WHITESPACE_MAP")}
    u, i, v = e.definitions[sym]
    addr = base.literal(e, e.objects[u].data(i))
    require(v == 0 and len(e.objects[u].data(i)) == 256, "whitespace map")
    e.special[sym], = e.slots[addr]
    e.helpers[sym] = dict(chosen=addr, slot=e.special[sym])
    sym, = {s for _, _, (s, _, _, _), _ in obj.relocations(54) if "StringE8grow_oneCsjr" in s}
    u, i, v = e.definitions[sym]
    va, = base.options(e, u, i, True)
    opts = e.slots[va]
    packet = HERE.parent/"RE-002-node115-clap-usage-link"
    clap = json.loads(db.checked(packet/"linked-comparison.json", CLAP))
    image = db.checked(packet/"linked-code.bin", clap["linked_sha256"])
    witnesses = []
    for r in clap["records"]:
        for n, (p, k, add, symbol) in enumerate(r["fields"]):
            if symbol != sym:
                continue
            pos = r["start"]
            slot = r["bindings"][n]
            linked = image[r["offset"]:r["offset"]+r["length"]]
            require(slot in opts and linked == base.expected(e, pos) and digest(linked) == r["sha256"] and
                    k == 9 and add == -4 and linked[p:p+4] == struct.pack("<i", slot+add-pos-p), "Clap caller")
            witnesses.append([pos, p, slot])
    chosen, = {r[2] for r in witnesses}
    e.special[sym] = chosen
    e.alts[chosen] = [x for x in opts if x != chosen]
    e.helpers[sym] = dict(chosen=va, slots=opts, callers=witnesses)


def data(e):
    obj = e.objects[A]
    pos = e.cpu["cpu_names"]["va"]+len(e.objects[prior.A].data(222))
    for i in (90, 92, 94, 97, 99, 101, 106, 108, 111, 113, 115, 120, 122, 127, 129):
        ray.location(e, A, i, pos)
        e.alts[pos] = [x for x in e.report["locations"][-1][-1] if x != pos]
        pos += len(obj.data(i))
    require(obj.names[131] == ".rodata.cst16" and obj.data(131) == b"\xff"*16, "empty group")
    addr = e.relative[pos]
    require(e.ro[addr-e.rb:addr-e.rb+16] == obj.data(131) and addr%16 == 0, "empty table pointer")
    e.data[A, 131] = addr
    ray.rand.table(e, A, 132, pos)
    lo, hi = e.cpu["merge_bounds"][1], e.extra[prior.A, 28, 4]
    require(obj.names[70] == ".rodata.cst4" and obj.data(70)[:4] == e.objects[prior.A].data(28)[4:8],
            "merged region bound")
    e.report["merged"] = dict(lo=lo, hi=hi, words=[])
    for v in range(0, len(obj.data(70)), 4):
        raw = obj.data(70)[v:v+4]
        opts = [e.rb+h.start() for h in re.finditer(re.escape(raw), e.ro) if (e.rb+h.start())%4 == 0]
        chosen, = [x for x in opts if lo < x <= hi]
        e.extra[A, 70, v] = chosen
        e.alts[chosen] = [x for x in opts if x != chosen]
        e.report["merged"]["words"].append([v, raw.hex(), chosen, opts])
    for u, indices in [(A, (96, 104, 105, 110, 117, 118, 124, 125, 126)),
                       ("sysinfo-13", (95, 96, 97, 99, 100, 101, 102))]:
        o = e.objects[u]
        pos = base.literal(e, b"".join(o.data(i) for i in indices))
        for i in indices:
            e.data[u, i] = pos
            pos += len(o.data(i))
    first = e.data[prior.A, 224]+len(e.objects[prior.A].data(224))
    output = bytearray()
    for i, j in ((67, 65), (83, 81)):
        fields = []
        raw = obj.data(i)
        for p, k, (_, _, dest, v), add in obj.relocations(i):
            require((p, k, dest, v) == (4*len(fields), 2, j, 0) and 0 <= add-p < len(obj.data(j)), "case")
            fields.append((p, e.placed[A, j], add))
        require(len(fields) == 53 and len(raw) == 212, "switch extent")
        linked = db.prior.apply_pc32(raw, first, fields)
        require(e.ro[first-e.rb:first-e.rb+len(raw)] == linked, "switch bytes")
        controls = []
        for n, (p, dest, add) in enumerate(fields):
            moved = fields.copy()
            moved[n] = p, dest+1, add
            wrong = db.prior.apply_pc32(raw, first, moved)
            require(wrong != linked, "shift case")
            controls.append(digest(wrong))
        e.data[A, i] = first
        e.report["switches"].append(dict(section=i, first=first, fields=fields, controls=controls, sha256=digest(linked)))
        output.extend(linked)
        first += len(raw)
    require(first == e.data[A, 96], "end of adjacent jump tables")
    return output


def tls(e, tmp):
    seg, = [s for s in e.elf.iter_segments() if s["p_type"] == "PT_TLS"]
    start, stop, align = (seg[k] for k in ("p_filesz", "p_memsz", "p_align"))
    obj = e.objects[A]
    std = e.objects["std-0"]
    # Disjoint source with one TPOFF32 identifies the panic counter.
    # KEYS follows it directly in the same standard library TLS unit.
    va = e.dispatch["panic"]["tls"]
    (p, kind, (_, _, j, v), add), = std.relocations(651)
    require((kind, j, v, add) == (23, 1252, 0, 0) and "LOCAL_PANIC_COUNT" in std.names[j], "panic counter")
    tests = []
    for off in range(start, stop-std.sec[j][5]+1, std.sec[j][8]):
        source = bytearray(std.data(651))
        struct.pack_into("<i", source, p, off-stop)
        tests.append([off, digest(source), source == base.expected(e, va)])
    panic, = [x for x, _, ok in tests if ok]
    current = panic+std.sec[j][5]
    (p, _, (sym, _, _, _), a), = [r for r in obj.relocations(86) if r[1] == 22]
    require("RandomState3new4KEYS" in sym and e.definitions[sym] == ("std-0", j+1, 0) and
            std.sec[j+1][5] == 24 and current%std.sec[j+1][8] == 0 and a == -4, "KEYS")
    before = obj.data(86)[p-3:p+4]
    (tmp/"word").write_bytes(before)
    linker = Path(subprocess.check_output(["rustc", "+1.95.0", "--print", "sysroot"], text=True).strip()) / \
        "lib/rustlib/x86_64-unknown-linux-gnu/bin/rust-lld"
    words = []
    for off in (current, current+8):
        asm = f"""
.section .tdata,"awT",@progbits
.balign {align}
.zero {start}
.section .tbss,"awT",@nobits
.zero {off-start}
.type state,@tls_object
state:
.zero {stop-off}
.text
.globl _start
_start:
.incbin "word"
.reloc _start+3,R_X86_64_GOTTPOFF,state-4
"""
        subprocess.run(["as", "--64", "-o", "tls.o"], input=asm, text=True, cwd=tmp, check=True)
        subprocess.run([linker, "-flavor", "gnu", "-pie", "tls.o", "-o", "linked"], cwd=tmp, check=True)
        out = ELFFile(io.BytesIO((tmp/"linked").read_bytes()))
        check, = [s for s in out.iter_segments() if s["p_type"] == "PT_TLS"]
        require(all(check[k] == seg[k] for k in ("p_filesz", "p_memsz", "p_align")), "same TLS geometry")
        word = out.get_section_by_name(".text").data()
        require(len(word) == 7 and int.from_bytes(word[-4:], "little", signed=True) == off-stop, "relaxation")
        words.append(word)
    require(words[0][:3] == words[1][:3] and words[0] != words[1], "alternate TLS offset")
    e.offsets = {("std-0", 1253): current-stop}
    e.relax = {before: words[0][:3]}
    e.alts[current-stop] = [current+8-stop]
    e.report["tls"] = dict(segment=[start, stop, align], keys=current, panic=panic, witness=va, trials=tests,
                           offset=p, loads=[buf.hex() for buf in (before, *words)])


def link(e, i):
    if i not in (37, 86):
        return prior.prior.link(e, A, i)
    obj = e.objects[A]
    raw = obj.data(i)
    va = e.placed[A, i]
    fields = ray.fields_for(e, A, i)
    linked = ray.apply(e, raw, va, fields)
    require(linked == base.expected(e, va), "complete FDE "+hex(va))
    controls = []
    for n, (p, _, _, _, _) in enumerate(fields):
        trial = [f.copy() for f in fields]
        trial[n][3] += 1
        wrong = ray.apply(e, raw, va, trial)
        require(wrong != linked, "shifted field")
        controls.append([p, digest(wrong)])
    for selected in sorted({f[3] for f in fields}):
        for other in e.alts.get(selected, []):
            trial = [[p, k, s, other if d == selected else d, add] for p, k, s, d, add in fields]
            wrong = ray.apply(e, raw, va, trial)
            require(wrong != linked, "alternate placement")
            e.report["alternatives"].append([va, selected, other, digest(wrong)])
    if i == 37:
        require(not fields, "raw next_code_point")
        wrong = bytes([raw[0]^1])+raw[1:]
        require(wrong != linked, "first byte control")
        controls.append([0, digest(wrong)])
    build = dict(unit=A, section_index=i, symbol=base.url.symbol(obj.names[i][6:]), fields=fields, controls=controls,
                 control_offset=controls[0][0], control_sha256=controls[0][1])
    return dict(start=va, fde=e.frames[va]["fde"], component="foundation", dependency="rust-core", builds=[build],
                unlinked_sha256=digest(raw), sha256=digest(linked),
                before_raw_equal_bytes=sum(a == b for a, b in zip(raw, linked))), linked


def rebuild(args, tmp):
    e = load(args)
    helpers(e)
    jump = data(e)
    tls(e, tmp)
    rows, covered, layout, code, joined = [], [], [], bytearray(), bytearray()
    for i in METHODS:
        row, body = link(e, i)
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
                require(i in (16, 25, 27, 37), "prior reference")
                row.update(status="previously_covered", offset=va-0x5caca20)
                covered.append(row)
                continue
            require(before == row["unlinked_sha256"], "original unlinked section "+str(i))
            row.update(status="upgrade")
        else:
            require(i in (3, 11, 19, 29, 32, 35, 40, 42), "new core method")
            row.update(id=f"node115-process-core-{va:x}", end=end, status="new")
        row["offset"] = len(code)
        code.extend(body)
        rows.append(row)
    require(len(rows) == 27 and len(covered) == 4, "complete process cohort")
    local = base.codec.uw.z.align_text(tmp, layout, joined, FIRST)
    require(len(local) == STOP-FIRST and local == e.text[FIRST-e.base:STOP-e.base], "aligned process image")
    proof = json.loads(db.checked(CPU/"linked-comparison.json", PREFIX))
    span, = proof["runs"]
    head = db.checked(CPU/"linked-text.bin", proof["text_sha256"])
    start = span["first"]
    require(start == 0x5caca20 and span["stop"] == FIRST and len(head) == FIRST-start, "adjacent CPU image")
    text = head+local
    methods = [x for x in e.frames if start <= x < STOP]
    padding = len(text)-sum(e.frames[x]["end"]-x for x in methods)
    require(text == e.text[start-e.base:STOP-e.base] and len(methods) == span["methods"]+len(layout),
            "unmasked contiguous image")
    runs = [dict(first=start, stop=STOP, methods=len(methods), offset=0, bytes=len(text),
                 padding=padding, sha256=digest(text))]
    aliases = []
    for r in covered:
        if r["start"] in (e.placed[A, 25], e.placed[A, 27]):
            aliases.append([r["id"], r["start"], r["offset"], r["length"], r["builds"][0]["symbol"]])
    require(len(aliases) == 2 and e.objects[A].data(25) == e.objects[A].data(27), "equivalent drop aliases")
    for x, y in ((0, 1), (1, 0)):
        require(any(field[1:3] == [aliases[x][1], aliases[y][1]] for field in e.report["alternatives"]),
                "failed swapped alias")
    e.report.update(helpers=e.helpers, records=rows, previously_covered=covered, runs=runs,
                    aliases=aliases, prefix_sha256=PREFIX, local_bytes=len(joined), local_padding=len(local)-len(joined),
                    code_bytes=len(code), code_sha256=digest(code), text_sha256=digest(text))
    return {"linked-jump.bin": jump, "linked-code.bin": code, "linked-text.bin": text,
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
