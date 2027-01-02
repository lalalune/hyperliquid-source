"""Re-link Rust sysroot file, TLS, dispatch and feature methods on Linux x86-64 node 115."""
import argparse
from hashlib import sha256
import io
import json
from pathlib import Path
import runpy
import struct
import subprocess
import tempfile
from types import SimpleNamespace

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
WRITERS = HERE.parent/"RE-002-node115-std-writers-link"
SCRIPT = WRITERS/"rebuild.py"
if sha256(SCRIPT.read_bytes()).hexdigest() != "ae6f262af4d87bd21821d9fa047bb34acc224801cfc49808fb8d5745ed025005":
    raise ValueError("changed writer proof")
wr = SimpleNamespace(**runpy.run_path(str(SCRIPT)))
ray = wr.ray
base, db, url, digest, require = wr.base, wr.db, wr.url, wr.digest, wr.require
LOCK = "f4e6e5aed2cee992dbbcfb50b39a79bf240ca8d7f7c2eb80ef8843940e10e385"
DETECT = "069bedd255a5a64c4e816cad7378b281c292b76791c979f0656c58a7b96a356e"
HELD = "b66dc4d37187181e6cb2dc744ce6c9a2b41ec38bf21a680408c1f488228e393e"
WRITER_PROOF = "639cd0fe363db5113dce9da0be785be8486d7fe15d770c020647bfc941c0fb11"
PRIOR = {k: v for k, v in wr.PRIOR.items() if k.endswith("linked-code.bin")}
PRIOR.update({
    "held-lifecycle-link/linked-code.bin": "44e7658a72d9995b108f0fe03014b0e9634386ee12603ab05ec955ab688d5d0c",
    "std-vtable-link/linked-code.bin": "9f9976a3031fc8f9395755a66f7d8aabe39c483c87cad7588097f794032aaa47",
})
S, L, C, D, F = "std-0", "libstd", "core-0", "std_detect", "filemethods_std"
RUNS = [(0x5ca0d20, 0x5ca19c0), (0x5ca53b0, 0x5ca5650), (0x5cad7b0, 0x5cae3f0)]
JOBS = [(S, 685, 0x5ca0e20), (F, 588, 0x5ca0ef0), (F, 590, 0x5ca0ff0),
        (F, 593, 0x5ca1480), (F, 596, 0x5ca1670), (S, 718, 0x5ca53f0),
        (S, 723, 0x5ca55e0), (S, 725, 0x5ca55f0), (L, 1626, 0x5ca5600),
        (S, 727, 0x5ca5610), (D, 9, 0x5cadd50), (D, 11, 0x5cae3e0)]
TYPES = [(S, 723, 1440), (S, 725, 1408), (L, 1626, 3517)]


def load(args):
    e = wr.load(args)
    db.checked(HERE/"probe/Cargo.lock", LOCK)
    e.held = json.loads(db.checked(HERE.parent/"RE-002-node115-held-lifecycle-link/linked-comparison.json", HELD))
    e.writers = json.loads(db.checked(WRITERS/"linked-comparison.json", WRITER_PROOF))
    e.epoch = json.loads(db.checked(wr.EPOCH/"linked-comparison.json", wr.PROOF))
    d = args.target_dir/"x86_64-unknown-linux-gnu/release/deps"
    for u, pattern in [(F, "filemethods-*.std-*.rcgu.o.rcgu.o"), ("filemethods", "filemethods-*.filemethods.*.rcgu.o")]:
        file, = sorted(d.glob(pattern))
        e.objects[u] = db.Object(file.read_bytes())
    libdir = Path(subprocess.check_output(["rustc", "+1.95.0", "--print", "target-libdir"], text=True).strip())
    path = libdir/"libstd_detect-e305c7135f50bfab.rlib"
    db.checked(path, DETECT)
    member = "std_detect-e305c7135f50bfab.std_detect.4859ea97f15b1179-cgu.0.rcgu.o"
    e.objects[D] = db.Object(subprocess.check_output(["ar", "p", path, member]))
    e.report = dict(target_sha256=db.prior.TARGET, registry_sha256=ray.LEDGER, base_registry_sha256=base.REGISTRY,
                    libstd_sha256=ray.LIBSTD, lock_sha256=LOCK, std_detect_sha256=DETECT, previous_images=PRIOR,
                    writer_sha256=WRITER_PROOF, held_sha256=HELD, locations=[], tables=[], literals=[], type_words=[], alternatives=[])
    e.alts, e.extra = {}, {}
    for u, i, va in JOBS:
        o = e.objects[u]
        require(o.sec[i][8] == 16 and o.names[i].startswith(".text.") and
                len(o.data(i)) == e.frames[va]["end"]-va, "complete source section")
        if (u, i) != (S, 718):
            require(va in base.options(e, u, i), "fixed bytes "+hex(va))
        e.placed[u, i] = va
    return e


def tables(e):
    std = e.objects[S]
    for u, i, section in TYPES+[(S, 727, 1074)]:
        obj, dest = e.objects[u], e.placed[u, i]
        header = obj.data(section)
        require(len(header) == 32, "vtable size")
        # Debug appears in many units. The exact local drop method and
        # table header identify the originating std unit's own table.
        matches = [a-24 for a, ptr in e.relative.items() if ptr == dest and
                   e.tables[a-e.tb-24:a-e.tb+8] == header]
        drops = [j for p, _, (_, _, j, _), _ in obj.relocations(section) if p == 0]
        if drops:
            j, = drops
            valid = base.options(e, u, j)
            matches = [a for a in matches if e.relative.get(a) in valid]
            if i == 727:
                matches = [a for a in matches if e.writers["tables"][-1][2] < a < e.writers["dispatch"]["stderr"]]
            ptr, = matches
            e.placed[u, j] = e.relative[ptr]
        else:
            ptr, = matches
        ray.rand.table(e, u, section, ptr)
        if i == 727:
            continue
        (p, k, (_, _, j, v), add), = obj.relocations(i)
        require((p, k, add) == (6, 2, -4) and obj.names[j] == ".rodata.cst16", "type word")
        word = obj.data(j)[v:v+16]
        addr = base.literal(e, word)
        e.extra[u, j, v] = addr
        e.report["type_words"].append([u, i, j, v, addr, digest(word)])
    require(e.data[S, 1408]+32 == e.data[L, 3517], "str and unit table order")
    words = [x[4] for x in e.report["type_words"]]
    for addr in words:
        e.alts[addr] = [x for x in words if x != addr]
    # At the end of std, a 16-byte pthread key cell is followed
    # immediately by the two enabled sendfile/splice bytes.
    run = e.placed[S, 718]
    ptr, = [p-8 for p, x in e.relative.items() if x == run]
    file = e.objects[F]
    require([(p, k, j, v, a) for p, k, (_, _, j, v), a in std.relocations(1402)] == [(8, 1, 718, 0, 0)],
            "TLS destructor cell")
    require([i for i in range(1194, 1199) if file.names[i].startswith(".data.")] == [1194, 1196, 1197] and
            file.data(1194) == std.data(1402) and file.data(1196) == file.data(1197) == b"\1", "source placement")
    data = e.elf.get_section_by_name(".data")
    off = ptr-data["sh_addr"]
    require(off >= 0 and data.data()[off:off+18] == file.data(1194)+file.data(1196)+file.data(1197), "data block")
    e.data[S, 1402], e.data[F, 1196], e.data[F, 1197] = ptr, ptr+16, ptr+17
    e.alts[ptr+16], e.alts[ptr+17] = [ptr+17], [ptr+16]
    e.report["destructor"] = dict(cell=ptr, run=run, splice=ptr+16, sendfile=ptr+17)


def helpers(e):
    anchor = e.held["anchors"]
    for src, i, key in [(e.epoch, 74, "drop"), (e.writers, 906, "stderr")]:
        rec, = [r for r in src["records"] if r["start"] == anchor[key]]
        require(digest(e.objects[S].data(i)) == rec["unlinked_sha256"] and
                digest(base.expected(e, rec["start"])) == rec["sha256"], "previous exact helper")
        e.placed[S, i] = rec["start"]
    fields = [(r["id"], f[3]) for r in e.worker["records"] for b in r["builds"] for f in b["fields"]
              if "panic_already_borrowed" in f[2]]
    slot, = {v for _, v in fields}
    require(len(set(fields)) == 2 and e.relative[slot] in base.options(e, C, 57, True), "borrow witnesses")
    e.placed[C, 57] = e.relative[slot]
    # The two adjacent core assertion shims occur in exactly this
    # source order. The first has already been identified by once_cell.
    jj = e.openssl["openssl-probe"]["assertion"]["helper"]
    obj = e.objects[C]
    yy = e.frames[jj]["end"]
    require("assert_failedjj" in obj.names[3] and "assert_failedyy" in obj.names[5] and
            obj.sec[3][8] == obj.sec[5][8] == 1 and obj.data(3) == obj.data(5) and
            jj in base.options(e, C, 3, True) and yy in base.options(e, C, 5, True), "assertion pair")
    e.placed[C, 5] = yy
    e.alts[e.slots[yy][0]] = [p for x in base.options(e, C, 5, True) if x != yy for p in e.slots[x]]
    e.report["witnesses"] = dict(assertion=[jj, yy], borrow=fields, drop=anchor["drop"], stderr=anchor["stderr"])
    # Unique and consecutive source coordinates from the same compilation unit.
    for u, i in [(S, 1331), (F, 1138), (F, 1140)]:
        obj = e.objects[u]
        (_, _, (_, _, j, v), add), = obj.relocations(i)
        n = struct.unpack_from("<Q", obj.data(i), 8)[0]
        addr = base.literal(e, obj.data(j)[v+add:v+add+n])
        pos, = [a for a, target in e.relative.items() if target == addr and
                e.tables[a-e.tb:a-e.tb+24] == obj.data(i)]
        ray.location(e, u, i, pos)
    require(e.data[S, 1331]+24 == e.data[F, 1138] == e.data[F, 1140]-24, "location order")
    file = e.objects[F]
    lo, hi = e.openssl["openssl-probe"]["merge"]["bounds"]
    word = file.data(911)[24:32]
    require(file.names[911] == ".rodata.cst8" and word == bytes(8), "merged zero")
    pos, = [x for x in range(lo, hi+1, 8) if e.ro[x-e.rb:x-e.rb+8] == word]
    e.extra[F, 911, 24] = pos
    e.report["zero"] = [lo, pos, hi]


def globals_and_switch(e):
    obj, std, det = e.objects[F], e.objects[L], e.objects[D]
    # HAS_COPY_FILE_RANGE immediately succeeds DEBUG_PATH_EXISTS.
    row = e.openssl["openssl-probe"]["bss"]["layout"][-1]
    require(row[0] == 3483 and "DEBUG_PATH_EXISTS" in row[5] and
            [i for i in range(3484, len(std.names)) if std.names[i].startswith(".bss.")] == [3488] and
            "HAS_COPY_FILE_RANGE" in obj.names[1198] == std.names[3488] and obj.sec[1198][5] == 1,
            "final standard-library byte")
    flag = e.data[F, 1198] = row[2]+row[3]
    init = e.placed[D, 9]
    require(base.options(e, D, 9, True) == [init], "unique detector source")
    refresh, = e.slots[init]
    slot = refresh-8
    cache = e.relative[slot]
    # The probe compiler generates the same ordered cache/refresh GOT
    # references for feature detection. Select the adjacent GOT slot only
    # if it addresses the first 24-byte gap after the final std globals.
    pair = [s for _, k, (s, _, _, _), _ in e.objects["filemethods"].relocations(17)
            if k == 9 and "std_detect" in s]
    require(pair == [det.names[72].removeprefix(".bss."), det.names[9].removeprefix(".text.unlikely.")] and
            [i for i, n in enumerate(det.names) if n.startswith(".bss.")] == [72] and
            (det.sec[72][5], det.sec[72][8]) == (24, 8), "cache and refresh symbols")
    lo, hi = db.bounds(e.elf, ".bss")
    above = sorted(x for x in e.slots if flag < x < hi)
    gaps = [x for x, y in zip(above, above[1:]) if x%8 == 0 and y-x >= 24]
    require(lo <= flag and above[0] == (flag+8)&-8 and cache == gaps[0] == above[0]+8 and
            e.slots[cache] == [slot], "BSS cache extent")
    e.data[D, 72] = slot
    e.alts[slot] = [p for x in above[:4] if x != cache for p in e.slots[x]]
    e.alts[flag] = [row[2], above[0]-1]
    e.report["globals"] = dict(flag=flag, first_bss=above[:4], symbols=pair,
                               got=[[slot, cache], [refresh, init]], size=24)
    fields = []
    va = e.placed[F, 596]
    for p, k, (_, _, j, v), a in obj.relocations(598):
        require((p, k, j, v) == (4*len(fields), 2, 596, 0), "switch field")
        fields.append((p, va, a))
    raw = obj.data(598)
    require(len(fields) == 38 and obj.sec[598][8] == 4 and e.rb%4 == 0, "case count")
    # Compare the first source relocation at every aligned .rodata offset.
    # Keep the complete candidate run only if all 38 source entries agree.
    options = []
    for off, (word,) in enumerate(struct.iter_unpack("<i", e.ro[:len(e.ro)&-4])):
        pos = e.rb+off*4
        if word == va+fields[0][2]-pos:
            linked = db.prior.apply_pc32(raw, pos, fields)
            options.append([pos, digest(linked), linked == e.ro[off*4:off*4+len(raw)]])
    pos, = [x for x, _, ok in options if ok]
    linked = db.prior.apply_pc32(raw, pos, fields)
    controls = []
    for n, (p, target, add) in enumerate(fields):
        moved = fields.copy()
        moved[n] = p, target+1, add
        wrong = db.prior.apply_pc32(raw, pos, moved)
        require(wrong != linked, "case mutation")
        controls.append(digest(wrong))
    e.data[F, 598] = pos
    e.report["switch"] = dict(va=pos, options=options, fields=fields, controls=controls, sha256=digest(linked))
    return linked


def tls(e, tmp):
    # The previous register method supplies the signed DTORS TLS offset.
    # Recheck that template, and regenerate the GOTTPOFF relaxation for
    # CURRENT with Rust's linker, including an adjacent-state control.
    seg, = [s for s in e.elf.iter_segments() if s["p_type"] == "PT_TLS"]
    start, stop, align = (seg[k] for k in ("p_filesz", "p_memsz", "p_align"))
    dtors = e.held["anchors"]["tls"]
    current = e.worker["tls"]["std_current"]
    obj = e.objects[S]
    data = e.elf.get_section_by_name(".tdata").data()
    require(dtors+stop == (40+align-1)&-align and data[dtors+stop:dtors+stop+32] == obj.data(1333) and
            obj.names[1294].endswith("thread7current7CURRENT"), "std TLS anchors")
    (p, _, (_, _, j, v), a), = [r for r in obj.relocations(718) if r[1] == 22]
    require((j, v, a) == (1294, 0, -4), "CURRENT relaxation")
    before = obj.data(718)[p-3:p+4]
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
    e.offsets = {(S, 1333): dtors, (S, 1294): current-stop}
    e.relax = {before: words[0][:3]}
    e.alts[dtors], e.alts[current-stop] = [dtors+8], [current+8-stop]
    e.report["tls"] = dict(segment=[start, stop, align], current=current, dtors=dtors, offset=p,
                           loads=[buf.hex() for buf in (before, *words)])


def fields_for(e, u, i):
    obj = e.objects[u]
    out = []
    for p, k, (s, _, j, v), add in obj.relocations(i):
        require(k in (2, 4, 9, 22, 23), "source field")
        if k in (22, 23):
            dest = e.offsets[u, j]
        elif (u, j, v) in e.extra:
            require(k == 2, "merged constant")
            dest = e.extra[u, j, v]
        elif s in e.special:
            require(k == 9, "GOT binding")
            dest = e.special[s]
        else:
            dest = base.address(e, u, s, j, v, k)
        out.append([p, k, url.symbol(s or obj.names[j]), dest, add])
    return out


def link(e, u, i):
    va = e.placed[u, i]
    obj = e.objects[u]
    raw = obj.data(i)
    fields = fields_for(e, u, i)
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
        require((u, i) == (D, 11), "short unrelocated methods")
        wrong = bytes([raw[0]^1])+raw[1:]
        require(wrong != linked, "byte mutation")
        controls.append([0, digest(wrong)])
    alternatives = [(selected, x) for selected in sorted({f[3] for f in fields})
                    for x in e.alts.get(selected, [])]
    for selected, other in alternatives:
        trial = [[p, k, s, other if d == selected else d, add] for p, k, s, d, add in fields]
        wrong = ray.apply(e, raw, va, trial)
        require(wrong != linked, "alternate placement")
        e.report["alternatives"].append([va, selected, other, digest(wrong)])
    symbol = url.symbol(obj.names[i].removeprefix(".text.").removeprefix("unlikely."))
    build = dict(unit=u, section_index=i, symbol=symbol, fields=fields, controls=controls,
                 control_offset=controls[0][0], control_sha256=controls[0][1])
    dep = "rust-core" if (u, i) == (D, 11) else "rust-std"
    return dict(start=va, fde=e.frames[va]["fde"], component="foundation", dependency=dep, builds=[build],
                unlinked_sha256=digest(raw), sha256=digest(linked),
                before_raw_equal_bytes=sum(a == b for a, b in zip(raw, linked))), linked



def rebuild(args, tmp):
    e = load(args)
    tables(e)
    helpers(e)
    jump = globals_and_switch(e)
    tls(e, tmp)
    keys = {x: (u, i) for u, i, x in JOBS}
    rows, existing, linked = [], [], {}
    data, text = bytearray(), bytearray()
    inputs = {"research/work-items/RE-002-node115-"+p: db.checked(ROOT/("research/work-items/RE-002-node115-"+p), h)
              for p, h in PRIOR.items()}
    for va in sorted(x for x in e.frames if any(left <= x < right for left, right in RUNS)):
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
        row, code = link(e, *keys[va])
        linked[va] = code
        if matches:
            require(source["body_sha256"] == row["unlinked_sha256"], "prior unlinked section")
            row.update(id=old["id"], length=end-va, component=old["component"], dependency=old["dependency"],
                       prior_sha256=source["body_sha256"], status="upgrade")
        else:
            row.update(id=f"node115-file-{va:x}", end=end, status="new")
        row["offset"] = len(data)
        data.extend(code)
        rows.append(row)
    require(len(existing) == 7 and len(rows) == 12, "previously exact methods")
    runs = []
    for first, stop in RUNS:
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
    return {"linked-jump.bin": jump, "linked-code.bin": data, "linked-text.bin": text,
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
