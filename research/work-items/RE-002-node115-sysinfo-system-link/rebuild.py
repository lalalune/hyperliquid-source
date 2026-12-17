"""Link the sysinfo collection, system and Linux hwmon units against node 115."""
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
PROCESS = HERE.parent/"RE-002-node115-sysinfo-process-link"
SCRIPT = PROCESS/"rebuild.py"
if sha256(SCRIPT.read_bytes()).hexdigest() != "ef102cabb48edbec2b48419585a62ff66abdad789d446d41e0e278a2bfc16713":
    raise ValueError("changed process proof")
prior = SimpleNamespace(**runpy.run_path(str(SCRIPT)))
ray, base, db, digest, require = prior.ray, prior.base, prior.db, prior.digest, prior.require
PREFIX = "3f97a3ec50bce323160095c7256cf293e58016e7859bc916f05f2586126deda1"
FIRST, STOP = prior.STOP, 0x5cc15a0
A, B, C, D, F, G = ("sysinfo-"+f"{n:02}" for n in (2, 3, 4, 5, 13, 15))
GROUPS = {
    A: (15, 12, 9, 6, 3, 18, 24, 21, 26, 29, 33, 35, 38, 40, 42, 44, 46, 48, 51, 54, 56, 71),
    B: (3, 5, 7, 10, 13, 15, 18, 20, 22, 25, 28, 32, 44, 46, 48),
    C: (3, 7, 9, 15, 20, 13, 23, 25, 27),
    D: (3, 7, 10, 13, 16, 19, 22, 24, 27, 31, 36, 39),
}
MAIN = tuple((u, i) for u, sections in GROUPS.items() for i in sections)
AUX = ((G, 20), (F, 12), (F, 14), (F, 16))


def load(args):
    e = prior.load(args)
    prior.helpers(e)
    prior.data(e)
    e.process = e.report
    e.report = dict(target_sha256=db.prior.TARGET, registry_sha256=prior.prior.SNAPSHOT,
                    earlier_registry_sha256=ray.LEDGER, base_registry_sha256=base.REGISTRY,
                    lock_sha256=prior.prior.LOCK, archive=e.cpu["archive"], alternatives=[], locations=[],
                    tables=[], literals=[], placements=[], switches=[], merged=[])
    e.helpers, e.alts = {}, {}
    cursor = FIRST
    for u, i in MAIN:
        obj = e.objects[u]
        size = len(obj.data(i))
        if (u, i) == (D, 31):
            require(digest(obj.data(i)) == e.old[cursor]["source"]["body_sha256"], "prior TLS section")
        else:
            opts = base.options(e, u, i)
            require(cursor in opts, "candidate "+hex(cursor))
            e.alts[cursor] = [x for x in opts if x != cursor]
        require(e.frames[cursor]["end"] == cursor+size and e.placed.setdefault((u, i), cursor) == cursor,
                "section extent")
        cursor = (cursor+size+15)&-16
    require(cursor == STOP and sorted(x for x in e.frames if FIRST <= x < STOP) ==
            [e.placed[key] for key in MAIN], "complete system run")
    return e


def helpers(e):
    for u, i in (("sysinfo-06", 20), ("sysinfo-09", 28), (G, 20), (F, 12), (F, 16)):
        opts = base.options(e, u, i, i == 28)
        va, = [x for x in opts if STOP <= x < 0x5cd1a30]
        e.placed[u, i] = va
        if i == 28:
            slot, = e.slots[va]
            e.alts[slot] = [s for x in opts if x != va for s in e.slots[x]]
        else:
            e.alts[va] = [x for x in opts if x != va]
        e.report["placements"].append([u, i, va, opts])
    pos = (e.frames[e.placed[F, 12]]["end"]+15)&-16
    require((e.frames[pos]["end"]+15)&-16 == e.placed[F, 16] and
            len(e.objects[F].data(14)) == e.frames[pos]["end"]-pos, "FnOnce between two methods")
    e.placed[F, 14] = pos
    panic, = [r for r in e.old.values() if r["id"] == "node115-held-identity-5c9d1c0"]
    va = panic["start"]
    opts = base.options(e, "std-0", 634, True)
    require(va in opts and digest(base.expected(e, va)) == panic["target_body_sha256"] ==
            panic["source"]["body_sha256"], "access panic")
    e.placed["std-0", 634] = va
    chosen, = e.slots[va]
    e.alts[chosen] = [slot for x in opts if x != va for slot in e.slots[x]]
    e.helpers["panic_access_error"] = dict(chosen=va, slot=chosen, choices=opts)


def tables(e):
    pos = e.data[prior.A, 132]+32
    for u, sections in ((A, (93, 95)), (B, (61, 63, 65)), (C, (31, 33, 35, 37, 39)), (D, (45, 54))):
        for i in sections:
            ray.location(e, u, i, pos)
            e.alts[pos] = [x for x in e.report["locations"][-1][-1] if x != pos]
            pos += 24
    # The empty group address belongs to the same unit as network.rs.
    # Its preceding three source records select it among duplicate tables.
    obj = e.objects[F]
    require(obj.data(109) == e.objects[prior.A].data(131), "shared hash table group")
    dest = e.data[F, 109] = e.data[prior.A, 131]
    opts = [p for p, d in e.relative.items() if d == dest and e.tables[p-e.tb:p-e.tb+32] == obj.data(110)]
    addr, = [p for p in opts if e.tables[p-e.tb-48:p-e.tb-24][16:] == obj.data(103)[16:] and
             e.tables[p-e.tb-24:p-e.tb][16:] == obj.data(105)[16:]]
    for n, i in enumerate((93, 103, 105)):
        ray.location(e, F, i, addr-72+n*24)
    ray.rand.table(e, F, 110, addr)
    e.alts[addr] = [p for p in opts if p != addr]
    # The std/thread/local.rs Location is repeated. CGU 07 also
    # retains three successive Rayon vec.rs coordinates right after it.
    unit = "sysinfo-07"
    object7 = e.objects[unit]
    path = base.literal(e, b"/home/ubuntu/hl/code_Mainnet/z_vendor/rayon/src/vec.rs")
    group = (110, 116, 118, 120)
    anchor, = [x for x, d in e.relative.items() if d == path and
               all(e.relative.get(x+n*24) == path and e.tables[x+n*24+16-e.tb:x+n*24+24-e.tb] ==
                   object7.data(i)[16:] for n, i in enumerate(group[1:]))]
    for n, i in enumerate(group):
        ray.location(e, unit, i, anchor+24*(n-1))
        e.alts[e.data[unit, i]] = [x for x in e.report["locations"][-1][-1] if x != e.data[unit, i]]


def jump(e, u, index, j, pos):
    obj = e.objects[u]
    fields = []
    raw = obj.data(index)
    for p, k, (_, _, dest, v), add in obj.relocations(index):
        require((p, k, dest, v) == (4*len(fields), 2, j, 0) and 0 <= add-p < len(obj.data(j)), "case")
        fields.append((p, e.placed[u, j], add))
    require(len(fields)*4 == len(raw), "switch extent")
    linked = db.prior.apply_pc32(raw, pos, fields)
    require(e.ro[pos-e.rb:pos-e.rb+len(raw)] == linked, "switch bytes")
    controls = []
    for n, (p, dest, add) in enumerate(fields):
        moved = fields.copy()
        moved[n] = p, dest+1, add
        wrong = db.prior.apply_pc32(raw, pos, moved)
        require(wrong != linked, "shift case")
        controls.append(digest(wrong))
    e.data[u, index] = pos
    e.report["switches"].append(dict(unit=u, section=index, first=pos, fields=fields,
                                     controls=controls, sha256=digest(linked)))
    return linked


def data(e):
    tables(e)
    lo, hi = (e.process["merged"][k] for k in ("lo", "hi"))
    for u, i, offsets in ((B, 31, (0, 4)), (C, 6, (0, 16)), (C, 49, range(20, 40, 4)), (D, 30, (0, 20))):
        obj = e.objects[u]
        width = obj.sec[i][9]
        require(obj.names[i] == ".rodata.cst"+str(width), "merged words")
        for v in offsets:
            word = obj.data(i)[v:v+width]
            options = [e.rb+x.start() for x in re.finditer(re.escape(word), e.ro) if (e.rb+x.start())%width == 0]
            va, = [x for x in options if width == 16 or lo < x <= hi]
            e.extra[u, i, v] = va
            e.alts[va] = [x for x in options if x != va]
            e.report["merged"].append([u, i, v, va, options])
    obj = e.objects[D]
    require(obj.names[44] == ".rodata.str1.1", "merged formatting strings")
    # The archive's local source path precedes these literals. Use each
    # compiler symbol offset for lookup, recording the literal itself
    # rather than the variable path length in the comparison.
    offsets = sorted({v for _, _, (_, _, j, v), _ in obj.relocations(39) if j == 44})
    require(len(offsets) == 3, "source formatting strings")
    for v in offsets:
        word = obj.data(44)[v:].split(b"\0", 1)[0]+b"\0"
        opts = [e.rb+x.start() for x in re.finditer(re.escape(word), e.ro)]
        addr, = [x for x in opts if e.ro[x-e.rb-1] == 0]
        e.extra[D, 44, v] = addr
        e.alts[addr] = [x for x in opts if x != addr]
        e.report["merged"].append([D, 44, word.hex(), addr, opts])
    for u, indices in ((B, range(51, 60)), (D, (43, 52, 56))):
        obj = e.objects[u]
        pos = base.literal(e, b"".join(obj.data(i) for i in indices))
        for i in indices:
            e.data[u, i] = pos
            pos += len(obj.data(i))
    end = e.data[B, 59]+len(e.objects[B].data(59))
    pos = (end+3)&-4
    require(e.ro[end-e.rb:pos-e.rb] == bytes(pos-end), "switch alignment")
    output = bytearray()
    for u, i, j in ((C, 11, 9), (C, 17, 15), (D, 33, 31)):
        output.extend(jump(e, u, i, j, pos+len(output)))
    require(pos+len(output) == e.data[D, 43], "adjacent switch tables")
    return output


def tls(e, tmp):
    prior.tls(e, tmp)
    info = e.report["tls"]
    start, stop, align = info["segment"]
    words = []
    for u, i in ((D, 31), (F, 14)):
        obj = e.objects[u]
        for p, k, (sym, _, _, _), add in obj.relocations(i):
            if k == 22:
                require(e.definitions[sym] == ("std-0", 1253, 0) and add == -4, "same KEYS static")
                words.append(obj.data(i)[p-3:p+4])
    require(len(set(words)) == len(words) == 4, "four distinct GOTTPOFF operations")
    linker = Path(subprocess.check_output(["rustc", "+1.95.0", "--print", "sysroot"], text=True).strip()) / \
        "lib/rustlib/x86_64-unknown-linux-gnu/bin/rust-lld"
    (tmp/"loads").write_bytes(b"".join(words))
    info["operations"] = []
    for off in (info["keys"], info["keys"]+8):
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
.incbin "loads"
"""
        for n in range(len(words)):
            asm += f".reloc _start+{7*n+3},R_X86_64_GOTTPOFF,state-4\n"
        subprocess.run(["as", "--64", "-o", "tls.o"], input=asm, text=True, cwd=tmp, check=True)
        subprocess.run([linker, "-flavor", "gnu", "-pie", "tls.o", "-o", "linked"], cwd=tmp, check=True)
        out = ELFFile(io.BytesIO((tmp/"linked").read_bytes()))
        seg, = [s for s in out.iter_segments() if s["p_type"] == "PT_TLS"]
        require([seg[k] for k in ("p_filesz", "p_memsz", "p_align")] == info["segment"], "same TLS geometry")
        text = out.get_section_by_name(".text").data()
        for n, before in enumerate(words):
            after = text[7*n:7*n+7]
            require(e.relax.setdefault(before, after[:3]) == after[:3] and
                    after[3:] == struct.pack("<i", off-stop), "TLS relaxation")
            info["operations"].append([off, before.hex(), after.hex()])


def link(e, u, i):
    if (u, i) not in ((D, 31), (F, 14)):
        return prior.prior.prior.link(e, u, i)
    va = e.placed[u, i]
    obj = e.objects[u]
    raw = obj.data(i)
    fields = []
    for p, k, (s, _, j, v), add in obj.relocations(i):
        key = (u, j, v) if j else e.definitions.get(s)
        if k == 22:
            require(key == ("std-0", 1253, 0), "KEYS reference")
            dest = e.offsets[key[:2]]
        elif key in e.extra:
            require(k == 2, "merged word")
            dest = e.extra[key]
        elif s in e.special:
            require(k == 9, "GOT reference")
            dest = e.special[s]
        else:
            require(k in (2, 4, 9), "source field")
            dest = base.address(e, u, s, j, v, k)
        fields.append([p, k, base.url.symbol(s or obj.names[j]), dest, add])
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
    build = dict(unit=u, section_index=i, symbol=base.url.symbol(obj.names[i][6:]), fields=fields, controls=controls,
                 control_offset=controls[0][0], control_sha256=controls[0][1])
    return dict(start=va, fde=e.frames[va]["fde"], component="foundation", dependency="rust-core", builds=[build],
                unlinked_sha256=digest(raw), sha256=digest(linked),
                before_raw_equal_bytes=sum(a == b for a, b in zip(raw, linked))), linked


def rebuild(args, tmp):
    e = load(args)
    helpers(e)
    jump = data(e)
    tls(e, tmp)
    proof = json.loads(db.checked(PROCESS/"linked-comparison.json", PREFIX))
    prefix, = proof["runs"]
    head = db.checked(PROCESS/"linked-text.bin", proof["text_sha256"])
    start = prefix["first"]
    require(start == 0x5caca20 and prefix["stop"] == FIRST and len(head) == FIRST-start, "adjacent process image")
    rows, covered, runs, code, text = [], [], [], bytearray(), bytearray()
    for first, stop, jobs in ((FIRST, STOP, MAIN), (0x5ccc840, 0x5ccc860, AUX[:1]),
                              (0x5ccd5f0, 0x5ccd6d0, AUX[1:])):
        layout, joined = [], bytearray()
        for u, i in jobs:
            row, body = link(e, u, i)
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
                    require((u, i) in ((A, 29), (A, 40), (A, 42), (B, 3), (B, 7), (D, 13)), "prior reference")
                    row.update(status="previously_covered", offset=va-start)
                    covered.append(row)
                    continue
                require(before == row["unlinked_sha256"], "original unlinked section "+str((u, i)))
                row.update(status="upgrade")
            else:
                sym = row["builds"][0]["symbol"]
                require("core" in sym, "new core method")
                row.update(id=f"node115-sysinfo-system-{va:x}", end=end, status="new")
            row["offset"] = len(code)
            code.extend(body)
            rows.append(row)
        require([r["start"] for r in layout] == sorted(x for x in e.frames if first <= x < stop),
                "local FDE coverage")
        local = base.codec.uw.z.align_text(tmp, layout, joined, first)
        require(len(local) == stop-first and local == e.text[first-e.base:stop-e.base], "aligned local image")
        image = head+local if first == FIRST else local
        left = stop-len(image)
        methods = [x for x in e.frames if left <= x < stop]
        padding = len(image)-sum(e.frames[x]["end"]-x for x in methods)
        require(image == e.text[left-e.base:stop-e.base] and len(methods) ==
                len(layout)+(prefix["methods"] if first == FIRST else 0), "unmasked contiguous image")
        runs.append(dict(first=left, stop=stop, methods=len(methods), offset=len(text), bytes=len(image),
                         padding=padding, sha256=digest(image)))
        text.extend(image)
    require(len(rows) == 56 and len(covered) == 6, "complete cohort")
    aliases = [[r["id"], r["start"], r["offset"], r["length"], r["builds"][0]["symbol"]]
               for r in covered if r["start"] in (e.placed[A, 40], e.placed[A, 42])]
    require(len(aliases) == 2 and e.objects[A].data(40) == e.objects[A].data(42), "drop aliases")
    for x, y in ((0, 1), (1, 0)):
        require(any(field[1:3] == [aliases[x][1], aliases[y][1]] for field in e.report["alternatives"]),
                "swapped aliases")
    e.report.update(helpers=e.helpers, records=rows, previously_covered=covered, runs=runs,
                    aliases=aliases, prefix_sha256=PREFIX, code_bytes=len(code),
                    code_sha256=digest(code), text_sha256=digest(text))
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
