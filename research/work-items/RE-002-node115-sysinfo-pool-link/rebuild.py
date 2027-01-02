"""Rebuild the sysinfo worker and sort unit, including Rayon TLS, against node #115."""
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
import tomllib
from types import SimpleNamespace

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
HASH = HERE.parent/"RE-002-node115-sysinfo-hashbrown-link"
SCRIPT = HASH/"rebuild.py"
if sha256(SCRIPT.read_bytes()).hexdigest() != "b503d4fbee6763dac065508cb92b1a0c3d5038fdcc7ea7c3fab34bacf1755530":
    raise ValueError("changed hashbrown proof")
prior = SimpleNamespace(**runpy.run_path(str(SCRIPT)))
ray, base, db, digest, require = prior.ray, prior.base, prior.db, prior.digest, prior.require
PREFIX = "e77d09ac8b5c7dd26118abcf7386a259fe977cbee4d5e49ce62e70716df99cbe"
RAYON = "e9a75e9ef6e2232b6618fe48a12f8626064fcb658221105e3b79d933f0cbfeee"
LOCK = "e3d8183969960ab9009c5c7a192e72efda5b872b5f2e2346b8a82fbcc0906db9"
EARLIER = "eead3536e72f2862ec4bfbec6af81c4d910b1a49b509234243c7d26186ad927f"
A, B, C, D, E, F = ("pool-"+f"{i:02}" for i in (7, 8, 9, 10, 11, 15))
FIRST, STOP = 0x5cc3500, 0x5cc65b0
SECTIONS = (6, 3, 10, 13, 16, 19, 24, 35, 38, 43, 45, 47, 50, 53, 56, 61, 63, 65, 68, 71, 73, 75, 78, 86,
            94, 96, 103, 106)


def fixed(e, u, i, left, right):
    obj = e.objects[u]
    raw = obj.data(i)
    rs = obj.relocations(i)
    require(all(k in (2, 4, 9, 22, 23) for p, k, s, add in rs), "relocation kinds")
    runs = list(zip([0]+[p+4 for p, k, s, add in rs],
                    [p-3 if k == 22 else p for p, k, s, add in rs]+[len(raw)]))
    return [x for x in sorted(e.by_length[len(raw)]) if left <= x < right and
            all(raw[a:b] == base.expected(e, x)[a:b] for a, b in runs)]


def load(args):
    e = prior.load(args)
    prior.data(e)
    e.hashbrown = e.report
    e.report = dict(target_sha256=db.prior.TARGET, registry_sha256=prior.prior.prior.prior.SNAPSHOT,
                    earlier_registry_sha256=ray.LEDGER, base_registry_sha256=base.REGISTRY,
                    lock_sha256=LOCK, earlier_lock_sha256=EARLIER, archive=e.cpu["archive"], alternatives=[],
                    locations=[], tables=[], literals=[], placements=[], merged=[])
    e.helpers, e.alts = {}, {}
    for path, checksum, epoch in (("probe", EARLIER, "0.9.18"), ("epoch20/probe", LOCK, "0.9.20")):
        lock = tomllib.loads(db.checked(HERE/path/"Cargo.lock", checksum).decode())
        versions = {p["name"]: p["version"] for p in lock["package"]}
        require([versions[n] for n in ("sysinfo", "rayon", "rayon-core", "crossbeam-deque", "crossbeam-epoch")] ==
                ["0.29.11", "1.10.0", "1.12.1", "0.8.5", epoch], "locked stacks")
    e.rayon = json.loads(db.checked(HERE.parent/"RE-002-node115-rayon-link/linked-comparison.json", RAYON))
    d = args.target_dir/"x86_64-unknown-linux-gnu/release/deps"
    paths = {"pool-"+f"{n:02}": f"systemepoch-*.sysinfo-*-cgu.{n:02}.rcgu.o.rcgu.o" for n in range(16)}
    paths["pool-alloc"] = "systemepoch-*.alloc-*.rcgu.o.rcgu.o"
    for u, pattern in paths.items():
        path, = sorted(d.glob(pattern))
        obj = e.objects[u] = db.Object(path.read_bytes())
        for s, _, i, v in obj.syms:
            if s and i:
                e.definitions.setdefault(s, (u, i, v))
    cursor = FIRST
    for i in SECTIONS:
        opts = fixed(e, A, i, FIRST, STOP)
        require(cursor in opts, "section candidate "+hex(cursor))
        e.placed[A, i] = cursor
        e.alts[cursor] = [x for x in opts if x != cursor]
        cursor = (e.frames[cursor]["end"]+15)&-16
    require(cursor == STOP and sorted(x for x in e.frames if FIRST <= x < STOP) ==
            [e.placed[A, i] for i in SECTIONS], "all pool FDEs")
    return e


def helpers(e):
    for u, i in ((D, 3), (D, 7), (D, 11), (B, 42)):
        va, = fixed(e, u, i, 0x5cc7520, 0x5cc9cd0)
        e.placed[u, i] = va
        e.helpers[str((u, i))] = dict(start=va, section_sha256=digest(e.objects[u].data(i)))
    obj = e.objects["pool-02"]
    va = e.placed["sysinfo-02", 35]
    opts = base.options(e, "pool-02", 35)
    require(obj.data(35) == e.objects["sysinfo-02"].data(35) and va in opts, "matched earlier process helper")
    e.placed["pool-02", 35] = va
    e.alts[va] = [x for x in opts if x != va]
    e.helpers["process"] = dict(start=va, options=opts)
    # These six worker callbacks have different lengths. Place them via the
    # unrelocated fragments and contiguous shape of their own, disjoint code.
    obj = e.objects[E]
    execute = []
    for i in (78, 81, 84, 87, 90, 93):
        raw = obj.data(i)
        rs = obj.relocations(i)
        runs = [(l, r) for l, r in zip([0]+[p+4 for p, k, s, add in rs],
                [p-3 if k == 22 else p for p, k, s, add in rs]+[len(raw)]) if r-l >= 8]
        scores = []
        for x in sorted(v for v in e.frames if 0x5cc8000 <= v < 0x5cccf00):
            body = base.expected(e, x)
            hits = [[l, r, body.index(raw[l:r])] for l, r in runs if raw[l:r] in body]
            if hits:
                scores.append([sum(r-l for l, r, p in hits), x, hits])
        scores.sort(reverse=True)
        total, dest, hits = scores[0]
        require(total > 75 and all(total > s for s, x, h in scores[1:]) and
                len(raw) != e.frames[dest]["end"]-dest and "7execute" in obj.names[i], "worker role")
        e.placed[E, i] = dest
        execute.append(dict(section_index=i, unlinked_sha256=digest(raw), bytes=len(raw), address=dest,
                            fde_size=e.frames[dest]["end"]-dest, scores=scores))
    ordered = sorted(x["address"] for x in execute)
    require(len(set(ordered)) == 6 and all((e.frames[x]["end"]+15)&-16 == y for x, y in zip(ordered, ordered[1:])),
            "six consecutive worker callbacks")
    for x in ordered:
        e.alts[x] = [y for y in ordered if y != x]
    e.helpers["uncredited_callbacks"] = execute


def data(e):
    helpers(e)
    groups = ((A, (110, 112, 118, 120, 122)), (B, (68, 70, 72, 74)), (C, (53, 55)),
              (D, (40, 42, 44, 46, 48, 51)))
    pos = e.data["sysinfo-06", 58]+32
    for u, indices in groups:
        for i in indices:
            ray.location(e, u, i, pos)
            pos += 24
    # The source pair is immediately before disk.rs, and after both
    # enumerate.rs coordinates in the file-system unit.
    obj = e.objects[F]
    disk, = [i for i, n in enumerate(obj.names) if n.startswith(".data.rel.ro") and
             len(obj.data(i)) == 24 and struct.unpack("<II", obj.data(i)[16:]) == (152, 31)]
    disk_path = base.literal(e, b"/home/ubuntu/hl/code_Mainnet/z_vendor/sysinfo/src/linux/disk.rs")
    anchor, = [p for p, dest in e.relative.items() if dest == disk_path
               and e.tables[p-e.tb+16:p-e.tb+24] == obj.data(disk)[16:]]
    for u, i, off in ((E, 102, -96), (E, 104, -72), (F, 41, -48), (F, 43, -24), (F, disk, 0)):
        ray.location(e, u, i, anchor+off)
    job = e.objects[E]
    path = b"/home/ubuntu/hl/code_Mainnet/z_vendor/rayon-core/src/job.rs"
    ptr = base.literal(e, path)
    starts = [p for p, target in e.relative.items() if target == ptr and
              e.tables[p-e.tb+16:p-e.tb+24] == job.data(107)[16:] and e.relative.get(p+24) == ptr and
              e.tables[p-e.tb+40:p-e.tb+48] == job.data(109)[16:]]
    start, = [x for x in starts if pos < x < anchor]
    for n, i in enumerate((107, 109, 111, 114, 116)):
        ray.location(e, E, i, start+24*n)
    ray.location(e, ray.A, 91, e.rayon["locations"][0][6])
    for u, i, path, line, col, ptr, addr, opts in e.report["locations"]:
        e.alts[addr] = [x for x in opts if x != addr]
    run = ((A, 114), (A, 117), (D, 50), (D, 55), (E, 106), (E, 113), (E, 120))
    pos = e.data["sysinfo-05", 56]+len(e.objects["sysinfo-05"].data(56))
    require(pos == base.literal(e, b"".join(e.objects[u].data(i) for u, i in run)), "literal sequence")
    for u, i in run:
        word = e.objects[u].data(i)
        opts = [e.rb+h.start() for h in re.finditer(re.escape(word), e.ro)]
        e.data[u, i] = pos
        e.alts[pos] = [x for x in opts if x != pos]
        e.report["literals"].append([u, i, word.decode(), pos, opts])
        pos += len(word)


def tls(e, tmp):
    ray.tls(e, tmp)
    info = e.report["tls"]
    require(info == e.rayon["tls"], "Rayon TLS replay")
    seg, = [s for s in e.elf.iter_segments() if s["p_type"] == "PT_TLS"]
    start, stop, align = geometry = [seg[k] for k in ("p_filesz", "p_memsz", "p_align")]
    e.offsets[ray.A, 107] = info["worker"]-16-stop
    words = set()
    for i in SECTIONS:
        obj = e.objects[A]
        for p, k, (sym, _, _, _), add in obj.relocations(i):
            if k == 22:
                require(e.definitions[sym] in ((ray.A, 107, 0), (ray.A, 127, 0)) and add == -4, "worker TLS")
                words.add(obj.data(i)[p-3:p+4])
    words = sorted(words)
    require(words, "worker loads")
    linker = Path(subprocess.check_output(["rustc", "+1.95.0", "--print", "sysroot"], text=True).strip()) / \
        "lib/rustlib/x86_64-unknown-linux-gnu/bin/rust-lld"
    (tmp/"loads").write_bytes(b"".join(words))
    info["operations"] = []
    for off in range(info["worker"]-16, info["worker"]+9, 8):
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
        require([seg[k] for k in ("p_filesz", "p_memsz", "p_align")] == geometry, "same TLS geometry")
        text = out.get_section_by_name(".text").data()
        for n, before in enumerate(words):
            after = text[7*n:7*n+7]
            require(e.relax.setdefault(before, after[:3]) == after[:3] and
                    after[3:] == struct.pack("<i", off-stop), "TLS relaxation")
            info["operations"].append([off, before.hex(), after.hex()])


def link(e, u, i):
    va = e.placed[u, i]
    obj = e.objects[u]
    raw = obj.data(i)
    fields = []
    for p, k, (s, _, j, v), add in obj.relocations(i):
        key = (u, j, v) if j else e.definitions.get(s)
        if k in (22, 23):
            require(key in ((ray.A, 107, 0), (ray.A, 127, 0), ("std-0", 1252, 0)), "worker offset")
            dest = e.offsets[key[:2]]
            e.alts[dest] = [dest-8, dest+8]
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
    dep = "rust-core" if "4core" in build["symbol"][:12] else "vendored-crates"
    return dict(start=va, fde=e.frames[va]["fde"], component="foundation", dependency=dep, builds=[build],
                unlinked_sha256=digest(raw), sha256=digest(linked),
                before_raw_equal_bytes=sum(a == b for a, b in zip(raw, linked))), linked


def earlier(e, args):
    old = {}
    d = args.target_dir/"x86_64-unknown-linux-gnu/release/deps"
    for i in (8, 9, 12):
        file, = sorted(d.glob(f"systempool-*.sysinfo-*-cgu.{i:02}.rcgu.o.rcgu.o"))
        old[i] = db.Object(file.read_bytes())
    checks = []
    for u, unit, pairs in ((A, 12, [(6, 3), (3, 6), (10, 9), (13, 12)]),
                           (E, 8, [(78, 65), (81, 80), (84, 77), (87, 68), (90, 74), (93, 71)])):
        for i, j in pairs:
            raw = old[unit].data(j)
            require(raw == e.objects[u].data(i), "epoch invariant")
            checks.append([u, i, unit, j, len(raw), digest(raw)])
    rejected = []
    for i, j in ((44, 45), (46, 47), (48, 49)):
        offset = e.data[D, i]-e.tb+16
        source = old[9].data(j)[16:]
        actual = e.tables[offset:offset+8]
        require(actual == e.objects[D].data(i)[16:] and source != actual, "earlier epoch line mismatch")
        rejected.append([i, j, e.data[D, i], source.hex(), actual.hex()])
    newer = []
    for i in (10, 13):
        raw = e.objects["sysinfo-07"].data(i)
        chosen = e.objects[A].data(i)
        require(len(raw) != len(chosen), "newer worker mismatch")
        newer.append([i, len(raw), digest(raw), len(chosen), digest(chosen)])
    e.report["versions"] = dict(invariant=checks, earlier_epoch=rejected, newer_rayon=newer)


def rebuild(args, tmp):
    e = load(args)
    data(e)
    earlier(e, args)
    tls(e, tmp)
    proof = json.loads(db.checked(HASH/"linked-comparison.json", PREFIX))
    prefix, suffix = proof["runs"]
    previous = db.checked(HASH/"linked-text.bin", proof["text_sha256"])
    start, stop = prefix["first"], suffix["stop"]
    require(prefix["stop"] == FIRST and suffix["first"] == STOP and len(previous) ==
            prefix["bytes"]+suffix["bytes"] and suffix["offset"] == prefix["bytes"], "adjacent images")
    rows, covered, layout, code, joined = [], [], [], bytearray(), bytearray()
    for i in SECTIONS:
        row, body = link(e, A, i)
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
                require(i in (63, 86), "prior match")
                row.update(status="previously_covered", offset=va-start)
                covered.append(row)
                continue
            require(before == row["unlinked_sha256"], "unlinked source section")
            row.update(status="upgrade")
        else:
            row.update(id=f"node115-sysinfo-pool-{va:x}", end=end, status="new")
        row["offset"] = len(code)
        code.extend(body)
        rows.append(row)
    require(len(rows) == 26 and len(covered) == 2, "worker cohort")
    local = base.codec.uw.z.align_text(tmp, layout, joined, FIRST)
    require(len(local) == STOP-FIRST and local == e.text[FIRST-e.base:STOP-e.base], "aligned worker image")
    text = previous[:prefix["bytes"]]+local+previous[suffix["offset"]:]
    methods = [v for v in e.frames if start <= v < stop]
    require(len(methods) == prefix["methods"]+len(SECTIONS)+suffix["methods"] and
            text == e.text[start-e.base:stop-e.base], "unmasked contiguous image")
    padding = len(text)-sum(e.frames[v]["end"]-v for v in methods)
    runs = [dict(first=start, stop=stop, methods=len(methods), offset=0, bytes=len(text),
                 padding=padding, sha256=digest(text))]
    aliases = []
    obj = e.objects[A]
    for a, b in ((38, 68), (47, 53)):
        require(obj.data(a) == obj.data(b) and obj.relocations(a) == obj.relocations(b), "same source section")
        pair = []
        for i in (a, b):
            row, = [r for r in rows if r["start"] == e.placed[A, i]]
            build = row["builds"][0]
            require(digest(ray.apply(e, obj.data(b if i == a else a), row["start"], build["fields"])) ==
                    row["sha256"], "swapped source alias")
            pair.append([row["id"], row["start"], row["offset"], len(obj.data(i)), i, build["symbol"]])
        aliases.append(pair)
    e.report.update(helpers=e.helpers, records=rows, previously_covered=covered, runs=runs, aliases=aliases,
                    prefix_sha256=PREFIX, rayon_sha256=RAYON, code_bytes=len(code), code_sha256=digest(code),
                    text_sha256=digest(text))
    return {"linked-code.bin": code, "linked-text.bin": text,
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
