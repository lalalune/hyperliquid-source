"""Rebuild the sysinfo Linux CPU codegen unit and adjacent Rust functions in node #115."""
import argparse
from hashlib import sha256
import io
import json
from pathlib import Path
import re
import runpy
import struct
import tarfile
import tempfile
import tomllib
from types import SimpleNamespace

HERE = Path(__file__).resolve().parent
SCRIPT = HERE.parent/"RE-002-node115-const-codecs-link/rebuild.py"
if sha256(SCRIPT.read_bytes()).hexdigest() != "9dd4b829e4bab4c7aed7682bb62e0d2c2973ef96f043bcd2eeceda30af7d3cbc":
    raise ValueError("changed formatter proof")
prior = SimpleNamespace(**runpy.run_path(str(SCRIPT)))
ray, base, db, digest, require = prior.ray, prior.base, prior.db, prior.digest, prior.require
SV1 = HERE.parent/"RE-002-node115-thinlto-std-vendor-census"
SNAPSHOT = "d362f2425681c685ea2f3395092f1a13b2393dbd6af71340bf7b8bb9a14a72e0"
LOCK = "d5009094e9fb799b803d833d11d68d84625ae81145c68bfc164173aecc5139d5"
CENSUS = "422963cb59ad7cf883aaa834cf1ba20e9ee13719cc46ad61abbf4e92c8bd05c5"
BODIES = "85aeee11cc9588a5fc032b1957de1b2c9dd851722cbb7318a50bf91ede521b74"
A, P = "sysinfo-00", "systemmethods"
FIRST, STOP = 0x5cae400, 0x5cb3710
METHODS = (3, 5, 9, 12, 16, 19, 21, 29, 34, 36, 38)


def load(args):
    e = prior.load(args)
    prior.constants(e)
    prior.tables(e)
    e.report = dict(target_sha256=db.prior.TARGET, registry_sha256=SNAPSHOT, earlier_registry_sha256=ray.LEDGER,
                    base_registry_sha256=base.REGISTRY, census_sha256=CENSUS, bodies_sha256=BODIES,
                    lock_sha256=LOCK, libcore_sha256=prior.prior.fmt.prior.LIBCORE,
                    alternatives=[], locations=[], tables=[], literals=[])
    e.helpers, e.alts = {}, {}
    ledger = json.loads(db.checked(args.snapshot, SNAPSHOT))
    e.old = {r["start"]: r for r in ledger["windows"] if r["target"] == "node115"}
    lock = tomllib.loads(db.checked(HERE/"probe/Cargo.lock", LOCK).decode())
    pkg, = [p for p in lock["package"] if p["name"] == "sysinfo"]
    stem = pkg["name"]+"-"+pkg["version"]
    raw = db.checked(args.crate.parent/(stem+".crate"), pkg["checksum"])
    with tarfile.open(fileobj=io.BytesIO(raw)) as tar:
        def read(path):
            return tar.extractfile(stem+"/"+path).read()
        license = tomllib.loads(read("Cargo.toml").decode())["package"]["license"]
        require(license == "MIT" and read("LICENSE") == (HERE/"sysinfo-LICENSE").read_bytes(), "license")
        commit = json.loads(read(".cargo_vcs_info.json"))["git"]["sha1"]
        e.report["archive"] = dict(name=stem, sha256=digest(raw), license=license, commit=commit)
        for member in tar.getmembers():
            if member.name.startswith(stem+"/src/") and member.name.endswith(".rs"):
                e.paths[member.name] = tar.extractfile(member).read().splitlines()
    d = args.target_dir/"x86_64-unknown-linux-gnu/release/deps"
    paths = {A[:-2]+f"{i:02}": f"systemmethods-*.sysinfo-*-cgu.{i:02}.rcgu.o.rcgu.o" for i in range(16)}
    paths[P] = "systemmethods-*.systemmethods.*.rcgu.o"
    paths["sys-std"] = "systemmethods-*.std-*.rcgu.o.rcgu.o"
    for u, pattern in paths.items():
        path, = sorted(d.glob(pattern))
        obj = e.objects[u] = db.Object(path.read_bytes())
        for s, _, i, v in obj.syms:
            if s and i:
                e.definitions.setdefault(s, (u, i, v))
    fmt, = [i for i, n in enumerate(e.objects[P].names) if n.startswith(".text.") and "Debug$GT$3fmt" in n]
    check, = [i for i, n in enumerate(e.objects[P].names) if n.startswith(".text.") and "13assert_failed17h" in n]
    e.jobs = [(P, fmt), (P, check)]+[(A, i) for i in METHODS]
    cursor = FIRST
    for u, i in e.jobs:
        obj = e.objects[u]
        require(cursor in base.options(e, u, i) and cursor+len(obj.data(i)) == e.frames[cursor]["end"],
                "section extent "+hex(cursor))
        e.placed[u, i] = cursor
        cursor = (e.frames[cursor]["end"]+15)&-16
    require(cursor == STOP and sorted(x for x in e.frames if FIRST <= x < STOP) ==
            [e.placed[key] for key in e.jobs], "complete run")
    return e


def helpers(e):
    # The scope for generic methods stops at the second File::open
    # in the same sysinfo unit as the File::open used in the CPU closure.
    left = e.placed[A, 3]
    right = 0x5ccff40
    require("File4open" in e.old[right]["label"] and "File4open" in e.old[0x5ccfe00]["label"], "File::open pair")
    for u, i in [("sysinfo-08", 9), ("sysinfo-08", 37), ("sysinfo-10", 20), ("sysinfo-11", 31)]:
        opts = base.options(e, u, i)
        pos, = [x for x in opts if left <= x < right]
        key = u, i
        e.placed[key] = pos
        e.alts[pos] = [x for x in opts if x != pos]
        e.helpers[u+":"+str(i)] = dict(choices=opts, chosen=pos, symbol=base.url.symbol(e.objects[u].names[i]))
    # The external rustc symbol and original 292-byte source section
    # have one FDE match outside the CPU run, behind one GOT slot.
    sym, = {s for _, _, (s, _, _, _), _ in e.objects[A].relocations(9) if s.endswith("Read14read_to_string")}
    record, = [r for r in json.loads(db.checked(SV1/"census.json", CENSUS))["records"] if r["symbol"] == sym]
    n = record["end"]-record["start"]
    off = record["source_offset"]
    raw = db.checked(SV1/"bodies.bin", BODIES)[off:off+n]
    require(digest(raw) == record["source_body_sha256"] and n == 292, "source read_to_string")
    fixed = bytearray([1]*n)
    for f in record["relocations"]:
        require(f["width"] == 4 and f["kind"] in (2, 4, 9), "read_to_string relocation")
        fixed[f["offset"]:f["offset"]+4] = bytes(4)
    require(sum(fixed) == n-24, "six fields")
    va, = [x for x in e.by_length[n] if all(a == b for a, b, keep in zip(raw, base.expected(e, x), fixed) if keep)]
    require(va == record["start"] and digest(base.expected(e, va)) == record["target_body_sha256"], "reader match")
    slot, = e.slots[va]
    e.special[sym] = slot
    e.helpers[sym] = dict(chosen=va, slot=slot, sha256=digest(raw), offset=off, discovery_fixed=sum(fixed))
    sym, = {s for _, _, (s, _, _, _), _ in e.objects[A].relocations(9) if "dec2fltd" in s}
    require(e.objects["libcore"].names[637] == ".text."+sym, "float parser")
    e.definitions[sym] = "libcore", 637, 0
    obj = e.objects["std-0"]
    (p, kind, (_, _, j, v), add), = obj.relocations(999)
    require((p, kind, v, add) == (0, 1, 0, 0), "I/O error string")
    addr = base.literal(e, obj.data(j))
    e.data["std-0", 999], = [a for a, dest in e.relative.items() if dest == addr and
                              e.tables[a-e.tb:a-e.tb+24] == obj.data(999)]


def words(e):
    obj = e.objects[A]
    e.report["merged"] = []
    # In this object, the compiler also emits unreachable words for
    # discarded functions. Only collect references from included code
    # and the address table.
    keys = {(j, v) for i in METHODS for _, _, (_, _, j, v), _ in obj.relocations(i) if j in (7, 8, 28)}
    keys.update((j, v+add) for _, _, (_, _, j, v), add in obj.relocations(222) if j == 7)
    lo, hi = e.openssl["openssl-probe"]["merge"]["bounds"]
    for j, v in sorted(keys):
        size = obj.sec[j][9]
        word = obj.data(j)[v:v+size]
        require(obj.names[j] == ".rodata.cst"+str(size), "mergeable constant")
        opts = [e.rb+m.start() for m in re.finditer(b"(?="+re.escape(word)+b")", e.ro) if (e.rb+m.start())%size == 0]
        if size == 4:
            va, = [x for x in opts if x > hi]
        elif word == b"ThunderX":
            va, = [x for x in opts if lo <= x < hi]
        else:
            va, = opts
        e.extra[A, j, v] = va
        e.alts[va] = [x for x in opts if x != va]
        e.report["merged"].append([j, v, word.hex(), va, opts])
    e.report["merge_bounds"] = [lo, hi]


def jumps(e, index, pos):
    obj = e.objects[A]
    raw = obj.data(index)
    require(pos%obj.sec[index][8] == 0, "jump table alignment")
    fields = []
    for p, k, (_, _, j, v), add in obj.relocations(index):
        require((p, k, v) == (4*len(fields), 2, 0), "relative entry")
        if index == 31:
            require(j == 29 and 0 <= add-p < len(obj.data(29)), "CPU arm")
            dest = e.placed[A, j]
        else:
            require(index == 224 and j == 185+p//4 and add == p, "CPU name")
            dest = e.data[A, j]
        fields.append((p, dest, add))
    require(len(fields)*4 == len(raw), "all switch entries")
    linked = db.prior.apply_pc32(raw, pos, fields)
    require(e.ro[pos-e.rb:pos-e.rb+len(raw)] == linked, "complete switch")
    controls = []
    for n, (p, dest, add) in enumerate(fields):
        moved = fields.copy()
        moved[n] = p, dest+1, add
        wrong = db.prior.apply_pc32(raw, pos, moved)
        require(wrong != linked, "shift switch case")
        controls.append(digest(wrong))
    e.data[A, index] = pos
    e.report["switches"].append(dict(section=index, first=pos, fields=fields, controls=controls, sha256=digest(linked)))
    return linked


def data(e):
    obj = e.objects[A]
    shim = e.objects[P]
    (_, fmt), (_, check) = e.jobs[:2]
    (_, _, (_, _, table, _), _), _ = shim.relocations(check)
    pos, = [a-24 for a, dest in e.relative.items() if dest == e.placed[P, fmt]]
    ray.rand.table(e, P, table, pos)
    pos += len(shim.data(table))
    for i in (41, 43, 46, 48, 50, 52, 54, 58, 60, 62, 64, 208, 210, 215, 217, 219):
        if i in (43, 54):
            ray.rand.table(e, A, i, pos)
        else:
            ray.location(e, A, i, pos)
            e.alts[pos] = [p for p in e.report["locations"][-1][-1] if p != pos]
        pos += len(obj.data(i))
    for v in (e.data[P, table], e.data[A, 43]):
        e.alts[v] = [p for p in (e.data[P, table], e.data[A, 43]) if p != v]
    words(e)
    indexes = sorted({j for i in (*METHODS, 222, 224) for _, _, (_, _, j, _), _ in obj.relocations(i)
                      if 45 <= j <= 206 and obj.names[j].startswith(".rodata.")})
    require(indexes == [45, 56, *range(66, 189), *range(191, 207)], "live CPU words")
    block = b"".join(obj.data(j) for j in indexes)
    cursor = base.literal(e, block)
    for j in indexes:
        e.data[A, j] = cursor
        cursor += len(obj.data(j))
    for j in (45, 56):
        dest = e.data[A, j]
        e.alts[dest] = [e.rb+m.start() for m in re.finditer(re.escape(obj.data(j)), e.ro) if e.rb+m.start() != dest]
    aligned = (cursor+7)&-8
    lengths = obj.data(221)
    require(e.ro[cursor-e.rb:aligned-e.rb] == bytes(aligned-cursor) and
            base.literal(e, lengths) == aligned, "adjacent CPU lengths")
    e.data[A, 221] = aligned
    # The address table is interleaved with zero entries. Two names are
    # 16-byte mergeable words, so section addends select the right words.
    raw = obj.data(222)
    require(raw == e.tables[pos-e.tb:pos-e.tb+len(raw)] and len(raw) == len(lengths), "CPU table bytes")
    refs = []
    for p, k, (_, _, j, v), add in obj.relocations(222):
        dest = e.extra[A, j, v+add] if j == 7 else e.data[A, j]
        size = int.from_bytes(lengths[p:p+8], "little")
        name = obj.data(j)[v+add:v+add+size]
        require(k == 1 and e.relative[pos+p] == dest and name == e.ro[dest-e.rb:dest-e.rb+size], "CPU name pointer")
        refs.append([p, j, v+add, dest, name.decode()])
    require([r[0] for r in refs] == sorted(a-pos for a in e.relative if pos <= a < pos+len(raw)), "CPU address entries")
    e.data[A, 222] = pos
    e.report["cpu_names"] = dict(va=pos, lengths=aligned, sha256=digest(lengths), pointers=refs)
    e.report["switches"] = []
    return jumps(e, 31, e.data[A, 45]-len(obj.data(31)))+jumps(e, 224, aligned+len(lengths))


PREFIX = "5befa5d6857ab02f21cc6eb699b09ba73fc39fa9b3e3aac998e82e3d4586209f"


def rebuild(args, tmp):
    e = load(args)
    helpers(e)
    jump = data(e)
    # Include alternatives for the character search and I/O error drop
    # copies. Local calls in the current CGU must use the copy in the
    # source-ordered block. The other FDEs remain separate.
    for i in (3, 16):
        pos = e.placed[A, i]
        e.alts[pos] = [x for x in base.options(e, A, i) if x != pos]
    rows, covered, layout, code, joined = [], [], [], bytearray(), bytearray()
    for u, i in e.jobs:
        row, body = prior.link(e, u, i)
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
                require(va in (FIRST, 0x5caf880, 0x5caf950), "prior reference")
                row.update(status="previously_covered", offset=va-0x5caca20)
                covered.append(row)
                continue
            require(before == row["unlinked_sha256"], "original unlinked section")
            row.update(status="upgrade")
        else:
            require(va in (0x5cae530, 0x5cae570, 0x5caf850, 0x5caf9a0), "new core function")
            row.update(id=f"node115-sysinfo-core-{va:x}", end=end, status="new")
        row["offset"] = len(code)
        code.extend(body)
        rows.append(row)
    require(len(rows) == 10 and len(covered) == 3, "complete cohort")
    local = base.codec.uw.z.align_text(tmp, layout, joined, FIRST)
    require(len(local) == STOP-FIRST and local == e.text[FIRST-e.base:STOP-e.base], "complete aligned CPU image")
    packet = HERE.parent/"RE-002-node115-subtle-helpers-link"
    proof = json.loads(db.checked(packet/"linked-comparison.json", PREFIX))
    span = proof["runs"][1]
    image = db.checked(packet/"linked-text.bin", proof["text_sha256"])
    start = span["first"]
    head = image[span["offset"]:]
    n = span["stop"]-FIRST
    require(start == 0x5caca20 and span["stop"] == e.placed[e.jobs[1]] and len(head) == span["stop"]-start and
            digest(head) == span["sha256"] and head[-n:] == local[:n], "overlapping Debug method")
    text = head+local[n:]
    methods = [x for x in e.frames if start <= x < STOP]
    padding = len(text)-sum(e.frames[x]["end"]-x for x in methods)
    require(text == e.text[start-e.base:STOP-e.base] and len(methods) == span["methods"]+len(layout)-1,
            "unmasked contiguous image")
    runs = [dict(first=start, stop=STOP, methods=len(methods), offset=0, bytes=len(text),
                 padding=padding, sha256=digest(text))]
    e.report.update(helpers=e.helpers, records=rows, previously_covered=covered, runs=runs,
                    prefix_sha256=PREFIX, overlap=n, local_bytes=len(joined), local_padding=len(local)-len(joined),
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
