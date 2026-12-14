"""Replay #115 Tokio driver, TCP, Once, interval and runtime linkage offline."""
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
PREV = HERE.parent/"RE-002-node115-signal-registration-link"
PREV_SHA = "fe389c6af4c337e1d7fa801e934c608668ce54044dd7e0018f3d8282d713e78f"
LOCK = "431f7532ab1cb37fce3a9d7b21bb2480cf0afa725d7ba0a038f1168344eec247"
if sha256((PREV/"rebuild.py").read_bytes()).hexdigest() != \
        "eb55aebb31de3523de49b667398ab60ece04035b161e4ab4e7e9c89a4a508661":
    raise ValueError("previous proof")
prior = SimpleNamespace(**runpy.run_path(str(PREV/"rebuild.py")))
base, db, digest, require = prior.base, prior.db, prior.digest, prior.require
B, U, X, M = prior.B, prior.U, prior.X, "hook-tokio-09"
D, I, Y, Z = ("driver-tokio-"+n for n in ("02", "10", "11", "15"))
H, N, J, V, W = ("driver-tokio-"+n for n in ("07", "08", "09", "12", "14"))
STD = "std-0"
FIRST = ([(D, 3)] + [(B, i) for i in (3, 7, 5, 9, 14, 17, 19, 23, 21)] +
         [(STD, 774)] + [(B, i) for i in (25, 27, 29, 31, 33, 36, 38, 41, 44)] +
         [(D, i) for i in (50, 52, 56, 59)] + [(B, i) for i in (57, 59, 62, 64, 72, 81, 83)])
OTHER = ([(X, i) for i in (12, 15, 23, 26, 31, 45, 48, 59, 65, 68, 70, 79, 87, 123)] +
         [(I, i) for i in (3, 12, 14, 16, 21, 27, 32, 35)] +
         [(Y, i) for i in (3, 10, 43, 71, 79, 82, 85, 98, 125, 128)] +
         [(J, 56), (J, 64), (H, 20), ("driver-tokio-06", 3)])


def load(args, tmp):
    e = prior.load(args, tmp)
    prior.place(e)
    prior.writable(e)
    prior.data(e)
    prior.thread_local(e, tmp)
    prev = json.loads(db.checked(PREV/"linked-comparison.json", PREV_SHA))
    for key in ("merged", "storage", "random_state", "static_refs", "fixed", "drop_order"):
        require(e.report[key] == prev[key], "previous "+key)
    e.prev_ids = {r["start"]: r for r in prev["records"]} | e.enter
    e.report.update(signal_registration=PREV_SHA, driver_lock=LOCK, driver_placements=[], driver_locations=[],
                    driver_literals=[], driver_tables=[])
    e.def_hook = e.definitions.copy()
    deps = args.target_dir/"x86_64-unknown-linux-gnu/release/deps"
    for crate in ("tokio", "mio"):
        for path in sorted(deps.glob("driverprobe-*."+crate+"-*.rcgu.o.rcgu.o")):
            u = "driver-"+crate+"-"+path.name.split("-cgu.")[-1].split(".")[0]
            require(u not in e.objects, "mixed driver probes")
            o = e.objects[u] = db.Object(path.read_bytes())
            for s, _, i, v in o.syms:
                if s and 0 < i < len(o.names):
                    e.definitions[s] = u, i, v
    e.def_driver = e.definitions.copy()
    pkg, = [p for p in tomllib.loads(db.checked(HERE/"probe/Cargo.lock", LOCK).decode())["package"]
            if p["name"] == "socket2"]
    archive = db.checked(args.socket, pkg["checksum"])
    with tarfile.open(fileobj=io.BytesIO(archive)) as tar:
        e.sock = tar.extractfile("socket2-"+pkg["version"]+"/src/sockref.rs").read().splitlines()
    e.report["socket2"] = [pkg["version"], digest(archive)]
    return e


def place(e):
    def assign(u, i, va=None, got=False):
        options = prior.prior.options(e, u, i)
        usable = [v for v in options if not got or e.slots.get(v)]
        if va is None:
            va, = usable
        require(va in usable and e.objects[u].names[i].startswith(".text."), "shape "+u+" "+str(i))
        e.placed[u, i] = va
        e.report["driver_placements"].append([u, i, va, options, got])
        return va

    va = 0x5cdf1b0
    for u, i in FIRST:
        o = e.objects[u]
        align = o.sec[i][8]
        require(align in (1, 16), "method alignment")
        va = assign(u, i, (va+align-1)&-align)
        va += len(o.data(i))
    require((va+15)&-16 == 0x5ce0b30 and [e.placed[k] for k in FIRST] ==
            sorted(v for v in e.frames if 0x5cdf1b0 <= v < 0x5ce0b30), "complete contiguous run")
    assign(D, 37, e.placed[B, 33])
    for u, indices in ((X, (23, 31, 45, 48, 53, 65, 68, 70, 87)), (M, (8, 18, 27)),
                       (Y, (71, 85, 115, 128)), (I, (16, 32, 35))):
        for i in indices:
            assign(u, i)
    # Distinguish the signal Driver destructor copied into two codegen units.
    x, = [v for v in prior.prior.options(e, X, 26) if e.placed[X, 23] < v < e.placed[X, 31]]
    assign(X, 26, x)
    a = assign(X, 79, got=True)
    b, = [v for v in prior.prior.options(e, X, 123) if not e.slots.get(v)]
    assign(X, 123, b)
    for i in (21, 24):
        choice, = [v for v in prior.prior.options(e, M, i) if e.placed[M, 18] < v < e.placed[M, 27]]
        assign(M, i, choice)
    # Two consecutive registration specializations after poll_ready.
    x = (e.frames[e.placed[Y, 71]]["end"]+15)&-16
    for i in (79, 82):
        assign(Y, i, x)
        x = (e.frames[x]["end"]+15)&-16
    require(x == e.placed[Y, 85], "registration boundary")
    for i in (33, 43):
        choice, = [v for v in prior.prior.options(e, Y, i) if 0x5cf1c00 <= v < e.placed[Y, 71]]
        assign(Y, i, choice)
    for x, y in [(e.placed[u, i], e.placed[v, j]) for u, i, v, j in (
            (B, 36, X, 26), (Y, 79, Y, 82), (B, 17, B, 29), (B, 19, B, 31), (B, 27, STD, 774))]:
        e.alts[x], e.alts[y] = [y], [x]
    for u, i in ((D, 3), (D, 37), (Y, 33), (Y, 43)):
        va = e.placed[u, i]
        e.alts[va] = [v for v in prior.prior.options(e, u, i) if v != va]

    assign(I, 3)
    assign(Y, 98)
    for i in (12, 15):
        opt, = [x for x in prior.prior.options(e, X, i) if x < e.placed[X, 23]]
        assign(X, i, opt)
    for i in (59,):
        assign(X, i)
    opt, = [x for x in prior.prior.options(e, Y, 19) if e.placed[Y, 33]-0x300 < x < e.placed[Y, 33]]
    assign(Y, 19, opt)
    assign(D, 29, e.placed[B, 25])
    assign(I, 19, (e.frames[e.placed[I, 16]]["end"]+15)&-16)
    assign(I, 21, (e.frames[e.placed[I, 19]]["end"]+15)&-16)
    assign(I, 27)
    assign(I, 12)
    assign(I, 14)
    e.alts[e.placed[I, 21]] = [e.placed[Y, 43]]
    e.alts[e.placed[Y, 43]] = [e.placed[I, 21]]
    e.alts[e.placed[Y, 19]] = [e.placed[D, 37]]

    for u, indices in ((Y, (10, 35, 125)), (J, (56, 64)), (H, (20, 97)), (V, (47,)),
                       (W, (157,)), ("driver-tokio-01", (85,))):
        for i in indices:
            assign(u, i)
    assign(D, 31, e.placed[B, 27])
    assign(D, 18, e.placed[B, 14])
    assign(J, 21, e.placed[M, 21])

def data(e):
    def literal(u, i, va=None):
        word = e.objects[u].data(i)
        opts = [e.rb+x.start() for x in re.finditer(re.escape(word), e.ro)]
        if va is None:
            va, = opts
        require(va in opts, "literal "+str((u, i)))
        e.data[u, i] = va
        if len(word) >= 20:
            e.alts[va] = [v for v in opts if v != va]
        e.report["driver_literals"].append([u, i, va, word.hex(), len(opts)])
        return va+len(word)

    def loc(u, i, va=None):
        o = e.objects[u]
        (p, k, (_, _, j, v), a), = o.relocations(i)
        require((p, k) == (0, 1), "location field")
        n, line, col = struct.unpack_from("<QII", o.data(i), 8)
        name = o.data(j)[v+a:v+a+n]
        if b"/tokio-1.53.1/" in name:
            src = name.split(b"/tokio-1.53.1/")[1]
            require(len(e.files[src.decode()][line-1]) >= col, "Tokio coordinate")
            name = b"/home/ubuntu/hl/code_Mainnet/z_vendor/tokio/"+src
        elif name.endswith(b"/socket2-0.6.5/src/sockref.rs"):
            require(e.sock[line-1][col-1:] == b"assert!(fd >= 0);", "socket assertion")
            name = b"/home/ubuntu/hl/code_Mainnet/z_vendor/socket2/src/sockref.rs"
        else:
            require(name.startswith(b"/rustc/"), "sysroot")
        ptr = base.literal(e, name)
        buf = struct.pack("<QQII", 0, len(name), line, col)
        opts = [x for x, v in e.relative.items() if v == ptr and e.tables[x-e.tb:x-e.tb+24] == buf]
        if va is None:
            va, = opts
        require(va in opts, "location "+str((u, i)))
        e.data[u, i] = va
        e.alts[va] = [v for v in opts if v != va]
        e.report["driver_locations"].append([u, i, name.decode(), line, col, ptr, va, opts])
        return va+len(buf)

    def table(u, i, start):
        o = e.objects[u]
        buf = o.data(i)
        require(e.tables[start-e.tb:start-e.tb+len(buf)] == buf, "raw table")
        refs = []
        for p, k, (s, _, j, v), a in o.relocations(i):
            if j:
                addr = e.placed[u, j] if (u, j) in e.placed else e.data[u, j]
            else:
                t, n, v = e.def_hook[s]
                addr = e.relative[start+p]
                require(addr in prior.fixed(e, t, n, 0, base.STOP), "external callback")
            require(k == 1 and not a and not v and e.relative[start+p] == addr, "table pointer")
            refs.append([p, s if not j else j, addr])
        require(refs, "pointer table")
        e.report["driver_tables"].append([u, i, start, digest(buf), refs])
        e.data[u, i] = start
        return start+len(buf)

    # The last signal literal precedes a four-byte aligned relative jump table.
    pos = e.data[U, 127]+len(e.objects[U].data(127))
    require(e.ro[pos-e.rb] == 1, "literal prefix")
    pos = literal(U, 142, pos+1)
    first = (pos+3)&-4
    require(not any(e.ro[pos-e.rb:first-e.rb]), "rodata alignment")
    o = e.objects[D]
    jumps = []
    for u in (D, "driver-tokio-06", Y):
        if u != D:
            opts = prior.prior.options(e, u, 3)
            require(opts == prior.prior.options(e, D, 3) and len(opts) == 3, "duplicate error kinds")
            e.placed[u, 3] = opts[1 if u != Y else 2]
        where = e.placed[u, 3]
        obj = e.objects[u]
        image = bytearray(obj.data(5))
        rels = obj.relocations(5)
        require(len(image) == 504 and len(rels) == 126 and obj.sec[5][8] == 4, "jump geometry")
        for offset, (p, k, (_, _, j, v), a) in enumerate(rels):
            require(p == 4*offset and (k, j, v) == (2, 3, 0) and
                    0 <= a-p < len(obj.data(3)), "relative branch entry")
            struct.pack_into("<i", image, p, a-p)
        # First entry selects candidate table bases. Check all 126 entries.
        delta, = struct.unpack_from("<i", image)
        candidates = []
        for x in range(first, min(first+0x3000, e.rb+len(e.ro)-len(image)), 4):
            offset = where-x
            if struct.unpack_from("<i", e.ro, x-e.rb)[0] != offset+delta:
                continue
            trial = b"".join(struct.pack("<i", offset+d) for d, in struct.iter_unpack("<i", image))
            if trial == e.ro[x-e.rb:x-e.rb+len(image)]:
                candidates.append([x, digest(trial)])
        (found, sha), = candidates
        e.data[u, 5] = found
        jumps.append([u, where, found, sha, digest(image)])
    require(jumps[0][2] == first, "first table from signal literals")
    for u, _, addr, *_ in jumps:
        e.alts[addr] = [x[2] for x in jumps if x[2] != addr]
    e.report["jump_tables"] = jumps
    pos = first+len(o.data(5))
    for i in (85, 86, 87):
        pos = literal(B, i, pos)

    pos = e.data[U, 138]+24
    for i in (140, 143, 145, 147):
        pos = loc(U, i, pos)
    pos = loc(B, 89, pos)
    pos = table(B, 95, pos)
    pos = loc(B, 93, pos)
    pos = table(B, 91, pos)
    pos = loc(B, 97, pos)
    for i in (119, 121, 123, 125, 127, 129):
        pos = loc(D, i, pos)
    for i, j in ((91, 95), (95, 91)):
        e.alts[e.data[B, i]] = [e.data[B, j]]
    tag = e.dispatch["borrow"]["fields"][1][1]
    require(e.objects[X].data(143)[:2] == e.ro[tag-e.rb:tag-e.rb+2] == b"\xc0\0", "panic tag")
    e.more[X, 143, 0] = tag
    # Arc overflow descriptor, between signal and time driver strings.
    msg = e.objects[X].data(140)
    left = b"signal driver gone"
    literal(X, 140, base.literal(e, left+msg)+len(left))
    ptr, = [s for s, v in e.relative.items() if v == e.data[X, 140]]
    loc(X, 144, table(X, 141, ptr))
    # Existing unpark body gets an independent replay in the aligned run.
    msg = e.objects[prior.F].data(199)
    second = b"assertion failed: !handle.is_shutdown()"
    pos = literal(prior.F, 199, base.literal(e, msg+second))
    literal(Z, 212, pos+len(second))
    loc(Z, 213, loc(Z, 210))
    ptr, = [s for s, v in e.relative.items() if v == e.placed[M, 21] and
            e.tables[s-e.tb:s-e.tb+32] == e.objects[M].data(81)]
    table(M, 81, ptr)
    loc(STD, 1434)
    # ThinLTO left two imports available only in the pre-LTO sysroot.
    for suffix, i in ((637, 3567), (639, 3568)):
        name, = [s for _, _, (s, _, _, _), _ in e.objects[I].relocations(32) if f".{suffix}.llvm." in s]
        require(e.objects["libstd"].names[i].endswith(name.split(".llvm.")[0]), "sysroot name")
        e.def_driver[name] = ("libstd", i, 0)
    loc("libstd", 3568)
    literal("libstd", 3567)
    ptr = loc(I, 79)-24
    table(I, 75, ptr-32)
    row, = [r for r in e.old.values() if r.get("label", "").endswith("compiler-builtins __umodti3")]
    addr = row["start"]
    require(row["target_body_sha256"] == digest(base.expected(e, addr)), "unsigned modulo")
    slot, = e.slots[addr]
    e.special["__umodti3"] = slot
    e.report["umod"] = [row["id"], addr, row["target_body_sha256"], slot]

    msg = e.objects[I].data(74)
    left = b"failed to wake I/O driver"
    literal(I, 74, base.literal(e, left+msg)+len(left))

    core = e.objects["core-0"]
    word = core.data(30)[176:192]
    opts = [e.rb+m.start() for m in re.finditer(re.escape(word), e.ro) if (e.rb+m.start())%16 == 0]
    target, = [x for x in opts if x < e.data[U, 127]]
    e.more["core-0", 30, 176] = target
    e.alts[target] = [x for x in opts if x != target]
    e.report["merged"].append(["core-0", 30, 176, word.hex(), target, opts])
    literal("core-0", 291, base.literal(e, core.data(290)+core.data(291))+len(core.data(290)))
    # The context pointer occupies a single RELATIVE slot among three equal messages.
    word = e.objects[N].data(140)
    opts = [e.rb+m.start() for m in re.finditer(re.escape(word), e.ro)]
    (slot, ptr), = [(p, v) for p, v in e.relative.items() if v in opts]
    literal(N, 140, ptr)
    table(N, 141, slot)
    before = b"an error when the underlying stream did not"
    literal(Y, 170, base.literal(e, before+word)+len(before))
    require(e.objects[N].data(119)[433:435] == b"\xc0\0", "time format")
    e.more[N, 119, 433] = tag
    # Existing Error display table follows this pair of records.
    pos = e.data[M, 81]
    loc(J, 84, pos-24)
    prefix = b"failed to write whole buffer"
    literal(J, 81, base.literal(e, prefix+b"failed to wake I/O driver"))
    table(J, 82, pos-48)


def tls(e, tmp):
    e.jobs = [(Y, i, e.placed[Y, i]) for i in (71, 125, 128)]
    prior.prior.ctx.tls(e, tmp)
    o = e.objects[Y]
    controls = []
    for _, i, va in e.jobs:
        for p, k, (s, _, _, _), a in o.relocations(i):
            if k != 22:
                continue
            raw = o.data(i)[p-3:p+4]
            right, wrong = e.tls[va, p]
            require(e.def_driver[s] == (V, 103, 0) and e.objects[V].data(103) == e.objects[prior.C].data(103)
                    and struct.unpack("<i", right[3:])[0] == e.task_tls and a == -4 and right != wrong, "context")
            e.relax[raw] = right[:3]
            controls.append([i, p, raw.hex(), right.hex(), wrong.hex()])
    e.more[V, 103, 0] = e.task_tls
    e.report["tls_controls"] = controls

def rebuild(args, tmp):
    e = load(args, tmp)
    place(e)
    data(e)
    tls(e, tmp)
    calls = {e.placed[k]: k for k in FIRST+OTHER}
    require(len(calls) == len(FIRST+OTHER), "distinct placements")
    records, earlier, layouts = [], [], []
    image, packed = bytearray(), bytearray()
    for va, (u, i) in sorted(calls.items()):
        e.definitions = e.def_driver if u.startswith("driver-") else e.def_hook
        build, code = prior.link(e, u, i)
        raw = e.objects[u].data(i)
        end = e.frames[va]["end"]
        require(end == va+len(code), "extent")
        if (u, i) in FIRST:
            if e.objects[u].sec[i][8] == 1:
                require(layouts[-1]["end"] == va, "unaligned tail")
                layouts[-1]["end"] = end
            else:
                layouts.append(dict(start=va, end=end, offset=len(packed)))
            packed.extend(code)
        old = [r for r in e.old.values() if r["start"] < end and r["end"] > va]
        if old:
            row, = old
            require((va, end, digest(code)) == (row["start"], row["end"], row["target_body_sha256"]),
                    "earlier body")
            if row["source"]["body_sha256"] == digest(code):
                earlier.append([va, row["id"], digest(code), build])
                continue
        if va in e.prev_ids:
            row = e.prev_ids[va]
            require(row["sha256"] == digest(code), "previous digest")
            earlier.append([va, row["id"], digest(code), build])
            continue
        name = build["symbol"].removeprefix("unlikely.")
        dep = next((kind for prefix, kind in (("_ZN4core", "rust-core"), ("_ZN5alloc", "rust-alloc"),
                                              ("_ZN3std", "rust-std")) if name.startswith(prefix)),
                   "vendored-crates")
        if (u, i) == (STD, 774):
            dep = "rust-core"
        elif "3std" in name and name.startswith("_R"):
            dep = "rust-std"
        record = dict(start=va, end=end, length=len(code), fde=e.frames[va]["fde"], component="foundation",
                      dependency=dep, builds=[build], unlinked_sha256=digest(raw), sha256=digest(code),
                      offset=len(image), before_raw_equal_bytes=sum(a == b for a, b in zip(raw, code)))
        if old:
            require(row["source"]["body_sha256"] == digest(raw), "earlier compiler bytes "+hex(va))
            record.update(id=row["id"], status="upgrade", prior_sha256=digest(raw),
                          component=row["component"], dependency=row["dependency"])
        else:
            record.update(id=f"node115-tokio-driver-{va:x}", status="new")
        records.append(record)
        image.extend(code)
    first, stop = e.placed[FIRST[0]], 0x5ce0b30
    aligned = base.codec.uw.z.align_text(tmp, layouts, packed, first)
    require(aligned == e.text[first-e.base:stop-e.base], "aligned driver run")
    run = dict(first=first, stop=stop, methods=len(FIRST), bytes=len(aligned),
               padding=len(aligned)-len(packed), sha256=digest(aligned))
    e.report.update(records=records, helpers=e.helpers, run=run, previous=earlier, code_bytes=len(image),
                    code_sha256=digest(image), text_sha256=digest(aligned))
    return {"linked-code.bin": image, "linked-text.bin": aligned,
            "linked-comparison.json": (json.dumps(e.report, separators=(",", ":"))+"\n").encode()}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ("registry", "latest", "target-dir", "crate", "snapshot", "signal", "early", "current", "socket"):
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

