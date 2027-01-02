"""Independently link Tokio task, signal and guard methods against node 115."""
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
PREFIX = HERE.parent/"RE-002-node115-tokio-harness-link"
CONTEXT = HERE.parent/"RE-002-node115-tokio-context-link"
TIMER = HERE.parent/"RE-002-node115-tokio-timer-link"
PRIOR = "018811cc87f6ac7f4e1084a13b22f858e734e26096b601756af60fc46f0d3857"
NEWLOCK = "25624361b2cb3e2b672f7accfad82dc626b5f6880bcc7e8baec10a03f2ef8ead"
STATICS = "fbccd20257ae79f60182d38f521671737ace055c51d07ec1897f6044995f9588"
CTXT = "ebf5f92a94594be4b205b0d706d0ead66c1f9d88396de8892a3b7606c37debf7"


def script(path, expected):
    path = path/"rebuild.py"
    if sha256(path.read_bytes()).hexdigest() != expected:
        raise ValueError("changed proof")
    return SimpleNamespace(**runpy.run_path(str(path)))


prior = script(PREFIX, "bf3069d4ccab00eb75abbd2c022fe1ec6b09145f13e5469686231b04b4187dfe")
ctx = script(CONTEXT, "3882e9cddabc5ec7e36379d2fd9fe53ec671241f63de3ed98a49c6a50f509081")
base, db, ray, digest, require = prior.base, prior.db, prior.ray, prior.digest, prior.require
A, B, C, D, E, F, G, H = ("tokio-"+n for n in ("02", "03", "04", "05", "06", "10", "13", "14"))
S = "signal_hook_registry-0"
GUARDS = ((B, 18, 27), (C, 51, 45), (D, 27, 30), (F, 31, 58))
HANDLES = ((B, 16), (C, 29), (F, 29), (G, 28), ("tokio-15", 27))
OPTS = tuple((u, j) for u, i, j in GUARDS)
START = prior.STOP
TLS = ((A, 70), (D, 27))


def options(e, u, i):
    return prior.prior.pool.fixed(e, u, i, START, base.STOP)


def load(args):
    e = prior.load(args)
    prior.data(e)
    proof = json.loads(db.checked(PREFIX/"linked-comparison.json", PRIOR))
    e.report = dict(target_sha256=db.prior.TARGET, registry_sha256=e.report["registry_sha256"],
                    earlier_registry_sha256=ray.LEDGER, base_registry_sha256=base.REGISTRY,
                    harness_sha256=PRIOR, context_sha256=CTXT, timer_sha256=STATICS,
                    tokio_archive=proof["tokio_archive"], lock_sha256=prior.LOCK,
                    placements=[], locations=[], literals=[], alternatives=[], tables=[], trials=[])
    e.alts, e.helpers = {}, {}
    packages = tomllib.loads(db.checked(PREFIX/"probe/Cargo.lock", prior.LOCK).decode())["package"]
    sig, = [p for p in packages if p["name"] == "signal-hook-registry"]
    with tarfile.open(fileobj=io.BytesIO(db.checked(args.signal, sig["checksum"]))) as tar:
        stem = "signal-hook-registry-1.4.8/"
        require(sig["version"] == "1.4.8" and
                tar.extractfile(stem+"LICENSE-MIT").read() == (HERE/"SIGNAL-LICENSE-MIT").read_bytes(), "license")
        e.hook = tar.extractfile(stem+"src/lib.rs").read()
    e.report["signal_archive"] = sig
    d = args.target_dir/"x86_64-unknown-linux-gnu/release/deps"
    for number in (0, 1):
        path, = sorted(d.glob(f"parkprobe-*.signal_hook_registry-*-cgu.{number}.rcgu.o.rcgu.o"))
        e.objects[S[:-1]+str(number)] = db.Object(path.read_bytes())
    for u, i in [(A, 70), (B, 3), (B, 8), (C, 51), (C, 58), (D, 27), (E, 61), (G, 32), (H, 52),
                 (S, 17), ("tokio-12", 5), (F, 94)]:
        va, = options(e, u, i)
        e.placed[u, i] = va
        e.report["placements"].append([u, i, va, digest(e.objects[u].data(i))])
    for row in proof["records"]:
        for build in row["builds"]:
            key = build["unit"], build["section_index"]
            if key in ((A, 19), ("tokio-12", 37)):
                require(e.placed[key] == row["start"] and digest(base.expected(e, row["start"])) == row["sha256"],
                        "previous task placements")
    guard_starts = options(e, B, 18)
    require(guard_starts == options(e, F, 31) and len(guard_starts) == 2, "enter guard copies")
    e.placed[B, 18], e.placed[F, 31] = guard_starts
    e.handles, e.opts = options(e, B, 16), options(e, B, 27)
    require(len(e.handles) == 7 and len(e.opts) == 5 and
            all(e.handles == options(e, *k) for k in HANDLES) and
            all(e.opts == options(e, *k) for k in OPTS), "same-shape handle copies")
    for u, i, j in GUARDS:
        va = e.placed[u, i]
        direction = 1 if j > i else -1
        neighbor = min((v for v in e.opts if direction*(v-va)>0), key=lambda v:abs(v-va))
        e.placed[u, j] = neighbor
        e.alts[neighbor] = [x for x in e.opts if x != neighbor]
        e.report["placements"].append([u, i, va, j, neighbor, direction])
    require(len({e.placed[u, j] for u, i, j in GUARDS}) == 4, "distinct helper routes")
    return e


def tls(e, tmp):
    e.rocks = json.loads(db.checked(HERE.parent/"RE-002-node115-rocksdb-snappy-text-tail/linked-comparison.json",
                                    ctx.ROCKS))
    e.jobs = [(u, i, e.placed[u, i]) for u, i in TLS]
    ctx.tls(e, tmp)
    proof = json.loads(db.checked(CONTEXT/"linked-comparison.json", CTXT))
    e.relax = {}
    for u, i, va in e.jobs:
        o = e.objects[u]
        for p, k, (s, _, _, _), add in o.relocations(i):
            if k != 22:
                continue
            require(e.definitions[s] == (F, 274, 0) and add == -4, "task TLS")
            right, wrong = e.tls[va, p]
            require(right[:3] == wrong[:3] and struct.unpack("<i", wrong[3:])[0] ==
                    struct.unpack("<i", right[3:])[0]+8, "relaxation control")
            e.relax[o.data(i)[p-3:p+4]] = right[:3]
    info = e.report["tls"]
    require(all(proof["tls"][k] == v for k, v in info.items()) and len(e.tls) == 2, "independent TLS")
    e.task_tls = info["context"]-info["size"]
    e.alts[e.task_tls] = [e.task_tls+8]


def statics(e, args):
    group = json.loads(db.checked(TIMER/"linked-comparison.json", STATICS))["statics"]
    seg = e.elf.get_section_by_name(".data")
    data = seg.data()
    buf = bytearray()
    for name, i, va in group["symbols"]:
        d = args.target_dir/"x86_64-unknown-linux-gnu/release/deps"
        path, = sorted(d.glob("timeguard12-*.tokio-*-cgu."+name[-2:]+".rcgu.o.rcgu.o"))
        obj = db.Object(path.read_bytes())
        raw = obj.data(i)
        require(not obj.relocations(i) and va == group["first"]+len(buf), "static geometry")
        if (name, i) in (("timer12-07", 163), ("timer12-08", 163)):
            unit, j, marker = (B, 86, "COUNTER") if name == "timer12-07" else (E, 182, "GLOBALS")
            require(marker in obj.names[i] and marker in e.objects[unit].names[j] and
                    raw == e.objects[unit].data(j), "static source identity")
            e.data[unit, j] = va
        buf.extend(raw)
        buf.extend(bytes((-len(buf))%8))
    require(digest(buf) == group["sha256"] and data.count(buf) == 1 and
            seg["sh_addr"]+data.index(buf) == group["first"] and group["stop"] == e.dispatch["state"]["global_va"],
            "independent writable group")
    e.report["statics"] = group


def hook(e, args):
    lock = tomllib.loads(db.checked(HERE/"probe/Cargo.lock", NEWLOCK).decode())
    pkg, = [p for p in lock["package"] if p["name"] == "signal-hook-registry"]
    require(e.report["tokio_archive"] in lock["package"], "unchanged Tokio")
    with tarfile.open(fileobj=io.BytesIO(db.checked(args.early, pkg["checksum"]))) as tar:
        stem = "signal-hook-registry-1.4.2/"
        require(pkg["version"] == "1.4.2" and
                tar.extractfile(stem+"LICENSE-MIT").read() == (HERE/"SIGNAL-LICENSE-MIT").read_bytes(), "license")
        lib = tar.extractfile(stem+"src/lib.rs").read()
    d = args.target_dir/"x86_64-unknown-linux-gnu/release/deps"
    path, = sorted(d.glob("hookprobe-*.tokio-*-cgu.01.rcgu.o.rcgu.o"))
    obj = e.objects["hook-01"] = db.Object(path.read_bytes())
    name = b"/home/ubuntu/hl/code_Mainnet/z_vendor/signal-hook-registry/src/lib.rs"
    addr = base.literal(e, name)
    loc = []
    for i in (85, 87, 92):
        raw = obj.data(i)
        (p, k, (_, _, j, v), add), = obj.relocations(i)
        n, line, col = struct.unpack_from("<QII", raw, 8)
        require((p, k, j, v, add) == (0, 1, 84, 0, 42) and
                obj.data(j)[add:add+n].endswith(b"signal-hook-registry-1.4.2/src/lib.rs"), "hook Location")
        word = struct.pack("<QQII", 0, len(name), line, col)
        va, = [x for x, y in e.relative.items() if y == addr and e.tables[x-e.tb:x-e.tb+24] == word]
        early = lib.splitlines()[line-1]
        late = e.hook.splitlines()[line-1]
        require(early != late and len(early)-len(early.lstrip())+1 == col, "source lines")
        loc.append([i, va, line, col, digest(raw[16:]), digest(word), digest(early), digest(late)])
    assert_word = obj.data(91)
    pos = base.literal(e, assert_word)
    require(b"occupied.get_mut().actions.insert" in assert_word and
            b"occupied.get_mut().actions.insert" in lib and b"occupied.get_mut().actions.insert" not in e.hook,
            "hook assertion")
    other = e.objects[S].data(65)
    require(b"slot.actions.insert" in other and other not in e.ro, "alternate assertion")
    e.report["hook"] = dict(lock_sha256=NEWLOCK, archive=pkg, path=name.decode(), address=addr, locations=loc,
                            assertion=[pos, digest(assert_word)], rejected=[S, 65, digest(other)])
    # The two signal-hook entry paths have identical bytes and relocations.
    table = e.objects[A]
    raw = table.data(114)
    grouped = options(e, A, 6)
    require(len(grouped) == 2 and grouped == options(e, A, 11), "closure alternatives")
    start = loc[1][1]+24
    require(len(raw) == 48 and e.tables[start-e.tb:start-e.tb+48] == raw and
            start+48 == loc[2][1], "hook table")
    refs = []
    for p, kind, (_, _, j, v), add in table.relocations(114):
        require((kind, v, add) == (1, 0, 0) and e.relative[start+p] in grouped, "closure pointer")
        va = e.relative[start+p]
        e.placed[A, j] = va
        refs.append([p, j, va])
    require([j for p, j, va in refs] == [11, 6, 6] and {v for _, _, v in refs} == set(grouped), "roles")
    e.report["tables"].append([A, 114, start, digest(raw), refs])
    for i, j in ((6, 7), (11, 16)):
        require(table.data(i) == obj.data(j) and [(p,k,a) for p,k,s,a in table.relocations(i)] ==
                [(p,k,a) for p,k,s,a in obj.relocations(j)], "compatible callback")
    # Two consecutive poison tables share the same formatter.
    drops = options(e, C, 24)
    require(len(drops) == 2 and drops == options(e, H, 4), "poison drop copies")
    for (u, i, j), va in zip(((C, 24, 128), (H, 4, 81)), drops):
        t, = [p for p, target in e.relative.items() if target == va]
        o = e.objects[u]
        (p, k, (_, _, sec, v), a), (q, kk, (s, _, _, _), b) = o.relocations(j)
        require((p, k, sec, v, a, q, kk, b) == (0, 1, i, 0, 0, 24, 1, 0), "poison table fields")
        fmt = base.address(e, u, s, 0, 0, 2)
        require(e.tables[t-e.tb:t-e.tb+32] == o.data(j) and fmt == e.relative[t+24], "poison data")
        e.report["tables"].append([u, j, t, digest(o.data(j)), [[p, i, va], [q, s, fmt]]])
        e.placed[u, i], e.data[u, j] = va, t
    require(e.data[H, 81] == e.data[C, 128]+32, "adjacent tables")
    # All placements below use independent non-instruction anchors.
    for u, i, address in [(H, 83, pos+len(assert_word)),
                          (A, 132, base.literal(e, table.data(135))-len(table.data(132))),
                          (G, 70, base.literal(e, e.objects[G].data(69))+len(e.objects[G].data(69)))]:
        word = e.objects[u].data(i)
        require(e.ro[address-e.rb:address-e.rb+len(word)] == word, "literal adjacency")
        opts = [e.rb+m.start() for m in re.finditer(re.escape(word), e.ro)] if len(word)>1 else []
        if opts:
            e.alts[address] = [x for x in opts if x != address]
        e.data[u, i] = address
        e.report["literals"].append([u, i, address, word.hex(), opts])
    require(e.data[G, 70]+1 == base.literal(e, e.objects[G].data(89)), "one-byte marker")
    # Reject the apparent CGU14 successor as an immediate neighbor.
    rejected = base.literal(e, e.objects[H].data(84))-len(e.objects[H].data(83))
    require(rejected not in e.alts[e.data[H, 83]] and rejected != e.data[H, 83], "missing adjacency")
    e.alts[e.data[H, 83]].append(rejected)
    e.report["rejected_adjacency"] = [H, 83, 84, rejected]


def fields(e, u, i, override=None):
    obj, out = e.objects[u], []
    for p, k, (s, _, j, v), a in obj.relocations(i):
        key = (u, j, v) if j else e.definitions.get(s)
        if override and key and key[:2] in override:
            require(v == 0 and k in (2, 4), "trial slot")
            dest = override[key[:2]]
        elif k == 22:
            require(key == (F, 274, 0), "context")
            dest = e.task_tls
        elif s in e.special:
            require(k == 9, "GOT slot")
            dest = e.special[s]
        else:
            require(k in (2, 4, 9), "field type")
            dest = base.address(e, u, s, j, v, k)
        out.append([p, k, base.url.symbol(s or obj.names[j]), dest, a])
    return out


def donors(e):
    obj = e.objects["hook-01"]
    group = e.report["hook"]["locations"]
    va = group[-1][1]+24
    tables = []
    for i in (94, 96, 98, 100):
        require(obj.data(i) == e.tables[va-e.tb:va-e.tb+32], "adjacent vtables")
        refs = []
        for p, kind, (s, _, j, v), a in obj.relocations(i):
            require((kind, v, a) == (1, 0, 0) and va+p in e.relative, "vtable pointer")
            dst = e.relative[va+p]
            if j:
                require(dst in options(e, "hook-01", j), "drop shape")
            refs.append([p, j, dst])
        tables.append([i, va, digest(obj.data(i)), refs])
        va += len(obj.data(i))
    e.report["hook"]["tables"] = tables
    require([x[1] for x in tables[2:]] == [e.data[C, 128], e.data[H, 81]] and
            obj.data(102) == e.objects[H].data(83), "source table order")
    left, right = e.data[C, 128], e.data[H, 81]
    for x, y in [(left, right), (e.relative[left], e.relative[right])]:
        e.alts[x], e.alts[y] = [y], [x]
    # The same prior exact globals initializer checks both Error routes.
    e.data[G, 66] = tables[1][1]
    e.placed[G, 25] = e.relative[e.data[G, 66]]
    va = e.placed[E, 61]
    probes = []
    for candidate in options(e, G, 25):
        t, = [p for p, y in e.relative.items() if candidate == y]
        require(e.tables[t-e.tb:t-e.tb+32] == e.objects[G].data(66), "Error vtable")
        rels = fields(e, E, 61, {(G, 25):candidate, (G, 66):t})
        trial = ray.apply(e, e.objects[E].data(61), va, rels)
        probes.append([candidate, t, digest(trial), trial == base.expected(e, va)])
    require(len(probes) == 2 and [x[0] for x in probes if x[-1]] == [e.placed[G, 25]]
            and e.old[va]["source"]["body_sha256"] == digest(base.expected(e, va)), "globals initializer")
    e.report["error"] = dict(witness=va, id=e.old[va]["id"], probes=probes)
    e.alts[e.placed[G, 25]] = [x[0] for x in probes if not x[-1]]
    # Independent lookup for each task key. One trial group supplies only
    # the other callers. Direct cleanup destinations stay fixed by order.
    choices = options(e, G, 23)
    keys = sorted(p for p, x in e.relative.items() if x in choices)
    require(len(choices) == 3 and len(keys) == 2, "task key alternatives")
    for u, i, j in GUARDS:
        va = e.placed[u, i]
        raw = e.objects[u].data(i)
        tests = []
        for key in keys:
            relocations = fields(e, u, i, {(G, 87):key})
            code = ray.apply(e, raw, va, relocations)
            tests.append([key, digest(code), code == base.expected(e, va)])
        e.report["trials"].append(dict(va=va, unit=u, section=i, helper=e.placed[u, j], tests=tests))
    by_va = {}
    for row in e.report["trials"]:
        donors = [r for r in e.report["trials"] if r["va"] != row["va"]]
        winners = [[k for k, _, ok in r["tests"] if ok] for r in donors]
        chosen, = winners[0]
        require(all(ls == [chosen] for ls in winners), "disjoint task-key witnesses")
        by_va[row["va"]] = chosen
        row["donors"] = [r["va"] for r in donors]
    e.task_keys = by_va
    e.alts[chosen] = [k for k in keys if k != chosen]
    e.report["key_candidates"] = [[x, e.relative[x], e.old[e.relative[x]]["id"]] for x in keys]


def batches(e):
    jobs = [(A, 6), (B, 3), (A, 11), (S, 17), (C, 24), (H, 4), (C, 58),
            (G, 32), (H, 52), (A, 70)]+[(u, i) for u, i, j in GUARDS]
    work = {e.placed[u, i]: [(u, i)] for u, i in jobs}
    held = []
    for starts, sources in [(e.handles, HANDLES), (e.opts, OPTS)]:
        for va in starts:
            if va in e.old and e.old[va]["source"]["body_sha256"] == digest(base.expected(e, va)):
                held.append([e.old[va]["id"], va, len(base.expected(e, va)), digest(base.expected(e, va))])
            else:
                work[va] = list(sources)
    require(len(held) == 1 and held[0][1] == 0x5cea290, "prior alias")
    e.report["held"] = held
    return work


def link(e, va, u, i):
    obj = e.objects[u]
    raw = obj.data(i)
    key = {(G, 87):e.task_keys[va]} if va in e.task_keys else {}
    f = fields(e, u, i, key)
    code = ray.apply(e, raw, va, f)
    require(code == base.expected(e, va), "complete body "+hex(va)+" "+u+"/"+str(i))
    controls = []
    for n, (p, k, _, _, _) in enumerate(f):
        trial = [r.copy() for r in f]
        trial[n][3] += 1
        wrong = ray.apply(e, raw, va, trial)
        require(wrong != code, "shifted destination")
        controls.append([p, digest(wrong)])
    for held in sorted({r[3] for r in f}):
        for other in e.alts.get(held, []):
            trial = [[p, k, s, other if d == held else d, a] for p, k, s, d, a in f]
            wrong = ray.apply(e, raw, va, trial)
            require(wrong != code, "alternate address")
            e.report["alternatives"].append([va, u, i, held, other, digest(wrong)])
    return dict(unit=u, section_index=i, symbol=base.url.symbol(obj.names[i][6:]), fields=f,
                controls=controls, control_offset=controls[0][0], control_sha256=controls[0][1]), code


def rebuild(args, tmp):
    e = load(args)
    tls(e, tmp)
    statics(e, args)
    hook(e, args)
    donors(e)
    work = batches(e)
    rows, image, routes, groups = [], bytearray(), {}, []
    for va, jobs in sorted(work.items()):
        builds = []
        end = e.frames[va]["end"]
        if va in (e.placed[A, 6], e.placed[A, 11]):
            jobs.append((A, 17-jobs[0][1]))
        if va in (e.placed[C, 24], e.placed[H, 4]):
            jobs.append((H, 4) if jobs[0][0] == C else (C, 24))
        for u, i in jobs:
            o = e.objects[u]
            build, code = link(e, va, u, i)
            require(o.sec[i][8] == 16 and len(code) == end-va, "method extents")
            if builds:
                require(raw == o.data(i), "identical raw alias")
            raw = o.data(i)
            builds.append(build)
        name = builds[0]["symbol"]
        dep = "vendored-crates"
        if name.startswith("_ZN4core"):
            dep = "rust-core"
        if name.startswith("_ZN3std"):
            dep = "rust-std"
        row = dict(start=va, fde=e.frames[va]["fde"], component="foundation", dependency=dep, builds=builds,
                   unlinked_sha256=digest(raw), sha256=digest(code), offset=len(image),
                   before_raw_equal_bytes=sum(a == b for a, b in zip(raw, code)))
        previous = [x for x in e.old.values() if x["start"] < end and x["end"] > va]
        if previous:
            old, = previous
            before = old["source"]["body_sha256"]
            require((old["start"], old["end"], old["target_body_sha256"]) == (va, end, digest(code)) and
                    before == digest(raw) and before != digest(code), "old identity "+hex(va))
            row.update(id=old["id"], component=old["component"], dependency=old["dependency"], status="upgrade",
                       prior_sha256=before, length=len(code))
        else:
            row.update(id=f"node115-tokio-enter-guard-{va:x}", end=end, status="new")
        roles = [row["id"], va, row["offset"], len(code), row["sha256"]]
        if len(jobs)>1:
            for u, i in jobs:
                routes.setdefault(u+"."+str(i), []).append(roles)
        rows.append(row)
        if not groups or groups[-1][1] != va:
            groups.append([va, va, len(image), []])
        groups[-1][3].append(dict(start=va, end=end, offset=len(image)-groups[-1][2]))
        groups[-1][1] = (end+15)&-16
        image.extend(code)
    require(len(rows) == 25 and sum(r["status"] == "upgrade" for r in rows) == 7, "task count")
    runs, text = [], bytearray()
    for first, stop, offset, layout in groups:
        n = sum(r["end"]-r["start"] for r in layout)
        raw = image[offset:offset+n]
        require([r["start"] for r in layout] == sorted(x for x in e.frames if first <= x < stop), "run coverage")
        linked = base.codec.uw.z.align_text(tmp, layout, raw, first)
        require(linked == e.text[first-e.base:stop-e.base], "aligned image "+hex(first))
        runs.append(dict(first=first, stop=stop, offset=len(text), methods=len(layout),
                         bytes=stop-first, padding=stop-first-n, sha256=digest(linked)))
        text.extend(linked)
    e.report.update(helpers=e.helpers, records=rows, runs=runs, aliases=routes, code_bytes=len(image),
                    code_sha256=digest(image), text_sha256=digest(text))
    return {"linked-code.bin": image, "linked-text.bin": text,
            "linked-comparison.json": (json.dumps(e.report, separators=(",", ":"))+"\n").encode()}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ("registry", "latest", "target-dir", "crate", "snapshot", "signal", "early"):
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
