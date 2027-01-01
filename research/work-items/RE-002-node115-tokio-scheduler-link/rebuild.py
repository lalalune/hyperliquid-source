"""Offline #115 Tokio scheduler, blocking pool, Notify and task ownership replay."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import re
import runpy
import struct
import tempfile
from types import SimpleNamespace

HERE = Path(__file__).resolve().parent
PREV = HERE.parent/"RE-002-node115-tokio-driver-link"
PREV_SHA = "7e3b48282a71da22c602bc32e61103a13f455d934d605d50f03927aade736cf2"
if sha256((PREV/"rebuild.py").read_bytes()).hexdigest() != \
        "8db934555d059d69c91d54950e929ee74eb628237a694db86a68c7eb379e2e81":
    raise ValueError("previous proof")
prior = SimpleNamespace(**runpy.run_path(str(PREV/"rebuild.py")))
base, db, digest, require = prior.base, prior.db, prior.digest, prior.require
OTHER = {
    3: (6, 12, 73, 76),
    4: (5, 12, 14, 21, 24, 26, 29, 32, 40, 43, 46, 54, 57, 59, 67, 76, 101, 104, 109, 112, 114, 116, 118, 124, 132),
    5: (8, 15, 18, 23, 37, 73, 86),
    7: (11, 22, 30, 63, 69, 79, 91),
    8: (71, 89),
    9: (53,),
    11: (27, 133, 135),
    12: (8, 16, 19, 24, 29, 37, 40, 49, 55, 61, 64),
    13: (5, 10, 24, 27, 30, 32, 35, 39, 68, 83, 86, 90, 93),
    14: (7, 16, 18, 21, 24, 27, 30, 33, 39, 42, 45, 49, 52, 55, 60, 66, 69, 72, 75, 78, 81, 84, 87, 90, 93,
         98, 101, 104, 107, 110, 118, 131, 134, 139, 145, 150, 155, 157, 161, 165, 168, 173, 178, 181, 203, 206)
}


def tk(n):
    return f"driver-tokio-{n:02d}"


def load(args, tmp):
    e = prior.load(args, tmp)
    prior.place(e)
    prior.data(e)
    prior.tls(e, tmp)
    prev = json.loads(db.checked(PREV/"linked-comparison.json", PREV_SHA))
    for key in ("driver_tables", "driver_placements", "driver_literals", "driver_locations", "tls_controls"):
        require(e.report[key] == prev[key], "earlier "+key)
    e.prev_ids.update({r["start"]: r for r in prev["records"]})
    e.report.update(driver_sha256=PREV_SHA, placements_scheduler=[], disjoint=[], scheduler_data=[],
                    scheduler_tables=[], scheduler_literals=[], scheduler_jumps=[])
    e.definitions = e.def_driver
    return e


def place(e):
    # Adjacent units are identified by ranges of complete unwind entries.
    # Only code regions containing the measured placements are used to
    # disambiguate copies. The remaining candidates stay in the report.
    bounds = (0x5cdbf20, 0x5cdf1b0, 0x5ce0b30, 0x5ce1ca0, 0x5ce4d00, 0x5ce6df0, 0x5ce75b0,
              0x5ce9aa0, 0x5cee190, 0x5cef5a0, 0x5cf1700, 0x5cf32b0, 0x5cf5500, 0x5cf6e80, 0x5cfc700, base.STOP)
    e.report["ranges"] = bounds
    for n in range(1, 16):
        u = tk(n)
        for i, name in enumerate(e.objects[u].names):
            if not name.startswith(".text."):
                continue
            opts = prior.prior.prior.options(e, u, i)
            local = [v for v in opts if bounds[n-1] <= v < bounds[n]]
            if len(opts) == 1:
                local = opts
            if len(local) == 1:
                va, = local
                e.placed[u, i] = va
            elif n == 14 and i in (16, 24, 90, 134):
                # Two identical pairs in this unit. Retain compiler order.
                require(len(local) == 2, "pair")
                va = e.placed[u, i] = local[int(i in (90, 134))]
            elif (n, i) in ((7, 86), (7, 135)):
                va = e.placed[u, i] = e.placed[prior.X, 79 if i == 86 else 123]
                require(va in opts, "Arc/Weak split")
            else:
                continue
            if len(opts) > 1:
                e.alts[va] = [v for v in opts if v != va]
            e.report["placements_scheduler"].append([u, i, va, opts])
    e.jobs = [(tk(n), i, e.placed[tk(n), i]) for n, indices in OTHER.items() for i in indices]
    require(len({v for _, _, v in e.jobs}) == len(e.jobs), "overlap")
    for u, i, va in e.jobs:
        require(va not in e.prev_ids, "credited already")
        old = e.old.get(va)
        require(not old or old["target_body_sha256"] != old["source"]["body_sha256"], "existing exact")
    e.measured = {v for _, _, v in e.jobs}


def witness(e, package, expected, name, source):
    report = json.loads(db.checked(HERE.parent/("RE-002-node115-"+package+"-link")/"linked-comparison.json", expected))
    row, = [r for r in report["records"] if r["start"] == source]
    require(source not in e.measured and digest(base.expected(e, source)) == row["sha256"], "separate body")
    fields = [f for b in row["builds"] for f in b["fields"] if name in f[2]]
    dest, = {f[3] for f in fields}
    e.report["disjoint"].append([package, expected, source, row["sha256"], fields])
    return dest


def aliases(e):
    # The previous worker replay used Builder::drop to select the three
    # aliases. Here two distinct earlier callers fix two aliases and leave
    # exactly one remaining GOT slot. No Builder::drop operand is used.
    worker = "8ddda01c8648860b5a2828b642e6072eb2a37ca1aaa91b7e4460519976f42341"
    report = json.loads(db.checked(HERE.parent/"RE-002-node115-tokio-worker-link/linked-comparison.json", worker))
    unit = tk(8)
    helper = tk(7), 57
    va = e.placed[helper]
    slots = set(e.slots[va])
    bound = {}
    for idx in (5, 23, 104):
        obj = e.objects[unit]
        start = e.placed[unit, idx]
        row, = [r for r in report["records"] if r["start"] == start]
        require(start not in e.measured and row["sha256"] == digest(base.expected(e, start)) and
                row["unlinked_sha256"] == digest(obj.data(idx)), "worker anchor")
        fields = {x[0]: x for x in row["builds"][0]["fields"]}
        links = []
        for p, k, (s, _, _, _), a in obj.relocations(idx):
            if k != 9 or e.definitions.get(s) not in ((*helper, 0), (tk(6), 26, 0)):
                continue
            dest = struct.unpack_from("<i", base.expected(e, start), p)[0]+start+p-a
            require(dest == fields[p][3], "external reference")
            require(fields[p][1] == 9 and fields[p][4] == a and
                    e.relative[dest] == e.placed[e.definitions[s][:2]], "worker target")
            require(s not in bound or bound[s] == dest, "distinct aliases")
            bound[s] = dest
            links.append([p, s, dest])
        require(links, "witness links")
        e.report["disjoint"].append(["tokio-worker", worker, start, row["sha256"], links])
    aliases = {s for s, key in e.definitions.items() if key == (*helper, 0) and "drop_slow" in s}
    missing, = aliases-set(bound)
    free, = slots-set(bound.values())
    bound[missing] = free
    require(len(aliases) == len(slots) == 3, "alias count")
    for s, dest in bound.items():
        e.special[s] = dest
        e.alts[dest] = [x for x in e.slots[e.relative[dest]] if x != dest]
    e.report["alias_elimination"] = [missing, free, sorted(slots)]
    counter = witness(e, "tokio-enter-guard", prior.prior.PREV_SHA, "rand7COUNTER", e.placed[tk(4), 35])
    assert_slot = witness(e, "tokio-timer", prior.prior.prior.STATICS, "assert_failedjj", e.placed[tk(4), 80])
    o = e.objects[tk(12)]
    require("COUNTER" in o.names[73] and o.data(73) == b"\x01\0\0\0", "counter")
    e.data[tk(12), 73] = counter
    for u, i, _ in e.jobs:
        for _, k, (s, _, _, _), _ in e.objects[u].relocations(i):
            if "assert_failedjj" in s or s.endswith("panic_already_mutably_borrowed"):
                require(k == 9, "sysroot slot")
                slot = assert_slot if "assert_failedjj" in s else e.dispatch["borrow"]["slot"]
                t, j, _ = e.definitions[s]
                require(e.relative[slot] in prior.prior.fixed(e, t, j, 0, base.STOP), "sysroot body")
                e.special[s] = slot

def data(e):
    def loc(n, i, rank):
        u = tk(n)
        o = e.objects[u]
        (p, k, (_, _, j, v), a), = o.relocations(i)
        size, line, col = struct.unpack_from("<QII", o.data(i), 8)
        path = o.data(j)[v+a:v+a+size]
        require((p, k) == (0, 1), "file pointer")
        if b"/tokio-1.53.1/" in path:
            src = path.split(b"/tokio-1.53.1/")[1]
            require(len(e.files[src.decode()][line-1]) >= col, "Tokio coordinate")
            path = b"/home/ubuntu/hl/code_Mainnet/z_vendor/tokio/"+src
        else:
            require(path.startswith(b"/rustc/"), "sysroot")
        addr = base.literal(e, path)
        buf = struct.pack("<QQII", 0, len(path), line, col)
        opts = sorted(x for x, v in e.relative.items() if v == addr and
                      e.tables[x-e.tb:x-e.tb+24] == buf and e.data[prior.B, 97] < x < e.data[prior.Z, 213])
        pos = opts[rank]
        e.alts[pos] = [x for x in opts if x != pos]
        e.data[u, i] = pos
        e.report["scheduler_data"].append([u, i, path.decode(), line, col, pos, opts])
        return pos

    def literal(n, i, pos):
        u = tk(n)
        word = e.objects[u].data(i)
        opts = [e.rb+x.start() for x in re.finditer(re.escape(word), e.ro)]
        require(pos in opts, "literal "+str((n, i)))
        e.alts[pos] = [x for x in opts if x != pos]
        e.data[u, i] = pos
        e.report["scheduler_literals"].append([u, i, word.hex(), pos, opts])
        return pos+len(word)

    def branch(n, i):
        u = tk(n)
        o = e.objects[u]
        obj = o.data(i)
        require(not any(obj) and o.sec[i][8] == 4, "branch section")
        rels = o.relocations(i)
        offsets = []
        for idx, (p, k, (_, _, j, v), a) in enumerate(rels):
            require((p, k, v) == (idx*4, 2, 0) and 0 <= a-p < len(o.data(j)), "internal branch")
            offsets.append(e.placed[u, j]+a-p)
        require(4*len(offsets) == len(obj), "every table entry")
        valid = []
        low = e.data[prior.D, 5]
        high = e.data[prior.Z, 212]
        for pos in range(low, high, 4):
            delta, = struct.unpack_from("<i", e.ro, pos-e.rb)
            if pos+delta == offsets[0]:
                trial = b"".join(struct.pack("<i", v-pos) for v in offsets)
                if trial == e.ro[pos-e.rb:pos-e.rb+len(trial)]:
                    valid.append([pos, digest(trial)])
        (addr, sha), = valid
        e.data[u, i] = addr
        e.report["scheduler_jumps"].append([u, i, addr, offsets, sha])
        return addr+len(obj)

    def table(n, i, start=None):
        u = tk(n)
        o = e.objects[u]
        buf = o.data(i)
        refs = []
        for p, k, (s, _, j, v), a in o.relocations(i):
            t, sec, d = (u, j, v) if j else e.definitions[s]
            require(k == 1 and not a and not d, "RELATIVE field")
            refs.append([p, t, sec, e.placed[t, sec] if (t, sec) in e.placed else e.data[t, sec]])
        opts = [x-refs[0][0] for x, v in e.relative.items() if v == refs[0][3]]
        selected = [x for x in opts if e.tables[x-e.tb:x-e.tb+len(buf)] == buf and
                    all(e.relative.get(x+p) == want for p, _, _, want in refs)]
        if start is None:
            start, = selected
        require(start in selected, "table "+str((n, i)))
        e.data[u, i] = start
        e.alts[start] = [x for x in opts if x != start]
        e.report["scheduler_tables"].append([u, i, start, digest(buf), refs, selected])
        return start+len(buf)

    a, b = branch(4, 61), branch(4, 78)
    require(a == e.data[tk(4), 78], "scheduler tables")
    for i in (137, 148, 161):
        b = literal(4, i, b)
    a, b, c = (branch(5, i) for i in (20, 25, 30))
    require((a, b) == (e.data[tk(5), 25], e.data[tk(5), 30]), "notify tables")
    left = b"Y || actual_state == NOTIFIED"
    a = base.literal(e, left+e.objects[tk(5)].data(102))+len(left)
    require(c < a, "notification order")
    literal(5, 105, literal(5, 102, a))
    branch(12, 66)
    # Equal linked-list and wake-list locations are separated by unit order.
    aa = loc(4, 149, 0)
    bb, cc = loc(5, 91, 0), loc(5, 93, 0)
    dd = loc(5, 103, 1)
    require(aa < bb and bb+24 == cc and cc+120 == dd, "wake-list sequence")
    # The SipHash constants already have an independent placement.
    for off in (32, 48):
        expected = e.objects[tk(5)].data(5)[off:off+16]
        src = e.objects[prior.prior.H].data(5)
        same = {addr for (u, i, x), addr in e.more.items()
                if (u, i) == (prior.prior.H, 5) and src[x:x+16] == expected}
        addr, = same
        e.more[tk(5), 5, off] = addr
    e.data[tk(12), 89] = e.report["anchors"][-1][0]
    require(e.objects[tk(12)].data(89) == b"\xff"*16, "empty controls")
    table(12, 90, loc(12, 94, 0)-32)
    zero = witness(e, "rand", "96507921ab7423adf9a3c07dd4f67ca3e3503ef167ffce85d885ac198ca292b9",
                   ".Lanon.20", 0x5bb9340)
    require(e.ro[zero-e.rb:zero-e.rb+8] == e.objects[tk(12)].data(92) == bytes(8), "merged zero")
    e.data[tk(12), 92] = zero
    o = e.objects[tk(13)]
    pos = base.literal(e, o.data(102)+o.data(106)+o.data(107))
    pos = literal(13, 102, pos)
    pos = literal(13, 106, pos)
    literal(13, 107, pos)
    table(13, 104)
    table(13, 108, e.data[tk(13), 104]+32)
    table(14, 210)
    require(table(14, 221) == loc(14, 224, -1), "current scheduler")
    start = loc(14, 258, -1)
    require(start+24 == loc(14, 260, -1) and start+48 == loc(14, 262, -1), "metrics batch")
    prefix = b"driver missing"
    word = e.objects[tk(14)].data(264)
    literal(14, 264, base.literal(e, prefix+word)+len(prefix))

def rebuild(args, tmp):
    e = load(args, tmp)
    place(e)
    aliases(e)
    data(e)
    records, image = [], bytearray()
    for u, i, va in sorted(e.jobs, key=lambda x: x[2]):
        build, code = prior.prior.link(e, u, i)
        raw = e.objects[u].data(i)
        end = e.frames[va]["end"]
        require(end == va+len(code), "full FDE")
        name = build["symbol"].removeprefix("unlikely.")
        dep = next((kind for prefix, kind in (("_ZN4core", "rust-core"), ("_ZN5alloc", "rust-alloc"),
                                              ("_ZN3std", "rust-std")) if name.startswith(prefix)),
                   "vendored-crates")
        record = dict(start=va, end=end, length=len(code), fde=e.frames[va]["fde"], component="foundation",
                      dependency=dep, builds=[build], unlinked_sha256=digest(raw), sha256=digest(code),
                      offset=len(image), before_raw_equal_bytes=sum(a == b for a, b in zip(raw, code)))
        old = [r for r in e.old.values() if r["start"] < end and r["end"] > va]
        if old:
            row, = old
            require((va, end, digest(code)) == (row["start"], row["end"], row["target_body_sha256"]) and
                    row["source"]["body_sha256"] == digest(raw), "earlier compiler bytes "+hex(va))
            record.update(id=row["id"], status="upgrade", prior_sha256=digest(raw),
                          component=row["component"], dependency=row["dependency"])
        else:
            record.update(id=f"node115-tokio-scheduler-{va:x}", status="new")
        records.append(record)
        image.extend(code)
    runs, text = [], bytearray()
    groups = []
    for row in records:
        if not groups or (groups[-1][-1]["end"]+15)&-16 != row["start"]:
            groups.append([])
        groups[-1].append(row)
    for methods in groups:
        if len(methods) < 3:
            continue
        first, stop = methods[0]["start"], (methods[-1]["end"]+15)&-16
        require([r["start"] for r in methods] == sorted(v for v in e.frames if first <= v < stop), "complete run")
        linked = base.codec.uw.z.align_text(tmp, methods, image, first)
        require(linked == e.text[first-e.base:stop-e.base], "full run "+hex(first))
        runs.append(dict(first=first, stop=stop, offset=len(text), methods=len(methods), bytes=len(linked),
                         padding=len(linked)-sum(r["length"] for r in methods), sha256=digest(linked)))
        text.extend(linked)
    e.report.update(records=records, helpers=e.helpers, runs=runs, code_bytes=len(image),
                    code_sha256=digest(image), text_sha256=digest(text))
    return {"linked-code.bin": image, "linked-text.bin": text,
            "linked-comparison.json": (json.dumps(e.report, separators=(",", ":"), sort_keys=True)+"\n").encode()}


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

