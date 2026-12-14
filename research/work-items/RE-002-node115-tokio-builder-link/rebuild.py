"""Offline #115 Tokio Builder, task callback, assertion and TLS linkage."""
import argparse
from hashlib import sha256
import io
import json
from pathlib import Path
import re
import runpy
import struct
import subprocess
import tarfile
import tempfile
import tomllib
from types import SimpleNamespace

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
PREV = HERE.parent/"RE-002-node115-tokio-scheduler-link"
PREV_SHA = "a2a823408e94775c49d0fbbb20fb71c82db4d4c8db6f3914fa95c0e444460736"
WORKER = "8ddda01c8648860b5a2828b642e6072eb2a37ca1aaa91b7e4460519976f42341"
if sha256((PREV/"rebuild.py").read_bytes()).hexdigest() != \
        "47547d9866a2062f92c00c5fa12d3c890d68f396b998472152d37b4f4f522706":
    raise ValueError("previous proof")
prior = SimpleNamespace(**runpy.run_path(str(PREV/"rebuild.py")))
base, db, digest, require, tk = prior.base, prior.db, prior.digest, prior.require, prior.tk
driver = prior.prior
ray, fixed = driver.prior.ray, driver.prior.fixed
OTHER = {
    3: (71,),
    4: (17,),
    7: (97, 133),
    9: (50, 70),
    11: (93,),
    12: (58,),

    13: (71, 73),
    14: (10, 13, 136, 198),
}


def load(args, tmp):
    e = prior.load(args, tmp)
    prior.place(e)
    prior.aliases(e)
    prior.data(e)
    prev = json.loads(db.checked(PREV/"linked-comparison.json", PREV_SHA))
    for key in ("scheduler_data", "disjoint", "placements_scheduler", "scheduler_tables", "scheduler_jumps"):
        require(e.report[key] == prev[key], "earlier "+key)
    e.prev_ids.update({r["start"]: r for r in prev["records"]})
    e.report.update(scheduler_sha256=PREV_SHA, builder_placements=[], builder_data=[], builder_tables=[],
                    builder_literals=[], builder_tls=[], builder_helpers=[])
    e.worker = json.loads(db.checked(HERE.parent/"RE-002-node115-tokio-worker-link/linked-comparison.json", WORKER))
    return e


def choose(e, u, i, va=None, slot=False):
    choices = fixed(e, u, i, 0, base.STOP)
    valid = [v for v in choices if not slot or e.slots.get(v)]
    if va is None:
        va, = valid
    require(va in valid, "method shape "+str((u, i)))
    e.placed[u, i] = va
    e.report["builder_placements"].append([u, i, va, choices, slot])
    return va


def place(e):
    # Match an outlined and an inlined variant through the same definition.
    other = "tokio-03"
    o = e.objects[other]
    require("BlockingPool" in o.names[48] and "blocking_pool" in e.objects[tk(12)].names[52],
            "blocking pool candidates")
    candidate, = prior.prior.prior.prior.options(e, other, 48)
    require(e.old[candidate]["source"]["body_sha256"] == digest(o.data(48)), "blocking pool witness")
    e.placed[tk(12), 52] = candidate
    e.report["builder_helpers"].append([other, 48, candidate, digest(o.data(48))])
    init = prior.witness(e, "tokio-worker", WORKER, "12init_current", e.placed[tk(8), 95])
    choose(e, "std-0", 636, init)
    ids = e.report["statics"]["symbols"]
    for u, i, at, marker, via in ((tk(1), 133, 0, "NEXT_OWNED_TASKS_ID", False),
                                  (tk(14), 297, -1, "NEXT_ID", True)):
        _, _, where = ids[at]
        obj = e.objects[u]
        sec = e.elf.get_section_by_name(".data")
        start = where-sec["sh_addr"]
        require(marker in obj.names[i] and len(obj.data(i)) == 8 and
                sec.data()[start:start+8] == obj.data(i), "counter")
        if via:
            dest, = e.slots[where]
            s, = {s for s, key in e.definitions.items() if key == (u, i, 0) and "NEXT_ID" in s}
            e.special[s] = dest
        else:
            e.data[u, i] = where
        e.report["builder_data"].append([u, i, where, via])
    # Four tail calls, disambiguated by source order and checked
    # against the independent raw task vtable below.
    for i, va in zip((46, 50, 52, 63), prior.prior.prior.prior.options(e, tk(3), 46)[:4]):
        choose(e, tk(3), i, va)
    e.jobs = [(tk(n), i, e.placed[tk(n), i]) for n, idx in OTHER.items() for i in idx]
    e.measured = {v for _, _, v in e.jobs}


def data(e, args):
    def loc(u, i, src=None):
        o = e.objects[u]
        (p, k, (_, _, j, v), a), = o.relocations(i)
        size, line, col = struct.unpack_from("<QII", o.data(i), 8)
        path = o.data(j)[v+a:v+a+size]
        require((p, k) == (0, 1), "location field")
        if src:
            name, version, file = src
            stem = name+"-"+version
            require(path.endswith((stem+"/"+file).encode()), "crate path")
            lock = tomllib.loads(db.checked(driver.HERE/"probe/Cargo.lock", driver.LOCK).decode())
            package, = [x for x in lock["package"] if x["name"] == name and x["version"] == version]
            archive = db.checked(args.mio, package["checksum"])
            with tarfile.open(fileobj=io.BytesIO(archive)) as tar:
                lines = tar.extractfile(stem+"/"+file).read().splitlines()
            require(len(lines[line-1]) >= col, "crate coordinate")
            path = ("/home/ubuntu/hl/code_Mainnet/z_vendor/"+name+"/"+file).encode()
            e.report["mio"] = [stem, digest(archive), file]
        else:
            require(path.startswith(b"/rustc/"), "sysroot location")
        want = base.literal(e, path)
        buf = struct.pack("<QQII", 0, len(path), line, col)
        pos, = [s for s, v in e.relative.items() if v == want and e.tables[s-e.tb:s-e.tb+24] == buf]
        e.data[u, i] = pos
        e.report["builder_data"].append([u, i, path.decode(), line, col, pos])

    def literal(u, i, before=b"", after=b""):
        word = e.objects[u].data(i)
        ptr = base.literal(e, before+word+after)+len(before)
        e.data[u, i] = ptr
        e.alts[ptr] = [e.rb+x.start() for x in re.finditer(re.escape(word), e.ro) if e.rb+x.start() != ptr]
        e.report["builder_literals"].append([u, i, ptr, word.hex(), len(e.alts[ptr])])
        return ptr

    def table(u, i, at=None):
        o = e.objects[u]
        fields = []
        for p, k, (s, _, j, v), a in o.relocations(i):
            t, n, val = (u, j, v) if j else e.definitions[s]
            require(k == 1 and not a and not val, "RELATIVE pointer")
            addr = e.placed[t, n] if (t, n) in e.placed else e.data[t, n]
            fields.append([p, t, n, addr])
        buf = o.data(i)
        opts = [q-fields[0][0] for q, v in e.relative.items() if v == fields[0][3]]
        good = [q for q in opts if e.tables[q-e.tb:q-e.tb+len(buf)] == buf and
                all(e.relative.get(q+p) == addr for p, _, _, addr in fields)]
        if at is None:
            at, = good
        require(at in good, "table match")
        e.data[u, i] = at
        e.alts[at] = [q for q in opts if q != at]
        e.report["builder_tables"].append([u, i, at, fields, digest(buf), good])

    loc("std-0", 1116)
    loc(tk(9), 97, ("mio", "1.2.5", "src/event/events.rs"))
    literal(tk(4), 199, b"explicit panic", b"`EnterGuard`")
    literal(tk(14), 213, b"assertion failed: cx_core.is_none()")
    literal(tk(14), 290, b"assertion failed: handle.shared.owned.is_empty()")
    literal(tk(15), 173, e.objects[tk(14)].data(290))
    literal(tk(11), 171, e.objects[tk(11)].data(170))
    table(tk(11), 172)
    table(tk(1), 98)
    table(tk(4), 200)
    table(tk(13), 117)
    table(tk(15), 194)
    # Timer names and relative string switch.
    o = e.objects[tk(7)]
    words = [o.data(i) for i in (162, 163, 164)]
    start = base.literal(e, b"".join(words))
    rels = o.relocations(169)
    choices = []
    for pos in range((start+3)&-4, start+0x200, 4):
        image = bytearray(o.data(169))
        for p, k, (_, _, j, v), a in rels:
            require(k == 2 and not v and 162 <= j <= 164, "timer switch")
            struct.pack_into("<i", image, p, start+sum(map(len, words[:j-162]))+a-p-pos)
        if image == e.ro[pos-e.rb:pos-e.rb+len(image)]:
            choices.append([pos, image.hex()])
    (pos, image), = choices
    e.data[tk(7), 169] = pos
    e.report["timer_switch"] = [start, pos, image]
    tag = e.dispatch["borrow"]["fields"][1][1]
    for u, i, off in ((tk(7), 157, 0), (tk(11), 159, 650)):
        require(e.objects[u].data(i)[off:off+2] == b"\xc0\0", "panic tag")
        e.more[u, i, off] = tag
    key, = set(e.task_keys.values())
    choose(e, tk(11), 15, e.relative[key])
    table(tk(11), 154, key)
    first = e.data[tk(15), 194]-32-24*5
    choose(e, "std-0", 847, e.relative[first+24])
    table(tk(15), 174, first)
    # The debug table references the same eponymous sysroot method used by I/O errors.
    for t, i, ptr in (("std-0", 727, e.relative[e.data[driver.M, 81]+24]),):
        choose(e, t, i, ptr, True)
    old, = [x for x in e.old.values() if x.get("label", "").endswith("compiler-builtins __floattidf")]
    require(old["target_body_sha256"] == digest(base.expected(e, old["start"])), "builtins")
    e.special["__floattidf"], = e.slots[old["start"]]
    # Distinct subranges of SHF_MERGE constants. Require a unique
    # aligned copy in the bounded constant region for each entry.
    for n, i, off, width, before in ((4, 174, 8, 8, b""), (9, 66, 16, 8, b"PRIORITY"),
                                    (9, 66, 24, 8, b"required"), (9, 69, 0, 16, b"")):
        word = e.objects[tk(n)].data(i)[off:off+width]
        opts = [e.rb+m.start()+len(before) for m in re.finditer(re.escape(before+word), e.ro)
                if (e.rb+m.start()+len(before))%width == 0 and e.rb+m.start() < e.data[driver.U, 127]]
        pos, = opts
        e.more[tk(n), i, off] = pos
        e.report["builder_literals"].append([tk(n), i, pos, word.hex(), off])
    earlier = "d843d356f34722946d38ada27f53e9eb8a234a5e6ff3574f762c79621fb73a7b"
    for i, part in ((249, ".151"), (222, ".65")):
        ptr = prior.witness(e, "openssl-error", earlier, part, 0x5d01af0)
        require(e.ro[ptr-e.rb:ptr-e.rb+1] == e.objects["core-0"].data(i), "list delimiter")
        e.data["core-0", i] = ptr

def tls(e, tmp):
    seg, = [s for s in e.elf.iter_segments() if s["p_type"] == "PT_TLS"]
    start, stop, alignment = (seg[k] for k in ("p_filesz", "p_memsz", "p_align"))
    proof = e.worker["tls"]
    std = e.objects["std-0"]
    require(e.placed["std-0", 636] == proof["init_current"] and
            proof["size"] == stop and proof["parker"] == e.report["tls"]["parker"], "TLS source")
    offsets = {("std-0", 1294, 0): proof["std_current"], ("std-0", 1252, 0): e.report["random_state"]["panic"],
               (tk(12), 103, 0): proof["context"], (tk(15), 189, 0): proof["parker"]}
    require(std.names[1294].endswith("thread7current7CURRENT") and "LOCAL_PANIC_COUNT" in std.names[1252] and
            "CURRENT_PARKER" in e.objects[tk(15)].names[189] and e.objects[tk(15)].sec[189][5] == 16,
            "storage identities")
    source = bytearray()
    fields = []
    for u, i, va in e.jobs:
        o = e.objects[u]
        for p, k, (s, _, j, v), a in o.relocations(i):
            if k not in (22, 23):
                continue
            key = (u, j, v) if j else e.definitions[s]
            off = offsets[key]
            require((k == 22 and a == -4) or (k == 23 and a in (0, 8)), "TLS kind")
            raw = o.data(i)[p-(3 if k == 22 else 0):p+4]
            fields.append((u, i, p, k, key, a, len(source), raw, off))
            source.extend(raw)
    (tmp/"input").write_bytes(source)
    root = Path(subprocess.check_output(["rustc", "+1.95.0", "--print", "sysroot"], text=True).strip())
    linker = root/"lib/rustlib/x86_64-unknown-linux-gnu/bin/rust-lld"
    trials = []
    for delta in (0, 8):
        current = 0
        asm = [f'.section .tdata,"awT",@progbits\n.balign {alignment}\n']
        for off in sorted(set(offsets.values())):
            if current < start <= off:
                asm.append(f'.zero {start-current}\n.section .tbss,"awT",@nobits\n')
                current = start
            asm.append(f'.zero {off+delta-current}\n.type v{off},@tls_object\nv{off}:\n')
            current = off+delta
        asm.append(f'.zero {stop-current}\n.text\n.globl _start\n_start:\n.incbin "input"\n')
        for _, _, _, k, _, a, q, _, off in fields:
            kind = "GOTTPOFF" if k == 22 else "TPOFF32"
            asm.append(f".reloc _start+{q+(3 if k == 22 else 0)}, R_X86_64_{kind}, v{off}{a:+d}\n")
        subprocess.run(["as", "--64", "-o", "tls.o"], input="".join(asm), cwd=tmp, text=True, check=True)
        subprocess.run([linker, "-flavor", "gnu", "-pie", "tls.o", "-o", "linked"], cwd=tmp, check=True)
        elf = ELFFile(io.BytesIO((tmp/"linked").read_bytes()))
        other, = [s for s in elf.iter_segments() if s["p_type"] == "PT_TLS"]
        require(all(seg[k] == other[k] for k in ("p_filesz", "p_memsz", "p_align")), "TLS geometry")
        trials.append(elf.get_section_by_name(".text").data())
    for u, i, p, k, key, a, q, raw, off in fields:
        good, bad = [t[q:q+len(raw)] for t in trials]
        require(good != bad and struct.unpack("<i", good[-4:])[0] == off-stop+(a if k == 23 else 0),
                "TLS layout comparison")
        if k == 22:
            e.relax[raw] = good[:3]
        e.more[key] = off-stop
        e.report["builder_tls"].append([u, i, p, k, key, a, off, raw.hex(), good.hex(), bad.hex()])


def link(e, u, i):
    obj = e.objects[u]
    va = e.placed[u, i]
    raw = obj.data(i)
    fields = []
    for p, k, (s, _, j, v), a in obj.relocations(i):
        key = (u, j, v) if j else e.definitions.get(s)
        if key in e.more:
            require(k in (2, 22, 23), "constant or TLS")
            dest = e.more[key]
        elif s in e.special:
            require(k == 9, "external slot")
            dest = e.special[s]
        else:
            require(k in (2, 4, 9), "PC-relative relocation")
            dest = base.address(e, u, s, j, v, k)
        fields.append([p, k, base.url.symbol(s or obj.names[j]), dest, a])
    linked = ray.apply(e, raw, va, fields)
    require(linked == base.expected(e, va), "unmasked mismatch "+hex(va))
    controls = []
    for n, (p, _, _, dest, _) in enumerate(fields):
        trial = [r.copy() for r in fields]
        trial[n][3] += 8
        wrong = ray.apply(e, raw, va, trial)
        require(wrong != linked, "shifted destination")
        controls.append([p, digest(wrong), sum(a != b for a, b in zip(wrong, linked))])
    for value in sorted({r[3] for r in fields}):
        for other in e.alts.get(value, []):
            trial = [[p, k, s, other if d == value else d, a] for p, k, s, d, a in fields]
            wrong = ray.apply(e, raw, va, trial)
            require(wrong != linked, "alternate binding")
            e.report["alternatives"].append([va, u, i, value, other, digest(wrong),
                                              sum(a != b for a, b in zip(wrong, linked))])
    return dict(unit=u, section_index=i, symbol=base.url.symbol(obj.names[i].removeprefix(".text.")),
                fields=fields, controls=controls, control_offset=controls[0][0], control_sha256=controls[0][1]), linked

def assertions(e):
    # Five identical option formatter candidates have the same codegen
    # template. Compare each placement independently. Each base below is
    # derived from .eh_frame and matching compiler sections.
    u = tk(7)
    obj = e.objects[u]
    methods = prior.prior.prior.prior.options(e, u, 3)
    assertors = prior.prior.prior.prior.options(e, u, 38)
    require(len(methods) == 5 and len(assertors) == 6, "assertion cohort")
    def canonical(i):
        return [(p, k, (u, j, v) if j else e.definitions[s], a)
                for p, k, (s, _, j, v), a in obj.relocations(i)]
    for i in (5, 7, 9):
        require(obj.data(i) == obj.data(3) and canonical(i) == canonical(3), "formatter alias")
    require(obj.data(165) == b"NoneSome", "option tags")
    anchor = e.more[tk(4), 174, 8]+8
    for off in (0, 4):
        word = obj.data(165)[off:off+4]
        opts = [e.rb+x.start() for x in re.finditer(word, e.ro) if (e.rb+x.start())%4 == 0]
        tag, = [q for q in opts if anchor <= q < anchor+4096]
        e.more[u, 165, off] = tag
        e.alts[tag] = [q for q in opts if q != tag]
        e.report["builder_literals"].append([u, 165, tag, word.hex(), opts])
    # A contiguous run of six vtables ends immediately before Arc overflow.
    # Compare all descriptor bytes and six independent RELATIVE pointers.
    last = e.data[driver.X, 141]
    callbacks = []
    e.per_site = {}
    for n, va in enumerate(assertors):
        start = last-32*(len(assertors)-n)
        code = e.relative[start+24]
        i, j = (38, 144) if n < 5 else (44, 150)
        require(obj.data(j) == e.tables[start-e.tb:start-e.tb+32] and
                ((n < 5 and code in methods) or (n == 5 and code == e.placed[tk(8), 3])),
                "assertion callback")
        (p, k, (_, _, section, _), a), = obj.relocations(j)
        require(p == 24 and k == 1 and a == 0 and (n == 5 or section == 5), "formatter pointer")
        require(va in prior.prior.prior.prior.options(e, u, i), "assertion template")
        e.per_site[va] = (u, j, start)
        e.alts[start] = [last-32*t for t in range(1, 7) if last-32*t != start]
        callbacks.append([va, start, code, i, j])
        e.jobs.append((u, i, va))
    require(sorted(c[2] for c in callbacks[:5]) == methods, "all five callback pointers")
    e.jobs.extend((u, 3, va) for va in methods)
    e.report["assertion_tables"] = callbacks
    # Two different Timer Wheel methods each select a slot independently.
    # Only the other caller's result is used to rebuild either recipient.
    slots = [s for v in assertors for s in e.slots[v]]
    require(len(slots) == 6, "one slot per assertion")
    trials = []
    accepted = {}
    for i in (71, 73):
        v = tk(13)
        o = e.objects[v]
        va = e.placed[v, i]
        refs = [(p, s) for p, k, (s, _, _, _), _ in o.relocations(i) if k == 9 and "assert_failed" in s]
        name, = {s for p, s in refs}
        require(e.definitions[name] == (u, 40, 0), "wheel assertion symbol")
        wins = []
        for slot in slots:
            e.special[name] = slot
            raw = o.data(i)
            fields = []
            for p, k, (s, _, j, val), add in o.relocations(i):
                key = (v, j, val) if j else e.definitions.get(s)
                if s in e.special:
                    dest = e.special[s]
                elif key in e.more:
                    dest = e.more[key]
                else:
                    dest = base.address(e, v, s, j, val, k)
                fields.append([p, k, s, dest, add])
            trial = ray.apply(e, raw, va, fields)
            target = base.expected(e, va)
            trials.append([va, slot, digest(trial), sum(a != b for a, b in zip(trial, target))])
            if trial == target:
                wins.append(slot)
        accepted[va], = wins
    first, second = sorted(accepted)
    require(accepted[first] == accepted[second], "cross-check")
    e.cross = {first: (name, accepted[second]), second: (name, accepted[first])}
    del e.special[name]
    e.alts[accepted[first]] = [v for v in slots if v != accepted[first]]
    e.report["wheel_trials"] = trials
    e.measured = {v for _, _, v in e.jobs}
    require(len(e.measured) == len(e.jobs) and e.measured.isdisjoint(e.prev_ids), "distinct jobs")


def method(e, u, i, va):
    e.placed[u, i] = va
    if va in e.per_site:
        t, j, where = e.per_site[va]
        e.data[t, j] = where
    if va in e.cross:
        name, slot = e.cross[va]
        e.special[name] = slot
    return link(e, u, i)

def rebuild(args, tmp):
    e = load(args, tmp)
    place(e)
    data(e, args)
    tls(e, tmp)
    assertions(e)
    records, image = [], bytearray()
    for u, i, va in sorted(e.jobs, key=lambda x: x[2]):
        build, code = method(e, u, i, va)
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
            record.update(id=f"node115-tokio-builder-{va:x}", status="new")
        records.append(record)
        image.extend(code)
    runs, text = [], bytearray()
    for span in ((0x5ce75b0, 0x5ce7c90), (0x5ce8252, 0x5ce8384)):
        first, stop = span
        methods = [r for r in records if first <= r["start"] < stop]
        require([r["start"] for r in methods] == sorted(v for v in e.frames if first <= v < stop),
                "complete run")
        if first%16 == 0:
            linked = base.codec.uw.z.align_text(tmp, methods, image, first)
        else:
            require(all(e.objects[tk(7)].sec[r["builds"][0]["section_index"]][8] == 1 for r in methods),
                    "assertion alignment")
            linked = image[methods[0]["offset"]:methods[0]["offset"]+stop-first]
        require(linked == e.text[first-e.base:stop-e.base], "full run "+hex(first))
        runs.append(dict(first=first, stop=stop, offset=len(text), methods=len(methods), bytes=len(linked),
                         padding=len(linked)-sum(r["length"] for r in methods), sha256=digest(linked)))
        text.extend(linked)
    e.report.update(records=records, helpers=e.helpers, runs=runs, code_bytes=len(image),
                    code_sha256=digest(image), text_sha256=digest(text))
    return {"linked-code.bin": image, "linked-text.bin": text,
            "linked-comparison.json": (json.dumps(e.report, separators=(",", ":"))+"\n").encode()}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ("registry", "latest", "target-dir", "crate", "snapshot", "signal", "early", "current", "socket", "mio"):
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

