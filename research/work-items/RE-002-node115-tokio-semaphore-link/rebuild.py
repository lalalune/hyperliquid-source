"""#115 Tokio 1.53.1 TCP shutdown, semaphore, timer, TLS and formatter linkage."""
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
PREV = HERE.parent/"RE-002-node115-tokio-readiness-link"
PREV_SHA = "4583f4072c472cd5a1b66e534f427002a63b6c57621cb87bb79f253bca088e81"
LOCK = "5e9bdc276157875af761db7580a6cd5ad6bd4cb2bdf4628b935711bedc6510ca"
if sha256((PREV/"rebuild.py").read_bytes()).hexdigest() != \
        "d06ff3e5f38a391e263308029dd7f374c92ad39592c5b1c975147200228ee6cd":
    raise ValueError("previous proof")
prior = SimpleNamespace(**runpy.run_path(str(PREV/"rebuild.py")))
base, db, digest, require, tk = prior.base, prior.db, prior.digest, prior.require, prior.tk
builder = prior.prior
ORDER = {2: (85,), 3: (34, 37, 39), 5: (15, 20, 66, 72), 7: (44, 100, 112), 8: (3,),
         11: (32, 38, 41, 78), 13: (5, 18, 19), 14: (68,), 15: (103,)}


def unit(n):
    return f"tcp-tokio-{n:02d}"


def load(args, tmp):
    # Skip the earlier slot resolver. It included an outgoing Acquire
    # reference that must be held out for this reconstruction.
    e = prior.load(args, tmp)
    prev = json.loads(db.checked(PREV/"linked-comparison.json", PREV_SHA))
    e.prev_ids.update({r["start"]: r for r in prev["records"]})
    db.checked(HERE/"probe/Cargo.lock", LOCK)
    deps = args.target_dir/"x86_64-unknown-linux-gnu/release/deps"
    for path in sorted(deps.glob("tcpprobe-*.tokio-*.rcgu.o.rcgu.o")):
        u = unit(int(path.name.split("-cgu.")[-1].split(".")[0]))
        require(u not in e.objects, "mixed probes")
        o = e.objects[u] = db.Object(path.read_bytes())
        for s, _, i, v in o.syms:
            if s and 0 < i < len(o.names):
                e.definitions[s] = u, i, v
    e.report.update(readiness_sha256=PREV_SHA, tcp_lock=LOCK, tcp_placements=[], tcp_data=[], tcp_tables=[])
    return e


def place(e):
    ranges = e.report["ranges"]
    for n in range(1, 16):
        u = unit(n)
        for i, name in enumerate(e.objects[u].names):
            if not name.startswith(".text.") or (n, i) == (5, 72):
                continue
            opts = builder.prior.prior.prior.prior.options(e, u, i)
            local = [v for v in opts if ranges[n-1] <= v < ranges[n]]
            if len(opts) == 1:
                local = opts
            if len(local) == 1:
                va, = local
                e.placed[u, i] = va
                if len(opts) > 1:
                    e.alts[va] = [v for v in opts if v != va]
                e.report["tcp_placements"].append([u, i, va, opts])
    # Locate Acquire from the previously registered compiler digest before
    # relaxing the TLS sequence. No relocation targets from this row are used.
    o = e.objects[unit(5)]
    h = digest(o.data(72))
    v, = [v for v, row in e.old.items() if row["source"]["body_sha256"] == h and "Acquire" in row["label"]]
    e.placed[unit(5), 72] = v
    e.jobs = [(unit(n), i, e.placed[unit(n), i]) for n, indices in ORDER.items() for i in indices]
    e.measured = {v for _, _, v in e.jobs}
    require(len(e.measured) == len(e.jobs) and e.measured.isdisjoint(e.prev_ids), "distinct jobs")


def data(e):
    u = unit(3)
    o = e.objects[u]
    for off in (0, 16, 32, 48):
        word = o.data(36)[off:off+16]
        where = base.literal(e, word)
        require(where % 16 == 0 and o.names[36] == ".rodata.cst16", "type ID")
        e.more[u, 36, off] = where
        e.report["tcp_data"].append([u, 36, off, where, word.hex()])
    before = b"blocking task ran twice."
    pos = base.literal(e, before+o.data(50))+len(before)
    e.data[u, 50] = pos
    e.report["tcp_data"].append([u, 50, pos, o.data(50).hex()])
    for i in (85, 87):
        u, t = unit(5), tk(5)
        a, b = e.objects[u], e.objects[t]
        require(a.data(i) == b.data(i+6), "wake-list Location")
        for x, j in ((a, i), (b, i+6)):
            (p, k, (_, _, section, v), add), = x.relocations(j)
            size, = struct.unpack_from("<Q", x.data(j), 8)
            source = x.data(section)[v+add:v+add+size]
            require((p, k) == (0, 1) and source.endswith(b"/tokio-1.53.1/src/util/wake_list.rs"), "source")
        e.data[u, i] = e.data[t, i+6]
        e.report["tcp_data"].append([u, i, t, i+6, e.data[u, i]])
    # The same named scheduler Handle drop has already been reconstructed.
    u, i = unit(1), 29
    t, j = "hook-tokio-01", 31
    src, old = e.objects[u], e.objects[t]
    dest = e.placed[t, j]
    require(base.url.symbol(src.names[i]) == base.url.symbol(old.names[j]) and src.data(i) == old.data(j)
            and dest in builder.fixed(e, u, i, 0, base.STOP), "handle drop")
    e.placed[u, i] = dest
    e.report["tcp_data"].append([u, i, t, j, dest])
    # Distinguish identical sysroot drop implementations via a disjoint caller.
    other = "ca6ab45313741515ee0aaa886991833516bd8f4f5746bff161070f7dd6866097"
    dst = builder.prior.witness(e, "tokio-codec", other, "io5error6Custom", 0x5cff630)
    opts = builder.fixed(e, "std-0", 158, 0, base.STOP)
    require(dst in opts, "sysroot drop")
    e.placed["std-0", 158] = dst
    e.alts[dst] = [x for x in opts if x != dst]

    u = unit(13)
    o = e.objects[u]
    # Two consecutive string-error tables precede the driver's next table.
    stop = e.data[tk(13), 104]
    for i in (57, 55):
        buf = o.data(i)
        start = stop-len(buf)
        require(e.tables[start-e.tb:stop-e.tb] == buf, "error table bytes")
        fields = []
        for p, k, (s, _, j, v), a in o.relocations(i):
            target = e.relative[start+p]
            t, n, value = (u, j, v) if j else e.definitions[s]
            require(k == 1 and value == a == 0, "error table pointer")
            if n == 55 and t == u:
                require(target == start-len(o.data(55)), "Display table")
            else:
                require(target in builder.fixed(e, t, n, 0, base.STOP), "error callback")
                if t == u:
                    require(target == e.placed[t, n], "error callback location")
            fields.append([p, t, n, target])
        e.data[u, i] = start
        e.report["tcp_tables"].append([u, i, start, digest(buf), fields])
        stop = start

    # Predict the Acquire assertion slot by exclusion. Only the three
    # disjoint callers from the previous packet and the wheel proof are
    # consulted. The previous report's candidate sets are never used.
    tables = e.report["assertion_tables"]
    all_slots = {s for v, *_ in tables for s in e.slots[v]}
    wheel, = {slot for _, slot in e.cross.values()}
    last, = e.slots[tables[-1][0]]
    used = {wheel, last}
    refs = []
    for n, i in ((5, 28), (14, 121), (15, 159)):
        va = e.placed[tk(n), i]
        require(va not in e.measured, "separate assertion")
        row = e.prev_ids[va]
        body = base.expected(e, va)
        require(row["sha256"] == digest(body), "assertion reference")
        pos, = [p for p, k, (s, _, _, _), _ in e.objects[tk(n)].relocations(i)
                if "assert_failed17h" in s and k == 9]
        dest = va+pos+4+struct.unpack_from("<i", body, pos)[0]
        require(body[pos-2:pos] == b"\xff\x15" and dest in all_slots, "assertion call")
        refs.append([va, pos, dest, digest(body)])
        used.add(dest)
    free, = all_slots-used
    sym, = [s for _, k, (s, _, _, _), _ in e.objects[unit(5)].relocations(72)
            if k == 9 and "assert_failed" in s]
    require(len(all_slots) == 6 and e.definitions[sym] == (unit(7), 39, 0), "assertion template")
    e.special[sym] = free
    e.alts[free] = sorted(used)
    e.report["tcp_assertion"] = [sorted(all_slots), wheel, last, refs, free]


def tls(e, tmp):
    u = unit(12)
    obj = e.objects[u]
    key = (u, 54, 0)
    storage = e.report["tls"]
    require("CONTEXT" in obj.names[54] and digest(obj.data(54)) == storage["context_sha256"], "context")
    off = storage["context"]
    e.more[key] = off-storage["size"]
    # Use the locked linker's own TLSGD relaxation. The second run
    # shifts the context by eight bytes under unchanged TLS geometry.
    seg, = [s for s in e.elf.iter_segments() if s["p_type"] == "PT_TLS"]
    u, i = unit(5), 72
    o = e.objects[u]
    (p, k, (sym, _, _, _), a), (q, kind, (name, _, _, _), b), *rest = o.relocations(i)
    require((p, k, a, q, kind, name, b) == (31, 19, -4, 39, 4, "__tls_get_addr", -4)
            and e.definitions[sym] == key, "TLSGD pair")
    source = o.data(i)
    (tmp/"pair").write_bytes(source[p-4:q+4])
    root = Path(subprocess.check_output(["rustc", "+1.95.0", "--print", "sysroot"], text=True).strip())
    linker = root/"lib/rustlib/x86_64-unknown-linux-gnu/bin/rust-lld"
    pairs = []
    for shift in (0, 8):
        asm = f""".section .tdata,"awT",@progbits
.balign {seg["p_align"]}
.zero {off+shift}
.type context,@tls_object
context:
.zero {seg["p_filesz"]-off-shift}
.section .tbss,"awT",@nobits
.zero {seg["p_memsz"]-seg["p_filesz"]}
.text
.globl _start
_start:
.incbin "pair"
.reloc _start+4,R_X86_64_TLSGD,context-4
.reloc _start+12,R_X86_64_PLT32,__tls_get_addr-4
.globl __tls_get_addr
__tls_get_addr:
ret
"""
        subprocess.run(["as", "--64", "-o", "tls.o"], input=asm, cwd=tmp, text=True, check=True)
        subprocess.run([linker, "-flavor", "gnu", "-pie", "tls.o", "-o", "linked"], cwd=tmp, check=True)
        elf = ELFFile(io.BytesIO((tmp/"linked").read_bytes()))
        other, = [s for s in elf.iter_segments() if s["p_type"] == "PT_TLS"]
        require(all(seg[k] == other[k] for k in ("p_filesz", "p_memsz", "p_align")), "TLS geometry")
        pair = elf.get_section_by_name(".text").data()[:16]
        require(struct.unpack_from("<i", pair, 12)[0] == e.more[key]+shift, "TLS address")
        pairs.append(pair)

    class Relaxed:
        names = o.names

        def data(self, n):
            return source[:p-4]+pairs[0]+source[q+4:] if n == i else o.data(n)

        def relocations(self, n):
            return rest if n == i else o.relocations(n)

    e.objects[u] = Relaxed()
    e.report["acquire_tls"] = [u, i, p, q, off, source[p-4:q+4].hex(), pairs[0].hex(), pairs[1].hex()]
    e.acquire = (u, i, source, p-4, pairs[1])


def metrics(e, args):
    lock = "2d3a82b0408e64d4c10e5c1cbac9ac8254478b5c26f5b9c0b99344a982abc97d"
    db.checked(HERE/"metrics/Cargo.lock", lock)
    deps = args.target_dir/"x86_64-unknown-linux-gnu/release/deps"
    path, = sorted(deps.glob("metricprobe-*.tokio_metrics-*.rcgu.o.rcgu.o"))
    u = "metrics"
    o = e.objects[u] = db.Object(path.read_bytes())
    i, = [j for j, sym in enumerate(o.names) if sym.startswith(".text.") and "RawMetrics7metrics" in sym]
    require(not o.relocations(i), "compiled metrics")
    va, = builder.fixed(e, u, i, 0, base.STOP)
    e.placed[u, i] = va
    e.jobs.append((u, i, va))
    e.report["metrics_lock"] = lock
    require(va not in e.measured and va not in e.prev_ids, "new metrics")
    e.measured.add(va)


def method(e, u, i):
    o = e.objects[u]
    if o.relocations(i):
        build, code = builder.link(e, u, i)
    else:
        code = o.data(i)
        require(code == base.expected(e, e.placed[u, i]), "unrelocated method")
        build = dict(unit=u, section_index=i, symbol=base.url.symbol(o.names[i].removeprefix(".text.")),
                     fields=[], controls=[], control_offset=0, control_sha256=digest(bytes([code[0] ^ 1])+code[1:]))
    raw = o.data(i)
    if (u, i) == e.acquire[:2]:
        _, _, raw, pos, bad = e.acquire
        wrong = code[:pos]+bad+code[pos+16:]
        require(wrong != code, "displaced context")
        e.report["acquire_tls"].extend([digest(wrong), sum(a != b for a, b in zip(wrong, code))])
    return build, code, raw


def contiguous(e, tmp, records, image):
    # Assemble from earlier compiler/linked artifacts. The target
    # image is read only for the final comparisons, never for gap filling.
    root = HERE.parents[2]
    current = {r["start"]: r for r in records}
    witnesses = {}
    for name in ("signal-registration", "tokio-enter-guard", "tokio-driver", "tokio-scheduler",
                 "tokio-builder", "tokio-readiness"):
        p = HERE.parent/("RE-002-node115-"+name+"-link")
        for r in json.loads((p/"linked-comparison.json").read_bytes())["records"]:
            va = r["start"]
            require(va in e.prev_ids and e.prev_ids[va] == r and va not in witnesses, "earlier report")
            witnesses[va] = str((p/"linked-code.bin").relative_to(root))
    first, stop = 0x5cdbf20, 0x5cfeea0
    files = {}
    sources = []
    merged = []
    packed = bytearray()
    for va in sorted(v for v in e.frames if first <= v < stop):
        end = e.frames[va]["end"]
        length = end-va
        if va in current:
            row = current[va]
            path, offset, expected = "linked-code.bin", row["offset"], row["sha256"]
            code = image[offset:offset+length]
        else:
            if va in witnesses:
                row = e.prev_ids[va]
                path, offset, expected = witnesses[va], row["offset"], row["sha256"]
                require((row["length"] if "length" in row else row["end"]-va) == length, "prior FDE")
            else:
                row = e.old[va]
                ref = row["source"]
                path, offset, expected = ref["path"], ref["offset"], ref["body_sha256"]
                require(expected == row["target_body_sha256"] and end == row["end"] and
                        ref["encoding"] == "binary" and path.startswith("research/work-items/"), "ledger FDE")
            if path not in files:
                files[path] = (root/path).read_bytes()
            code = files[path][offset:offset+length]
        require(len(code) == length and digest(code) == expected, "source "+hex(va))
        sources.append([va, end, e.frames[va]["fde"], path, offset, expected])
        if va % 16:
            require(merged[-1]["end"] == va, "byte alignment")
            merged[-1]["end"] = end
        else:
            merged.append(dict(start=va, end=end, offset=len(packed)))
        packed.extend(code)
    require(len(current) == len(e.measured) and all(first <= v < stop for v in current), "coverage")
    text = base.codec.uw.z.align_text(tmp, merged, packed, first)
    require(text == e.text[first-e.base:stop-e.base], "complete text")
    e.report["contiguous"] = dict(first=first, stop=stop, methods=len(sources), bytes=len(text),
                                  function_bytes=len(packed), padding=len(text)-len(packed),
                                  sources=sources, sha256=digest(text))
    return text


def rebuild(args, tmp):
    e = load(args, tmp)
    place(e)
    data(e)
    tls(e, tmp)
    metrics(e, args)
    records, image = [], bytearray()
    for u, i, va in sorted(e.jobs, key=lambda x: x[2]):
        build, code, raw = method(e, u, i)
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
            record.update(id=f"node115-tokio-semaphore-{va:x}", status="new")
        records.append(record)
        image.extend(code)
    text = contiguous(e, tmp, records, image)
    e.report.update(records=records, helpers=e.helpers, code_bytes=len(image),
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
