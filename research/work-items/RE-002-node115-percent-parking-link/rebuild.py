"""Verify percent-encoding and parking_lot RwLock methods in Linux x86-64 node 115."""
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
PARK = HERE.parent/"RE-002-node115-parking-lot-link"
SCRIPT = PARK/"rebuild.py"
if sha256(SCRIPT.read_bytes()).hexdigest() != "4fc762c021f574a624ca2da5503eee5fe9d9dc9df4167541244bf196cde6f775":
    raise ValueError("changed parking_lot proof")
prior = SimpleNamespace(**runpy.run_path(str(SCRIPT)))
base, db, url, digest, require = prior.base, prior.db, prior.url, prior.digest, prior.require
PARK_REPORT = "da47206a0add41ebdb8aae5e08051e3d6d6a4082aa7e7a367187394e72c26e53"
LOCK = "712e721bddeca92803b0b0c7512f44331e0e7e84c4698c283fb63573871e8dc5"
U, V, W, X, C, P = ("rw-parking_lot-0", "rw-parking_lot-1", "rw-parking_lot-2", "rw-parking_lot-4",
                   "rw-parking_lot_core-0", "rw-percent_encoding-0")
BLOCKS = [(0x5bb1a60, 0x5bb2440, U, (3, 6)), (0x5bb6a60, 0x5bb6f40, P, (3, 6, 9, 11))]


def load(args):
    e = prior.load(args)
    prior.locations(e)
    prior.globals_and_slots(e)
    ledger = json.loads(db.checked(PARK/"linked-comparison.json", PARK_REPORT))
    require(ledger["got"] == e.report["got"], "worker and globals")
    e.old = [r for r in json.loads(db.checked(args.registry, base.REGISTRY))["windows"] if r["target"] == "node115"
             and r["start"] < BLOCKS[-1][1] and r["end"] > BLOCKS[0][0]]
    e.report = dict(archives={}, locations=[], literals=[], got=ledger["got"], linked_helpers=[], swaps=[])
    d = args.target_dir/"x86_64-unknown-linux-gnu/release/deps"
    for path in sorted(d.glob("pcguard-*.rcgu.o.rcgu.o")):
        name = path.name.split(".")[1].split("-")[0]
        if name not in ("parking_lot", "parking_lot_core", "percent_encoding", "alloc"):
            continue
        unit = "rw-"+name+"-"+path.name.split("-cgu.")[-1].split(".")[0]
        require(unit not in e.objects, "mixed builds")
        obj = e.objects[unit] = db.Object(path.read_bytes())
        for s, _, i, v in obj.syms:
            if s and i and i < len(obj.names):
                e.definitions.setdefault(s, (unit, i, v))
    for start, stop, u, ids in BLOCKS:
        obj = e.objects[u]
        va = start
        sequence = []
        for i in ids:
            require(obj.names[i].startswith(".text.") and obj.sec[i][8] == 16 and
                    e.frames[va]["end"] == va+len(obj.data(i)), "aligned function extents")
            if (u, i) != (U, 3):
                require(va in base.options(e, u, i), "FDE shape")
            e.placed[u, i] = va
            sequence.append(va)
            va = (e.frames[va]["end"]+15) & -16
        require(va == stop and sorted(a for a in e.frames if start <= a < stop) == sequence, "full interval")
    for u, i, v, j in [(U, 14, prior.U, 9), (W, 5, prior.W, 5)]:
        va = e.placed[v, j]
        a, = [r for r in ledger["records"] if r["start"] == va]
        require(digest(e.objects[u].data(i)) == a["unlinked_sha256"] and
                digest(base.expected(e, va)) == a["sha256"], "shared source section")
        e.report["linked_helpers"].append([u, i, a["id"], va, a["sha256"]])
        e.placed[u, i] = va
    # Same core archive as in the earlier build. Require identical text
    # and BSS section layout for the referenced globals and helper slots.
    for i in (3, 6, 11, 13, 26, 36):
        obj, previous = e.objects[C], e.objects[prior.C]
        require(obj.names[i] == previous.names[i] and obj.sec[i][5:9] == previous.sec[i][5:9], "core identity")
        if i in (26, 36):
            e.data[C, i] = e.data[prior.C, i]
        else:
            require(obj.data(i) == previous.data(i), "core code")
            e.placed[C, i] = e.placed[prior.C, i]
    return e


def locations(e, args):
    lock = tomllib.loads(db.checked(HERE/"probe/Cargo.lock", LOCK).decode())
    anchors = [(U, "parking_lot", [(21, b"expect"), (23, b"s + token")]),
               (P, "percent-encoding", [(14, b"initial_bytes.len() -"), (16, b"[..unchanged_bytes_len]"), (18, b"(bytes + 2)")])]
    for u, package, items in anchors:
        pkg, = [p for p in lock["package"] if p["name"] == package]
        stem = package+"-"+pkg["version"]
        archive = db.checked(args.crate.parent/(stem+".crate"), pkg["checksum"])
        e.report["archives"][stem] = digest(archive)
        obj = e.objects[u]
        with tarfile.open(fileobj=io.BytesIO(archive)) as ar:
            for name in ("LICENSE-MIT", "LICENSE-APACHE"):
                license_name = "PERCENT-"+name if u == P and name == "LICENSE-MIT" else name
                require(ar.extractfile(stem+"/"+name).read() == (HERE/license_name).read_bytes(), name)
            for i, token in items:
                n, line, col = struct.unpack_from("<QII", obj.data(i), 8)
                (p, k, (_, _, j, v), add), = obj.relocations(i)
                source_path = obj.data(j)[v+add:v+add+n].decode()
                filename = source_path.split("/"+stem+"/")[1]
                source = ar.extractfile(stem+"/"+filename).read().splitlines()[line-1]
                require(p == 0 and k == 1 and source[col-1:].startswith(token), "source "+str(line))
                path = ("/home/ubuntu/hl/code_Mainnet/z_vendor/"+package+"/"+filename).encode()
                pointer = base.literal(e, path)
                raw = struct.pack("<QQII", 0, len(path), line, col)
                loc, = [x for x, ptr in e.relative.items() if ptr == pointer and e.tables[x-e.tb:x-e.tb+24] == raw]
                e.data[u, i] = loc
                e.report["locations"].append([u, i, path.decode(), line, col, pointer, loc, digest(source)])
            line, col, token = (1145, 45, b"self as *const") if u == U else (276, 71, b"split_at")
            source = ar.extractfile(stem+"/"+filename).read().splitlines()[line-1]
            require(source[col-1:].startswith(token), "adjacent source")
            raw = struct.pack("<QQII", 0, len(path), line, col)
            loc, = [x for x, ptr in e.relative.items() if ptr == pointer and e.tables[x-e.tb:x-e.tb+24] == raw]
            e.report["locations"].append([u, None, path.decode(), line, col, pointer, loc, digest(source)])
            if u == P:
                require(loc == e.data[P, 18]+24, "next source coordinate")
    for i, j in zip((25, 27, 29, 31), (17, 19, 21, 23)):
        require(e.objects[U].data(i) == e.objects[prior.U].data(j), "same core locations")
        e.data[U, i] = e.data[prior.U, j]
    require([e.data[U, i] for i in (21, 23, 25, 27, 29, 31)] == [e.data[U, 21]+24*n for n in range(6)],
            "RwLock leading locations")
    require([e.data[P, i] for i in (14, 16, 18)] == [e.data[prior.C, 41]+24*n for n in (1, 2, 3)],
            "percent-encoding locations after parking_lot_core")


def relax(tmp, tls, offsets, raw):
    # Emit one trial per aligned position in a single ld.lld invocation.
    # Each symbol here marks a candidate start, not simultaneously allocated storage.
    size, limit = tls["p_filesz"], tls["p_memsz"]
    lines = [f'.section .tdata,"awT",@progbits\n.balign {tls["p_align"]}\n.zero {size}',
             '.section .tbss,"awT",@nobits']
    for q in offsets:
        lines.append(f".type t{q},@tls_object\nt{q}:\n.zero 8")
    lines.append(f".zero {limit-offsets[-1]-8}\n.text\n.globl _start\n_start:")
    for n, q in enumerate(offsets):
        lines.append(".byte "+",".join(map(str, raw)))
        lines.append(f".reloc _start+{7*n+3}, R_X86_64_GOTTPOFF, t{q}-4")
    linker = Path(subprocess.check_output(["rustc", "+1.95.0", "--print", "sysroot"], text=True).strip())
    linker = linker/"lib/rustlib/x86_64-unknown-linux-gnu/bin/rust-lld"
    subprocess.run(["as", "--64", "-o", "tls.o"], input="\n".join(lines)+"\n", text=True, cwd=tmp, check=True)
    subprocess.run([linker, "-flavor", "gnu", "-pie", "tls.o", "-o", "linked"], cwd=tmp, check=True)
    elf = ELFFile(io.BytesIO((tmp/"linked").read_bytes()))
    seg, = [s for s in elf.iter_segments() if s["p_type"] == "PT_TLS"]
    require(all(seg[k] == tls[k] for k in ("p_filesz", "p_memsz", "p_align")), "TLS geometry")
    body = elf.get_section_by_name(".text").data()
    trials = {q:body[7*n:7*n+7] for n, q in enumerate(offsets)}
    require(all(int.from_bytes(blob[-4:], "little", signed=True) == q-limit for q, blob in trials.items()), "TPOFF")
    return trials


def tls_witnesses(e, tmp):
    tls, = [s for s in e.elf.iter_segments() if s["p_type"] == "PT_TLS"]
    lo, hi = tls["p_filesz"], tls["p_memsz"]
    obj = e.objects[C]
    symbol, = {s for s, _, i, _ in obj.syms if i == 29 and "THREAD_DATA" in s}
    require(obj.names[29].startswith(".tbss.") and obj.sec[29][5] == 48 and obj.sec[29][8] == 8, "ThreadData")
    require(lo%8 == hi%8 == 0, "TLS alignment")
    offsets = list(range(lo, hi-48+1, 8))
    cache, entries, hits = {}, [], []
    # Require two different source fragments and two different positions
    # in the separately bracketed lock_exclusive_slow FDE. The other two
    # TLS users are also surveyed, including failures.
    low = BLOCKS[0][1]
    witnesses = sorted(a for a in e.frames if low <= a < e.placed[U, 14])
    require(len(witnesses) == 2 and witnesses[0] == low and all(a in e.slots for a in witnesses),
            "preceding exclusive locks")
    witness = [(U, 8, low), (V, 7, e.placed[prior.V, 7]), (X, 5, e.placed[prior.X, 5])]
    for u, i, va in witness:
        o = e.objects[u]
        raw = o.data(i)
        target = base.expected(e, va)
        exclude = {x for p, k, _, _ in o.relocations(i) for x in range(p-(3 if k == 22 else 0), p+4)}
        for p, k, (name, _, _, _), add in o.relocations(i):
            if k != 22:
                continue
            require(name == symbol and add == -4, "same external TLS object")
            start = p-3
            field = raw[start:p+4]
            if field not in cache:
                cache[field] = relax(tmp, tls, offsets, field)
            left = max((x+1 for x in exclude if x < start), default=0)
            right = min((x for x in exclude if x >= p+4), default=len(raw))
            found = []
            for q, linked in cache[field].items():
                for match in re.finditer(re.escape(linked), target):
                    pos = match.start()
                    x, y = 0, 0
                    while start-x > left and pos > x and raw[start-x-1] == target[pos-x-1]:
                        x += 1
                    while p+4+y < right and pos+7+y < len(target) and raw[p+4+y] == target[pos+7+y]:
                        y += 1
                    fragment = raw[start-x:start]+linked+raw[p+4:p+4+y]
                    found.append([q, pos, x, y, digest(fragment)])
                    if x >= 5 and y >= 5 and x+y >= 18:
                        hits.append((q, va, p, pos-x, pos+7+y))
            entries.append(dict(unit=u, index=i, va=va, field=p, source_bytes=len(raw), target_bytes=len(target),
                                source_sha256=digest(raw), target_sha256=digest(target), original=field.hex(),
                                found=found, trials_sha256=digest(b"".join(cache[field].values()))))
    chosen, = {q for q, *_ in hits}
    independent = sorted({(a, left, right) for _, a, _, left, right in hits})
    require(len(independent) == 3 and len({(a, p) for _, a, p, _, _ in hits}) == 3 and
            all(a == b == low and end <= start for (a, _, end), (b, start, _) in zip(independent, independent[1:])),
            "disjoint ThreadData witnesses")
    e.report["tls"] = dict(filesz=lo, memsz=hi, section_size=48, step=8, candidates=len(offsets), accepted=hits,
                           chosen=chosen, sites=entries)
    e.tls = {}
    for p, k, (name, _, _, _), add in e.objects[U].relocations(3):
        if k == 22:
            require(name == symbol and add == -4, "shared TLS object")
            field = e.objects[U].data(3)[p-3:p+4]
            if field not in cache:
                cache[field] = relax(tmp, tls, offsets, field)
            e.tls[p] = (cache[field][chosen], cache[field][chosen+8])
    require(len(e.tls) == 2, "two TLS accesses")


def link(e, u, i):
    va = e.placed[u, i]
    o = e.objects[u]
    raw = o.data(i)
    relaxed = bytearray(raw)
    fields, details, tls_fields = [], [], []
    for p, k, (s, _, j, v), add in o.relocations(i):
        if k == 22:
            positive, negative = e.tls[p]
            relaxed[p-3:p+4] = positive
            tls_fields.append([p, k, add, positive.hex(), negative.hex()])
            continue
        require(k in (2, 4, 9), "ordinary source field")
        if s in e.worker["jemalloc"]:
            helper, dest, sha = e.worker["jemalloc"][s]
            require(k == 9 and e.slots[helper] == [dest] and digest(base.expected(e, helper)) == sha, "jemalloc")
        else:
            dest = base.address(e, u, s, j, v, k)
        fields.append((p, dest, add))
        details.append([p, k, url.symbol(s or o.names[j]), dest, add])
    code = db.prior.apply_pc32(bytes(relaxed), va, fields)
    require(code == base.expected(e, va), "full body "+hex(va))
    controls = []
    for n, (p, dest, add) in enumerate(fields):
        alt = fields.copy()
        alt[n] = p, dest+1, add
        wrong = db.prior.apply_pc32(bytes(relaxed), va, alt)
        require(wrong != code, "field shift")
        controls.append([p, digest(wrong)])
    for p, *_ in tls_fields:
        wrong = bytearray(code)
        wrong[p-3:p+4] = e.tls[p][1]
        require(wrong != code, "TLS shift")
        controls.append([p, digest(wrong)])
    for a, b in ((e.data[prior.C, 26], e.data[prior.C, 36]), (e.data[P, 14], e.data[P, 16])):
        if any(dest in (a, b) for _, dest, _ in fields):
            alt = [(p, {a:b, b:a}.get(dest, dest), add) for p, dest, add in fields]
            wrong = db.prior.apply_pc32(bytes(relaxed), va, alt)
            require(wrong != code, "swapped symbols")
            e.report["swaps"].append([va, a, b, digest(wrong)])
    name = url.symbol(o.names[i][6:].removeprefix("unlikely."))
    build = dict(unit=u, section_index=i, symbol=name, fields=details, controls=controls, tls_fields=tls_fields,
                 control_offset=controls[0][0], control_sha256=controls[0][1])
    return dict(start=va, fde=e.frames[va]["fde"], component="foundation", dependency="rust-alloc", builds=[build],
                unlinked_sha256=digest(raw), sha256=digest(code),
                before_raw_equal_bytes=sum(a == b for a, b in zip(raw, code))), code


def rebuild(args, tmp):
    e = load(args)
    locations(e, args)
    tls_witnesses(e, tmp)
    rows, old_rows, runs = [], [], []
    image, text = bytearray(), bytearray()
    for first, stop, u, ids in BLOCKS:
        joined, layouts = bytearray(), []
        for i in ids:
            row, code = link(e, u, i)
            va = row["start"]
            end = e.frames[va]["end"]
            layouts.append(dict(start=va, end=end, offset=len(joined)))
            joined.extend(code)
            overlaps = [r for r in e.old if r["start"] < end and r["end"] > va]
            if overlaps:
                old, = overlaps
                require(old["start"] == va and old["end"] == end and old["target_body_sha256"] == digest(code),
                        "prior interval")
                row.update(id=old["id"], length=end-va, component=old["component"], dependency=old["dependency"],
                           prior_sha256=old["source"]["body_sha256"])
                if row["prior_sha256"] == digest(code):
                    old_rows.append(row)
                    continue
                require(row["prior_sha256"] == row["unlinked_sha256"], "prior section "+hex(va))
                row["status"] = "upgrade"
            else:
                require((u, i) == (P, 9), "new RawVec method")
                row.update(id=f"node115-percent-parking-{va:x}", end=end, status="new")
            row["offset"] = len(image)
            image.extend(code)
            rows.append(row)
        block = base.codec.uw.z.align_text(tmp, layouts, joined, first)
        require(block == e.text[first-e.base:stop-e.base], "full interval")
        runs.append(dict(first=first, stop=stop, methods=len(layouts), padding=len(block)-len(joined),
                         offset=len(text), bytes=len(block), sha256=digest(block)))
        text.extend(block)
    report = e.report
    report.update(target_sha256=db.prior.TARGET, registry_sha256=base.REGISTRY, lock_sha256=LOCK,
                  prior_sha256=PARK_REPORT, records=rows, previously_covered=old_rows, helpers=e.helpers,
                  code_sha256=digest(image), code_bytes=len(image), text_sha256=digest(text), runs=runs)
    return {"linked-code.bin": image, "linked-text.bin": text,
            "linked-comparison.json": (json.dumps(report, indent=2, sort_keys=True)+"\n").encode()}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--registry", type=Path, required=True)
    parser.add_argument("--target-dir", type=Path, required=True)
    parser.add_argument("--crate", type=Path, required=True)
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
