"""Reproduce the float, string and formatter sections of libcore in Linux x86-64 node 115."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import runpy
import struct
import tempfile
from types import SimpleNamespace

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
FMT = HERE.parent/"RE-002-node115-std-formatters-link"
SCRIPT = FMT/"rebuild.py"
if sha256(SCRIPT.read_bytes()).hexdigest() != "1b76a98b8c07b42395dc3765259879543288b8a7851261a1b1636d6a5ba300d2":
    raise ValueError("changed formatter proof")
fmt = SimpleNamespace(**runpy.run_path(str(SCRIPT)))
ray, base, db, digest, require = fmt.ray, fmt.base, fmt.db, fmt.digest, fmt.require
LOCK = "4b71c69d76849ddb5ea114a6eb400ad24f493323b382575baad38d8e90aa421d"
PROOF = "165938465141c2b0dff3032a2000d80006d9f78cde271fda5517cccd852b89f2"
PRIOR = {
    "RE-001-node115-violation-link/linked.bin": "ab64f25a4655ab3d546ee7f56da899c43fc1c73f49779e27352fd111b65746d3",
    "RE-002-node115-compiler-runtime-source-cohort/bodies.bin": "589a9cc21594a054dbc6c7ef3f8e2a63ad7002e422c670f6cb77641d8fb6b859",
    "RE-002-node115-held-helper-link/linked-code.bin": "b58616990819b57b5f405c1432e349eceaa6b19302129f9c48e690fea424d8c1",
    "RE-002-node115-p256-keccak-sha2-link/linked-code.bin": "c54470630c6570212addd0df51dcf64d04d4dfa5c17900499c2c7bdb799966b5",
    "RE-002-node115-std-census/bodies.bin": "bd37a3ea1e0b98ab9ca75862409dd3daea9ca29e63f926626ab5e9e316eeed39",
    "RE-002-node115-std-panic-alias-link/linked-code.bin": "7451641b9d0c24ec23b2a6de5cb06ac92d98fcba473720bebca1ef20456276ab",
    "RE-002-node115-std-table-link/linked-code.bin": "074980d774c10686c5fe9cd0ae4f32e78f282aa8309f3fcb39a66d0fd3127984",
    "RE-002-node115-sysroot-call-link/linked-code.bin": "3640827d96640e850cd5d3241c4a2b445f15973bd514fe70bdf77f0c848d867c",
    "RE-002-node115-sysroot-shared-bindings-link/linked-code.bin": "3bfb54bfff909dc5d36784f9dc81f39c548c35c673fb79b5024e7fa52d0bbfa1",
    "RE-002-node115-thinlto-import-link/linked-code.bin": "180ed36d7ab7b956f7f4cd20931647013f73e036081459d134064155713bd80f",
    "RE-002-node115-thinlto-std-vendor-census/bodies.bin": "85aeee11cc9588a5fc032b1957de1b2c9dd851722cbb7318a50bf91ede521b74",
}
A, B, C, F = fmt.prior.A, fmt.B, fmt.C, "floatmethods_core"
FIRST, ALIGNED, SPLIT, STOP = 0x167bb81, 0x167bc20, fmt.FIRST, fmt.STOP
JOBS = [(B, 15, 0x167bc20), (B, 27, 0x167c040), (B, 51, 0x167c360),
        (F, 21, 0x167cb20), (C, 7, 0x167d1f0), (C, 13, 0x167d950),
        (C, 22, 0x167e150), (F, 49, 0x167f130), (C, 37, 0x167f3d0),
        (C, 53, 0x16806c0), (C, 55, 0x16806d0), (C, 90, 0x16815e0),
        (C, 92, 0x16817e0), (C, 99, 0x1681d60), (C, 105, 0x1681dc0),
        (C, 107, 0x1681e00), (C, 113, 0x1681e60), (F, 115, 0x1682ee0),
        (F, 117, 0x16832f0), (F, 119, 0x1683960), (B, 450, 0x1685bd0),
        (C, 123, 0x16862c0), (F, 133, 0x16864b0), (C, 131, 0x1686e50)]


def load(args):
    e = fmt.load(args)
    fmt.constants(e)
    fmt.tables(e)
    fmt.errors(e)
    db.checked(HERE/"probe/Cargo.lock", LOCK)
    d = args.target_dir/"x86_64-unknown-linux-gnu/release/deps"
    path, = d.glob("floatmethods-*.core-*.rcgu.o.rcgu.o")
    e.objects[F] = db.Object(path.read_bytes())
    e.report = dict(target_sha256=db.prior.TARGET, registry_sha256=ray.LEDGER, base_registry_sha256=base.REGISTRY,
                    libcore_sha256=fmt.prior.LIBCORE, lock_sha256=LOCK, previous_images=PRIOR,
                    assertion_sha256=fmt.ASSERT_PROOF, formatters_sha256=PROOF, alternatives=[],
                    literals=[], locations=[], switches=[], aliases=[])
    e.alts, e.helpers = {}, {}
    for u, i, va in JOBS:
        obj = e.objects[u]
        require(va in base.options(e, u, i) and len(obj.data(i)) == e.frames[va]["end"]-va,
                "source shape "+hex(va))
        require(va % obj.sec[i][8] == 0, "source alignment")
        e.placed[u, i] = va
    return e


def constants(e):
    lib, core, flt, assertion = (e.objects[u] for u in (B, C, F, A))

    def run(u, sections):
        obj = e.objects[u]
        addr = base.literal(e, b"".join(obj.data(i) for i in sections))
        for i in sections:
            require(e.data.setdefault((u, i), addr) == addr, "literal order")
            addr += len(obj.data(i))

    run(C, range(208, 216))
    run(C, [237, 238])
    run(C, [270, 271, 272])
    run(B, range(1061, 1067))
    run(B, [1208, 1211, 1212, 1213])
    run(B, [1236, 1237, 1238, 1239, 1242])
    run(B, [1381, 1382, 1383])
    run(F, [393, 394, 395])
    require(e.data[B, 1208] == e.data[C, 248] and lib.data(1242) == core.data(255), "UTF-8 and decimal words")
    e.data[C, 255] = e.data[B, 1242]
    require(core.data(220) == assertion.data(167) and core.data(225) == assertion.data(172),
            "punctuation and PadAdapter")
    require([f[2][0] for f in core.relocations(225)] == [f[2][0] for f in assertion.relocations(172)],
            "PadAdapter methods")
    e.data[C, 220], e.data[C, 225] = e.data[A, 167], e.data[A, 172]
    e.data[C, 282] = base.literal(e, core.data(282)+bytes(5)+lib.data(1421))
    # The assertion ends in an ASCII zero. Test the overlapping
    # placement separately and require the complete literal sequence.
    run(F, [253, 256])
    zeros = e.data[F, 256]
    require(zeros+64 == e.data[C, 237] and e.ro[zeros-e.rb-1:zeros-e.rb+63] == flt.data(256), "zero run")
    e.alts[zeros] = [zeros-1]
    e.extra[F, 206, 84] = base.literal(e, b"\0"+flt.data(206)[84:87])+1
    short = e.extra[C, 223, 0]
    require(flt.data(206)[110:112] == e.ro[short-e.rb:short-e.rb+2], "format marker")
    e.extra[F, 206, 110] = short
    # CACHED_POW10 is exported and reached through the GOT.
    addr = base.literal(e, flt.data(313))
    slot, = e.slots[addr]
    name = flt.names[313].removeprefix(".rodata.")
    require(name.endswith("12CACHED_POW10") and e.relative[slot] == addr, "Grisu powers")
    e.special[name] = slot
    e.alts[slot] = [addr]
    e.report["grisu"] = dict(symbol=name, address=addr, slot=slot, sha256=digest(flt.data(313)))
    name = flt.names[180].removeprefix(".text.")
    require("num3impyNtB9_7Display3fmt" in name, "u64 Display")
    e.special[name] = e.extra[C, 171, 0]
    slot = e.special[name]
    require(core.names[171].removeprefix(".text.") == name and e.extra.pop((C, 171, 0)) == slot, "same u64 alias")
    e.alts[slot] = [s for s in e.slots[e.relative[slot]] if s != slot]
    for u, i, other, j in ((B, 446, F, 119), (F, 3, A, 7), (B, 9, A, 7), (F, 148, C, 138), (B, 593, C, 138)):
        require(e.objects[u].names[i] == e.objects[other].names[j], "source symbol")
        e.placed[u, i] = e.placed[other, j]
        e.report["aliases"].append([u, i, other, j, e.placed[u, i]])
    for i, va in [(448, 0x16848f0), (152, 0x167de30)]:
        old = e.old[va]
        require(lib.names[i].removeprefix(".text.") in old["label"] and
                old["source"]["body_sha256"] == old["target_body_sha256"], "decimal helper")
        e.placed[B, i] = va


def locations(e):
    for u, i, _ in JOBS:
        obj = e.objects[u]
        for p, k, (s, _, j, v), ad in obj.relocations(i):
            if not obj.names[j].startswith(".data.rel.ro.") or (u, j) in e.data:
                continue
            (q, kk, (_, _, h, b), a), = obj.relocations(j)
            size = struct.unpack_from("<Q", obj.data(j), 8)[0]
            addr = base.literal(e, obj.data(h)[b+a:b+a+size])
            ptr, = [x for x, y in e.relative.items() if y == addr and e.tables[x-e.tb:x-e.tb+24] == obj.data(j)]
            ray.location(e, u, j, ptr)


def switches(e):
    cases = {}
    for u, i, owner, n in ((B, 17, 15, 5), (B, 29, 27, 5), (B, 53, 51, 5), (C, 9, 7, 40), (F, 135, 133, 4)):
        obj = e.objects[u]
        fields = []
        for p, k, (_, _, j, v), ad in obj.relocations(i):
            require((p, k, j, v) == (len(fields)*4, 2, owner, 0), "switch field")
            fields.append((p, e.placed[u, j], ad))
        raw = obj.data(i)
        require(obj.sec[i][8] == 4 and e.rb%4 == 0 and len(raw) == 4*len(fields) == 4*n, "switch extent")
        key = fields[0][1]+fields[0][2]
        require(key not in cases, "unique first case")
        cases[key] = u, i, raw, fields, []
    for off, (word,) in enumerate(struct.iter_unpack("<i", e.ro[:len(e.ro)&-4])):
        pos = e.rb+4*off
        if pos+word in cases:
            u, i, raw, fields, options = cases[pos+word]
            linked = db.prior.apply_pc32(raw, pos, fields)
            options.append([pos, digest(linked), linked == e.ro[4*off:4*off+len(raw)]])
    data = bytearray()
    for u, i, raw, fields, options in cases.values():
        pos, = [x for x, _, ok in options if ok]
        linked = db.prior.apply_pc32(raw, pos, fields)
        controls = []
        for n, (p, target, add) in enumerate(fields):
            moved = fields.copy()
            moved[n] = p, target+1, add
            wrong = db.prior.apply_pc32(raw, pos, moved)
            require(wrong != linked, "mutated switch")
            controls.append(digest(wrong))
        e.data[u, i] = pos
        e.report["switches"].append(dict(va=pos, unit=u, section=i, offset=len(data), options=options,
                                         fields=fields, controls=controls, sha256=digest(linked)))
        data.extend(linked)
    group = [e.data[B, j] for j in (17, 29, 53)]
    for addr in group:
        e.alts[addr] = [a for a in group if a != addr]
    return data


def alias_checks(e):
    core, lib = e.objects[C], e.objects[B]
    aliases = []
    for i, j in ((22, 168), (90, 357), (105, 331), (107, 337)):
        # Compare referenced definitions too, since raw equality alone
        # would confuse different constants in the short panic methods.
        require(core.data(i) == lib.data(j), "alias body")
        for left, right in zip(core.relocations(i), lib.relocations(j), strict=True):
            p, k, (name, _, h, v), a = left
            q, kk, (other, _, g, w), b = right
            require((p, k, v, a) == (q, kk, w, b), "alias relocation")
            def section(obj, n):
                return obj.names[n].split(".llvm.")[0].replace("..Lanon", ".anon")
            require(section(lib, g) == section(core, h), "alias section")
            if k == 9:
                require(name == other and name.endswith("9panic_fmt"), "panic dispatch")
            else:
                require(lib.data(g) == core.data(h), "alias constant")
                for lf, rf in zip(lib.relocations(g), core.relocations(h), strict=True):
                    require(lf[:2] == rf[:2] and lf[2][3:] == rf[2][3:] and lf[3] == rf[3] and
                            section(lib, lf[2][2]) == section(core, rf[2][2]), "alias table")
        aliases.append([e.placed[C, i], i, j, core.names[i], lib.names[j]])
    e.report["same_code"] = aliases
    # Three panic methods share raw code with other messages of
    # equal size. Test the competing source sections directly.
    for i, j in ((105, 111), (107, 113), (113, 107)):
        va = e.placed[C, i]
        require(core.data(i) == core.data(j), "identical panic code")
        fields = fmt.fields_for(e, C, j)
        wrong = ray.apply(e, core.data(j), va, fields)
        require(wrong != base.expected(e, va), "swapped panic message")
        e.report.setdefault("panic_controls", []).append([va, i, j, fields, digest(wrong)])


def rebuild(args, tmp):
    e = load(args)
    constants(e)
    locations(e)
    jump = switches(e)
    alias_checks(e)
    rows, existing, linked = [], [], {}
    data = bytearray()
    keys = {x: (u, i) for u, i, x in JOBS}

    def earlier(row, path, source, off):
        va = row["start"]
        size = e.frames[va]["end"]-va
        body = source[off:off+size]
        require(va not in linked and va not in keys and digest(body) == row["sha256"] and
                body == base.expected(e, va), "earlier source section")
        linked[va] = body
        existing.append(dict(id=row["id"], start=va, length=size, sha256=digest(body),
                             path=str(path.relative_to(ROOT)), offset=off))

    proof = json.loads(db.checked(fmt.ASSERT/"linked-comparison.json", fmt.ASSERT_PROOF))
    path = fmt.ASSERT/"linked-code.bin"
    image = db.checked(path, proof["code_sha256"])
    for r in proof["records"]:
        if FIRST <= r["start"] < SPLIT:
            earlier(r, path, image, r["offset"])
    proof = json.loads(db.checked(FMT/"linked-comparison.json", PROOF))
    path = FMT/"linked-text.bin"
    tail = db.checked(path, proof["text_sha256"])
    for r in proof["records"]+proof["previously_covered"]:
        require(SPLIT <= r["start"] < STOP, "formatter extent")
        earlier(r, path, tail, r["start"]-SPLIT)
    inputs = {"research/work-items/"+p: db.checked(HERE.parent/p, h) for p, h in PRIOR.items()}
    starts = sorted(x for x in e.frames if FIRST <= x < STOP)
    for va in starts:
        if va in linked:
            continue
        end = e.frames[va]["end"]
        size = end-va
        old = [r for r in e.old.values() if r["start"] < end and r["end"] > va]
        if old:
            r, = old
            require(r["start"] == va and r["end"] == end and
                    r["target_body_sha256"] == digest(base.expected(e, va)), "registry extent")
            src = r["source"]
            if src["body_sha256"] == r["target_body_sha256"]:
                earlier(dict(start=va, id=r["id"], sha256=src["body_sha256"]), ROOT/src["path"],
                        inputs[src["path"]], src["offset"])
                continue
        u, section = keys[va]
        row, code = fmt.link(e, u, section)
        linked[va] = code
        if old:
            require(src["body_sha256"] == row["unlinked_sha256"], "prior unlinked section")
            row.update(id=r["id"], length=size, component=r["component"], dependency=r["dependency"],
                       prior_sha256=src["body_sha256"], status="upgrade")
        else:
            row.update(id=f"node115-float-core-{va:x}", end=end, status="new")
        row["offset"] = len(data)
        data.extend(code)
        rows.append(row)
    require(len(rows) == len(keys) == 24 and set(linked) == set(starts), "unwind coverage")
    # The three assert_failed callers are packed together before the
    # first aligned section. Four additional cold entries use byte
    # alignment and remain contiguous with their preceding sections.
    layout, joined, prefix = [], bytearray(), bytearray()
    pos = FIRST
    for va in starts:
        end = e.frames[va]["end"]
        require(len(linked[va]) == end-va, "complete FDE")
        if va < ALIGNED:
            require(va == pos and end <= ALIGNED, "packed prefix")
            prefix.extend(linked[va])
        else:
            if va % 16:
                require(va == pos == layout[-1]["end"], "packed method")
                layout[-1]["end"] = end
            else:
                require(va == (pos+15)&-16, "aligned method")
                layout.append(dict(start=va, end=end, offset=len(joined)))
            joined.extend(linked[va])
        pos = end
    require((pos+15)&-16 == STOP, "end of run")
    text = bytes(prefix)+base.codec.uw.z.align_text(tmp, layout, joined, ALIGNED)
    require(text == e.text[FIRST-e.base:STOP-e.base] and text[SPLIT-FIRST:] == tail, "aligned text")
    runs = [dict(first=FIRST, stop=STOP, methods=len(starts), offset=0, bytes=len(text),
                 padding=len(text)-len(joined)-len(prefix), sha256=digest(text))]
    report = e.report
    report.update(helpers=e.helpers, records=rows, previously_covered=existing, runs=runs,
                  code_bytes=len(data), code_sha256=digest(data), text_sha256=digest(text))
    return {"linked-jump.bin": jump, "linked-code.bin": data, "linked-text.bin": text,
            "linked-comparison.json": (json.dumps(report, indent=2, sort_keys=True)+"\n").encode()}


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
