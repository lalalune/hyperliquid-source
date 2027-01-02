"""Rebuild the remaining Rust formatters through the Crossbeam boundary in Linux x86-64 node 115."""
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
ROOT = HERE.parents[2]
ASSERT = HERE.parent/"RE-002-node115-std-assert-link"
SCRIPT = ASSERT/"rebuild.py"
if sha256(SCRIPT.read_bytes()).hexdigest() != "84efe91c319b4206b2ad74ca61150cf51b2717a0b659177fe7f677ea3cbfde35":
    raise ValueError("changed assertion proof")
prior = SimpleNamespace(**runpy.run_path(str(SCRIPT)))
ray, fs = prior.ray, prior.fs
base, db, url, digest, require = prior.base, prior.db, prior.url, prior.digest, prior.require
LOCK = "1f5244dce047e1b42785e454e7de8fbed4e229495a6ef8b903fa16b55547c701"
ASSERT_PROOF = "24e5c25115ec45c1f960d12d76f9bd51709a45bf85c1d37c8ee43300c601b49f"
EPOCH = fs.wr.EPOCH
PRIOR = dict(prior.PRIOR)
PRIOR.update({k: v for k, v in fs.PRIOR.items() if k.startswith("std-")})
PRIOR["std-table-link/linked-code.bin"] = fs.wr.PRIOR["std-table-link/linked-code.bin"]
C, B, P = prior.C, prior.B, "fmterrors_core"
FIRST, SPLIT, STOP = 0x1687260, 0x168aa30, 0x168be60
JOBS = [(B, 637, 0x16876b0), (C, 142, 0x1687dc0), (P, 123, 0x1688270),
        (B, 682, 0x16883a0), (B, 696, 0x16883c0), (C, 150, 0x16883e0),
        (B, 708, 0x1688450), (B, 761, 0x1688b20), (C, 160, 0x1688d20),
        (B, 794, 0x1688d30), (C, 162, 0x1688d50), (B, 855, 0x1689220),
        (P, 148, 0x16893b0), (C, 173, 0x1689530), (B, 924, 0x16896b0),
        (C, 175, 0x16896f0), (B, 940, 0x1689c10), (B, 952, 0x168a430),
        (B, 964, 0x168a4a0), (C, 195, 0x168a590), (C, 199, 0x168a5f0),
        (B, 1012, 0x168a720), (B, 1016, 0x168a810), (B, 1020, 0x168a900),
        (B, 1024, 0x168a9f0)]


def load(args):
    e = prior.load(args)
    prior.methods(e)
    prior.tables(e)
    prior.constants(e)
    db.checked(HERE/"probe/Cargo.lock", LOCK)
    d = args.target_dir/"x86_64-unknown-linux-gnu/release/deps"
    path, = sorted(d.glob("fmterrors-*.core-*.rcgu.o.rcgu.o"))
    e.objects[P] = db.Object(path.read_bytes())
    e.report = dict(target_sha256=db.prior.TARGET, registry_sha256=ray.LEDGER, base_registry_sha256=base.REGISTRY,
                    libcore_sha256=prior.LIBCORE, lock_sha256=LOCK, previous_images=PRIOR, assertion_sha256=ASSERT_PROOF,
                    epoch_sha256=fs.wr.PROOF, tables=[], literals=[], alternatives=[], locations=[], words=[])
    e.alts, e.helpers = {}, {}
    for u, i, va in JOBS:
        obj = e.objects[u]
        require(va in base.options(e, u, i) and obj.sec[i][8] == 16 and
                len(obj.data(i)) == e.frames[va]["end"]-va, "source shape "+hex(va))
        e.placed[u, i] = va
    return e


def constants(e):
    core, lib = e.objects[C], e.objects[B]
    def run(unit, sections):
        obj = e.objects[unit]
        addr = base.literal(e, b"".join(obj.data(i) for i in sections))
        for i in sections:
            require(e.data.setdefault((unit, i), addr) == addr, "same literal")
            addr += len(obj.data(i))
    run(B, [1118, 1123, 1131, 1141])
    run(B, [1147, 1153, 1156])
    run(B, [1459, 1479, 1484, 1486])
    run(B, [1525, 1530, 1536])
    run(B, [1436, 1437, 1438, 1439, 1440, 1441])
    run(B, [1106, 1107, 1108, 1109, 1111, 1117])
    require(core.data(285) == lib.data(1436), "replacement character")
    e.data[C, 285] = e.data[B, 1436]
    decimal = e.neighbor["records"]
    row, = [r for r in decimal if r["id"] == "node115-thinlto-16873d0"]
    ptr = row["references"][0]["address"]
    require(core.data(248) == e.ro[ptr-e.rb:ptr-e.rb+200], "decimal pairs")
    e.data[C, 248] = ptr
    for j, v, n, key in [(107, 464, 16, (C, 30, 176)), (107, 496, 16, (C, 30, 192)),
                         (1050, 613, 2, (C, 223, 0))]:
        ptr = e.extra[key]
        require(lib.data(j)[v:v+n] == e.ro[ptr-e.rb:ptr-e.rb+n], "prior merged literal")
        e.extra[B, j, v] = ptr
    require("num3impyNtB9_7Display3fmt" in lib.names[905], "u64 Display")
    e.extra[B, 905, 0] = e.extra[C, 171, 0]
    # The 16- and 8-byte pools are separated by the only aligned
    # absolute-value mask and two-lane increment found before the
    # verified merged None/Some words. Exclude interior copies in
    # ordinary strings and the later decimal powers array.
    hi = min(e.extra[prior.A, 215, v] for v in (4, 8))
    def merged(u, i, v, n, left, right):
        obj = e.objects[u]
        require(obj.names[i] == ".rodata.cst"+str(n), "merged width")
        word = obj.data(i)[v:v+n]
        all_ = [pos for pos in range((left+n-1)&-n, right-n+1, n)
                if e.ro[pos-e.rb:pos-e.rb+n] == word]
        ptr, = all_
        e.extra[u, i, v] = ptr
        e.report["words"].append([u, i, v, n, word.hex(), left, right, ptr])
        return ptr
    split = merged(C, 30, 160, 16, e.rb, hi)+16
    for v in (368, 384, 416, 448):
        merged(B, 107, v, 16, e.rb, split)
    require(lib.data(107)[384:416] == core.data(30)[144:176], "ByteStr constants")
    e.extra[C, 30, 144] = e.extra[B, 107, 384]
    for v in range(0, 40, 8):
        merged(B, 636, v, 8, split, hi)
    # The earlier aligned 'data' is embedded in a longer assertion.
    # Use the four-byte pool after that assertion up to the first
    # duplicate of the integer parse length table.
    assertion = b"assertion failed: data.as_ref().len() <= U256::BYTES"
    left = base.literal(e, assertion)+len(assertion)
    right = e.rb+e.ro.index(core.data(302))
    for v in (48, 60):
        merged(B, 502, v, 4, left, right)
    early = left-len(assertion)+assertion.index(b"data")
    e.alts[e.extra[B, 502, 48]] = [early]
    e.alts[e.extra[B, 905, 0]] = [p for p in e.slots[e.relative[e.extra[B, 905, 0]]] if p != e.extra[B, 905, 0]]
    for i, j in [(206, 0x167e4a0), (208, 0x167e6e0), (416, 0x1681ea0)]:
        old = e.old[j]
        require(lib.names[i].removeprefix(".text.") in old["label"] and
                old["source"]["body_sha256"] == old["target_body_sha256"] == digest(base.expected(e, j)),
                "exact decimal helper")
        e.placed[B, i] = j
    # The two SocketAddr shims share the same two dispatch slots.
    require(lib.data(682) == lib.data(696) and lib.relocations(682) == lib.relocations(696) and
            "Display3fmt" in lib.names[682] and "Debug3fmt" in lib.names[696], "SocketAddr aliases")


def tables(e):
    lib = e.objects[B]
    writers = []
    for i in (1460, 1466, 1472, 1495):
        rel = lib.relocations(i)
        require([p for p, *_ in rel] == [24, 32, 40], "DisplayBuffer vtable")
        methods = []
        for p, _, (_, _, j, _), _ in rel:
            if p != 40:
                e.placed[B, j], = base.options(e, B, j)
            methods.append(e.placed[B, j])
        ptr, = [a-24 for a, dest in e.relative.items() if dest == methods[0] and
                e.relative.get(a+8) == methods[1] and e.relative.get(a+16) == methods[2]]
        ray.rand.table(e, B, i, ptr)
        writers.append(ptr)
    for ptr in writers:
        e.alts[ptr] = [x for x in writers if x != ptr]
    # Two equal RawWaker pointer tables immediately precede the
    # second IP buffer. Their order determines their two distinct slots.
    for i, off in ((1480, 64), (1482, 32)):
        ray.rand.table(e, B, i, e.data[B, 1495]-off)
    a, b = e.data[B, 1480], e.data[B, 1482]
    e.alts[a], e.alts[b] = [b], [a]
    ptr, = [p-24 for p, dest in e.relative.items() if dest == e.placed[B, 794]]
    ray.rand.table(e, B, 1129, ptr)
    for i in (1464, 1531, 1533):
        (_, _, (_, _, j, v), ad), = lib.relocations(i)
        size = struct.unpack_from("<Q", lib.data(i), 8)[0]
        addr = base.literal(e, lib.data(j)[v+ad:v+ad+size])
        ptr, = [p for p, dest in e.relative.items() if dest == addr and e.tables[p-e.tb:p-e.tb+24] == lib.data(i)]
        ray.location(e, B, i, ptr)
    require(e.data[B, 1464]+24 == writers[1] and e.data[B, 1531]+24 == e.data[B, 1533], "IP locations")


def errors(e):
    err = e.objects[P]
    # Retaining both Error objects as trait objects keeps the original
    # pointer arrays. The public archive alone uses relative displacements.
    length_pair = err.data(295)+err.data(298)
    pos = base.literal(e, length_pair)
    ptr = e.data[B, 1533]+24
    failures = []
    for i, old, j, table in [(123, 664, 295, 296), (148, 884, 298, 299)]:
        lib = e.objects[B]
        require(err.names[i] == lib.names[old] and ".rel" in lib.names[lib.relocations(old)[1][2][2]],
                "alternate pre-LTO shape")
        va = e.placed[P, i]
        before, after = lib.data(old), base.expected(e, va)
        omitted = {x for p, *_ in lib.relocations(old) for x in range(p, p+4)}
        bad = [n for n, (a, b) in enumerate(zip(before, after)) if a != b and n not in omitted]
        require(len(before) == len(after) and bad, "relative table control")
        failures.append([old, digest(before), bad])
        e.data[P, j] = pos
        require(pos%8 == 0 and len(err.data(j)) == len(err.data(table)), "switch length")
        for p, k, (_, _, h, v), ad in err.relocations(table):
            size = struct.unpack_from("<Q", err.data(j), p)[0]
            addr = e.relative[ptr+p]
            require(size == len(err.data(h)) and e.ro[addr-e.rb:addr-e.rb+size] == err.data(h), "switch label")
            e.data[P, h] = addr
        ray.rand.table(e, P, table, ptr)
        pos += len(err.data(j))
        ptr += len(err.data(table))
    e.report["pre_lto_controls"] = failures
    for i, j in ((295, 298), (296, 299)):
        a, b = e.data[P, i], e.data[P, j]
        e.alts[a], e.alts[b] = [b], [a]


def switch(e):
    obj = e.objects[C]
    fields = []
    for p, k, (_, _, j, v), ad in obj.relocations(144):
        require((p, k, j, v) == (4*len(fields), 2, 142, 0), "ByteStr case")
        fields.append((p, e.placed[C, j], ad))
    raw = obj.data(144)
    require(len(raw) == 16 and obj.sec[144][8] == 4 and e.rb%4 == 0, "switch alignment")
    options = []
    for off, (word,) in enumerate(struct.iter_unpack("<i", e.ro[:len(e.ro)&-4])):
        pos = e.rb+off*4
        if word == fields[0][1]+fields[0][2]-pos:
            linked = db.prior.apply_pc32(raw, pos, fields)
            options.append([pos, digest(linked), linked == e.ro[off*4:off*4+len(raw)]])
    pos, = [x for x, _, ok in options if ok]
    linked = db.prior.apply_pc32(raw, pos, fields)
    controls = []
    for n, (p, target, add) in enumerate(fields):
        moved = fields.copy()
        moved[n] = p, target+1, add
        wrong = db.prior.apply_pc32(raw, pos, moved)
        require(wrong != linked, "case mutation")
        controls.append(digest(wrong))
    e.data[C, 144] = pos
    e.report["switch"] = dict(va=pos, options=options, fields=fields, controls=controls, sha256=digest(linked))
    return linked


def fields_for(e, u, i):
    obj = e.objects[u]
    out = []
    for p, k, (s, _, j, v), add in obj.relocations(i):
        require(k in (2, 4, 9), "source field")
        if (u, j, v) in e.extra:
            require(k == (9 if (u, j) == (B, 905) else 2), "literal or shared GOT")
            dest = e.extra[u, j, v]
        elif s in e.special:
            require(k == 9, "GOT binding")
            dest = e.special[s]
        else:
            dest = base.address(e, u, s, j, v, k)
        out.append([p, k, url.symbol(s or obj.names[j]), dest, add])
    return out


def link(e, u, i):
    va = e.placed[u, i]
    obj = e.objects[u]
    raw = obj.data(i)
    fields = fields_for(e, u, i)
    linked = ray.apply(e, raw, va, fields)
    require(linked == base.expected(e, va), "complete FDE "+hex(va))
    controls = []
    for n, (p, _, _, _, _) in enumerate(fields):
        moved = [x.copy() for x in fields]
        moved[n][3] += 1
        wrong = ray.apply(e, raw, va, moved)
        require(wrong != linked, "shifted field")
        controls.append([p, digest(wrong)])
    require(controls, "relocated method")
    alternatives = [(selected, x) for selected in sorted({f[3] for f in fields})
                    for x in e.alts.get(selected, [])]
    for selected, other in alternatives:
        trial = [[p, k, s, other if d == selected else d, add] for p, k, s, d, add in fields]
        wrong = ray.apply(e, raw, va, trial)
        require(wrong != linked, "alternate placement")
        e.report["alternatives"].append([va, selected, other, digest(wrong)])
    symbol = url.symbol(obj.names[i].removeprefix(".text.").removeprefix("unlikely."))
    build = dict(unit=u, section_index=i, symbol=symbol, fields=fields, controls=controls,
                 control_offset=controls[0][0], control_sha256=controls[0][1])
    dep = "rust-core"
    return dict(start=va, fde=e.frames[va]["fde"], component="foundation", dependency=dep, builds=[build],
                unlinked_sha256=digest(raw), sha256=digest(linked),
                before_raw_equal_bytes=sum(a == b for a, b in zip(raw, linked))), linked



def hex_controls(e):
    tests = []
    for u, yes, no in ((C, 150, 154), (C, 173, 175), (C, 175, 173),
                       (B, 952, 958), (C, 195, 199), (C, 199, 195)):
        obj = e.objects[u]
        va = e.placed[u, yes]
        require(obj.data(yes) == obj.data(no) and "Hex" in obj.names[yes] and "Hex" in obj.names[no],
                "raw hex aliases")
        fields = fields_for(e, u, no)
        other = ray.apply(e, obj.data(no), va, fields)
        require(other != base.expected(e, va), "opposite case")
        tests.append([va, e.old[va]["label"], obj.names[yes], obj.names[no], fields, digest(other)])
    e.report["hex_controls"] = tests


def rebuild(args, tmp):
    e = load(args)
    constants(e)
    tables(e)
    errors(e)
    jump = switch(e)
    hex_controls(e)
    rows, existing, linked = [], [], {}
    data = bytearray()
    keys = {x: (u, i) for u, i, x in JOBS}
    # Newer exact methods were not in the older registry snapshot.
    # Verify their complete images and IDs without creating new rows.
    for packet, checksum in [(ASSERT, ASSERT_PROOF), (EPOCH, fs.wr.PROOF)]:
        proof = json.loads(db.checked(packet/"linked-comparison.json", checksum))
        image = db.checked(packet/"linked-code.bin", proof["code_sha256"])
        for r in proof["records"]:
            va = r["start"]
            if not FIRST <= va < STOP:
                continue
            off = r["offset"]
            size = e.frames[va]["end"]-va
            body = image[off:off+size]
            require(va not in linked and va not in keys and digest(body) == r["sha256"] and
                    body == base.expected(e, va), "earlier source section")
            linked[va] = body
            existing.append(dict(id=r["id"], start=va, length=size, sha256=digest(body),
                                 path=str((packet/"linked-code.bin").relative_to(ROOT)), offset=off))
    inputs = {"research/work-items/RE-002-node115-"+p: db.checked(ROOT/("research/work-items/RE-002-node115-"+p), h)
              for p, h in PRIOR.items()}
    for va in sorted(x for x in e.frames if FIRST <= x < STOP and x not in linked):
        end = e.frames[va]["end"]
        size = end-va
        old = [r for r in e.old.values() if r["start"] < end and r["end"] > va]
        if old:
            r, = old
            require(r["start"] == va and r["end"] == end and
                    r["target_body_sha256"] == digest(base.expected(e, va)), "registry extent")
            src = r["source"]
            if src["body_sha256"] == r["target_body_sha256"]:
                off = src["offset"]
                if va == 0x168aa10:
                    # Rebuild this previous PadAdapter from the independent
                    # table established by the Option debug formatter.
                    obj = e.objects[B]
                    e.data[B, 1159] = e.data[prior.A, 172]
                    require(obj.data(1159) == e.objects[prior.A].data(172) and
                            e.relative[e.data[B, 1159]+40] == va, "PadAdapter dispatch")
                    fields = fields_for(e, B, 1032)
                    body = ray.apply(e, obj.data(1032), va, fields)
                    e.report["pad_adapter"] = dict(va=va, section=1032, fields=fields, sha256=digest(body))
                else:
                    body = inputs[src["path"]][off:off+size]
                require(body == base.expected(e, va), "previously covered method")
                linked[va] = body
                existing.append(dict(id=r["id"], start=va, length=size, sha256=digest(body),
                                     path=src["path"], offset=off))
                continue
        row, code = link(e, *keys[va])
        linked[va] = code
        if old:
            require(src["body_sha256"] == row["unlinked_sha256"], "prior unlinked section")
            row.update(id=r["id"], length=size, component=r["component"], dependency=r["dependency"],
                       prior_sha256=src["body_sha256"], status="upgrade")
        else:
            row.update(id=f"node115-fmt-core-{va:x}", end=end, status="new")
        row["offset"] = len(data)
        data.extend(code)
        rows.append(row)
    require(len(rows) == len(keys) == 25, "new and upgraded FDEs")
    layout, joined = [], bytearray()
    pos = FIRST
    for va in sorted(linked):
        end = e.frames[va]["end"]
        require(pos == va and len(linked[va]) == end-va, "adjacent method")
        layout.append(dict(start=va, end=end, offset=len(joined)))
        joined.extend(linked[va])
        pos = (end+15)&-16
    require(pos == STOP, "end of run")
    text = base.codec.uw.z.align_text(tmp, layout, joined, FIRST)
    require(text == e.text[FIRST-e.base:STOP-e.base], "aligned text")
    runs = [dict(first=FIRST, stop=STOP, methods=len(layout), offset=0, bytes=len(text),
                 padding=len(text)-len(joined), sha256=digest(text))]
    report = e.report
    report.update(helpers=e.helpers, records=rows, previously_covered=existing, runs=runs,
                  code_bytes=len(data), code_sha256=digest(data), text_sha256=digest(text))
    return {"linked-jump.bin": jump, "linked-code.bin": data, "linked-text.bin": text,
            "linked-comparison.json": (json.dumps(report, indent=2)+"\n").encode()}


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
