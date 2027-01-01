"""Link rand, rand_core and getrandom Rust methods independently for Linux x86-64 node 115."""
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
PARK = HERE.parent/"RE-002-node115-parking-lot-link"
PERCENT = HERE.parent/"RE-002-node115-percent-parking-link"
SCRIPT = PARK/"rebuild.py"
if sha256(SCRIPT.read_bytes()).hexdigest() != "4fc762c021f574a624ca2da5503eee5fe9d9dc9df4167541244bf196cde6f775":
    raise ValueError("changed prerequisite")
parking = SimpleNamespace(**runpy.run_path(str(SCRIPT)))
base, db, url, digest, require = parking.base, parking.db, parking.url, parking.digest, parking.require
REPORTS = {
    "revm-crypto": "a267ed416e8d695d6ea45b96fa818547263aa72367737ae7588f6c3af52f8ffd",
    "percent-parking": "b7c7492117835e04e07a56fccbba63704c8374a099f5d866a69f995dc3c2795d",
    "openssl-io": "d4428bd461b7bc97935b774c827a9c3c514f72ee4f169cb62e4f2581e42b5ce4",
    "openssl-probe": "049dc005585094d9df121b2d41c8a1185424176db6524acdbf3a64b9dedb2a61",
    "openssl-error": "d843d356f34722946d38ada27f53e9eb8a234a5e6ff3574f762c79621fb73a7b",
    "openssl-connector": "976e8337d511cbb829dc856b78e6076df52d5c303aca47842e6af639873a6bfb",
    "primitive-types": "f9822c702fc03e98a9fc5cf93248a600ac8263a951c2a4c3e0b2c1df824e0d8d",
    "jemalloc-source": "9ddce9dd765b12be5022ce8f018349e0a49fc6a9a907956143dac467c640fbf0",
    "url-text": base.codec.DIGITS,
}
CHACHA = "f118dc6e705c521b27d109e02f173228151c429b5b84d293365c91a19c1ea792"
LEDGER = "06dbb7399cb037a5853907e8d87f4990fa65e1f5fec9926d699f86292e164067"
LOCK = "d7b4adafe65cd0012e525cb1f0706b69d20900426306624f3804bff3d53f1ebe"
A, B, C, G, O, T = "rand-0", "rand_core-0", "rand_chacha-0", "getrandom-0", "osonly-0", "threadonly-0"
BLOCKS = [(A, 0x5bb9340, 0x5bb99e0, [3, 5, 7, 9, 11, 13, 16, 18, 22]),
          (C, 0x5bb99e0, 0x5bbb9a0, [5, 8, 10, 12, 14, 17]),
          (O, 0x5bbb9a0, 0x5bbbb60, [3, 6, 8, 9, 10, 12, 15, 17]),
          (G, 0x1770fa0, 0x1771bdc, [3, 5, 7, 10, 12, 14])]
DEPS = {(A, 5): "rust-std", (A, 7): "rust-std", (A, 9): "rust-core", (A, 22): "rust-alloc",
        (O, 6): "rust-core", (O, 8): "rust-core", (O, 9): "rust-core", (O, 17): "rust-alloc",
        (G, 7): "rust-core"}


def packet(name):
    return HERE.parent/("RE-002-node115-"+name+"-link")


def sources(e, args):
    lock = tomllib.loads(db.checked(HERE/"probe/Cargo.lock", LOCK).decode())
    e.paths = {}
    for name in ("rand", "rand_core", "rand_chacha", "getrandom"):
        pkg, = [p for p in lock["package"] if p["name"] == name]
        stem = name+"-"+pkg["version"]
        raw = db.checked(args.crate.parent/(stem+".crate"), pkg["checksum"])
        with tarfile.open(fileobj=io.BytesIO(raw)) as tar:
            def read(path):
                return tar.extractfile(stem+"/"+path).read()
            manifest = tomllib.loads(read("Cargo.toml").decode())["package"]
            require(manifest["license"] == "MIT OR Apache-2.0", "license")
            for file in ("LICENSE-MIT", "LICENSE-APACHE"):
                require(read(file) == (HERE/(name+"-"+file)).read_bytes(), "upstream notice")
            commit = json.loads(read(".cargo_vcs_info.json"))["git"]["sha1"]
            e.report["archives"][stem] = dict(sha256=digest(raw), license=manifest["license"], commit=commit)
            for m in tar.getmembers():
                if m.name.startswith(stem+"/src/") and m.name.endswith(".rs"):
                    e.paths[m.name] = tar.extractfile(m).read().splitlines()
    d = args.target_dir/"x86_64-unknown-linux-gnu/release/deps"
    for u in (A, B, C, G, O, T):
        prefix = {O: "osonly", T: "threadonly"}.get(u, "randguard")
        crate = "rand_core" if u in (O, T) else u.split("-")[0]
        f, = d.glob(f"{prefix}-*.{crate}-*-cgu.0.rcgu.o.rcgu.o")
        obj = e.objects[u] = db.Object(f.read_bytes())
        for s, _, i, v in obj.syms:
            if i and i < len(obj.names) and s:
                e.definitions.setdefault(s, (u, i, v))


def load(args):
    e = parking.load(args)
    parking.globals_and_slots(e)
    e.old = [r for r in json.loads(db.checked(args.latest, LEDGER))["windows"] if r["target"] == "node115"]
    e.report = dict(target_sha256=db.prior.TARGET, registry_sha256=LEDGER, base_registry_sha256=base.REGISTRY,
                    lock_sha256=LOCK, reports=REPORTS, chacha_sha256=CHACHA, archives={}, locations=[], literals=[],
                    tables=[], got=e.report["got"], alternatives=[])
    e.helpers, e.extra, e.special, e.linked = {}, {}, {}, {}
    e.proofs = {x: json.loads(db.checked(packet(x)/"linked-comparison.json", v)) for x, v in REPORTS.items()}
    sources(e, args)
    for u, first, stop, sections in BLOCKS:
        va = first
        starts = []
        obj = e.objects[u]
        for i in sections:
            require(obj.sec[i][8] == 16 and obj.names[i].startswith(".text."), "source text")
            if (u, i) != (A, 11):  # TPOFF32 fields verified after placement.
                require(va in base.options(e, u, i), "complete FDE shape "+hex(va))
            require(e.frames[va]["end"] == va+len(obj.data(i)), "extent")
            e.placed[u, i] = va
            starts.append(va)
            va = min(stop, (e.frames[va]["end"]+15) & -16)
        require(va == stop and starts == sorted(a for a in e.frames if first <= a < stop), "no omissions")
    for i in (6, 8, 9, 10):
        require(e.objects[B].data(i) == e.objects[O].data(i), "same error method")
        e.placed[B, i] = e.placed[O, i]
    e.placed[B, 19] = e.placed[O, 15]
    require(e.objects[B].data(19) == e.objects[O].data(15), "same Display implementation")
    return e


def previous(e):
    image = db.checked(packet("revm-crypto")/"linked-code.bin", CHACHA)
    e.report["chacha"] = []
    for i in BLOCKS[1][-1]:
        va = e.placed[C, i]
        prior, = [r for r in e.proofs["revm-crypto"]["records"] if r["id"].endswith(f"-{va:x}")]
        offset = prior["offset"]
        code = image[offset:offset+prior["length"]]
        require(digest(code) == prior["sha256"] and code == base.expected(e, va) and
                digest(e.objects[C].data(i)) == prior["unlinked_sha256"], "previous ChaCha body")
        e.linked[va] = code
        e.report["chacha"].append([prior["id"], va, len(code), digest(code)])
        if i == 12:
            for f in prior["fields"]:
                if f["kind"] == 9:
                    require("std_detect" in f["name"] and f["destination"] in e.relative, "feature GOT")
                    e.special[f["name"]] = f["destination"]
    require(len(e.special) == 2, "feature witnesses")
    crt = e.proofs["jemalloc-source"]["helper_witnesses"]["pthread_atfork"]
    first, size = crt["start"], crt["bytes"]
    require(digest(e.text[first-e.base:first-e.base+size]) == crt["sha256"], "pthread_atfork")
    e.special["pthread_atfork"], = e.slots[first]
    e.report["slots"] = e.special
    panic, = [r for r in e.old if r["id"] == "node115-held-identity-5c9d1c0"]
    require(panic["start"] in base.options(e, "std-0", 634, True) and
            digest(base.expected(e, panic["start"])) == panic["target_body_sha256"] == panic["source"]["body_sha256"],
            "existing panic access")
    e.placed["std-0", 634] = panic["start"]


def location(e, u, i, pos):
    obj = e.objects[u]
    size, line, col = struct.unpack_from("<QII", obj.data(i), 8)
    (p, k, (_, _, j, v), add), = obj.relocations(i)
    require((p, k) == (0, 1), "source location")
    path = obj.data(j)[v+add:v+add+size].decode()
    if not path.startswith("/rustc/"):
        source, = [s for s in e.paths if path.endswith("/"+s)]
        require(len(e.paths[source][line-1]) >= col, "source line")
        path = "/home/ubuntu/hl/code_Mainnet/z_vendor/"+source
    ptr = base.literal(e, path.encode())
    raw = struct.pack("<QQII", 0, len(path), line, col)
    matches = [a for a, dest in e.relative.items() if dest == ptr and e.tables[a-e.tb:a-e.tb+24] == raw]
    require(pos in matches, "adjacent locations "+str((u, i)))
    e.data[u, i] = pos
    e.report["locations"].append([u, i, path, line, col, ptr, pos, matches])


def table(e, u, i, pos):
    obj = e.objects[u]
    raw = obj.data(i)
    require(raw == e.tables[pos-e.tb:pos-e.tb+len(raw)], "table bytes")
    refs = []
    for p, k, (s, _, j, v), add in obj.relocations(i):
        ref, sec, val = (u, j, v) if j else e.definitions[s]
        key = ref, sec
        dest = e.placed.get(key, e.data.get(key))
        require(k == 1 and val == add == 0 and dest and e.relative[pos+p] == dest, "table placement")
        refs.append([p, ref, sec, dest])
    require([p for p, *_ in refs] == sorted(a-pos for a in e.relative if pos <= a < pos+len(raw)), "complete table")
    e.data[u, i] = pos
    e.report["tables"].append([u, i, pos, digest(raw), refs])


def tables(e):
    _, _, _, _, _, _, prev, options = e.proofs["primitive-types"]["locations"][0]
    require(options == [prev], "primitive-types anchor")
    pos = prev+24
    for u, sections in [(A, (28, 30, 32, 34, 36, 39, 41, 43)), (C, (20, 22)), (B, (28, 30, 32, 34, 36))]:
        for i in sections:
            if len(e.objects[u].data(i)) == 24:
                location(e, u, i, pos)
            else:
                table(e, u, i, pos)
            pos += len(e.objects[u].data(i))
    location(e, O, 21, e.data[B, 28])
    table(e, O, 23, e.data[B, 30])
    table(e, O, 25, e.data[B, 32])
    items = [16, 19, 22, 23]+list(range(29, 42))
    g = e.objects[G]
    cursor = base.literal(e, b"".join(g.data(i) for i in items))
    for i in items:
        e.data[G, i] = cursor
        cursor += len(g.data(i))
    entries = [p-24 for p, v in e.relative.items() if v == e.placed[G, 5] and
               e.relative.get(p+32) == e.placed[G, 7] and e.relative.get(p+64) == e.placed[G, 3]]
    pos, = entries
    for i in (17, 20, 24, 45):
        table(e, G, i, pos)
        pos += len(g.data(i))
    e.data[G, 44] = base.literal(e, g.data(44))


def constants(e):
    a, b, g, o = (e.objects[u] for u in (A, B, G, O))
    require(b.data(25) == o.data(18), "deprecated description")
    prefix = "…".encode()
    pos = base.literal(e, prefix+a.data(27)+o.data(18))+len(prefix)
    e.data[A, 27], e.data[O, 18] = pos, pos+len(a.data(27))
    require(a.names[47] == ".rodata.cst8" and a.data(47) == bytes(8), "merged zero")
    left, right = e.proofs["openssl-probe"]["merge"]["bounds"]
    e.data[A, 47], = [x for x in range(left, right+1, 8) if e.ro[x-e.rb:x-e.rb+8] == a.data(47)]
    require(g.data(9)[:16] == g.data(9)[16:], "same shuffled constant")
    e.extra[G, 9, 0] = e.extra[G, 9, 16] = base.literal(e, g.data(9)[:16])
    e.extra[O, 20, 120] = e.proofs["url-text"]["merged"]["c000"]
    f = e.proofs["openssl-io"]["formatter"]["fields"]
    c = e.proofs["openssl-error"]["literals"]["constants"]
    for i, v, addr in [(30, 176, f[1][1]), (30, 192, f[2][1]), (291, 0, f[3][1]),
                       (219, 0, c["176"]), (224, 0, c["181"]), (248, 0, c["206"]-202)]:
        e.extra["core-0", i, v] = addr
    for (u, i, v), addr in e.extra.items():
        raw = e.objects[u].data(i)[v:]
        if (u, i) == ("core-0", 30) or (u, i) == (G, 9):
            raw = raw[:16]
        require(raw and e.ro[addr-e.rb:addr-e.rb+len(raw)] == raw, "shared literal "+str((u, i, v)))


def globals_and_tls(e):
    a = e.objects[A]
    init, = {v for t in e.proofs["openssl-connector"]["init"]["trials"] for v in t["matches"]}
    first, = e.slots[e.placed[O, 12]]
    require([e.relative[first+n] for n in (8, 16)] == [e.relative[e.special["pthread_atfork"]], e.placed[O, 15]],
            "adjacent GOT sequence")
    # The .data and .bss objects each fill a gap between two independent anchors.
    end_data, end_bss = e.relative[first+32], e.relative[first+40]
    park_high = max(x[1] for x in e.report["got"])
    require(park_high == e.relative[e.data[parking.C, 36]], "parking_lot_core HASHTABLE")
    e.data[A, 45] = init+4
    e.data[A, 46] = park_high+8
    section = e.elf.get_section_by_name(".data")
    offset = init+4-section["sh_addr"]
    require(a.sec[45][5] == a.sec[45][8] == 4 and init+8 == end_data and "REGISTER" in a.names[45] and
            section.data()[offset:offset+4] == a.data(45), "REGISTER placement")
    require(a.sec[46][5] == a.sec[46][8] == 8 and park_high+16 == end_bss and "FORK_COUNTER" in a.names[46],
            "FORK_COUNTER placement")
    t = e.proofs["percent-parking"]["tls"]
    header, = [s.header for s in e.elf.iter_segments() if s.header.p_type == "PT_TLS"]
    tls = t["chosen"]+t["section_size"]
    require(a.sec[38][1] == 8 and a.sec[38][5] == 16 and a.sec[38][8] == 8 and "THREAD_RNG_KEY" in a.names[38]
            and t["memsz"] == header.p_memsz and t["filesz"] == header.p_filesz <= tls <= header.p_memsz-16,
            "adjacent TLS slot")
    e.tpoff = tls-header.p_memsz
    e.report["globals"] = dict(data=[init, init+4, end_data], bss=[park_high, park_high+8, end_bss],
                               got=[[x, e.relative[x]] for x in range(first, first+48, 8)],
                               tls=[t["chosen"], tls, t["memsz"], e.tpoff])


def fields_for(e, u, i):
    obj = e.objects[u]
    out = []
    for p, k, (s, _, j, v), add in obj.relocations(i):
        require(k in (2, 4, 9, 23), "source field")
        key = (u, j, v) if j else e.definitions.get(s)
        if k == 23:
            require((u, i, j, v) == (A, 11, 38, 0), "static TLS reference")
            dest = e.tpoff
        elif s in e.special:
            require(k == 9 and not j, "witness slot")
            dest = e.special[s]
        elif key in e.extra:
            dest = e.extra[key]
        else:
            dest = base.address(e, u, s, j, v, k)
        out.append([p, k, url.symbol(s or obj.names[j]), dest, add])
    return out


def apply(raw, va, fields):
    code = bytearray(raw)
    for p, k, _, dest, add in fields:
        require(code[p:p+4] == bytes(4), "empty input relocation")
        struct.pack_into("<i", code, p, dest+add-(0 if k == 23 else va+p))
    return bytes(code)


def negatives(e):
    rows = []
    for i in (3, 12):
        obj = e.objects[B]
        source = obj.data(i)
        va = e.placed[O, i]
        target = base.expected(e, va)
        omit = {x for p, _, _, _ in obj.relocations(i) for x in range(p, p+4)}
        diff = [k for k, (a, b) in enumerate(zip(source, target)) if a != b and k not in omit]
        require(diff and len(source) != len(target), "larger probe rejected")
        rows.append(dict(va=va, section=i, source_sha256=digest(source), source_bytes=len(source),
                         target_sha256=digest(target), target_bytes=len(target),
                         different_nonfield_bytes=len(diff), first_offsets=diff[:16]))
    e.report["full_probe_negatives"] = rows
    va = e.placed[O, 10]
    raw = e.objects[O].data(19)
    t = e.objects[T]
    require(len(raw) == 16 and raw == e.objects[B].data(26) and
            raw == t.data(t.names.index(".rodata.cst16")) and raw not in e.ro, "unplaced TypeId")
    e.report["type_id_uncredited"] = dict(va=va, length=len(base.expected(e, va)), value=raw.hex(),
                                         source_sha256=digest(e.objects[O].data(10)),
                                         target_sha256=digest(base.expected(e, va)), rodata_hits=0)
    # A finite candidate search is a diagnostic only. There is no independent
    # witness for the TU-local getrandom mutex in this interval.
    g = e.objects[G]
    section = e.elf.get_section_by_name(".data")
    word = g.data(28)+g.data(42)
    require(len(word) == 16 and word == bytes([255])*16, "two sentinel words")
    candidates = [section["sh_addr"]+x for x in range(0, len(section.data()), 8) if section.data()[x:x+16] == word]
    require(len(candidates) == 2, "two data pairs")
    lo, hi = db.bounds(e.elf, ".bss")
    anchors = sorted({x for x in e.relative.values() if lo <= x < hi})
    left, right = anchors[1], min(e.report["globals"]["bss"])-8
    require(g.sec[43][1] == 8 and g.sec[43][5] == 40 and g.sec[43][8] == 8, "local mutex")
    va = e.placed[G, 14]
    trials = []
    for start in candidates:
        for mutex in range(left+8, right-40+1, 8):
            if any(mutex <= a < mutex+40 for a in anchors):
                continue
            e.data[G, 28], e.data[G, 42], e.data[G, 43] = start, start+8, mutex
            fields = fields_for(e, G, 14)
            code = apply(g.data(14), va, fields)
            trials.append([start, mutex, digest(code), code == base.expected(e, va)])
    e.report["mutex_uncredited"] = dict(va=va, length=len(g.data(14)), source_sha256=digest(g.data(14)),
                                         target_sha256=digest(base.expected(e, va)), gap=[left, right], anchors=[x for x in anchors if left <= x <= right], trials=trials)


def link(e, u, i):
    va = e.placed[u, i]
    obj = e.objects[u]
    raw = obj.data(i)
    fields = fields_for(e, u, i)
    linked = apply(raw, va, fields)
    require(linked == base.expected(e, va), "complete body "+hex(va))
    controls = []
    for n, (p, _, _, dest, _) in enumerate(fields):
        moved = [x.copy() for x in fields]
        moved[n][3] = dest+1
        wrong = apply(raw, va, moved)
        require(wrong != linked, "shifted field")
        controls.append([p, digest(wrong)])
    if not fields:
        require(u == O and i in (8, 9, 17), "error method")
        wrong = bytes([raw[0]^1])+raw[1:]
        require(wrong != linked, "first-byte control")
        controls.append([0, digest(wrong)])
    alternatives = []
    for _, _, _, _, _, _, pos, choices in e.report["locations"]:
        if any(x[3] == pos for x in fields):
            alternatives.extend((pos, other) for other in choices if other != pos)
    if u == A and i == 11:
        alternatives.extend((e.tpoff, e.tpoff+delta) for delta in (-8, 8))
    if u == A and i == 3:
        alternatives.extend((e.data[A, 45], e.data[A, 45]+delta) for delta in (-4, 4))
    if any(x[3] == e.data[A, 46] for x in fields):
        alternatives.extend((e.data[A, 46], e.data[A, 46]+delta) for delta in (-8, 8))
    for selected, replacement in alternatives:
        trial = [[p, k, s, replacement if x == selected else x, add] for p, k, s, x, add in fields]
        wrong = apply(raw, va, trial)
        require(wrong != linked, "alternate placement")
        e.report["alternatives"].append([va, selected, replacement, digest(wrong)])
    build = dict(unit=u, section_index=i, symbol=url.symbol(obj.names[i][6:]), fields=fields, controls=controls,
                 control_offset=controls[0][0], control_sha256=controls[0][1])
    return dict(start=va, fde=e.frames[va]["fde"], component="foundation",
                dependency=DEPS.get((u, i), "vendored-crates"), builds=[build],
                unlinked_sha256=digest(raw), sha256=digest(linked),
                before_raw_equal_bytes=sum(a == b for a, b in zip(raw, linked))), linked


def rebuild(args, tmp):
    e = load(args)
    previous(e)
    tables(e)
    constants(e)
    globals_and_tls(e)
    negatives(e)
    linked = e.linked
    rows, existing = [], []
    data, text = bytearray(), bytearray()
    jobs = [(u, i) for u, _, _, sections in BLOCKS if u != C for i in sections if (u, i) not in ((O, 10), (G, 14))]
    for u, i in jobs:
        row, code = link(e, u, i)
        va = row["start"]
        end = e.frames[va]["end"]
        linked[va] = code
        matches = [r for r in e.old if r["start"] < end and r["end"] > va]
        if matches:
            prior, = matches
            require(prior["start"] == va and prior["end"] == end and prior["target_body_sha256"] == digest(code),
                    "ledger interval")
            row.update(id=prior["id"], length=end-va, component=prior["component"], dependency=prior["dependency"],
                       prior_sha256=prior["source"]["body_sha256"])
            if row["prior_sha256"] == row["sha256"]:
                existing.append(row)
                continue
            require(row["prior_sha256"] == row["unlinked_sha256"], "old section "+hex(va))
            row["status"] = "upgrade"
        else:
            label = "rand"
            row.update(id=f"node115-{label}-{va:x}", end=end, status="new")
        row["offset"] = len(data)
        data.extend(code)
        rows.append(row)
    require([r["start"] for r in existing] == [0x1770fa0, 0x1771040], "known linked sections")
    runs = []
    for first, stop in ((0x5bb9340, 0x5bbba60), (0x5bbba70, 0x5bbbb60), (0x1770fa0, 0x17718f0)):
        layout, joined = [], bytearray()
        for va in sorted(x for x in e.frames if first <= x < stop):
            end = e.frames[va]["end"]
            require(len(linked[va]) == end-va and not va%16, "adjacent FDE")
            layout.append(dict(start=va, end=end, offset=len(joined)))
            joined.extend(linked[va])
        block = base.codec.uw.z.align_text(tmp, layout, joined, first)
        require(block == e.text[first-e.base:stop-e.base], "aligned text")
        runs.append(dict(first=first, stop=stop, methods=len(layout), offset=len(text), bytes=len(block),
                         padding=len(block)-len(joined), sha256=digest(block)))
        text.extend(block)
    report = e.report
    report.update(helpers=e.helpers, records=rows, previously_covered=existing, runs=runs,
                  code_bytes=len(data), code_sha256=digest(data), text_sha256=digest(text))
    return {"linked-code.bin": data, "linked-text.bin": text,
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
