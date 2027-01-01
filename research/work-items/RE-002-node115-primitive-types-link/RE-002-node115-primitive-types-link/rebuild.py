"""Link primitive-types and rustc-hex Rust methods independently for Linux x86-64 node 115."""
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
PARK_REPORT = "da47206a0add41ebdb8aae5e08051e3d6d6a4082aa7e7a367187394e72c26e53"
PERCENT_REPORT = "b7c7492117835e04e07a56fccbba63704c8374a099f5d866a69f995dc3c2795d"
LEDGER = "109edad0cab970589937dc7f3b3384dd306269816920e0270199c1e5605c2489"
LOCK = "1150c1c46830e669ae3a0e5092a5a613ad9481936c21bb0bb3bfe7b757a81fb4"
FULL = "03a82a41d7d4f338bef4ceb91524618829e6f6426a07e4eb29571a069c4f1000"
IO_REPORT = "d4428bd461b7bc97935b774c827a9c3c514f72ee4f169cb62e4f2581e42b5ce4"
LICENSE = "4fd70c448a560ab3226168373907c277e610a6cc21f8d618decee144421070ca"
A, B, C, H, W = "ptfull-0", "ptfull-2", "ptguard-0", "rustc_hex-0", "ptword-0"
GROUPS = [
    (0x5bb6f40, 0x5bb8b10, [(A, 3), (C, 5), (C, 7), (C, 9), (A, 13), (A, 17),
                           (A, 23), (A, 25), (A, 27), (A, 29), (A, 31), (A, 35), (A, 39)]),
    (0x5c4d920, 0x5c4de70, [(H, 3), (H, 4), (H, 6), (H, 8)])]


def sources(e, args):
    licenses = db.checked(HERE/"LICENSE-MIT", LICENSE)
    require(b"Parity Technologies" in licenses, "MIT notice")
    full = tomllib.loads(db.checked(HERE/"full/Cargo.lock", FULL).decode())
    lean = tomllib.loads(db.checked(HERE/"probe/Cargo.lock", LOCK).decode())
    for name in ("primitive-types", "fixed-hash", "uint", "rustc-hex"):
        pkg, = [p for p in full["package"] if p["name"] == name]
        smaller, = [p for p in lean["package"] if p["name"] == name]
        require(pkg["checksum"] == smaller["checksum"], "identical archives")
        stem = name+"-"+pkg["version"]
        raw = db.checked(args.crate.parent/(stem+".crate"), pkg["checksum"])
        with tarfile.open(fileobj=io.BytesIO(raw)) as tar:
            def read(path):
                return tar.extractfile(stem+"/"+path).read()
            manifest = tomllib.loads(read("Cargo.toml").decode())["package"]
            require(manifest["license"] in ("MIT/Apache-2.0", "MIT OR Apache-2.0"), "license")
            commit = None
            if name == "rustc-hex":
                for file in ("LICENSE-MIT", "LICENSE-APACHE"):
                    require(read(file) == (HERE/("RUSTC-HEX-"+file)).read_bytes(), "rustc-hex notice")
            else:
                origin = json.loads(read(".cargo_vcs_info.json"))
                require(origin["path_in_vcs"] == name, "Parity source")
                commit = origin["git"]["sha1"]
            if name in ("primitive-types", "rustc-hex"):
                e.files[name] = read("src/lib.rs").splitlines()
            e.report["archives"][stem] = dict(sha256=digest(raw), license=manifest["license"], commit=commit)
    d = args.target_dir/"x86_64-unknown-linux-gnu/release/deps"
    for u, prefix, crate, num in ((A, "ptfull", "primitive_types", 0), (B, "ptfull", "primitive_types", 2),
                                  (C, "ptguard", "primitive_types", 0), (H, "pterror", "rustc_hex", 0),
                                  (W, "ptword", "primitive_types", 0)):
        f, = d.glob(f"{prefix}-*.{crate}-*-cgu.{num}.rcgu.o.rcgu.o")
        obj = e.objects[u] = db.Object(f.read_bytes())
        for s, _, i, v in obj.syms:
            if i and i < len(obj.names) and s:
                e.definitions.setdefault(s, (u, i, v))


def load(args):
    e = parking.load(args)
    parking.globals_and_slots(e)
    e.old = [r for r in json.loads(db.checked(args.latest, LEDGER))["windows"] if r["target"] == "node115"]
    e.report = dict(target_sha256=db.prior.TARGET, registry_sha256=LEDGER, base_registry_sha256=base.REGISTRY,
                    lock_sha256=LOCK, full_lock_sha256=FULL, io_report_sha256=IO_REPORT, archives={},
                    park_sha256=PARK_REPORT, percent_sha256=PERCENT_REPORT, locations=[], literals=[], alternatives=[])
    e.helpers, e.extra = {}, {}
    sources(e, args)
    for first, stop, keys in GROUPS:
        va = first
        starts = []
        for u, i in keys:
            obj = e.objects[u]
            require(obj.sec[i][8] == 16 and va in base.options(e, u, i), "complete FDE shape "+hex(va))
            e.placed[u, i] = va
            starts.append(va)
            va = (e.frames[va]["end"]+15) & -16
        require(va == stop and starts == sorted(a for a in e.frames if first <= a < stop), "no omissions")
    va, = base.options(e, B, 6)
    require(va == 0x5bb92e0 and e.objects[B].data(6) == e.objects[C].data(11), "byte formatter")
    e.placed[B, 6] = e.placed[C, 11] = va
    for i, j in ((29, 27), (31, 29), (33, 31)):
        require(e.objects[C].data(i) == e.objects[A].data(j), "same hash formatter")
        e.placed[C, i] = e.placed[A, j]
    e.placed[A, 7], e.placed[A, 9] = e.placed[C, 5], e.placed[C, 9]
    e.placed[A, 5] = e.placed[C, 7]
    # No recovered operand chooses between the two nine-byte shims.
    # In reduced-feature section order the first one references H160,
    # the second H128. Their GOT slots follow div_mod in that same order.
    slots = [e.slots[e.placed[A, i]][0] for i in (3, 29, 27)]
    require(slots == [slots[0]+8*i for i in range(3)], "adjacent GOT placements")
    for i, j, token, slot in ((5, 7, "H160", slots[1]), (9, 9, "H128", slots[2])):
        for u, section in ((C, i), (A, j)):
            obj = e.objects[u]
            (p, k, (s, _, sec, v), add), = obj.relocations(section)
            require((p, k, v, add) == (5, 9, 0, -4) and token in s and
                    e.slots[e.placed[u, sec]] == [slot], "shim destination")
    e.report["shim_order"] = dict(slots=slots, methods=[e.relative[x] for x in slots], order=["H160", "H128"])
    return e


def location(e, u, i, package=None, preceding=None):
    o = e.objects[u]
    size, line, col = struct.unpack_from("<QII", o.data(i), 8)
    (p, k, (_, _, j, v), add), = o.relocations(i)
    require((p, k) == (0, 1), "source location")
    path = o.data(j)[v+add:v+add+size].decode()
    if package:
        stem, = [x for x in e.report["archives"] if x.startswith(package+"-")]
        require(path.endswith("/"+stem+"/src/lib.rs") and len(e.files[package][line-1]) >= col, "source line")
        path = "/home/ubuntu/hl/code_Mainnet/z_vendor/"+package+"/src/lib.rs"
    else:
        require(path.startswith("/rustc/"), "sysroot path")
    ptr = base.literal(e, path.encode())
    raw = struct.pack("<QQII", 0, len(path), line, col)
    matches = [a for a, dest in e.relative.items() if dest == ptr and e.tables[a-e.tb:a-e.tb+24] == raw]
    if preceding is None:
        x, = matches
    else:
        x = preceding-24
        require(x in matches, "adjacent locations")
    e.data[u, i] = x
    e.report["locations"].append([u, i, path, line, col, ptr, x, matches])
    return x


def constants(e):
    a, c = e.objects[A], e.objects[C]
    pos = location(e, A, 47, "primitive-types")
    require(location(e, W, 6, "primitive-types") == pos and e.files["primitive-types"][37].startswith(b"construct_uint!"),
            "U256 macro")
    r = location(e, H, 14, "rustc-hex")
    require(location(e, H, 16, "rustc-hex") == r+24 and b"chars().next().unwrap()" in e.files["rustc-hex"][253],
            "hex error sites")
    location(e, H, 11, preceding=r)
    items = [(A, 45), (A, 46), (W, 8), (A, 49), (A, 51)]
    cursor = base.literal(e, b"".join(e.objects[u].data(i) for u, i in items))
    for u, i in items:
        e.data[u, i] = cursor
        cursor += len(e.objects[u].data(i))
    data = a.data(50)
    require(a.names[50] == ".rodata.cst8" and len(data) == 8, "mergeable formatting word")
    choices = [m.start()+e.rb for m in re.finditer(re.escape(data), e.ro)]
    addr, = [x for x in choices if not x%8]
    e.data[A, 50] = addr
    for i, j in ((47, 45), (48, 46), (53, 49), (54, 50), (55, 51)):
        require(c.data(i) == a.data(j), "same constants")
        e.data[C, i] = e.data[A, j]
    e.report["format_word"] = [data.hex(), choices, addr]
    io_path = HERE.parent/"RE-002-node115-openssl-io-link/linked-comparison.json"
    witness = json.loads(db.checked(io_path, IO_REPORT))["formatter"]
    for n, i, value, length in ((1, 30, 176, 16), (3, 291, 0, 2)):
        addr = witness["fields"][n][1]
        require(e.objects["core-0"].data(i)[value:value+length] == e.ro[addr-e.rb:addr-e.rb+length],
                "byte formatter digits")
        e.extra["core-0", i, value] = addr
    url_path = HERE.parent/"RE-002-node115-url-text-link/linked-comparison.json"
    helpers = json.loads(db.checked(url_path, base.codec.DIGITS))["overflow"]["helpers"]
    shift, = [x for x in helpers if x["symbol"].endswith("panic_const_shl_overflow")]
    require(shift["target"] in base.options(e, "core-0", 107, True) and
            digest(base.expected(e, shift["target"])) == shift["sha256"], "shift overflow")
    e.placed["core-0", 107] = shift["target"]
    row, = [r for r in e.old if r["label"].endswith(" __udivti3")]
    start = row["start"]
    require(digest(base.expected(e, start)) == row["source"]["body_sha256"] == row["target_body_sha256"],
            "compiler-builtins")
    e.udiv, = e.slots[start]
    e.report["udiv"] = [row["id"], start, e.udiv, row["target_body_sha256"]]
    e.report["shift"] = shift


def fields_for(e, u, i):
    obj = e.objects[u]
    fields, details = [], []
    for p, k, (s, _, j, v), add in obj.relocations(i):
        require(k in (2, 4, 9), "ordinary source field")
        key = (u, j, v) if j else e.definitions.get(s)
        if s == "__udivti3":
            require(k == 9 and not j, "builtin call")
            dest = e.udiv
        elif key in e.extra:
            dest = e.extra[key]
        else:
            dest = base.address(e, u, s, j, v, k)
        fields.append((p, dest, add))
        details.append([p, k, url.symbol(s or obj.names[j]), dest, add])
    return fields, details


def error_text(e):
    # Both complete implementations have the same literal. Require
    # each to be determined by the other method alone.
    o = e.objects[H]
    options = [m.start()+e.rb for m in re.finditer(re.escape(o.data(13)), e.ro)]
    require(len(options) == 2, "duplicate error text")
    trials = []
    e.errors = {}
    for i in (4, 6):
        va = e.placed[H, i]
        for addr in options:
            e.data[H, 13] = addr
            fields, _ = fields_for(e, H, i)
            linked = db.prior.apply_pc32(o.data(i), va, fields)
            trials.append([va, addr, digest(linked), linked == base.expected(e, va)])
    for i in (4, 6):
        chosen, = [addr for va, addr, _, ok in trials if ok and va != e.placed[H, i]]
        e.errors[i] = chosen
    e.report["error_text"] = trials


def rejected_sources(e):
    rows = []
    for i, j in ((3, 3), (37, 35), (41, 39)):
        va = e.placed[A, j]
        target = base.expected(e, va)
        obj = e.objects[C]
        raw = obj.data(i)
        omit = {x for p, _, _, _ in obj.relocations(i) for x in range(p, p+4)}
        diff = [k for k, (a, b) in enumerate(zip(raw, target)) if a != b and k not in omit]
        require(diff, "lean build rejected")
        rows.append(dict(va=va, section=i, source_sha256=digest(raw), source_bytes=len(raw),
                         target_sha256=digest(target), target_bytes=len(target),
                         different_nonfield_bytes=len(diff), first_offsets=diff[:16]))
    e.report["reduced_probe_negatives"] = rows
    # Three separately compiled Debug implementations. Placement of
    # every referenced LowerHex section is already fixed.
    va = e.placed[A, 13]
    trials = []
    for i in (11, 13, 15):
        fields, details = fields_for(e, A, i)
        obj = e.objects[A]
        linked = db.prior.apply_pc32(obj.data(i), va, fields)
        trials.append(dict(section=i, symbol=url.symbol(obj.names[i]), fields=details, sha256=digest(linked),
                           equal=linked == base.expected(e, va)))
    require([r["section"] for r in trials if r["equal"]] == [13], "unique Debug specialization")
    e.report["debug_implementations"] = trials
    # Treat the two intervening FDEs before the byte formatter as open.
    e.report["open"] = [dict(va=x, bytes=e.frames[x]["end"]-x, sha256=digest(base.expected(e, x)))
                        for x in sorted(e.frames) if GROUPS[0][1] <= x < e.placed[B, 6]]


def link(e, u, i):
    va = e.placed[u, i]
    if u == H and i in e.errors:
        e.data[H, 13] = e.errors[i]
    obj = e.objects[u]
    raw = obj.data(i)
    fields, details = fields_for(e, u, i)
    linked = db.prior.apply_pc32(raw, va, fields)
    require(linked == base.expected(e, va), "complete body "+hex(va))
    controls = []
    for n, (p, dest, add) in enumerate(fields):
        moved = fields.copy()
        moved[n] = p, dest+1, add
        wrong = db.prior.apply_pc32(raw, va, moved)
        require(wrong != linked, "shifted field")
        controls.append([p, digest(wrong)])
    if not fields:
        require((u, i) == (H, 3), "non-relocated next_code_point")
        wrong = bytes([raw[0]^1])+raw[1:]
        require(wrong != linked, "first-byte control")
        controls.append([0, digest(wrong)])
    alts = []
    if (u, i) in ((C, 5), (C, 9)):
        _, h160, h128 = e.report["shim_order"]["slots"]
        alts.append((h160, h128) if i == 5 else (h128, h160))
    if u == H and i == 8:
        alts += [(e.placed[H, 3], a) for a in base.options(e, H, 3) if a != e.placed[H, 3]]
        alts += [(e.data[H, 11], x) for x in e.report["locations"][-1][-1] if x != e.data[H, 11]]
    if u in (A, C):
        _, options, chosen = e.report["format_word"]
        if any(x == chosen for _, x, _ in fields):
            alts += [(chosen, x) for x in options if x != chosen]
    for selected, replacement in alts:
        trial = [(p, replacement if x == selected else x, add) for p, x, add in fields]
        wrong = db.prior.apply_pc32(raw, va, trial)
        require(wrong != linked, "alternate placement")
        e.report["alternatives"].append([va, selected, replacement, digest(wrong)])
    build = dict(unit=u, section_index=i, symbol=url.symbol(obj.names[i][6:]), fields=details, controls=controls,
                 control_offset=controls[0][0], control_sha256=controls[0][1])
    dep = "rust-core" if u in (B, C) or (u == H and i == 3) else "vendored-crates"
    return dict(start=va, fde=e.frames[va]["fde"], component="foundation", dependency=dep, builds=[build],
                unlinked_sha256=digest(raw), sha256=digest(linked),
                before_raw_equal_bytes=sum(a == b for a, b in zip(raw, linked))), linked


def rebuild(args, tmp):
    e = load(args)
    constants(e)
    error_text(e)
    rejected_sources(e)
    linked = {}
    rows, existing = [], []
    data, text = bytearray(), bytearray()
    for u, i in GROUPS[0][2]+GROUPS[1][2]+[(B, 6)]:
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
            label = "rustc-hex" if u == H else "primitive-types"
            row.update(id=f"node115-{label}-{va:x}", end=end, status="new")
        row["offset"] = len(data)
        data.extend(code)
        rows.append(row)
    require([r["start"] for r in existing] == [0x5c4d920, 0x5bb92e0], "known raw or linked sections")
    # Recover the previously linked bodies from the checksum-pinned source
    # images. Relink the padding for the full combined run below.
    for packet, checksum, first, stop in ((PARK, PARK_REPORT, 0x5bb6070, 0x5bb6a60),
                                           (PERCENT, PERCENT_REPORT, 0x5bb6a60, 0x5bb6f40)):
        proof = json.loads(db.checked(packet/"linked-comparison.json", checksum))
        old = db.checked(packet/"linked-text.bin", proof["text_sha256"])
        block = proof["runs"][-1]
        require(block["first"] == first and block["stop"] == stop and
                digest(old[block["offset"]:]) == block["sha256"], "adjacent source image")
        for row in proof["records"]+proof["previously_covered"]:
            a = row["start"]
            if first <= a < stop:
                lo = block["offset"]+a-first
                source = old[lo:lo+e.frames[a]["end"]-a]
                require(a not in linked and digest(source) == row["sha256"], "previous linked section")
                linked[a] = source
    runs = []
    for first, stop in ((0x5bb6070, 0x5bb8b10), (0x5c4d920, 0x5c4de70)):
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
