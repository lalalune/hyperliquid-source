"""Verify Rust OpenSSL connector, X.509 and error-handling methods in Linux x86-64 node 115."""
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
LOCK = "6f51183defe1bd839af35b6050dadfaefed7a36e418faa657d7170daf8099468"
SSL = HERE.parent/"RE-002-node115-openssl-error-link"
SSL_REPORT = "d843d356f34722946d38ada27f53e9eb8a234a5e6ff3574f762c79621fb73a7b"
IO_REPORT = "d4428bd461b7bc97935b774c827a9c3c514f72ee4f169cb62e4f2581e42b5ce4"
A, B, D, F, H, K, L, N = ("ssl_openssl-"+k for k in ("00", "03", "06", "07", "08", "12", "14", "15"))
S, J, Y, Z = "ssl_openssl_sys-0", "core-0", "check509-01", "check509-14"
RUNS = [
    (0x5bab2a0, 0x5bac890, [(A, 3), (A, 5), (A, 7), (A, 9), (A, 15), (A, 24), (A, 26), (A, 29),
                          (Y, 3), (Y, 5), (Y, 7), (Y, 9), (Y, 11), (B, 3), (B, 8), (F, 3), (F, 5),
                          (H, 3), (H, 5), (H, 7), (H, 9), (H, 11)]),
    (0x5bac9b0, 0x5bacee0, [(H, 13), (H, 15), (K, 7), (H, 17)]),
    (0x5bad270, 0x5bad840, [(H, 21), (H, 23), (H, 26), (K, 9)]),
    (0x5bad960, 0x5badef0, [(K, 3), (L, 3), (Z, 5), (Z, 9), (N, 3), (D, 3), (D, 5)]),
    (0x5bae100, 0x5bae120, [(D, 9)]),
    (0x5baec70, 0x5baecd0, [(S, 9), (S, 11)]),
]
INIT_USERS = [(A, 24), (Y, 9), (Y, 11), (B, 3), (H, 26)]


def load(args):
    e = prior.load(args)
    prior.globals_and_slots(e)
    base.constants(e)
    parking = json.loads(db.checked(PARK/"linked-comparison.json", PARK_REPORT))
    require(e.report["got"] == parking["got"], "parking BSS anchor")
    e.ssl = json.loads(db.checked(SSL/"linked-comparison.json", SSL_REPORT))
    e.io = json.loads(db.checked(HERE.parent/"RE-002-node115-openssl-io-link/linked-comparison.json", IO_REPORT))
    e.report = dict(archives={}, locations=[], literals=[], tables=[], jumps=[], swaps=[], open=[])
    e.extra = {}
    e.helpers = {}
    e.old = [r for r in json.loads(db.checked(args.registry, base.REGISTRY))["windows"]
             if r["target"] == "node115" and r["start"] < 0x5baecd0 and r["end"] > 0x5baada0]
    lock = tomllib.loads(db.checked(HERE/"probe/Cargo.lock", LOCK).decode())
    e.source = {}
    for package, license_files in [
            ("openssl", [("LICENSE", SSL/"OPENSSL-LICENSE"), ("LICENSE-APACHE", SSL/"LICENSE-APACHE")]),
            ("openssl-sys", [("LICENSE-MIT", HERE/"OPENSSL-SYS-LICENSE-MIT")]),
            ("once_cell", [(f, HERE/("ONCE-CELL-"+f)) for f in ("LICENSE-APACHE", "LICENSE-MIT")])]:
        pkg, = [r for r in lock["package"] if r["name"] == package]
        stem = package+"-"+pkg["version"]
        raw = db.checked(args.crate.parent/(stem+".crate"), pkg["checksum"])
        e.report["archives"][stem] = digest(raw)
        with tarfile.open(fileobj=io.BytesIO(raw)) as ar:
            for name, file in license_files:
                require(ar.extractfile(stem+"/"+name).read() == file.read_bytes(), name)
            for member in ar.getmembers():
                if member.name.startswith(stem+"/src/") and member.name.endswith(".rs"):
                    e.source[package+"/"+member.name.split("/", 1)[1]] = ar.extractfile(member).read().splitlines()
    deps = args.ssl_dir/"x86_64-unknown-linux-gnu/release/deps"
    for f in sorted(deps.glob("connprobe-*.rcgu.o.rcgu.o")):
        crate = f.name.split(".")[1].split("-")[0]
        if crate not in ("openssl", "openssl_sys", "once_cell", "core", "alloc", "std"):
            continue
        unit = "ssl_"+crate+"-"+f.name.split("-cgu.")[-1].split(".")[0]
        require(unit not in e.objects, "mixed build")
        obj = e.objects[unit] = db.Object(f.read_bytes())
        for s, _, i, v in obj.syms:
            if s and i and i < len(obj.names):
                e.definitions.setdefault(s, (unit, i, v))
    for u in (Y, Z):
        idx = u.split("-")[1]
        f, = sorted(deps.glob(f"check509-*.openssl-*-cgu.{idx}.rcgu.o.rcgu.o"))
        e.objects[u] = db.Object(f.read_bytes())
    for first, stop, jobs in RUNS:
        va = first
        sequence = []
        for u, i in jobs:
            obj = e.objects[u]
            require(obj.sec[i][8] == 16 and e.frames[va]["end"]-va == len(obj.data(i)), "section alignment")
            require(va in base.options(e, u, i), "FDE shape "+hex(va))
            e.placed[u, i] = va
            sequence.append(va)
            va = (e.frames[va]["end"]+15) & -16
        require(va == stop and sorted(a for a in e.frames if first <= a < stop) == sequence, "complete interval")
    va, = base.options(e, H, 19)
    require(va == RUNS[1][1] and len(e.slots[va]) == 1, "SSL display helper")
    e.placed[H, 19] = va
    return e


def location(e, u, i):
    obj = e.objects[u]
    n, line, col = struct.unpack_from("<QII", obj.data(i), 8)
    (p, k, (_, _, j, v), add), = obj.relocations(i)
    require((p, k) == (0, 1), "source path")
    path = obj.data(j)[v+add:v+add+n].decode()
    if not path.startswith("/rustc/"):
        stem, = [x for x in e.report["archives"] if "/"+x+"/" in path]
        package = stem.rsplit("-", 1)[0]
        file = package+"/"+path.split("/"+stem+"/")[1]
        require(len(e.source[file][line-1]) >= col, "source location")
        path = "/home/ubuntu/hl/code_Mainnet/z_vendor/"+file
    pointer = base.literal(e, path.encode())
    body = struct.pack("<QQII", 0, len(path), line, col)
    matches = [x for x, target in e.relative.items() if target == pointer and e.tables[x-e.tb:x-e.tb+24] == body]
    if len(matches) > 1:
        require((u, i) == (S, 19), "shared location")
        pos = e.data[S, 17]+40
        require(pos in matches, "Once location")
    else:
        pos, = matches
    e.data[u, i] = pos
    e.report["locations"].append([u, i, path, line, col, pointer, pos, matches])
    return pos


def tables(e):
    for u, i in [(A, 46), (A, 48), (Y, 31), (H, 54), (H, 56), (H, 58), (H, 60), (S, 15)]:
        location(e, u, i)
    require(e.data[A, 48] == e.data[A, 46]+24 and e.data[Y, 31] == e.data[A, 48]+24+160 and
            e.data[H, 54] == e.data[Y, 31]+24+192, "adjacent source records")
    groups = [(A, [36, 38, 41], e.data[A, 46]-96), (Y, [13, 15, 21, 24, 27], e.data[A, 48]+24),
              (H, [29, 31, 36, 40, 43, 48], e.data[Y, 31]+24), (K, [15], e.data[H, 60]+24),
              (S, [17], e.data[S, 15]+24)]
    failed = {(A, 38, 24): (D, 7), (K, 15, 24): (K, 5), (K, 15, 32): (K, 12)}
    for u, sections, pos in groups:
        obj = e.objects[u]
        for i in sections:
            raw = obj.data(i)
            require(raw == e.tables[pos-e.tb:pos-e.tb+len(raw)], "raw vtable")
            entries = []
            for p, k, (s, _, j, v), add in obj.relocations(i):
                require(k == 1 and v == add == 0, "vtable pointer")
                dest = e.relative[pos+p]
                require(dest in e.frames, "vtable function")
                key = (u, j) if j else e.definitions[s][:2]
                if (u, i, p) in failed:
                    require(key == failed[u, i, p], "helper position")
                    source = e.objects[key[0]].data(key[1])
                    target = base.expected(e, dest)
                    require(len(source) != len(target), "unresolved template")
                    e.report["open"].append(dict(unit=key[0], section=key[1], va=dest,
                              source_bytes=len(source), target_bytes=len(target), source_sha256=digest(source),
                              target_sha256=digest(target)))
                else:
                    require(e.placed[key] == dest, "vtable address")
                entries.append([p, dest, *key])
            e.report["tables"].append([u, i, pos, digest(raw), entries])
            e.data[u, i] = pos
            pos += len(raw)
    location(e, S, 19)


def switches(e):
    out = bytearray()
    for u, i, method, count in [(L, 5, 3, 6), (Z, 7, 5, 126)]:
        obj = e.objects[u]
        raw = obj.data(i)
        require(raw == bytes(4*count) and obj.sec[i][8] == 4, "switch placeholder")
        start = e.placed[u, method]
        fields = []
        for n, (p, k, (_, _, j, v), add) in enumerate(obj.relocations(i)):
            require((p, k, j, v) == (n*4, 2, method, 0) and 0 <= add-p < len(obj.data(method)), "case label")
            fields.append((p, start, add))
        require(len(fields) == count, "switch coverage")
        # Both tables are between the adjacent error-message groups.
        lo = e.data[H, 53]+len(e.objects[H].data(53))
        hi = e.data[L, 13]
        matches = []
        for addr in range((lo+3)&-4, hi-len(raw)+1, 4):
            linked = db.prior.apply_pc32(raw, addr, fields)
            if e.ro[addr-e.rb:addr-e.rb+len(raw)] == linked:
                matches.append((addr, linked))
        (addr, linked), = matches
        controls = []
        for n, (p, dest, add) in enumerate(fields):
            alt = fields.copy()
            alt[n] = p, dest+1, add
            wrong = db.prior.apply_pc32(raw, addr, alt)
            require(wrong != linked, "changed case destination")
            controls.append([p, digest(wrong)])
        e.report["jumps"].append(dict(unit=u, section=i, address=addr, scope=[lo, hi], offset=len(out),
                                       fields=fields, controls=controls, sha256=digest(linked)))
        e.data[u, i] = addr
        out.extend(linked)
    return out


def empty_string(e):
    # A disjoint sysroot iterator has exactly two source fixups. Enumerate the
    # two byte-class tables and all NULs in the bounded string merge region.
    u = "ssl_core-0"
    obj = e.objects[u]
    va, = base.options(e, u, 133)
    (p, k, (_, _, j, v), add), (q, t, (_, _, z, w), delta) = obj.relocations(133)
    require((j, v, k, t) == (233, 0, 2, 2) and obj.data(z)[w:w+1] == bytes(1), "iterator inputs")
    data = obj.data(j)
    tables = [x.start()+e.rb for x in re.finditer(re.escape(data), e.ro)]
    lo, hi = e.rb, 0x450000
    candidates = [a for a in range(lo, hi) if not e.ro[a-e.rb]]
    options = []
    for x in tables:
        for y in candidates:
            fields = [(p, x, add), (q, y, delta)]
            if db.prior.apply_pc32(obj.data(133), va, fields) == base.expected(e, va):
                options.append([x, y])
    (chosen, empty), = options
    e.report["empty_string"] = dict(va=va, sha256=digest(base.expected(e, va)), tables=tables, bounds=[lo, hi],
                                    count=len(candidates), selected=[chosen, empty], source_sha256=digest(obj.data(133)))
    require(e.objects[L].data(17)[-1:] == bytes(1), "NUL")
    e.extra[L, 17, len(e.objects[L].data(17))-1] = empty


def data(e):
    # Layout the unmixed literals between the NulError text and SSL messages.
    parts = ([(A, 43)]+[(Y, i) for i in (17, 18, 19, 20, 29)]+
             [(B, next(i for i, n in enumerate(e.objects[B].names) if n.startswith(".rodata.") and
                       e.objects[B].data(i).startswith(b"DEFAULT:!aNULL")))]+
             [(H, i) for i in (33, 34, 35, 38, 39, 45, 47, 50, 52, 53)])
    for keys in (parts, [(L, i) for i in (13, 14, 15, 16, 18, 19)]):
        pos = base.literal(e, b"".join(e.objects[u].data(i) for u, i in keys))
        for u, i in keys:
            e.data[u, i] = pos
            pos += len(e.objects[u].data(i))
    # These words come from the compact four- and eight-byte constant
    # pools before ordinary application literals. Take only whole entries.
    merged = []
    for u, i, width in [(A, 40, 8), (H, 46, 8), (H, 42, 4), (Y, 26, 4), (K, 14, 4)]:
        lo, hi = (0x455000, 0x459d00) if width == 8 else (0x459e00, 0x45a210)
        obj = e.objects[u]
        require(obj.names[i] == ".rodata.cst"+str(width) and obj.sec[i][9] == width, "merge width")
        for pos in range(0, len(obj.data(i)), width):
            word = obj.data(i)[pos:pos+width]
            match, = [a for a in range(lo, hi, width) if e.ro[a-e.rb:a-e.rb+width] == word]
            e.extra[u, i, pos] = match
            merged.append([u, i, pos, word.decode(), lo, hi, match])
    e.report["merge"] = merged
    constants = e.ssl["literals"]["constants"]
    for i, j in [(212, 172), (213, 173), (214, 174), (219, 176), (220, 177), (224, 181), (225, 182)]:
        address = constants[str(j)]
        raw = e.objects[J].data(i)
        content, left = (e.tables, e.tb) if i == 225 else (e.ro, e.rb)
        require(content[address-left:address-left+len(raw)] == raw, "core formatting constants")
        e.data[J, i] = address
    tag = e.dispatch["borrow"]["fields"][1][1]
    for u, i, p in ((L, 17, 0), (H, 51, 48)):
        require(e.ro[tag-e.rb:tag-e.rb+2] == e.objects[u].data(i)[p:p+2] == b"\xc0\0", "fmt tag")
        e.extra[u, i, p] = tag
    # The single colon entry has its own terminating NUL and a preceding boundary.
    sep = e.objects[H].data(51)[10:14]
    e.extra[H, 51, 10] = base.literal(e, bytes(1)+sep)+1
    for i, index, width in [(30, 176, 16), (30, 192, 16), (291, 0, 2)]:
        record = e.io["formatter"]
        addr = record["fields"][{176:1, 192:2, 0:3}[index]][1]
        require(e.ro[addr-e.rb:addr-e.rb+width] == e.objects[J].data(i)[index:index+width], "digits")
        e.extra[J, i, index] = addr
    empty_string(e)
    # The two CString constructors have identical instruction templates but
    # different Rust argument types, in section order at both GOT-addressed FDEs.
    unit = "ssl_alloc-0"
    o = e.objects[unit]
    first, second = base.options(e, unit, 23, True)
    require(base.options(e, unit, 29, True) == [first, second] and "CString3newRe" in o.names[23]
            and "CString3newRSh" in o.names[29], "CString overloads")
    e.placed[unit, 23] = first
    e.report["cstring"] = [[a, e.slots[a], digest(base.expected(e, a))] for a in (first, second)]
    # The only 16-byte session BSS object immediately precedes the
    # parking_lot_core NUM_THREADS anchor.
    session = e.objects[A].sec[45]
    require(session[5] == 16 and session[8] == 8 and "SESSION_CTX_INDEX" in e.objects[A].names[45], "session")
    bound = e.relative[e.data[prior.C, 26]]
    pos = bound-session[5]
    require(pos >= db.bounds(e.elf, ".bss")[0] and pos%8 == 0, "session BSS")
    e.data[A, 45] = pos
    e.report["session"] = [pos, bound]
    # An independent census identifies the only GOT-addressed once_cell
    # initialize_or_wait FDE, despite TLS relaxation inside that helper.
    row, = [r for r in e.old if "initialize_or_wait" in r["label"]]
    a = row["start"]
    once = e.objects["ssl_once_cell-0"]
    require("initialize_or_wait" in once.names[5] and len(once.data(5)) == row["end"]-a and
            digest(base.expected(e, a)) == row["target_body_sha256"], "once_cell helper")
    e.placed["ssl_once_cell-0", 5] = a
    e.report["once"] = [row["id"], a, e.slots[a], row["target_body_sha256"]]


def fields_for(e, u, i):
    obj = e.objects[u]
    fields, details = [], []
    for p, k, (s, _, j, v), add in obj.relocations(i):
        require(k in (2, 4, 9), "ordinary field")
        key = (u, j, v) if j else e.definitions.get(s)
        if s in e.worker["jemalloc"]:
            helper, dest, sha = e.worker["jemalloc"][s]
            require(k == 9 and e.slots[helper] == [dest] and digest(base.expected(e, helper)) == sha, "jemalloc")
        elif key in e.extra:
            dest = e.extra[key]
        else:
            dest = base.address(e, u, s, j, v, k)
        fields.append((p, dest, add))
        details.append([p, k, url.symbol(s or obj.names[j]), dest, add])
    return fields, details


def init(e):
    # Derive the writable Once word from sibling calls. Do not rely on
    # the tested FDE's own trial to choose the placement.
    obj = e.objects[S]
    section = obj.data(14)
    area = e.elf.get_section_by_name(".data")
    source = area.data()
    require(len(section) == obj.sec[14][8] == 4 and "4INIT" in obj.names[14], "Once word")
    possible = [area["sh_addr"]+x for x in range(0, len(source), 4) if source[x:x+4] == section]
    pattern = {x for x, _, j, _ in obj.syms if j == 14 and "4INIT" in x}
    trials = []
    e.data[S, 14] = 0
    for u, i in INIT_USERS:
        va = e.placed[u, i]
        o = e.objects[u]
        positions = [p for p, k, (s, _, _, _), _ in o.relocations(i) if s in pattern and k == 2]
        fields, _ = fields_for(e, u, i)
        require(len(positions) == 2 and [p for p, dest, _ in fields if not dest] == positions, "same INIT")
        matches, rejected = [], []
        for x in possible:
            trial = [(p, x if p in positions else dest, add) for p, dest, add in fields]
            linked = db.prior.apply_pc32(o.data(i), va, trial)
            if linked == base.expected(e, va):
                matches.append(x)
            else:
                rejected.append([x, digest(linked)])
        trials.append(dict(va=va, matches=matches, positions=positions, rejected=rejected))
    e.init = {}
    for row in trials:
        other = [r["matches"] for r in trials if r["va"] != row["va"]]
        require(len(other) == 4 and all(len(xs) == 1 for xs in other), "four independent methods")
        chosen, = {x for xs in other for x in xs}
        e.init[row["va"]] = chosen
    e.report["init"] = dict(word=section.hex(), options=possible, trials=trials)


def finite(e):
    # The two u64/usize UpperHex aliases recover a finite match. Keep
    # that candidate out of the body image because the GOT spelling
    # is not independently known.
    u, i = H, 19
    va = e.placed[u, i]
    core = e.objects[J]
    possible = base.options(e, J, 154, True)
    choices = []
    for helper in possible:
        relocs, _ = fields_for(e, J, 154)
        body = db.prior.apply_pc32(core.data(154), helper, relocs)
        if body == base.expected(e, helper):
            choices.append(helper)
    helper, = choices
    outcomes = []
    for slot in e.slots[helper]:
        e.data[J, 154] = slot
        fields, _ = fields_for(e, u, i)
        linked = db.prior.apply_pc32(e.objects[u].data(i), va, fields)
        outcomes.append([slot, digest(linked), linked == base.expected(e, va)])
    del e.data[J, 154]
    require(len(outcomes) == 2 and sum(item[2] for item in outcomes) == 1, "finite alias only")
    e.report["upper_hex_uncredited"] = dict(va=va, options=possible, helper=helper, aliases=outcomes,
                                           target_sha256=digest(base.expected(e, va)))


def link(e, u, i):
    obj = e.objects[u]
    raw = obj.data(i)
    va = e.placed[u, i]
    if va in e.init:
        e.data[S, 14] = e.init[va]
    fields, details = fields_for(e, u, i)
    code = db.prior.apply_pc32(raw, va, fields)
    require(code == base.expected(e, va), "complete FDE "+hex(va))
    controls = []
    for n, (p, dest, add) in enumerate(fields):
        alt = fields.copy()
        alt[n] = p, dest+1, add
        wrong = db.prior.apply_pc32(raw, va, alt)
        require(wrong != code, "shifted source field")
        controls.append([p, digest(wrong)])
    cstr, other = e.report["cstring"]
    alternatives = [(cstr[1][0], other[1][0]), (e.data[A, 45], e.data[A, 45]-8),
                    (e.data[Y, 20], e.data[H, 38]), (e.data[L, 19], e.data[H, 52]),
                    (e.placed[H, 9], e.placed[N, 3]), (e.data[H, 29], e.data[H, 40])]
    for a, b in alternatives:
        if any(dest in (a, b) for _, dest, _ in fields):
            alt = [(p, {a:b, b:a}.get(dest, dest), add) for p, dest, add in fields]
            wrong = db.prior.apply_pc32(raw, va, alt)
            require(wrong != code, "swapped helper")
            e.report["swaps"].append([va, a, b, digest(wrong)])
    name = url.symbol(obj.names[i][6:].removeprefix("unlikely."))
    build = dict(unit=u, section_index=i, symbol=name, fields=details, controls=controls,
                 control_offset=controls[0][0], control_sha256=controls[0][1])
    dep = "vendored-crates"
    if (u, i) in [(A, 3), (A, 7)]:
        dep = "rust-alloc"
    elif (u, i) in [(Y, 3), (H, 3), (K, 3), (D, 5), (D, 9), (N, 3), (H, 9)]:
        dep = "rust-core"
    elif u == S:
        dep = "rust-std" if i == 9 else "rust-core"
    return dict(start=va, fde=e.frames[va]["fde"], component="foundation", dependency=dep, builds=[build],
                unlinked_sha256=digest(raw), sha256=digest(code),
                before_raw_equal_bytes=sum(a == b for a, b in zip(raw, code))), code


def rebuild(args, tmp):
    e = load(args)
    tables(e)
    data(e)
    jumps = switches(e)
    init(e)
    finite(e)
    rows, old_rows, runs = [], [], []
    image, text = bytearray(), bytearray()
    for first, stop, jobs in RUNS:
        joined, layouts = bytearray(), []
        for u, i in jobs:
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
                row.update(id=f"node115-openssl-connector-{va:x}", end=end, status="new")
            row["offset"] = len(image)
            image.extend(code)
            rows.append(row)
        block = base.codec.uw.z.align_text(tmp, layouts, joined, first)
        require(block == e.text[first-e.base:stop-e.base], "aligned text "+hex(first))
        runs.append(dict(first=first, stop=stop, methods=len(layouts), padding=len(block)-len(joined),
                         offset=len(text), bytes=len(block), sha256=digest(block)))
        text.extend(block)
    report = e.report
    report.update(target_sha256=db.prior.TARGET, registry_sha256=base.REGISTRY, lock_sha256=LOCK,
                  prior_sha256=PARK_REPORT, ssl_sha256=SSL_REPORT, io_sha256=IO_REPORT, records=rows,
                  previously_covered=old_rows, helpers=e.helpers, code_sha256=digest(image),
                  code_bytes=len(image), text_sha256=digest(text), runs=runs)
    return {"linked-code.bin": image, "linked-text.bin": text, "jump-tables.bin": jumps,
            "linked-comparison.json": (json.dumps(report, indent=2)+"\n").encode()}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--registry", type=Path, required=True)
    parser.add_argument("--target-dir", type=Path, required=True)
    parser.add_argument("--ssl-dir", type=Path, required=True)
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
