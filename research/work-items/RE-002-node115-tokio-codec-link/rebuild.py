"""Link the length-delimited codec and its error methods against the static node 115 ELF."""
import argparse
from collections import defaultdict
from hashlib import sha256
import io
import json
from pathlib import Path
import runpy
import struct
import tempfile
import tarfile
from types import SimpleNamespace

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
SCRIPT = HERE.parent / "RE-002-node115-url-source-link/rebuild.py"
if sha256(SCRIPT.read_bytes()).hexdigest() != "3a94da4648c36d9f1947be0a6bbfb1bedb72ada2d4eda597380ae8cd451a9b3d":
    raise ValueError("changed linker")
url = SimpleNamespace(**runpy.run_path(str(SCRIPT)))
db, uw, require, digest = url.db, url.uw, url.require, url.digest
LOCK = "c3a339d772f306d0524831ee074013ea41177887c8617b071768171f6d6ee2ad"
REGISTRY = "07decb72f19adee67f368bf07084a911ce540a25025674ee896e9ec1d64d9e02"
IO = "d4428bd461b7bc97935b774c827a9c3c514f72ee4f169cb62e4f2581e42b5ce4"
DIGITS = "688ddfc0e1f40c990113c06f07989764b543db9f5aaf36acff0ea0c20c632f24"
ARCHIVES = {
    "tokio-util": ("0.7.11", "9cf6b47b3771c49ac75ad09a6162f53ad4b8088b76ac60e8ec1455b31a189fe1"),
    "bytes": ("1.11.1", "1e748733b7cbc798e1434b6ac524f0c1ff2ab456fe201501e6497c8417a4fc33"),
}
START, END = 0x5cfeea0, 0x5cff6a0


def load(args):
    db.checked(HERE / "probe/Cargo.lock", LOCK)
    e = SimpleNamespace(objects={}, definitions={}, rows={}, placed={}, report={}, sources={},
                        slots=defaultdict(list), dynamic={}, helpers={}, table_locs={})
    records = json.loads(db.checked(args.registry, REGISTRY))["windows"]
    e.old = [r for r in records if r["target"] == "node115"]
    for name, (version, checksum) in ARCHIVES.items():
        stem = name+"-"+version
        raw = db.checked(args.cache/(stem+".crate"), checksum)
        with tarfile.open(fileobj=io.BytesIO(raw)) as tar:
            require((HERE/(name.upper()+"-LICENSE")).read_bytes() == tar.extractfile(stem+"/LICENSE").read(), name)
            for member in tar.getmembers():
                if member.name.endswith(".rs") and member.name.startswith(stem+"/src/"):
                    path = member.name.removeprefix(stem+"/")
                    e.sources[name+"/"+path] = tar.extractfile(member).read().splitlines()
    d = args.target_dir / "x86_64-unknown-linux-gnu/release/deps"
    for path in sorted(d.glob("codecprobe-*.rcgu.o.rcgu.o")):
        crate = path.name.split(".")[1].split("-")[0]
        if crate not in ("tokio_util", "bytes", "std", "alloc", "core"):
            continue
        unit = crate + "-" + path.name.split("-cgu.")[-1].split(".")[0]
        require(unit not in e.objects, "mixed builds")
        o = e.objects[unit] = db.Object(path.read_bytes())
        for name, _, i, v in o.syms:
            if i and i < len(o.names) and name:
                e.definitions[name] = unit, i, v
    node = db.checked(db.ROOT / "artifacts/node/115/hl-node", db.prior.TARGET)
    e.frames = {r["start"]: r for r in db.prior.fde_extents(node)[1] if r["section"] == ".text"}
    elf = ELFFile(io.BytesIO(node))
    for name, area, base in [(".text", "text", "base"), (".rodata", "ro", "rb"), (".data.rel.ro", "tables", "tb")]:
        sec = elf.get_section_by_name(name)
        setattr(e, area, sec.data())
        setattr(e, base, sec["sh_addr"])
    lo, hi = db.bounds(elf, ".got")
    e.relative = {}
    dyn = elf.get_section_by_name(".dynsym")
    for r in elf.get_section_by_name(".rela.dyn").iter_relocations():
        p = r["r_offset"]
        if r["r_info_type"] == 8:
            e.relative[p] = r["r_addend"]
            if lo <= p < hi:
                e.slots[r["r_addend"]].append(p)
        elif r["r_info_type"] == 6:
            e.dynamic[dyn.get_symbol(r["r_info_sym"]).name] = p
    jumps = [dyn.get_symbol(r["r_info_sym"]).name for r in elf.get_section_by_name(".rela.plt").iter_relocations()]
    e.unwind = db.bounds(elf, ".plt")[0]+16*(jumps.index("_Unwind_Resume")+1)
    return e


def expected(e, va):
    return e.text[va-e.base:e.frames[va]["end"]-e.base]


def location(e, unit, i):
    o = e.objects[unit]
    raw = o.data(i)
    p, k, (_, _, j, v), add = o.relocations(i)[0]
    require(len(raw) == 24 and p == 0 and k == 1, "source location")
    size, line, column = struct.unpack_from("<QII", raw, 8)
    file = o.data(j)[v+add:v+add+size].decode()
    package, relative = file.split("/src/")[-2:]
    package = package.split("/")[-1]
    name, ver = package.rsplit("-", 1)
    require(ARCHIVES[name][0] == ver, "version")
    path = name+"/src/"+relative
    return path, line, column


def vendor(e, path, line, column):
    source = e.sources[path][line-1]
    require(0 < column <= len(source) and source[column-1] != 32, "location column")
    text = b"/home/ubuntu/hl/code_Mainnet/z_vendor/"+path.encode()
    require(e.ro.count(text) == 1, "path")
    return struct.pack("<QQII", 0, len(text), line, column), e.rb+e.ro.index(text)


def data(e):
    # Two vtables, three source locations, Builder's retained multiplication and two more locations.
    a, b = "tokio_util-06", "tokio_util-07"
    path = "tokio-util/src/codec/length_delimited.rs"
    line, = [n for n, text in enumerate(e.sources[path], 1) if b"checked_shl((8 * self.length_field_len)" in text]
    column = e.sources[path][line-1].index(b"(8 * self.length_field_len")+1
    locations = {i: location(e, b, i) for i in (15, 17, 20)}
    locations["builder"] = path, line, column
    locations.update({i: location(e, b, i) for i in (22, 24)})
    block = e.objects[a].data(13)+e.objects[a].data(15)
    require(len(block) == 120, "vtable pair")
    addresses = {}
    for key, info in locations.items():
        raw, file = vendor(e, *info)
        addresses[key] = len(block), file
        block += raw
    require(e.tables.count(block) == 1, "unique vtable plus location block")
    cursor = e.tb + e.tables.index(block)
    e.placed[a, 13] = cursor
    e.placed[a, 15] = cursor+32
    pointers = []
    for i in (13, 15):
        for p, k, (name, _, j, v), add in e.objects[a].relocations(i):
            require(k == 1 and add == 0 and v == 0, "table field")
            unit, index, value = (a, j, v) if j else e.definitions[name]
            slot = e.placed[a, i]+p
            dest = e.relative[slot]
            require(value == 0 and dest == e.placed[unit, index], "table edge")
            pointers.append([slot, dest, unit, index])
    require(len(pointers) == 9, "table coverage")
    tables = []
    for key, info in locations.items():
        p, file = addresses[key]
        pos = cursor+p
        require(e.relative[pos] == file, "file pointer")
        tables.append([pos, file, *info])
        if key != "builder":
            e.placed[b, key] = pos
    # Two BytesMut lines in a separate object are both unique by full path and coordinates.
    for _, _, (name, _, j, _), _ in e.objects[b].relocations(7):
        if j or not name.startswith("anon."):
            continue
        u, i, v = e.definitions[name]
        require(v == 0 and u.startswith("bytes-"), "external location")
        info = location(e, u, i)
        raw, file = vendor(e, *info)
        pos, = [p for p, address in e.relative.items() if file == address and
                e.tables[p-e.tb:p-e.tb+24] == raw]
        e.placed[u, i] = pos
        tables.append([pos, file, *info])
    e.report["relro"] = dict(first=cursor, stop=cursor+len(block), sha256=digest(block),
                             pointers=pointers, locations=tables)
    # Four non-mergeable literals retain source order across two codegen units.
    ordered = [(a, 11), (b, 13), (b, 19), (b, 26)]
    literal = b"".join(e.objects[u].data(i) for u, i in ordered)
    require(e.ro.count(literal) == 1, "codec literal run")
    cursor = e.rb + e.ro.index(literal)
    e.report["literals"] = dict(first=cursor, length=len(literal), sha256=digest(literal))
    for u, i in ordered:
        e.placed[u, i] = cursor
        cursor += len(e.objects[u].data(i))
    pos, = [v for _, _, (_, _, j, v), _ in e.objects[b].relocations(7) if j == 14]
    msg = e.objects[b].data(14)[pos:]
    require(msg.endswith(b"\0") and e.ro.count(msg) == 1, "merged panic literal")
    e.placed[b, 14] = e.rb+e.ro.index(msg)-pos
    require(e.objects[a].data(12) not in e.ro, "TypeId check")
    e.report["unresolved"] = dict(va=e.placed[a, 7], reason="absent 16-byte TypeId",
                                   source=e.objects[a].data(12).hex())


def helper(e, name, kind):
    if name in e.dynamic:
        return e.dynamic[name]
    if name == "_Unwind_Resume":
        return e.unwind
    key = url.symbol(name)
    if key in e.helpers:
        return e.helpers[key]["dest"]
    io_proof = json.loads(db.checked(HERE.parent / "RE-002-node115-openssl-io-link/linked-comparison.json", IO))
    if name == "_rjem_malloc":
        addr, = {f[3] for f in io_proof["records"][0]["builds"][0]["fields"] if f[2] == name}
        va = e.relative[addr]
        choices = [va]
    else:
        u, i, _ = e.definitions[name]
        o = e.objects[u]
        choices = url.candidates(e, o, i, e.slots if kind == 9 else None)
        if name.endswith("18handle_alloc_error"):
            va = io_proof["allocation_error"]["chosen"]
            require(sorted(choices) == sorted(io_proof["allocation_error"]["choices"]), "allocation witness")
        elif "io5error6Custom" in name:
            va = io_proof["custom"]["chosen"]
            require(sorted(choices) == sorted(io_proof["custom"]["options"]), "destructor witnesses")
        elif name.endswith("panic_const_sub_overflow"):
            string = o.data(o.relocations(i)[0][2][2])
            require(e.ro.count(string) == 1, "overflow message")
            panic = helper(e, list(o.relocations(i))[1][2][0], 9)
            fields = [(10, e.rb+e.ro.index(string), -4), (21, panic, -4)]
            va, = [v for v in choices if db.prior.apply_pc32(o.data(i), v, fields) == expected(e, v)]
            e.report["overflow_witness"] = dict(va=va, fields=fields, sha256=digest(expected(e, va)))
        else:
            va, = choices
    dest = va
    if kind == 9:
        dest, = e.slots[va]
    e.helpers[key] = dict(choices=choices, chosen=va, dest=dest)
    return dest


def digits(e):
    prior = json.loads(db.checked(HERE.parent / "RE-002-node115-url-text-link/linked-comparison.json", DIGITS))
    locations, = {tuple(f[1] for f in r["fields"]) for r in prior["formatters"]}
    positions = [0, 4, 1, 2, 3, 4]
    e.digits = [locations[n] for n in positions]
    for (_, kind, (name, _, _, _), _), va in zip(e.objects["tokio_util-07"].relocations(3), e.digits, strict=True):
        if kind == 9:
            require(name.endswith("12pad_integral") and va in e.relative, "pad integral")
        else:
            unit, i, v = e.definitions[name]
            size = {locations[0]: 200, locations[1]: 16, locations[2]: 16, locations[3]: 2}[va]
            require(e.objects[unit].data(i)[v:v+size] == e.ro[va-e.rb:va-e.rb+size], "formatter literal")


def link(e, unit, i):
    o = e.objects[unit]
    va, raw = e.placed[unit, i], o.data(i)
    fields, details = [], []
    for index, (p, k, (name, _, j, v), add) in enumerate(o.relocations(i)):
        require(k in (2, 4, 9) and add == -4, "source field")
        if unit == "tokio_util-07" and i == 3:
            dest = e.digits[index]
        elif not j and name not in e.definitions:
            dest = helper(e, name, k)
        else:
            u, sec, value = (unit, j, v) if j else e.definitions[name]
            if (u, sec) in e.placed:
                dest = e.placed[u, sec]+value
                if k == 9:
                    dest, = e.slots[dest]
            else:
                dest = helper(e, name, k)
        fields.append((p, dest, add))
        details.append([p, k, url.symbol(name or o.names[j]), dest, add])
    code = db.prior.apply_pc32(raw, va, fields)
    require(code == expected(e, va), "raw comparison "+unit+" "+hex(va))
    controls = []
    for n, (p, dest, add) in enumerate(fields):
        altered = fields.copy()
        altered[n] = p, dest+1, add
        wrong = db.prior.apply_pc32(raw, va, altered)
        require(wrong != expected(e, va), "shifted destination")
        controls.append([p, digest(wrong)])
    if not fields:
        wrong = bytes([code[0]^1])+code[1:]
        require(wrong != expected(e, va), "bit")
        controls.append([0, digest(wrong)])
    build = dict(unit=unit, symbol=url.symbol(o.names[i][6:].removeprefix("unlikely.")),
                 section_index=i, fields=details, controls=controls,
                 control_offset=controls[0][0], control_sha256=controls[0][1])
    dependency = ("rust-core" if unit == "tokio_util-06" or unit == "tokio_util-07" and i in (3, 10)
                  else "rust-std" if unit == "tokio_util-10" else "vendored-crates")
    rec = dict(start=va, component="foundation", dependency=dependency, fde=e.frames[va]["fde"],
               unlinked_sha256=digest(raw), sha256=digest(code), builds=[build],
               before_raw_equal_bytes=sum(a == b for a, b in zip(raw, code)))
    return rec, code


def rebuild(args, tmp):
    e = load(args)
    cursor = START
    for u, indices in [("tokio_util-06", [3, 5, 6, 7]), ("tokio_util-07", [3, 5, 7, 10, 11]), ("tokio_util-10", [3])]:
        o = e.objects[u]
        for i in indices:
            alignment = o.sec[i][8]
            cursor = (cursor+alignment-1) & -alignment
            require(cursor in url.candidates(e, o, i, [cursor]), "FDE and source shape")
            e.placed[u, i] = cursor
            cursor += len(o.data(i))
    require((cursor+15) & -16 == END, "codec endpoint")
    data(e)
    digits(e)
    records, existing, image = [], [], bytearray()
    layout, tail = [], bytearray()
    for (unit, i), va in sorted(e.placed.items(), key=lambda kv: kv[1]):
        if not e.objects[unit].names[i].startswith(".text.") or (unit, i) == ("tokio_util-06", 7):
            continue
        rec, code = link(e, unit, i)
        end = e.frames[va]["end"]
        if va >= 0x5cfeee0:
            layout.append(dict(start=va, end=end, offset=len(tail)))
            tail.extend(code)
        overlaps = [r for r in e.old if r["start"] < end and r["end"] > va]
        if overlaps:
            old, = overlaps
            require(old["start"] == va and old["end"] == end and old["target_body_sha256"] == digest(code), "prior")
            rec.update(id=old["id"], length=end-va)
            if old["source"]["body_sha256"] == digest(code):
                existing.append(rec)
                continue
            rec["status"] = "upgrade"
        else:
            rec.update(id=f"node115-tokio-codec-{va:x}", end=end, status="new")
        rec["offset"] = len(image)
        image.extend(code)
        records.append(rec)
    full = uw.z.align_text(tmp, layout, tail, 0x5cfeee0)
    require(full == e.text[0x5cfeee0-e.base:END-e.base], "codec run")
    e.report.update(target_sha256=db.prior.TARGET, lock_sha256=LOCK, registry_sha256=REGISTRY,
                    archives=ARCHIVES, io_sha256=IO, digits_sha256=DIGITS, records=records,
                    previously_covered=existing, code_sha256=digest(image), code_bytes=len(image),
                    helpers=e.helpers, text_layout=dict(first=0x5cfeee0, stop=END, bytes=len(full),
                                                       padding=len(full)-len(tail), methods=len(layout), sha256=digest(full)))
    return {"linked-code.bin": image, "linked-text.bin": full,
            "linked-comparison.json": (json.dumps(e.report, indent=2, sort_keys=True)+"\n").encode()}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target-dir", required=True, type=Path)
    parser.add_argument("--registry", required=True, type=Path)
    parser.add_argument("--cache", required=True, type=Path)
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        outputs = rebuild(args, Path(tmp))
    for name, content in outputs.items():
        if args.output_dir:
            (args.output_dir / name).write_bytes(content)
        else:
            require((HERE / name).read_bytes() == content, "changed "+name)
        print(digest(content), name)
