"""Check the two complete object extents, call targets and Rust cleanup behavior."""
import json
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

from probe import (HERE, TARGET, model, BATCH, CLEAN, RELEASE, RESUME, ABORT, PANIC,
                   CHECK, read_tables, generate, sha, require)

RUST = ["rustc", "+1.95.0", "--edition=2021", "-Copt-level=3", "-Coverflow-checks=yes"]
ROOT = HERE.parents[2]


def tags():
    values = ','.join(f'E{i}(Record)' for i in range(418))
    create = ','.join(f'{i} => Error::E{i}(r)' for i in range(418))
    read = ','.join(f'Error::E{i}(r) => ({i}, r)' for i in range(418))
    return ('#[repr(u16)] enum Error {' + values + '}\n'
            + 'fn error(tag:u64,r:Record)->Error {match tag {' + create + ',_=>panic!("tag")}}\n'
            + 'impl Error {fn fields(&self)->(u64,&Record){match self {' + read + '}}}\n')


def build(tmp, cases):
    (tmp/"collector.rs").write_bytes((HERE/"collector.rs").read_bytes())
    (tmp/"tags.rs").write_text(tags(), encoding="utf-8")
    (tmp/"cases.tsv").write_text(cases, encoding="utf-8")
    (tmp/"test.rs").write_text('''fn main() {
        std::panic::set_hook(Box::new(|_| {}));
        assert_eq!(collector::run(include_str!("cases.tsv")), 537);
    }''', encoding="utf-8")
    for flags in (["--crate-type=lib", "--emit=obj,link", "collector.rs"],
                  ["--extern", "collector=libcollector.rlib", "test.rs"]):
        subprocess.run([*RUST, *flags], cwd=tmp, check=True)
    subprocess.run(["./test"], cwd=tmp, check=True)
    return (tmp/"collector.o").read_bytes()


def part(blob, sections, name):
    sec = sections[name]
    return blob[sec["offset"]:sec["offset"]+sec["size"]]


def verify_resume(im):
    plt = im.offset(RESUME)
    require(im.blob[plt:plt+2] == b"\xff\x25", "PLT jump")
    slot = RESUME + 6 + struct.unpack_from("<i", im.blob, plt+2)[0]
    dyn = lambda name: part(im.blob, im.named, name)
    info, = [info for loc, info, add in struct.iter_unpack("<QQq", dyn(".rela.plt"))
             if loc == slot and add == 0]
    name = struct.unpack_from("<I", dyn(".dynsym"), (info >> 32)*24)[0]
    require(info & 0xffffffff == 7 and dyn(".dynstr")[name:].split(b"\0", 1)[0] == b"_Unwind_Resume",
            "PLT name")
    return slot


def code_bindings(im, va, offsets, targets):
    for off, dest in zip(offsets, targets, strict=True):
        value = struct.unpack_from("<i", im.blob, im.offset(va+off))[0]
        require(va+off+4+value == dest, f"target binding {off:#x}")


def compare(body, target, fields, links):
    require(len(body) == len(target), "size")
    rebuilt = bytearray(body)
    for f, address in zip(fields, links, strict=True):
        off = f["offset"]
        require(body[off:off+4] == bytes(4), "object field")
        struct.pack_into("<i", rebuilt, off, address + f["addend"] - (CLEAN+off))
    require(rebuilt == target, "relocated comparison")


def extract(im, tables, obj):
    secs = model.sections(obj)
    by_name = {sec["name"]: sec for sec in secs}

    def raw(name):
        return part(obj, by_name, name)

    def fields(name):
        for off, info, addend in struct.iter_unpack("<QQq", raw(".rela"+name)):
            start, _, _, idx, value, _ = struct.unpack_from("<IBBHQQ", raw(".symtab"), (info >> 32)*24)
            symbol = raw(".strtab")[start:].split(b"\0", 1)[0].decode()
            yield dict(offset=off, kind=info & 0xffffffff, addend=addend, symbol=symbol,
                       section=secs[idx]["name"], value=value)

    def extent(name):
        index = secs.index(by_name[name])
        return [(value, size) for _, info, _, idx, value, size in struct.iter_unpack("<IBBHQQ", raw(".symtab"))
                if info & 15 == 2 and idx == index]

    resume_slot = verify_resume(im)
    offsets = [0xb4, 0x1be, 0x1c5, 0x1d0, 0x1e1, 0x1e9, 0x205, 0x211, 0x219, 0x21f]
    links = [CHECK, 0x79c49d, 0x6467920, 0x64df6b8, CLEAN, 0x64df4c0, RELEASE, CLEAN, RESUME, 0x64df4c0]
    code_bindings(im, BATCH, offsets, links)
    require(im.relative()[links[3]] == PANIC and im.relative()[links[5]] == ABORT, "panic slots")
    drop, = [n for n in by_name if n.startswith(".text._ZN4core3ptr") and "collector..Sink" in n]
    records, source = [], b""
    for va, name in [(CLEAN, drop), (BATCH, ".text.batch")]:
        lo, end = im.exact_fde(va)
        body = raw(name)
        require(extent(name) == [(0, len(body))], "object symbol extent")
        at = im.offset(lo)
        target = im.blob[at:at+end-lo]
        lsda = raw(name.replace(".text.", ".gcc_except_table."))
        tab = tables[va]
        at = im.offset(tab["lsda"])
        native = im.blob[at:at+(24 if va == CLEAN else 40)]
        rel = list(fields(name))
        rec = dict(start=va, end=end, source_offset=len(source), source_size=len(body),
                   symbol=name[6:], source_body_sha256=sha(body), target_body_sha256=sha(target),
                   target_hex=target.hex(), target_table=tab, target_lsda_hex=native.hex(),
                   source_lsda_hex=lsda.hex(), object_relocations=rel)
        require(all(f["value"] == 0 and f["addend"] == -4 for f in rel), "object addends")
        if va == CLEAN:
            require(native == lsda and len(lsda) == 24, "cleanup LSDA")
            require([(r["offset"], r["kind"]) for r in rel] ==
                    [(0x38, 4), (0x50, 4), (0x74, 4), (0x7c, 9)], "cleanup relocations")
            require(rel[0]["section"].startswith(".text._ZN9collector7release17h") and
                    rel[0]["section"] == rel[2]["section"] and
                    rel[1]["symbol"] == "_Unwind_Resume" and
                    rel[3]["symbol"].endswith("16panic_in_cleanup"), "object targets")
            dests = [RELEASE, RESUME, RELEASE, 0x64df4c0]
            code_bindings(im, va, [r["offset"] for r in rel], dests)
            compare(body, target, rel, dests)
            rec["relocations"] = rec.pop("object_relocations")
            rec["destinations"] = dests
            rec["raw_differences"] = [i for i, (a, b) in enumerate(zip(body, target)) if a != b]
            mask = {f["offset"]+i for f in rel for i in range(4)}
            for i in range(len(body)+len(rel)):
                mutated = bytearray(body)
                changed = dests.copy()
                if i < len(body):
                    if i in mask:
                        continue
                    mutated[i] ^= 1
                else:
                    changed[i-len(body)] += 1
                try:
                    compare(mutated, target, rel, changed)
                except ValueError:
                    continue
                raise AssertionError("mutation accepted")
        else:
            require(len(body) == 529 and len(target) == 547, "collector comparison changed")
            require([r["kind"] for r in rel] == [4, 2, 2, 9, 4, 9, 4, 4, 4, 9], "collector call forms")
            require(rel[4]["section"] == rel[7]["section"] == drop, "collector prefix calls")
            rec.update(comparison_mode="extent-mismatch", target_fields=offsets, destinations=links)
        source += body
        records.append(rec)
    meta = dict(target_sha256=TARGET, tags_sha256=sha(tags().encode()), object_sha256=sha(obj),
                resume_slot=resume_slot, records=records)
    return {"records.json": json.dumps(meta, indent=2)+"\n", "rebuilt.hex": source.hex()+"\n"}


def main():
    im = model.load_image(expected=TARGET)
    tables = read_tables(im)
    print(TARGET, subprocess.check_output(RUST[:2]+["--version"], text=True).strip())
    cases = generate(im, tables)
    for i in range(2):
        with tempfile.TemporaryDirectory(dir=ROOT/"work") as d:
            obj = build(Path(d), cases)
        data = extract(im, tables, obj)
        if i:
            require(data == first, "non-reproducible rebuild")
        first = data
    data["cases.tsv"] = cases
    n = len(json.loads(data["records.json"])["records"][0]["raw_differences"])
    print(f"0x36d1860 raw {128-n}/128, 112/112 outside four relocations, 24/24 LSDA bytes")
    print("0x3713300 extent mismatch 529 source / 547 target, no aligned comparison")
    print("Two equal builds, each passed 537 Rust cases and rejected 112 byte and four binding controls")
    for name, value in data.items():
        path = HERE/name
        if sys.argv[1:] == ["--write"]:
            path.write_text(value, encoding="utf-8")
        require(value == path.read_text(encoding="utf-8"), "stale " + name)
        print(name, sha(value.encode()))


if __name__ == "__main__":
    main()
