"""RE-010 #3912. Compare the complete #115 recovery collector from two clean rlibs."""
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
PREVIOUS = HERE.with_name("RE-010-node115-action-recovery-collector")
sys.path[:0] = [str(PREVIOUS), str(HERE.with_name("RE-002-node115-std-census")),
                str(ROOT / "tools")]
import check as prior
from probe import BATCH, CLEAN, CHECK, RELEASE, RESUME, require, sha
from byte_progress import compare
from census import object_functions

RUST = prior.RUST + ["-Ccodegen-units=8", "--crate-type=lib", "collector.rs"]
OFFSETS = [0xb4, 0x1be, 0x1c5, 0x1d0, 0x1e1, 0x1e9, 0x205, 0x211, 0x219, 0x21f]
LINKS = [CHECK, 0x79c49d, 0x6467920, 0x64df6b8, CLEAN, 0x64df4c0, RELEASE,
         CLEAN, RESUME, 0x64df4c0]


def build(tmp, cases):
    (tmp / "collector.rs").write_bytes((HERE / "collector.rs").read_bytes())
    (tmp / "tags.rs").write_text(prior.tags())
    (tmp / "cases.tsv").write_text(cases)
    (tmp / "test.rs").write_text('''fn main() {
        std::panic::set_hook(Box::new(|_| {}));
        assert_eq!(collector::run(include_str!("cases.tsv")), 537);
    }''')
    for cmd in (RUST, prior.RUST + ["--extern", "collector=libcollector.rlib", "test.rs"],
                ["./test"], ["ar", "x", "libcollector.rlib"]):
        subprocess.run(cmd, cwd=tmp, check=True)
    found = []
    for path in sorted(tmp.glob("*.rcgu.o")):
        obj = path.read_bytes()
        for names, body, fields in object_functions(obj):
            if "batch" in names:
                found.append((obj, body, fields))
    result, = found
    return result


def bindings(obj, fields):
    sections = prior.model.sections(obj)
    by_name = {s["name"]: s for s in sections}

    def raw(name):
        return prior.part(obj, by_name, name)

    refs = []
    for loc, info, add in struct.iter_unpack("<QQq", raw(".rela.text.batch")):
        name, _, _, idx, val, _ = struct.unpack_from("<IBBHQQ", raw(".symtab"), (info >> 32)*24)
        symbol = raw(".strtab")[name:].split(b"\0", 1)[0].decode() or sections[idx]["name"]
        require(val == 0, "symbol offset")
        refs.append((loc, info & 0xffffffff, add, symbol))
    kinds = [4, 2, 2, 9, 4, 9, 4, 4, 4, 9]
    require(fields == [x[:3] for x in refs] == list(zip(OFFSETS, kinds, [-4]*10)), "RELA")
    names = [x[3] for x in refs]
    require(names[0].startswith("_ZN9collector7process17h") and
            names[4] == names[7] and "drop_in_place$LT$collector..Sink$GT$" in names[4] and
            names[6].startswith(".text._ZN9collector7release17h"), "callback and drops")
    require(names[3].endswith("9panic_fmt") and names[5] == names[9] and
            names[5].endswith("16panic_in_cleanup") and names[8] == "_Unwind_Resume", "unwind")
    require(raw(names[1]) == b"too many values pushed to consumer", "capacity message")
    location = raw(names[2])
    require(len(location) == 24 and ".rela" + names[2] in by_name, "panic location")
    rel = [dict(offset=o, width=4, kind=k, addend=a, symbol=s, destination=d)
           for (o, k, a, s), d in zip(refs, LINKS, strict=True)]
    return rel, raw(".gcc_except_table.batch"), location


def bind(source, target, rel):
    require(len(source) == len(target) == 547, "extent")
    linked = bytearray(source)
    for r in rel:
        off = r["offset"]
        require(source[off:off+4] == bytes(4), "object field")
        struct.pack_into("<i", linked, off, r["destination"] + r["addend"] - BATCH - off)
    require(linked == target, "linked body")


def reject(source, target, rel):
    try:
        bind(source, target, rel)
    except ValueError:
        return
    raise AssertionError("corruption accepted")


def replay():
    compiler = subprocess.check_output(RUST[:2]+["-vV"], text=True)
    require("release: 1.95.0" in compiler and "LLVM version: 22.1.2" in compiler and
            "host: x86_64-unknown-linux-gnu" in compiler, "toolchain")
    print(compiler.strip())
    im = prior.model.load_image(expected=prior.TARGET)
    tables = prior.read_tables(im)
    cases = prior.generate(im, tables)
    require(cases == (PREVIOUS / "cases.tsv").read_text(), "target replay")
    prior.code_bindings(im, BATCH, OFFSETS, LINKS)
    # Verify the destinations beyond the RIP fields. The two panic slots
    # are relative relocations, distinct from the unwind PLT import.
    for got, dest in ((0x64df6b8, 0x1680e80), (0x64df4c0, 0x1680cab)):
        require(im.relative().get(got) == dest, "panic slot")
    for start, length in ((CHECK, 3913), (CLEAN, 128), (RELEASE, 842),
                          (0x1680e80, 44), (0x1680cab, 20)):
        require(im.exact_fde(start) == (start, start + length), "collector callee extent")
    slot = prior.verify_resume(im)
    lo, end = im.exact_fde(BATCH)
    at = im.offset(lo)
    target = im.blob[at:at+end-lo]
    p = im.offset(tables[BATCH]["lsda"])
    native = im.blob[p:p+40]
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as d:
        obj, body, fields = build(Path(d), cases)
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as d:
        require((obj, body, fields) == build(Path(d), cases), "repeat build")
    rel, lsda, location = bindings(obj, fields)
    require(native == lsda, "LSDA")
    bind(body, target, rel)
    check = compare(body, target, rel)
    withdrawal = HERE.with_name("RE-005-node115-wire-low-wave1-withdrawal")
    withdrawn = json.loads((withdrawal / "records.json").read_bytes())
    require(withdrawn["target_sha256"] == prior.TARGET, "withdrawal target")
    row, = [r for r in withdrawn["records"] if r["start"] == lo]
    require(row["end"] == end and row["target_body_sha256"] == sha(target), "withdrawal extent")
    src = row["source"]
    at_source = src["offset"]
    old = (ROOT / src["path"]).read_bytes()[at_source:at_source+src["length"]]
    require(len(old) == len(body) and sha(old) == src["body_sha256"], "placed body")
    # The withdrawn body inherited three already filled fields. Check both
    # historical steps independently, keeping the compiler comparison above.
    remaining = HERE.with_name("RE-010-i3912-action-wire-remaining-relocations")
    report = json.loads((remaining / "comparison.json").read_bytes())
    require(report["target_sha256"] == prior.TARGET, "earlier target")
    step, = [r for r in report["records"] if r["start"] == lo]
    pos = step["source_offset"]
    middle = (remaining / "placed.bin").read_bytes()[pos:pos+len(body)]
    require(sha(body) == step["prior_source_body_sha256"] and sha(middle) == step["source_body_sha256"]
            and sha(target) == step["target_body_sha256"], "intermediate placement")
    for a, b, stage, offsets in ((body, middle, step, [489, 537, 543]),
                                 (middle, old, row, [180, 464, 481, 517, 529])):
        masks = stage["placed_fields"]
        require([f["offset"] for f in masks] == offsets, "historical placement fields")
        for f in masks:
            off = f["offset"]
            require(f["kind"] == rel[OFFSETS.index(off)]["kind"] and f["addend"] == -4 and
                    a[off:off+4] == bytes(4) and b[off:off+4] == target[off:off+4], "placed operand")
        require(compare(a, b, masks)["relocation_qualified"], "non-field change")
    require(check["raw_equal_bytes"] == 507 and check["relocation_bytes"] == 40, "unplaced totals")
    print("Three earlier fields and five wave-1 fields excluded. All ten fresh object fields are zero.")
    require(check["relocation_qualified"] and check["non_relocation_bytes"] == 507, "mask")
    for i in range(len(target)):
        changed = bytearray(target)
        changed[i] ^= 1
        reject(body, changed, rel)
    for i, r in enumerate(rel):
        reject(body, target, rel[:i] + [dict(r, destination=r["destination"]+1)] + rel[i+1:])
    reject(body[:-1], target, rel)
    old = bytes.fromhex((PREVIOUS / "rebuilt.hex").read_text())[128:]
    require(len(old) == 529, "prior extent")
    reject(old, target, rel)
    data = dict(target_sha256=prior.TARGET, rust=RUST, compiler=compiler, start=lo, end=end,
                file_offset=at, symbol="batch", object_sha256=sha(obj), source_size=len(body),
                tags_sha256=sha(prior.tags().encode()), cases_sha256=sha(cases.encode()),
                prior_body_sha256=sha(old), target_body_sha256=sha(target), target_hex=target.hex(),
                source_body_sha256=sha(body), target_table=tables[BATCH], target_lsda_hex=native.hex(),
                source_lsda_hex=lsda.hex(), source_location_hex=location.hex(), resume_slot=slot,
                relocations=rel, comparison=check)
    print(prior.TARGET)
    print(f"{lo:#x}..{end:#x} raw {check['raw_equal_bytes']}/547, 507/507 outside ten RELA fields")
    print("547/547 after binding, 40/40 exception table bytes, 537 Rust cases per clean build")
    print("Rejected 547 target mutations, ten binding changes, truncation and previous 529-byte body")
    return {"records.json": json.dumps(data, indent=2, sort_keys=True)+"\n", "rebuilt.hex": body.hex()+"\n"}


if __name__ == "__main__":
    for name, value in replay().items():
        if sys.argv[1:] == ["--write"]:
            (HERE / name).write_text(value)
        require((HERE / name).read_text() == value, "stale " + name)
        print(name, sha(value.encode()))
