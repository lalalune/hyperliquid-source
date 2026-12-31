"""RE-008 #3926. Rebuild the filter of a node's peer addresses, and compare whole #115 FDEs."""
import importlib.util
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location(
    "certificate", HERE.parent / "RE-008-node115-consensus-identity-batch-24/verify.py")
certificate = importlib.util.module_from_spec(spec)
spec.loader.exec_module(certificate)
prior, hashing, Leaf = certificate.prior, certificate.hashing, certificate.Leaf
from verify import Target, SHA, ROOT, check, sha

PC32, PLT32, GOTPCREL = prior.PC32, prior.PLT32, prior.GOTPCREL
prior.SLOTS = {prior.MALLOC: 0x6355830, prior.SDALLOCX: 0x635de30, prior.ABORT: 0x1680cab,
               hashing.VEC_ERROR: 0x141e264, hashing.LOG: 0x150b310}
UNITS = "-Ccodegen-units=6"
NODE = [UNITS if a.startswith("-Ccodegen-units") else a for a in prior.NODE]
PATH = b"node/src/consensus/node_ips.rs"
FREE, RESUME, CLEANUP = prior.FREE, prior.RESUME, prior.CLEANUP


def site(line, column):
    """A source location in #115. The model's own path and line differ and are not compared."""
    def same(target, obj, index, at, dest, body):
        record = struct.pack("<QQII", 0, len(PATH), line, column)
        check(target.read(".data.rel.ro", dest, 24) == record, ("location", line))
        check(target.read(".rodata", target.relative[dest], len(PATH)) == PATH, "location path")
    return same


def text(name, dest, literal):
    return hashing.data(name, dest, hashing.text(literal))


def message(target, obj, index, at, dest, body):
    """The whole format template, up to its end marker."""
    ours = obj.body(index)[at:at+131]
    check(ours == target.read(".rodata", dest, 131) and ours.endswith(b"potential jailing.\0"), "message")


BLOCKED = text("Lanon.", 0x93ec53, b"firewall_filtered_check_is_blocked")
CHECK = [BLOCKED, hashing.data("Lanon.", 0x64bcad0, site(58, 52)), ("4node8firewall5scope", PLT32, 0x4f2c470)]
DYING = ("IntoIter$LT$K$C$V$C$A$GT$10dying_next", PLT32, 0x51ded00)
ITER_DROP = ("drop_in_place$LT$core..iter..adapters..filter..Filter$LT$node..map..IntoIter$LT$", PLT32, 0x5b19ab0)
SET_DROP = ("drop_in_place$LT$alloc..collections..btree..set..BTreeSet$LT$", PLT32, 0x5242510)
# (role, symbol pattern, #115 address, size, one edge per relocation in offset order)
FUNCTIONS = [
    ("filter the peer addresses", r"4node8node_ips7NodeIps8filtered17h", 0x5b2b150, 779, [
        ("spec_from_iter..SpecFromIter$LT$T$C$I$GT$$GT$9from_iter", PLT32, 0x5b7bc60),
        ("4node3map5build", PLT32, 0x4dbfa80),
        text("Lanon.", 0x93ebb7, b"firewall_filtered_get_fln"), hashing.data("Lanon.", 0x64bcaa0, site(79, 30)),
        ("4node8firewall5scope", PLT32, 0x4f10660), ("6StringNtNt", PC32, 0x5ab74f0),
        ("alloc..vec..Vec$LT$T$C$A$GT$$u20$as$u20$core..fmt..Debug$GT$3fmt", PC32, 0x5b3e880),
        hashing.data("Lanon.", 0x93ebd0, message), hashing.limited("Display", 0x582a220),
        hashing.data("Lanon.", 0x43b857, hashing.template(2)), hashing.data("Lanon.", 0x64bcab8, site(77, 13)),
        ("5rules3log", GOTPCREL, hashing.LOG), FREE, FREE, FREE, FREE,
        ("drop_in_place$LT$node..map..L1Map$LT$", PLT32, 0x5b0d780), SET_DROP, SET_DROP,
        ("drop_in_place$LT$alloc..collections..btree..map..BTreeMap$LT$u64$C$", PLT32, 0x5247710), RESUME, CLEANUP]),
    ("collect the addresses the firewall lets through",
     r"vec\.\.spec_from_iter\.\.SpecFromIter\$LT\$T\$C\$I\$GT\$\$GT\$9from_iter17h", 0x5b7bc60, 1918, [
        DYING, *CHECK, hashing.ALLOC, *CHECK, DYING, *CHECK,
        ("RawVecInner$LT$A$GT$7reserve21do_reserve_and_handle", PLT32, 0x5963a10), FREE, DYING, FREE, DYING,
        ("7raw_vec12handle_error", GOTPCREL, hashing.VEC_ERROR), ITER_DROP, FREE, RESUME, CLEANUP, ITER_DROP, RESUME,
        CLEANUP]),
]


def build(units=UNITS, edit=lambda source: source):
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        tmp = Path(tmp)
        for source in (HERE / "source").iterdir():
            content = source.read_text()
            (tmp / source.name).write_text(edit(content) if source.name == "node.rs" else content)
        for args in (prior.UPSTREAM, [units if a == UNITS else a for a in NODE]):
            subprocess.run(args, check=True, cwd=tmp)
        return [Leaf(f.read_bytes()) for f in sorted((tmp / "out").glob("*.rcgu.o"))]


def rebuild(target):
    objects = build()
    records, code = [], b""
    for unit in FUNCTIONS:
        record, body = hashing.analyze(target, objects, *unit)
        records.append(record | {"source_offset": len(code)})
        code += body
    return records, code


def control(label, **options):
    """The collector must then have another size."""
    _, pattern, _, size, _ = FUNCTIONS[1]
    objects = build(**options)
    check(not hashing.instances(objects, pattern, size), ("control reproduces the collector", label))
    sizes = sorted({n for obj in objects for name, kind, index, value, n in obj.syms
                    if kind == 2 and index and value == 0 and hashing.re.search(pattern, name)})
    return dict(control=label, collector_sizes=sizes)


def alone(source):
    """Without the second user of the lock scope."""
    line = "    black_box(users::admits as fn(_, _, _, _) -> _);\n"
    check(source.count(line) == 1, "one second user")
    return source.replace(line, "")


def main():
    (ROOT / "work").mkdir(exist_ok=True)
    target = Target()
    known = prior.facts(target)
    del known["locations"]
    records, code = rebuild(target)
    check((records, code) == rebuild(target), "two fresh builds")
    controls = [control("sixteen codegen units", units="-Ccodegen-units=16"),
                control("no second user of the lock scope", edit=alone)]
    result = dict(target_sha256=SHA, builds=[prior.UPSTREAM, NODE],
                  source_sha256={p.name: sha(p.read_bytes()) for p in sorted((HERE / "source").iterdir())},
                  **known, controls=controls, records=records)
    for name, content in (("records.json", json.dumps(result, indent=1, sort_keys=True)), ("rebuilt.hex", code.hex())):
        if sys.argv[1:] == ["--write"]:
            (HERE / name).write_text(content+"\n")
        check((HERE / name).read_text() == content+"\n", name)
    for r in records:
        c = r["comparison"]
        print(hex(r["start"]), r["role"], c["bytes"], "bytes,", c["raw_equal_bytes"], "raw,",
              len(r["relocations"]), "edges")
    total = sum(r["end"]-r["start"] for r in records)
    print(f"PASS #115 peer address filter, {len(records)} FDEs, {total} bytes, {total} corruption controls, "
          "two builds, two build controls differ")


if __name__ == "__main__":
    main()
