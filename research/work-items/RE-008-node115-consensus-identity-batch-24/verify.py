"""RE-008 #3926. Rebuild the payload serializer and the timeout certificate, and compare whole #115 FDEs."""
import importlib.util
import json
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location(
    "hashing", HERE.parent / "RE-008-node115-consensus-identity-batch-23/verify.py")
hashing = importlib.util.module_from_spec(spec)
spec.loader.exec_module(hashing)
prior = hashing.prior
from verify import Object, Target, SHA, ROOT, check, sha

PC32, PLT32, GOTPCREL = prior.PC32, prior.PLT32, prior.GOTPCREL
REALLOC, SORT, QUORUM = 0x64df588, 0x64e88e0, 0x64e8780
prior.SLOTS = {slot: prior.SLOTS[slot] for slot in (
    prior.MALLOC, prior.SDALLOCX, prior.ALLOC_ERROR, prior.ABORT, prior.STAKES, hashing.VEC_ERROR)}
prior.SLOTS |= {prior.UNWRAP: 0x1680c10, REALLOC: 0x635a7a0, SORT: 0x4f3ada0, QUORUM: 0x595bc40}
SINK = [a.replace("rules", "sink") for a in prior.UPSTREAM]
NODE = prior.NODE[:-1]+["--extern=sink=out/libsink.rlib", "node.rs"]

FREE, COPY, RESUME, CLEANUP = prior.FREE, prior.COPY, prior.RESUME, prior.CLEANUP
ALLOC, STAKES = hashing.ALLOC, hashing.STAKES
VEC_ERROR = ("7raw_vec12handle_error", GOTPCREL, hashing.VEC_ERROR)
RESERVE = ("RawVecInner$LT$A$GT$7reserve21do_reserve_and_handle", PLT32, 0x5963a10)
TIMEOUTS = ("drop_in_place$LT$$u5b$rules..Signed$LT$rules..TimeoutBody$GT$$u5d$$GT$", PLT32, 0x5945290)
SET_DROP = ("btree..map..BTreeMap$LT$K$C$V$C$A$GT$$u20$as$u20$core..ops..drop..Drop$GT$4drop", PLT32, 0x5242510)
STEP = ("4node3map4step", PLT32, 0x51354a0)
DYING = "IntoIter$LT$K$C$V$C$A$GT$10dying_next"


def encoder(kind, dest):
    return f"$LT$rules..{kind}$u20$as$u20$node..codec..Encode$GT$6encode", PLT32, dest


def branches(addend):
    """Two five-way tables in one section: the counting pass, then the writing pass."""
    return hashing.data(".rodata._ZN4node5codec6encode", 0x935c44, hashing.table(0x5823db0, 10), addend)


def location(target, obj, index, at, dest, body):
    """The panic location names the same path, line and column."""
    record = prior.LOCATION[1]
    check(obj.body(index)[at:at+24] == record == target.read(".data.rel.ro", dest, 24), "location")
    (_, _, add, _, path, value), = [r for r in obj.relocs(index) if r[0] == at]
    check(obj.body(path)[value+add:value+add+len(prior.MAP_RS)] == prior.MAP_RS ==
          target.read(".rodata", target.relative[dest], len(prior.MAP_RS)), "location path")


# (role, symbol pattern, #115 address, size, one edge per relocation in offset order)
FUNCTIONS = [
    ("serialize a signed payload", r"4node5codec6encode17h", 0x5823db0, 1073, [
        branches(-4), encoder("Block", 0x5967290), ("4node5codec6varint", PLT32, 0x5822b90),
        encoder("TimeoutPayload", 0x5967e80), encoder("Status", 0x5b56070), ALLOC, branches(16),
        encoder("Vote", 0x5966cd0), branches(16), encoder("Block", 0x5967060),
        ("sink..VecWriter$u20$as$u20$node..codec..PeerWriter$GT$4peer", PLT32, 0x5b5b360),
        encoder("TimeoutPayload", 0x5967d90), encoder("Status", 0x5b561e0), encoder("Vote", 0x5966b90), FREE,
        *[RESERVE]*5, VEC_ERROR, VEC_ERROR, FREE, RESUME]),
    ("check a timeout certificate", r"rules\.\.Tc\$u20\$as\$u20\$node\.\.timeout\.\.Validate\$GT\$8validate17h",
     0x5960390, 1304, [
        STAKES, ("4node7timeout7signers", PLT32, 0x4dffc40), STEP, STEP,
        ("5rules10Validators6quorum", GOTPCREL, QUORUM),
        ("rules..Qc$u20$as$u20$node..timeout..Validate$GT$8validate", PLT32, 0x595fd20),
        ("4node3map7entries", PLT32, 0x4da8e80), ("4node7timeout91Map", PLT32, 0x564b510), SET_DROP,
        (DYING, PLT32, 0x51dc470), SET_DROP, RESUME, CLEANUP]),
    ("build a timeout certificate", r"4node7timeout7certify17h", 0x5960010, 881, [
        ("alloc..vec..Vec$LT$T$C$A$GT$$u20$as$u20$core..ops..drop..Drop$GT$4drop", PLT32, 0x5b4e8d0), FREE,
        prior.tree(0x521b8a0), prior.ring(0x584f6c0),
        ("16in_place_collect18from_iter_in_place", PLT32, 0x59615d0), ("4node3map5build", PLT32, 0x4dbf950), COPY,
        hashing.data("anon.", 0x64a3eb8, location), ("6option13unwrap_failed", GOTPCREL, prior.UNWRAP), FREE, RESUME,
        ("drop_in_place$LT$rules..Qc$GT$", PLT32, 0x5953240),
        ("drop_in_place$LT$alloc..vec..Vec$LT$rules..Signed$LT$rules..TimeoutBody$GT$$GT$$GT$", PLT32, 0x5947390),
        RESUME, CLEANUP]),
    ("build a signature map from entries", r"4node3map5build17h", 0x4dbf950, 289, [
        ("3vec16Vec$LT$T$C$A$GT$8dedup_by", PLT32, 0x5b2e330),
        ("BTreeMap$LT$K$C$V$GT$$u20$as$u20$core..iter..traits..collect..FromIterator", PLT32, 0x5164930),
        ("VecDeque$LT$T$C$A$GT$9shrink_to", PLT32, 0x5808d90),
        ("smallsort25insertion_sort_shift_left", PLT32, 0x53ea3d0),
        ("6stable14driftsort_main", GOTPCREL, SORT), FREE, RESUME]),
    ("collect signature entries in place", r"16in_place_collect18from_iter_in_place17h", 0x59615d0, 777, [
        COPY, FREE, (DYING, PLT32, 0x51dda90), TIMEOUTS, FREE, ("_rjem_realloc", GOTPCREL, REALLOC), TIMEOUTS,
        ("18handle_alloc_error", GOTPCREL, prior.ALLOC_ERROR), FREE,
        ("alloc..vec..into_iter..IntoIter$LT$T$C$A$GT$$u20$as$u20$core..ops..drop..Drop$GT$4drop", PLT32, 0x59504c0),
        RESUME, CLEANUP]),
    ("drop the remaining signed timeouts",
     r"vec\.\.into_iter\.\.IntoIter\$LT\$T\$C\$A\$GT\$\$u20\$as\$u20\$core\.\.ops\.\.drop\.\.Drop\$GT\$4drop17h",
     0x59504c0, 121, [TIMEOUTS, FREE, FREE, RESUME]),
    ("keep the last entry of equal signers", r"3vec16Vec\$LT\$T\$C\$A\$GT\$8dedup_by17h", 0x5b2e330, 639, []),
]


class Leaf(Object):
    """A function that refers to nothing has no relocation section."""
    def relocs(self, index):
        return super().relocs(index) if any(h[1] == 4 and h[7] == index for h in self.h) else []


def build(edit=lambda name, source: source):
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        tmp = Path(tmp)
        for source in (HERE / "source").iterdir():
            (tmp / source.name).write_text(edit(source.name, source.read_text()))
        for args in (prior.UPSTREAM, SINK, NODE):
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


def control(target, old, new, start):
    """Edit one line of the model. The function at `start` must then differ from #115."""
    def edit(name, source):
        if name != "node.rs":
            return source
        check(source.count(old) == 1, old)
        return source.replace(old, new)
    unit, = [f for f in FUNCTIONS if f[2] == start]
    objects = build(edit)
    found = [(obj, index, n) for obj in objects for name, kind, index, value, n in obj.syms
             if kind == 2 and index and value == 0 and re.search(unit[1], name)]
    if len(found) == 1 and found[0][2] == unit[3]:
        obj, index, _ = found[0]
        ours, theirs = bytearray(obj.body(index)), bytearray(target.body(start))
        for off, *_ in obj.relocs(index):
            ours[off:off+4] = theirs[off:off+4] = bytes(4)
        check(ours != theirs, "control reproduces the target")
    return dict(edit=[old, new], function=hex(start), sizes=sorted(n for *_, n in found))


LOCAL_SINK = """pub struct VecWriter { pub inner: Vec<u8> }
    impl VecWriter { pub fn with_capacity(n: usize) -> VecWriter { VecWriter { inner: Vec::with_capacity(n) } } }"""


def main():
    (ROOT / "work").mkdir(exist_ok=True)
    target = Target()
    known = prior.facts(target)
    del known["locations"]
    records, code = rebuild(target)
    check((records, code) == rebuild(target), "two fresh builds")
    controls = [control(target, "use sink::VecWriter;", LOCAL_SINK, 0x5823db0),
                control(target, "    #[cold]\n", "", 0x4dbf950),
                control(target, "std::mem::swap(later, kept);", "", 0x5b2e330)]
    result = dict(target_sha256=SHA, builds=[prior.UPSTREAM, SINK, NODE],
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
    print(f"PASS #115 payload serializer and timeout certificate, {len(records)} FDEs, {total} bytes, "
          f"{total} corruption controls, two builds, three source controls differ")


if __name__ == "__main__":
    main()
