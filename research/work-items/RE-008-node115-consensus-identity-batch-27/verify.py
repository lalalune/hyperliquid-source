"""RE-008 #3926. Rebuild the consensus latency sampler, and compare the whole #115 FDE."""
import importlib.util
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location(
    "hashing", HERE.parent / "RE-008-node115-consensus-identity-batch-23/verify.py")
hashing = importlib.util.module_from_spec(spec)
spec.loader.exec_module(hashing)
prior = hashing.prior
from verify import Target, SHA, ROOT, check, sha

PC32, PLT32, GOTPCREL = prior.PC32, prior.PLT32, prior.GOTPCREL
FORMAT, CHOICE, RECORD = 0x64df6e8, 0x64e1028, 0x64e1010
prior.HERE = HERE
prior.SLOTS = {prior.MALLOC: 0x6355830, prior.SDALLOCX: 0x635de30, hashing.VEC_ERROR: 0x141e264,
               FORMAT: 0x141e3a0, CHOICE: 0x1562120, RECORD: 0x1547530}
PATH = b"node/src/consensus/latency_samplers.rs"
START, SIZE = 0x57e73d0, 837
FREE, ALLOC = prior.FREE, hashing.ALLOC
VEC_ERROR = ("7raw_vec12handle_error", GOTPCREL, hashing.VEC_ERROR)
FORMAT_CALL = ("3fmt6format12format_inner", GOTPCREL, FORMAT)


def site(target, obj, index, at, dest, body):
    """The call's line in #115. The model's own path and line differ and are not compared."""
    record = struct.pack("<QQII", 0, len(PATH), 38, 21)
    check(target.read(".data.rel.ro", dest, 24) == record, "location")
    check(target.read(".rodata", target.relative[dest], len(PATH)) == PATH, "location path")


def text(dest, literal):
    return hashing.data("Lanon.", dest, hashing.text(literal))


# (role, symbol pattern, #115 address, size, one edge per relocation in offset order)
UNIT = ("record a latency sample", r"4node16latency_samplers15LatencySamplers6record17h", START, SIZE, [
    hashing.data(".rodata._ZN4node16latency_samplers", 0x9359e4, hashing.table(START, 6)),
    ("RF$T$u20$as$u20$core..fmt..Debug$GT$3fmt", PC32, 0x5941c60),
    text(0x44bf7c, b"\x12HandleStateInput::\xc0\0"), FORMAT_CALL, ALLOC, ALLOC, ALLOC,
    text(0x936302, b"WallClockBlockGa"), ALLOC, text(0x9362ee, b"HandleAllStateIn"), ALLOC,
    ("6StringNtNt", PC32, 0x57b97a0), text(0x432ed3, b"\nconsensus/\xc0\0"), FORMAT_CALL,
    ("4node3map18L1Map$LT$K$C$V$GT$5entry", PLT32, 0x4dcca20),
    ("4node3map18Entry$LT$K$C$V$GT$14or_insert_with", PLT32, 0x4da64e0), ("5rules6one_in", GOTPCREL, CHOICE),
    hashing.data("Lanon.", 0x64b0c90, site), ("5rules7Sampler6record", GOTPCREL, RECORD),
    FREE, FREE, *[VEC_ERROR]*4, FREE, FREE, prior.RESUME])


def control():
    """With the tuple bound by value the sample moves to a register, and the function must differ."""
    source = (HERE / "source/node.rs").read_text(encoding="utf-8")
    old, new = "= match &sample {", "= match sample {"
    check(source.count(old) == 1, "one match")
    kept = prior.shutil.copy

    def edited(path, to):
        kept(path, to)
        if path.name == "node.rs":
            (to / path.name).write_text(source.replace(old, new), encoding="utf-8")
    prior.shutil.copy = edited
    try:
        objects = prior.build()
    finally:
        prior.shutil.copy = kept
    sizes = [n for obj in objects for name, kind, index, value, n in obj.syms
             if kind == 2 and index and value == 0 and hashing.re.search(UNIT[1], name)]
    check(len(sizes) == 1 and sizes[0] != SIZE, "match by value")
    return dict(edit=[old, new], size=sizes[0])


def main():
    (ROOT / "work").mkdir(exist_ok=True)
    target = Target()
    known = prior.facts(target)
    del known["locations"]
    record, code = hashing.analyze(target, prior.build(), *UNIT)
    check((record, code) == hashing.analyze(target, prior.build(), *UNIT), "two fresh builds")
    result = dict(target_sha256=SHA, builds=[prior.UPSTREAM, prior.NODE],
                  source_sha256={p.name: sha(p.read_bytes()) for p in sorted((HERE / "source").iterdir())},
                  **known, control=control(), records=[record | {"source_offset": 0}])
    for name, content in (("records.json", json.dumps(result, indent=1)), ("rebuilt.hex", code.hex())):
        if sys.argv[1:] == ["--write"]:
            (HERE / name).write_text(content+"\n", encoding="utf-8")
        check((HERE / name).read_text(encoding="utf-8") == content+"\n", name)
    raw = record["comparison"]["raw_equal_bytes"]
    print(f"PASS #115 latency sampler {START:#x}, {SIZE} bytes, {raw} raw, {len(record['relocations'])} edges, "
          f"{SIZE} corruption controls, two builds, source control differs")


if __name__ == "__main__":
    main()
