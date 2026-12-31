"""RE-008 #3926. Rebuild the consensus broadcast and the peer sender, and compare whole #115 FDEs."""
import importlib.util
import json
from pathlib import Path
import shutil
import struct
import sys

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location(
    "spawner", HERE.parent / "RE-008-node115-consensus-identity-batch-19/verify.py")
base = importlib.util.module_from_spec(spec)
spec.loader.exec_module(base)
from verify import Object, Target, SHA, ROOT, check, sha

PC32, PLT32, GOTPCREL, COPY, RESUME, CLEANUP, data = (
    base.PC32, base.PLT32, base.GOTPCREL, base.COPY, base.RESUME, base.CLEANUP, base.data)
FLAGS = base.FLAGS+["-Ldependency=out", "-Cembed-bitcode=yes", "--out-dir=out"]
base.HERE = HERE
# The consensus code is a library crate. Its shared generic functions are then reached through the GOT.
base.BUILDS = {"out": [
    FLAGS+["-Ccodegen-units=1", "--crate-type=rlib", "--crate-name=messages", "messages.rs"],
    FLAGS+["-Ccodegen-units=5", "--crate-type=rlib", "--crate-name=node", "--extern=messages=out/libmessages.rlib",
           "node.rs"],
    FLAGS+["-Ccodegen-units=1", "-Clto=thin", "--crate-type=bin", "--crate-name=main", "-Csave-temps",
           "--extern=node=out/libnode.rlib", "-Clink-arg=-Wl,--unresolved-symbols=ignore-all", "main.rs"]]}
SERVER = "node/src/consensus/server.rs"
MALLOC, SDALLOCX, ALLOC_ERROR, ABORT, FORMAT, KIND = 0x64df480, 0x64df4a0, 0x64df490, 0x64e02e8, 0x64df6e8, 0x64ebcd0
DROP_SLOW, MOVE = 0x64e4cb8, 0x64df568
base.SLOTS = {MALLOC: 0x6355830, SDALLOCX: 0x635de30, ALLOC_ERROR: 0x141e251, 0x64df4c0: 0x1680cab,
              FORMAT: 0x141e3a0, ABORT: 0x5c9b050, KIND: 0x581fd50, DROP_SLOW: 0x5a8e7c0}
base.LOCATIONS = {0x64b9050: (SERVER, 472, 31), 0x64b8ee8: (SERVER, 459, 35)}
# Read-only text, compared in #115 and in the rebuilt object.
DATA = {0x449289: b"\x14consensus broadcast \xc0\0", 0x93b84a: b"broadcast",
        0x449fbe: b"\x0fconsensus send \xc0\0", 0x93b707: b"send_to_destination"}

ABORTS = ("7process5abort", GOTPCREL, ABORT)
ALLOC, FREE = ("_rjem_malloc", GOTPCREL, MALLOC), ("_rjem_sdallocx", GOTPCREL, SDALLOCX)
NO_MEMORY = ("18handle_alloc_error", GOTPCREL, ALLOC_ERROR)
MESSAGE = ("drop_in_place$LT$messages..Message$GT$", PLT32, 0x5a4bfb0)
TASK = ("drop_in_place$LT$messages..Task$GT$", PLT32, 0x5a4c620)
PUSH = ("list11Tx$LT$T$GT$4push", PLT32, 0x581b6b0)
NAME = ("Kind$u20$as$u20$core..fmt..Display$GT$3fmt", GOTPCREL, KIND)
FORMATTED = ("6format12format_inner", GOTPCREL, FORMAT)

base.FUNCTIONS = [
    ("out", "send a message to every peer", r"4node4Node9broadcast17h", 0x5a7f3a0, 840, [
        NAME, data(0x449289), FORMATTED, COPY, ("7network6encode", PLT32, 0x58610b0), ALLOC, ALLOC,
        ("memmove", GOTPCREL, MOVE), PUSH, TASK, data(0x93b84a), data(0x64b9050),
        ("7network4Lock5scope", PLT32, 0x4f14910), FREE, ABORTS, NO_MEMORY, NO_MEMORY, MESSAGE, MESSAGE,
        ("Arc$LT$T$C$A$GT$9drop_slow", GOTPCREL, DROP_SLOW), CLEANUP, FREE, MESSAGE, FREE, RESUME, CLEANUP]),
    ("out", "send a message to one peer", r"4node4Node4send17h", 0x5a7c4d0, 765, [
        NAME, data(0x449fbe), FORMATTED, COPY, data(0x93b707), data(0x64b8ee8),
        ("7network4Lock5scope", PLT32, 0x4f1f550), MESSAGE, ALLOC, COPY, PUSH, TASK, FREE, ABORTS, NO_MEMORY,
        MESSAGE, MESSAGE, CLEANUP, MESSAGE, FREE, RESUME, CLEANUP]),
]
LITERAL = """        let shared = Box::new(Shared {
            strong: AtomicUsize::new(1),
            weak: AtomicUsize::new(1),
            data: encode(message, blocking, label),
        });
        unsafe { Arc::from_raw(&raw const (*Box::into_raw(shared)).data) }
"""
PLAIN = "        Arc::new(encode(message, blocking, label))\n"


def imported(target, slot):
    """Name of the function a GOT slot imports."""
    table, dynsym, names = (target.sections[n] for n in (".rela.dyn", ".dynsym", ".dynstr"))
    symbol, = [info >> 32 for va, info, _ in struct.iter_unpack(
        "<QQq", target.image[table["offset"]:table["offset"]+table["size"]]) if va == slot and info & 0xffffffff == 6]
    at = names["offset"]+struct.unpack_from("<I", target.image, dynsym["offset"]+24*symbol)[0]
    return target.image[at:target.image.index(b"\0", at)].decode()


def functions(blobs, pattern):
    """Every definition of a function, as (object, section index, size)."""
    return [(obj, index, size) for obj in map(Object, blobs) for name, kind, index, value, size in obj.syms
            if kind == 2 and index and value == 0 and base.re.search(pattern, name)]


def texts(target, blobs):
    """The text behind each operand is the same in #115 and in the rebuilt object."""
    seen = set()
    for _, role, pattern, _, size, edges in base.FUNCTIONS:
        (obj, index, found), = functions(blobs, pattern)
        check(found == size, role)
        for (_, _, dest), (_, _, _, _, section, at) in zip(edges, obj.relocs(index), strict=True):
            if dest in DATA:
                want = DATA[dest]
                check(target.read(".rodata", dest, len(want)) == want
                      and obj.body(section)[at:at+len(want)] == want, f"text {dest:#x}")
                seen.add(dest)
    check(seen == set(DATA), "all texts")


def control():
    """With a plain `Arc::new` the broadcast must differ, while the sender does not depend on it."""
    source = (HERE / "source/node.rs").read_text()
    check(source.count(LITERAL) == 1, "one literal")
    kept = shutil.copy

    def edited(path, to):
        kept(path, to)
        if path.name == "node.rs":
            (to / path.name).write_text(source.replace(LITERAL, PLAIN))
    shutil.copy = edited
    try:
        blobs = base.build()["out"]
    finally:
        shutil.copy = kept
    (_, _, size), = functions(blobs, base.FUNCTIONS[0][2])
    check(size != base.FUNCTIONS[0][4], "Arc::new")
    return dict(edit=[LITERAL, PLAIN], broadcast_size=size)


def main():
    (ROOT / "work").mkdir(exist_ok=True)
    target = Target()
    known = base.facts(target)
    check(imported(target, MOVE) == "memmove", "memmove import")
    known["imports"][hex(MOVE)] = "memmove"
    records, code = base.rebuild(target)
    check((records, code) == base.rebuild(target), "two fresh builds")
    texts(target, base.build()["out"])
    result = dict(target_sha256=SHA, vendors=base.VENDORS, manifest=base.MANIFEST, builds=base.BUILDS,
                  source_sha256={p.name: sha(p.read_bytes()) for p in sorted((HERE / "source").iterdir())},
                  **known, data={hex(k): v.hex() for k, v in DATA.items()}, control=control(), records=records)
    for name, text in (("records.json", json.dumps(result, indent=1, sort_keys=True)), ("rebuilt.hex", code.hex())):
        if sys.argv[1:] == ["--write"]:
            (HERE / name).write_text(text+"\n")
        check((HERE / name).read_text() == text+"\n", name)
    for r in records:
        c = r["comparison"]
        print(hex(r["start"]), r["role"], c["bytes"], "bytes,", c["raw_equal_bytes"], "raw,",
              len(r["relocations"]), "edges")
    total = sum(r["end"]-r["start"] for r in records)
    print(f"PASS #115 broadcast and peer sender, {len(records)} FDEs, {total} bytes, "
          f"{total} corruption controls, two builds, source control differs")


if __name__ == "__main__":
    main()
