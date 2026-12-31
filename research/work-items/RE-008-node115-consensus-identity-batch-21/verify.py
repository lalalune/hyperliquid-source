"""RE-008 #3926. Rebuild seven consensus state and certificate functions, and compare whole #115 FDEs."""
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
    "spawner", HERE.parent / "RE-008-node115-consensus-identity-batch-19/verify.py")
base = importlib.util.module_from_spec(spec)
spec.loader.exec_module(base)
from verify import Object, Target, SHA, ROOT, check, sha

PC32, PLT32, GOTPCREL = base.PC32, base.PLT32, base.GOTPCREL
_SYSROOT = subprocess.check_output(["rustc", "+1.95.0", "--print", "sysroot"], text=True).strip()
_COMMIT = re.search(r"commit-hash: (\S+)", subprocess.check_output(["rustc", "+1.95.0", "-vV"], text=True))[1]
# With rust-src installed rustc names inlined std code by its local path; map it back to the /rustc/<commit> name of #115.
REMAP = f"--remap-path-prefix={_SYSROOT}/lib/rustlib/src/rust=/rustc/{_COMMIT}"
RUSTC = ["rustc", "+1.95.0", "--edition=2021", "-Copt-level=3", "-Coverflow-checks=yes", "-Clto=thin"]
UPSTREAM = RUSTC+["-Ccodegen-units=1", "--crate-type=rlib", "--crate-name=rules", "--out-dir=out", "rules.rs"]
NODE = RUSTC+["--crate-type=bin", "--crate-name=node", "-Csave-temps", "-Ccodegen-units=16",
              "--extern=rules=out/librules.rlib", "-Clink-arg=-Wl,--unresolved-symbols=ignore-all",
              "--out-dir=out", "node.rs"]
MEMCMP, MEMCPY, MALLOC, SDALLOCX = 0x64dfb50, 0x64df508, 0x64df480, 0x64df4a0
ALLOC_ERROR, ABORT, UNWRAP = 0x64df490, 0x64df4c0, 0x64df830
PROPOSER, STAKES, JAILED, NOW, ENCODE, GROW = 0x64e86f0, 0x64e64b0, 0x64e8738, 0x64e0a68, 0x64e86f8, 0x64e86d8
# GOT slot: function named by its relative relocation.
SLOTS = {MALLOC: 0x6355830, SDALLOCX: 0x635de30, ALLOC_ERROR: 0x141e251, ABORT: 0x1680cab, UNWRAP: 0x1680c10,
         PROPOSER: 0x595cb30, STAKES: 0x595e5c0, JAILED: 0x595c3a0, NOW: 0x15064f0, ENCODE: 0x38d8980,
         GROW: 0x59631f0}
IMPORTS = {MEMCMP: b"memcmp", MEMCPY: b"memcpy"}
MAP_RS = b"/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/alloc/src/collections/btree/map.rs"
LOCATION = (0x64304c0, struct.pack("<QQII", 0, len(MAP_RS), 306, 46))

FREE = ("_rjem_sdallocx", GOTPCREL, SDALLOCX)
COPY = ("memcpy", GOTPCREL, MEMCPY)
RESUME = ("_Unwind_Resume", PLT32, 0x63f0a50)
CLEANUP = ("panic_in_cleanup", GOTPCREL, ABORT)
NO_ROOT = [("anon.", PC32, LOCATION[0]), ("6option13unwrap_failed", GOTPCREL, UNWRAP)]


def tree(dest):
    return "btree..map..BTreeMap$LT$K$C$V$C$A$GT$$u20$as$u20$core..clone..Clone$GT$5clone13clone_subtree", PLT32, dest


def ring(dest):
    return "vec_deque..VecDeque$LT$T$C$A$GT$$u20$as$u20$core..clone..Clone$GT$5clone", PLT32, dest


QC = [tree(0x2467470), ring(0x24ed2b0), *NO_ROOT]
# (role, symbol pattern, #115 address, size, one edge per relocation in offset order)
FUNCTIONS = [
    ("whether this node proposes the round", r"4node5State11is_proposer17h", 0x2e1b5a0, 269, [
        ("5rules10Validators8proposer", GOTPCREL, PROPOSER), FREE, FREE]),
    ("whether this node has stake in a round", r"4node5State12is_validator17h", 0x2e11140, 427, [
        ("5rules10Validators6stakes", GOTPCREL, STAKES), ("memcmp", GOTPCREL, MEMCMP),
        ("5rules4find", PLT32, 0x57f54e0), FREE, FREE]),
    ("what the timer observes of the state", r"4node5State7observe17h", 0x2e19800, 288, [
        ("5rules10Validators6jailed", GOTPCREL, JAILED), tree(0x245e760), FREE, FREE, *NO_ROOT]),
    ("encode and queue actions", r"4node5State13queue_actions17h", 0x2e08a00, 400, [
        ("5rules3now", GOTPCREL, NOW), ("5rules6encode", GOTPCREL, ENCODE), ("_rjem_malloc", GOTPCREL, MALLOC),
        ("RawVec$LT$T$C$A$GT$8grow_one", GOTPCREL, GROW), COPY,
        ("drop_in_place$LT$rules..ExchangeError$GT$", PLT32, 0x2df6730),
        ("18handle_alloc_error", GOTPCREL, ALLOC_ERROR), ("drop_in_place$LT$rules..Message$GT$", PLT32, 0x2df9a70),
        CLEANUP, FREE, RESUME]),
    ("clone a quorum certificate", r"4node8clone_qc17h", 0x2e153d0, 260, QC),
    ("clone a quorum certificate, second copy", r"4node8clone_qc17h", 0x2e30040, 260, QC),
    ("clone a timeout certificate", r"rules\.\.Tc\$u20\$as\$u20\$core\.\.clone\.\.Clone\$GT\$5clone17h",
     0x2e30150, 592, [tree(0x2467470), ring(0x24ed2b0), tree(0x245d980), ring(0x24ea450), *NO_ROOT, *NO_ROOT,
                      ("drop_in_place$LT$rules..Qc$GT$", PLT32, 0x2df8ec0), RESUME, CLEANUP]),
]


def build(units=16):
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        tmp = Path(tmp)
        for source in (HERE / "source").iterdir():
            shutil.copy(source, tmp)
        for args in (UPSTREAM, NODE):
            subprocess.run([a.replace("units=16", f"units={units}") for a in args[:2]] + [REMAP] + [a.replace("units=16", f"units={units}") for a in args[2:]], check=True, cwd=tmp)
        return [Object(f.read_bytes()) for f in sorted((tmp / "out").glob("*.rcgu.o"))]


def facts(target):
    """GOT slots, the two libc imports and the panic location behind the operands."""
    for slot, dest in SLOTS.items():
        check(target.relative[slot] == dest, f"slot {slot:#x}")
    table, dynsym, names = (target.sections[n] for n in (".rela.dyn", ".dynsym", ".dynstr"))
    rows = {va: info for va, info, _ in struct.iter_unpack(
        "<QQq", target.image[table["offset"]:table["offset"]+table["size"]]) if va in IMPORTS}
    for slot, name in IMPORTS.items():
        check(rows[slot] & 0xffffffff == 6, "GLOB_DAT")
        at = names["offset"]+struct.unpack_from("<I", target.image, dynsym["offset"]+24*(rows[slot] >> 32))[0]
        check(target.image[at:at+len(name)+1] == name+b"\0", "import name")
    va, record = LOCATION
    check(target.read(".data.rel.ro", va, 24) == record, "location")
    check(target.read(".rodata", target.relative[va], len(MAP_RS)) == MAP_RS, "location path")
    return dict(got={hex(k): hex(v) for k, v in SLOTS.items()},
                imports={hex(k): v.decode() for k, v in IMPORTS.items()},
                locations={hex(va): "library/alloc/src/collections/btree/map.rs:306:46"})


def source_location(objects, rows):
    """Each rebuilt panic location has the same path, line and column as the target's.
    ThinLTO may define it in another unit, so look the symbol up by name in all of them."""
    places = [sym for _, typ, _, sym, *_ in rows if typ == PC32]
    for place in places:
        (obj, i, v), = [(obj, i, v) for obj in objects for name, _, i, v, _ in obj.syms if i and name == place]
        check(obj.body(i)[v:v+24] == LOCATION[1], "rebuilt location")
        (_, _, add, _, text, at), = [r for r in obj.relocs(i) if r[0] == v]
        check(obj.body(text)[at+add:at+add+len(MAP_RS)] == MAP_RS, "rebuilt location path")
    return len(places)


def rebuild(target):
    objects = build()
    records, code = [], b""
    for unit in FUNCTIONS:
        record, body = base.analyze(target, objects, *unit)
        _, _, rows = base.pick(objects, unit[1], unit[3])
        check(source_location(objects, rows) == sum(e[1] == PC32 for e in unit[4]), "location edges")
        records.append(record | {"source_offset": len(code)})
        code += body
    return records, code


def control(target):
    """Two codegen units put the error drops beside their callers. Four functions must then differ."""
    objects, same = build(2), []
    for _, pattern, start, size, _ in FUNCTIONS:
        for obj in objects:
            for name, kind, index, value, n in obj.syms:
                if kind == 2 and index and value == 0 and re.search(pattern, name):
                    same.append((hex(start), n == size))
    check([a for a, equal in same if not equal] == ["0x2e1b5a0", "0x2e11140", "0x2e19800", "0x2e08a00"],
          ("two-unit control", same))
    return dict(codegen_units=2, same_size=dict(same))


def main():
    (ROOT / "work").mkdir(exist_ok=True)
    target = Target()
    known = facts(target)
    records, code = rebuild(target)
    check((records, code) == rebuild(target), "two fresh builds")
    result = dict(target_sha256=SHA, builds=[UPSTREAM, NODE],
                  source_sha256={p.name: sha(p.read_bytes()) for p in sorted((HERE / "source").iterdir())},
                  **known, control=control(target), records=records)
    for name, text in (("records.json", json.dumps(result, indent=1, sort_keys=True)), ("rebuilt.hex", code.hex())):
        if sys.argv[1:] == ["--write"]:
            (HERE / name).write_text(text+"\n")
        check((HERE / name).read_text() == text+"\n", name)
    for r in records:
        c = r["comparison"]
        print(hex(r["start"]), r["role"], c["bytes"], "bytes,", c["raw_equal_bytes"], "raw,",
              len(r["relocations"]), "edges")
    total = sum(r["end"]-r["start"] for r in records)
    print(f"PASS #115 consensus state and certificate functions, {len(records)} FDEs, {total} bytes, "
          f"{total} corruption controls, two builds, two-unit control differs in 4")


if __name__ == "__main__":
    main()
