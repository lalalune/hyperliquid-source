"""RE-008 #3926. Verify #115 TC producer dispatch at ELF virtual addresses."""
import json
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.with_name("RE-008-node115-consensus-signing-bindings")))
from verify import Object, Target, ROOT, SHA, sha, check, compare, MD

SOURCE = ROOT / "src/node115-consensus/src/tc_dispatch.rs"
FLAGS = ["rustc", "+1.95.0", "--target=x86_64-unknown-linux-gnu", "--edition=2021",
         "-Copt-level=3", "-Coverflow-checks=yes", "-Ccodegen-units=1", "-Crelocation-model=pie"]
BUILD = FLAGS + ["--crate-type=rlib", "--emit=obj", "-o", "dispatch.o", "probe.rs"]
START = 0x564b510
END = 0x564b5e4
CALLER = 0x5960390
CALL = 0x5960785
EDGES = [("join", 0x5aac2c0), ("flat", 0x5b3dde0)]


def build(test):
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        path = Path(tmp)
        for file in (SOURCE, HERE / "probe.rs"):
            shutil.copyfile(file, path / file.name)
        subprocess.run(BUILD, cwd=path, check=True)
        if test:
            subprocess.run(FLAGS + ["--test", "probe.rs", "-o", "cases"], cwd=path, check=True)
            subprocess.run(["./cases"], cwd=path, check=True)
        return (path / "dispatch.o").read_bytes()


def direct(code, start, site):
    ins = next(i for i in MD.disasm(code, start) if i.address == site)
    check(ins.mnemonic == "call" and ins.size == 5 and ins.bytes[0] == 0xe8, "call boundary")
    return site + 5 + struct.unpack("<i", ins.bytes[1:])[0]


def verify(obj, target):
    actual = target.body(START)
    check(target.ends[START] == END, "TC dispatch extent")
    closure = json.loads((HERE.with_name("RE-008-node115-consensus-closure") / "records.json").read_text())
    row, = [r for r in closure["business_fdes"] if int(r["start_va"], 16) == START]
    check(sha(actual) == row["sha256"] and row["size"] == len(actual), "closure")
    caller = target.body(CALLER)
    check(direct(caller, CALLER, CALL) == START, "TC outer call")
    symbol, section = obj.function("11tc_dispatch8dispatch", len(actual))
    code = obj.body(section)
    relocations, edges = [], []
    linked = bytearray(code)
    for (role, dest), (off, kind, add, sym, index, value) in zip(EDGES, obj.relocs(section), strict=True):
        check((kind, add, value) == (4, -4, 0) and index != 0, "local PLT32")
        check("Observe" in sym and "Backend" in sym and "4"+role+"17h" in sym, "backend role")
        check(obj.names[index] == ".text."+sym, "callee section")
        check(direct(actual, START, START+off-1) == dest, "target helper")
        check(code[off-1] == 0xe8 and code[off:off+4] == bytes(4), "source call")
        struct.pack_into("<i", linked, off, dest + add - START - off)
        relocations.append(dict(offset=off, width=4, type=kind, addend=add))
        edges.append(dict(role=role, symbol=sym, site=START+off-1, destination=dest,
                          end=target.ends[dest], target_body_sha256=sha(target.body(dest))))
    result = compare(code, actual, relocations)
    check(result["relocation_qualified"] and linked == actual, "relocated body")
    for off in (15, 70):  # flag initializer and JE polarity
        mutated = bytearray(actual)
        mutated[off] ^= 1
        check(not compare(code, mutated, relocations)["relocation_qualified"], "branch or flag")
    for edge, reloc in zip(edges, relocations, strict=True):
        mutated = bytearray(actual)
        mutated[reloc["offset"]] ^= 1
        check(compare(code, mutated, relocations)["relocation_qualified"], "masked control")
        check(direct(mutated, START, edge["site"]) != edge["destination"], "wrong backend")
    record = dict(name="Consensus TC parallel producer dispatch (0x564b510)", start=START, end=END,
                  bounds="Complete #115 FDE called at 0x5960785 and whole Rust dispatch section, two opaque backend calls",
                  source_symbol=symbol, source_offset=0, source_body_sha256=sha(code), source_length=len(code),
                  target_body_sha256=sha(actual), prediction_sha256=sha(linked), comparison=result,
                  relocations=relocations, edges=edges)
    return dict(target_sha256=SHA, build=BUILD, source_sha256=sha(SOURCE.read_bytes()),
                object_sha256=sha(obj.data), caller=dict(start=CALLER, call=CALL, sha256=sha(caller)),
                records=[record]), code


def main():
    (ROOT / "work").mkdir(exist_ok=True)
    obj = build(True)
    check(obj == build(False), "two fresh objects")
    data, code = verify(Object(obj), Target())
    for name, result in (("records.json", json.dumps(data, indent=2, sort_keys=True)), ("rebuilt.hex", code.hex())):
        path = HERE / name
        if sys.argv[1:] == ["--write"]:
            path.write_text(result + "\n")
        check(path.read_bytes() == (result + "\n").encode(), name)
    print(data["records"][0]["comparison"])
    print("PASS #115 TC dispatch, two builds, incoming edge, both calls, flag and branch controls")


if __name__ == "__main__":
    main()
