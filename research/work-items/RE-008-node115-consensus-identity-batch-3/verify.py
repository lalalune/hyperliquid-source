"""Static #115 consensus liner comparison. Only compiler tools execute."""
import json
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
COMPILER = HERE.with_name("RE-008-node115-consensus-identity-batch-1") / "compile.py"
sys.path.insert(0, str(HERE.with_name("RE-008-node115-consensus-signing-bindings")))
from verify import Object, Target, SHA, ROOT, MD, compare, check, sha

SOURCE = ROOT / "src/node115-consensus/src/liner.rs"
PATH = "node/src/consensus/liner.rs"
START = 0x4ec7ff0
BUILD = ["rustc", "+1.95.0", "--crate-type=rlib", "--target=x86_64-unknown-linux-gnu",
         "--edition=2021", "-Copt-level=3", "-Coverflow-checks=yes", "-Ccodegen-units=1",
         "-Crelocation-model=pie", "--emit=llvm-bc", "-o", "writers.bc", "root.rs"]
# In object order. See the RE-001 liner analysis for independent native bindings.
EDGES = [(2, "suffix", 0x649dce0), (2, "Display", 0x5616320), (2, "descriptor", 0x435d5c),
         (41, "format_inner", 0x64df6e8), (41, "_rjem_sdallocx", 0x64df4a0),
         (2, "prefix", 0x649dcc8), (41, "slice_error_fail", 0x64df670),
         (41, "_rjem_sdallocx", 0x64df4a0), (4, "_Unwind_Resume", 0x63f0a50)]
GOT = {0x64df6e8: 0x141e3a0, 0x64df4a0: 0x635de30, 0x64df670: 0x16806c0}


def build():
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        path = Path(tmp)
        # Reproduce the observed source coordinates without changing the crate.
        lines = SOURCE.read_text().splitlines(keepends=True)
        line, = [i for i, s in enumerate(lines, 1) if 'format!("{}..{}", &value' in s]
        check(line <= 269, "source line")
        (path / PATH).parent.mkdir(parents=True)
        (path / PATH).write_text("\n" * (269-line) + "".join(lines))
        (path / "root.rs").write_text(f'#[path="{PATH}"] pub mod liner; mod allocator;\n')
        shutil.copyfile(HERE / "allocator.rs", path / "allocator.rs")
        subprocess.run(BUILD, cwd=path, check=True)
        objects = []
        for scheduled in (False, True):
            if scheduled:
                subprocess.run([sys.executable, "-B", HERE / "layout.py"], cwd=path, check=True)
            subprocess.run([sys.executable, "-B", COMPILER, "baseline"], cwd=path, check=True)
            objects.append((path / "writers.o").read_bytes())
        return objects


def check_location(obj, index, target, va, col):
    literal = PATH.encode()
    (off, kind, add, _, string, value), = obj.relocs(index)
    check((off, kind, add, value) == (0, 1, 0, 0), "Location pointer")
    check(obj.body(string).rstrip(b"\0") == literal == target.read(".rodata", 0x43bead, len(literal)), PATH)
    check(target.relative[va] == 0x43bead, "Location relative")
    fields = struct.pack("<QII", len(literal), 269, col)
    check(obj.body(index) == bytes(8)+fields, "source Location")
    check(target.read(".data.rel.ro", va+8, 16) == fields, "target Location")


def compare_liner(target, builds):
    before, obj = map(Object, builds)
    actual = target.body(START)
    check(len(actual) == 375, "liner FDE")
    prior = HERE.with_name("RE-001-node115-consensus-liner-abbreviation") / "records.json"
    calls = json.loads(prior.read_text())["incoming"]["qualified_candidates"]
    for row in calls:
        owner = row["owner"]["start"]
        call = next(i for i in MD.disasm(target.body(owner), owner) if i.address == int(row["site"], 16))
        check(call.mnemonic == "call" and call.op_str == hex(START), "incoming edge")
    check(len(calls) == 2, "incoming coverage")
    symbol, section = obj.function("10abbreviate", 375)
    body = obj.body(section)
    baseline = before.body(before.function("10abbreviate", 375)[1])
    relocations, edges = [], []
    linked = bytearray(body)
    for expected, rela in zip(EDGES, obj.relocs(section), strict=True):
        kind, role, dest = expected
        off, typ, add, sym, index, value = rela
        check((typ, add, value) == (kind, -4, 0) and body[off:off+4] == bytes(4), "RELA")
        if role in ("prefix", "suffix"):
            check_location(obj, index, target, dest, 33 if role == "prefix" else 50)
        elif role == "descriptor":
            check(obj.body(index) == target.read(".rodata", dest, 6) == b"\xc0\x02..\xc0\0", role)
        elif role == "Display":
            check("Display" in sym and len(obj.body(index)) == len(target.body(dest)) == 19, role)
            (pos, k, a, name, _, _), = obj.relocs(index)
            check((pos, k, a) == (15, 41, -4) and "Display" in name, "Display tail")
            check(dest+19+struct.unpack_from("<i", target.body(dest), 15)[0] == 0x64df720, "Display slot")
        else:
            check(index == 0 and role in sym, "external symbol")
            if kind == 41:
                check(body[off-2:off] == b"\xff\x15" and target.relative[dest] == GOT[dest], role)
            else:
                check(body[off-1] == 0xe8 and target.read(".plt", dest, 2) == b"\xff\x25", role)
        struct.pack_into("<i", linked, off, dest+add-START-off)
        relocations.append(dict(offset=off, type=kind, width=4, addend=add))
        edges.append(dict(role=role, symbol=sym, destination=dest, got_target=GOT.get(dest)))
    original = compare(baseline, actual, relocations)
    check(original["non_relocation_difference_offsets"] == [185, 187], "unscheduled control")
    check([(o,t,a) for o,t,a,*_ in before.relocs(before.function("10abbreviate", 375)[1])] ==
          [(r["offset"],r["type"],r["addend"]) for r in relocations], "control masks")
    result = compare(body, actual, relocations)
    check(linked == actual and result["relocation_qualified"], "full fixed-layout prediction")
    for off in (19, 185, 187):
        bad = bytearray(body)
        bad[off] ^= 1
        check(not compare(bad, actual, relocations)["relocation_qualified"], "predicate mutation")
    for r in relocations:
        bad = bytearray(actual)
        bad[r["offset"]] ^= 1
        check(compare(body, bad, relocations)["relocation_qualified"] and bad != linked, "edge mutation")
    record = dict(name="Consensus liner UTF-8 abbreviation (0x4ec7ff0)", start=START, end=START+len(body),
                  bounds="Whole #115 FDE, two direct callers, two liner.rs Locations and full Rust function section",
                  source_symbol=symbol, source_offset=0, source_body_sha256=sha(body), source_length=len(body),
                  target_body_sha256=sha(actual), prediction_sha256=sha(linked), comparison=result,
                  relocations=relocations, edges=edges, baseline_hex=baseline.hex(), baseline_comparison=original)
    return dict(target_sha256=SHA, build=BUILD, source_sha256=sha(SOURCE.read_bytes()),
                object_sha256=sha(obj.data), records=[record]), body


def main():
    (ROOT / "work").mkdir(exist_ok=True)
    builds = build()
    check(builds == build(), "two compiler runs")
    data, body = compare_liner(Target(), builds)
    for name, result in (("records.json", json.dumps(data, indent=2, sort_keys=True)), ("rebuilt.hex", body.hex())):
        path = HERE / name
        if sys.argv[1:] == ["--write"]:
            path.write_text(result + "\n")
        check(path.read_bytes() == (result + "\n").encode(), name)
    print(data["records"][0]["comparison"])
    print("PASS #115 liner, two builds, both Locations, descriptor, 9 operands, predicate and edge controls")


if __name__ == "__main__":
    main()
