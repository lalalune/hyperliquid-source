"""Reproduce the #115 RPC transaction store wrapper from Rust and verify ELF bindings."""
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
from verify import Object, Target, SHA, ROOT, compare, check, sha

SOURCE = ROOT / "src/node115-consensus/src/rpc_store.rs"
PATH = "node/src/consensus/rpc.rs"
START = 0x4fbbdc0
BUILD = ["cargo", "+1.95.0", "rustc", "--locked", "--offline", "--release", "--bin",
         "rpc-probe", "--", "-Csave-temps", "-Cno-vectorize-slp", "-Cllvm-args=-disable-tail-calls"]
GOT = {0x64e1028: 0x1562120, 0x64e01f8: 0x5bb59d0, 0x64e0f38: 0x5bb5650,
       0x64df4c0: 0x1680cab, 0x64e4cb8: 0x5a8e7c0}
NOW = (4, "Timespec3now", 0x5c842e0)
SUB = (4, "sub_timespec", 0x5c84210)
RELEASE = (41, "unlock_slow", 0x64e0f38)
PANIC = (41, "panic_in_cleanup", 0x64df4c0)
EDGES = [NOW, NOW, SUB, (2, "location", 0x649fa20), (4, "6insert", 0x57e69b0),
         NOW, SUB, (41, "6sample", 0x64e1028), (41, "9lock_slow", 0x64e01f8),
         RELEASE, RELEASE, PANIC, (41, "drop_slow", 0x64e4cb8),
         (4, "_Unwind_Resume", 0x63f0a50), RELEASE, PANIC]


def build():
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        path = Path(tmp)
        for name in ("Cargo.toml", "Cargo.lock", "root.rs"):
            shutil.copyfile(HERE / name, path / name)
        (path / "src").mkdir()
        shutil.copyfile(HERE / "backend.rs", path / "src/lib.rs")
        # Present the call to track_caller with the observed file, line and column.
        lines = SOURCE.read_text().splitlines(keepends=True)
        i, = [i for i, line in enumerate(lines) if "data.insert(*key, value)" in line]
        col = lines[i].index("insert")
        check(i <= 174 and col <= 70, "call position")
        lines[i] = " " * (70-col) + lines[i]
        (path / PATH).parent.mkdir(parents=True)
        (path / PATH).write_text("\n" * (174-i) + "".join(lines))
        subprocess.run(BUILD, cwd=path, check=True)
        deps = path / "target/release/deps"
        unit, = [p for p in deps.glob("rpc_probe-*.rpc_probe.*.rcgu.o")
                 if b"9rpc_probe5store17" in p.read_bytes()]
        shutil.copyfile(unit.with_suffix(".bc"), path / "writers.bc")
        objects = []
        for forwarded in (False, True):
            if forwarded:
                subprocess.run([sys.executable, "-B", HERE / "forward.py"], cwd=path, check=True)
            subprocess.run([sys.executable, "-B", COMPILER, "baseline"], cwd=path, check=True)
            objects.append((path / "writers.o").read_bytes())
        return objects


def check_location(obj, index, target, va):
    (off, kind, add, _, string, value), = obj.relocs(index)
    check((off, kind, add, value) == (0, 1, 0, 0), "Location pointer")
    literal = PATH.encode()
    check(obj.body(string).rstrip(b"\0") == literal == target.read(".rodata", 0x432e8e, len(literal)), PATH)
    check(target.relative[va] == 0x432e8e, "Location relative")
    fields = struct.pack("<QII", len(literal), 175, 71)
    check(obj.body(index) == bytes(8)+fields, "source Location")
    check(target.read(".data.rel.ro", va+8, 16) == fields, "target Location")


def compare_store(target, builds):
    before, obj = map(Object, builds)
    actual = target.body(START)
    check(len(actual) == 393, "transaction FDE")
    symbol, section = obj.function("9rpc_probe5store17", 393)
    body = obj.body(section)
    baseline = before.body(before.function("9rpc_probe5store17", 372)[1])
    relocations, edges = [], []
    linked = bytearray(body)
    for expected, rela in zip(EDGES, obj.relocs(section), strict=True):
        kind, role, dest = expected
        off, typ, add, sym, index, value = rela
        check((typ, add, value) == (kind, -4, 0) and body[off:off+4] == bytes(4), (role, rela))
        if role == "location":
            check_location(obj, index, target, dest)
        elif kind == 41:
            check(index == 0 and role in sym and body[off-2:off] == b"\xff\x15", role)
            check(target.relative[dest] == GOT[dest], role)
        else:
            check(role in sym and body[off-1] == 0xe8, role)
            if role == "_Unwind_Resume":
                check(target.read(".plt", dest, 2) == b"\xff\x25", role)
            else:
                check(dest in target.ends, role)
        struct.pack_into("<i", linked, off, dest+add-START-off)
        relocations.append(dict(offset=off, type=kind, width=4, addend=add))
        edges.append(dict(role=role, symbol=sym, destination=dest, got_target=GOT.get(dest)))
    result = compare(body, actual, relocations)
    check(linked == actual and result["relocation_qualified"], "full fixed-layout prediction")
    for off in (0x3c, 0xe9, 0xed, 0x15d):
        bad = bytearray(body)
        bad[off] ^= 1
        check(not compare(bad, actual, relocations)["relocation_qualified"], "instruction mutation")
    for r in relocations:
        bad = bytearray(actual)
        bad[r["offset"]] ^= 1
        check(compare(body, bad, relocations)["relocation_qualified"] and bad != linked, "edge mutation")
    record = dict(name="Consensus RPC transaction store wrapper (0x4fbbdc0)", start=START, end=START+len(body),
                  bounds="Whole #115 FDE, rpc.rs:175:71, transaction insert edge and full Rust function section",
                  source_symbol=symbol, source_offset=0, source_body_sha256=sha(body), source_length=len(body),
                  target_body_sha256=sha(actual), prediction_sha256=sha(linked), comparison=result,
                  relocations=relocations, edges=edges, baseline_hex=baseline.hex())
    return dict(target_sha256=SHA, build=BUILD, source_sha256=sha(SOURCE.read_bytes()),
                object_sha256=sha(obj.data), records=[record]), body


def main():
    (ROOT / "work").mkdir(exist_ok=True)
    builds = build()
    check(builds == build(), "two compiler runs")
    data, body = compare_store(Target(), builds)
    for name, result in (("records.json", json.dumps(data, indent=2, sort_keys=True)), ("rebuilt.hex", body.hex())):
        path = HERE / name
        if sys.argv[1:] == ["--write"]:
            path.write_text(result + "\n")
        check(path.read_bytes() == (result + "\n").encode(), name)
    print(data["records"][0]["comparison"])
    print("PASS #115 transaction store, two builds, Location, 16 operands, instruction and edge controls")


if __name__ == "__main__":
    main()
