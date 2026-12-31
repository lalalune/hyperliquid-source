"""Static #115 RPC block handoff verification using rustc's direct ThinLTO object."""
import json
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
TX = HERE.with_name("RE-008-node115-consensus-identity-batch-4")
sys.path.insert(0, str(HERE.with_name("RE-008-node115-consensus-signing-bindings")))
from verify import Object, Target, SHA, ROOT, compare, check, sha

SOURCE = ROOT / "src/node115-consensus/src/rpc_block.rs"
SHARED = SOURCE.with_name("rpc_store.rs")
PATH = "node/src/consensus/rpc.rs"
START = 0x4fbb300
DEPS = ["cargo", "+1.95.0", "build", "--lib", "--release", "--offline", "--locked"]
BUILD = ["rustc", "+1.95.0", "--crate-name", "rpc_probe", "--edition=2021", "root.rs",
         "--crate-type=cdylib", "--emit=link", "--out-dir", "obj", "-Copt-level=3",
         "-Clto=thin", "-Ccodegen-units=16", "-Coverflow-checks=yes", "-Csave-temps",
         "-Cno-vectorize-slp", "-Cllvm-args=-disable-tail-calls", "-L", "dependency=target/release/deps"]
GOT = {0x64e1028: 0x1562120, 0x64e01f8: 0x5bb59d0, 0x64e0f38: 0x5bb5650,
       0x64df4c0: 0x1680cab, 0x64df4a0: 0x635de30}
NOW = (4, "Timespec3now", 0x5c842e0)
SUB = (4, "sub_timespec", 0x5c84210)
FREE = (9, "_rjem_sdallocx", 0x64df4a0)
RELEASE = (9, "unlock_slow", 0x64e0f38)
PANIC = (9, "panic_in_cleanup", 0x64df4c0)
EDGES = [NOW, NOW, SUB, (9, "memcpy", 0x64df508), (2, "location", 0x649fa08),
         (4, "6insert", 0x57e6d40), FREE, NOW, SUB, (9, "6sample", 0x64e1028),
         (9, "9lock_slow", 0x64e01f8), RELEASE, FREE, RELEASE, PANIC,
         (4, "drop_in_place", 0x4f2d710), (4, "_Unwind_Resume", 0x63f0a50), RELEASE, PANIC]


def build():
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        path = Path(tmp)
        for name in ("Cargo.toml", "Cargo.lock"):
            shutil.copyfile(TX / name, path / name)
        for name in ("root.rs", "allocator.rs"):
            shutil.copyfile(HERE / name, path / name)
        (path / "src").mkdir()
        (path / "obj").mkdir()
        shutil.copyfile(HERE / "backend.rs", path / "src/lib.rs")
        shutil.copyfile(SHARED, path / "rpc_store.rs")
        lines = SOURCE.read_text().splitlines(keepends=True)
        i, = [i for i, line in enumerate(lines) if "data.insert(*key, *value)" in line]
        col = lines[i].index("insert")
        check(i <= 171 and col <= 82, "call position")
        lines[i] = " " * (82-col) + lines[i]
        (path / PATH).parent.mkdir(parents=True)
        (path / PATH).write_text("\n" * (171-i) + "".join(lines))
        subprocess.run(DEPS, cwd=path, check=True)
        command = BUILD.copy()
        for crate in ("rpc_probe", "parking_lot"):
            lib, = (path / "target/release/deps").glob(f"lib{crate}-*.rlib")
            command += ["--extern", f"{crate}={lib.relative_to(path)}"]
        subprocess.run(command, cwd=path, check=True)
        unit, = [p for p in (path / "obj").glob("rpc_probe.rpc_probe.*.rcgu.o")
                 if b"9rpc_probe5store17" in p.read_bytes()]
        return command, unit.read_bytes()


def check_memcpy(target, slot):
    dyn = target.sections[".rela.dyn"]
    data = target.read(".rela.dyn", dyn["address"], dyn["size"])
    (info, add), = [(info, add) for addr, info, add in struct.iter_unpack("<QQq", data) if addr == slot]
    check((info & 0xffffffff, add) == (6, 0), "GLOB_DAT")
    address = target.sections[".dynsym"]["address"] + (info >> 32) * 24
    offset, = struct.unpack("<I", target.read(".dynsym", address, 4))
    check(target.read(".dynstr", target.sections[".dynstr"]["address"]+offset, 7) == b"memcpy\0", "memcpy")


def check_location(obj, index, target, va):
    (off, kind, add, _, string, value), = obj.relocs(index)
    check((off, kind, value) == (0, 1, 0) and add >= 0, "Location pointer")
    literal = PATH.encode()
    check(obj.body(string)[add:add+len(literal)] == literal == target.read(".rodata", 0x432e8e, len(literal)), PATH)
    check(target.relative[va] == 0x432e8e, "Location relative")
    fields = struct.pack("<QII", len(literal), 172, 83)
    check(obj.body(index) == bytes(8)+fields, "source Location")
    check(target.read(".data.rel.ro", va+8, 16) == fields, "target Location")


def compare_store(target, builds):
    command, raw = builds
    obj = Object(raw)
    actual = target.body(START)
    check(len(actual) == 437, "block FDE")
    symbol, section = obj.function("9rpc_probe5store17", 437)
    body = obj.body(section)
    relocations, edges = [], []
    linked = bytearray(body)
    for expected, rela in zip(EDGES, obj.relocs(section), strict=True):
        kind, role, dest = expected
        off, typ, add, sym, index, value = rela
        check((typ, add, value) == (kind, -4, 0) and body[off:off+4] == bytes(4), (role, rela))
        if role == "location":
            check_location(obj, index, target, dest)
        elif kind == 9:
            check(index == 0 and role in sym and body[off-2:off] == b"\xff\x15", role)
            if role == "memcpy":
                check_memcpy(target, dest)
            else:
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
    for off in (0x35, 0x8e, 0xbf, 0xd0, 0x10d, 0x111, 0x153):
        bad = bytearray(body)
        bad[off] ^= 1
        check(not compare(bad, actual, relocations)["relocation_qualified"], "instruction mutation")
    for r in relocations:
        bad = bytearray(actual)
        bad[r["offset"]] ^= 1
        check(compare(body, bad, relocations)["relocation_qualified"] and bad != linked, "edge mutation")
    record = dict(name="Consensus RPC block store wrapper (0x4fbb300)", start=START, end=START+len(body),
                  bounds="Whole #115 FDE, rpc.rs:172:83, block insert edge and full Rust function section",
                  source_symbol=symbol, source_offset=0, source_body_sha256=sha(body), source_length=len(body),
                  target_body_sha256=sha(actual), prediction_sha256=sha(linked), comparison=result,
                  relocations=relocations, edges=edges)
    return dict(target_sha256=SHA, deps=DEPS, build=command, shared_sha256=sha(SHARED.read_bytes()), source_sha256=sha(SOURCE.read_bytes()),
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
    print("PASS #115 block store, two builds, Location, 19 operands, instruction and edge controls")


if __name__ == "__main__":
    main()
