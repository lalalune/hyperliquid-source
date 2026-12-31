"""Reproduce the #115 signed block admission wrapper from a direct Rust object."""
import json
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ALLOCATOR = HERE.with_name("RE-008-node115-consensus-identity-batch-5") / "allocator.rs"
sys.path.insert(0, str(HERE.with_name("RE-008-node115-consensus-signing-bindings")))
from verify import Object, Target, SHA, ROOT, compare, check, sha, MD

SOURCE = ROOT / "src/node115-consensus/src/admission/owned.rs"
START = 0x2786870
BUILD = ["rustc", "+1.95.0", "--crate-name=dispatch", "--crate-type=rlib", "--edition=2021",
         "-Copt-level=3", "-Coverflow-checks=yes", "-Ccodegen-units=1", "-Crelocation-model=pie",
         "--emit=obj", "-o", "dispatch.o", "probe.rs"]
GOT = {0x64e64b0: 0x595e5c0, 0x64e64b8: 0x57e8bd0, 0x64e64c0: 0x59d6b80,
       0x64df4c0: 0x1680cab, 0x64df4a0: 0x635de30}
EDGES = [(9, "lookup", 0x64e64b0), (9, "check", 0x64e64b8), (9, "rules", 0x64e64c0),
         (9, "memcpy", 0x64df508), (9, "_rjem_sdallocx", 0x64df4a0),
         (4, "7release", 0x2780350), (4, "drop_in_place", 0x2778410),
         (4, "_Unwind_Resume", 0x63f0a50), (9, "panic_in_cleanup", 0x64df4c0)]


def build():
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        path = Path(tmp)
        shutil.copyfile(HERE / "probe.rs", path / "probe.rs")
        shutil.copyfile(SOURCE, path / "owned.rs")
        shutil.copyfile(ALLOCATOR, path / "allocator.rs")
        lines = SOURCE.parent.with_suffix(".rs").read_text().splitlines()
        constants = [s for s in lines if s.startswith(("pub const BLOCK_CERT_ABSENT_TAG:",
                                                       "pub const DIGEST_VARIANT_BLOCK:"))]
        check(len(constants) == 2, "admission constants")
        (path / "constants.rs").write_text("\n".join(constants) + "\n")
        subprocess.run(BUILD, cwd=path, check=True)
        return (path / "dispatch.o").read_bytes()


def check_memcpy(target, slot):
    dyn = target.sections[".rela.dyn"]
    data = target.read(".rela.dyn", dyn["address"], dyn["size"])
    (info, add), = [(info, add) for addr, info, add in struct.iter_unpack("<QQq", data) if addr == slot]
    check((info & 0xffffffff, add) == (6, 0), "GLOB_DAT")
    address = target.sections[".dynsym"]["address"] + (info >> 32) * 24
    offset, = struct.unpack("<I", target.read(".dynsym", address, 4))
    check(target.read(".dynstr", target.sections[".dynstr"]["address"]+offset, 7) == b"memcpy\0", "memcpy")


def compare_wrapper(target, raw):
    obj = Object(raw)
    actual = target.body(START)
    check(len(actual) == 425, "signed wrapper FDE")
    for owner, site in [(0x2705af0, 0x2706020), (0x2e098e0, 0x2e0eee4)]:
        call = next(i for i in MD.disasm(target.body(owner), owner) if i.address == site)
        check(call.mnemonic == "call" and call.op_str == hex(START), "signed wrapper caller")
    symbol, section = obj.function("admit", 425)
    body = obj.body(section)
    relocations, edges = [], []
    linked = bytearray(body)
    for expected, rela in zip(EDGES, obj.relocs(section), strict=True):
        kind, role, dest = expected
        off, typ, add, sym, index, value = rela
        check((typ, add, value) == (kind, -4, 0) and body[off:off+4] == bytes(4), (role, rela))
        if kind == 9:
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
                check(index != 0 and dest in target.ends, role)
        struct.pack_into("<i", linked, off, dest+add-START-off)
        relocations.append(dict(offset=off, type=kind, width=4, addend=add))
        edges.append(dict(role=role, symbol=sym, destination=dest, got_target=GOT.get(dest)))
    result = compare(body, actual, relocations)
    check(linked == actual and result["relocation_qualified"], "full fixed-layout prediction")
    for off in (0x1b, 0x43, 0x48, 0x5d, 0x8e, 0xa2, 0xa6, 0x108, 0x16b):
        bad = bytearray(body)
        bad[off] ^= 1
        check(not compare(bad, actual, relocations)["relocation_qualified"], "instruction mutation")
    for r in relocations:
        bad = bytearray(actual)
        bad[r["offset"]] ^= 1
        check(compare(body, bad, relocations)["relocation_qualified"] and bad != linked, "edge mutation")
    record = dict(name="Consensus signed block admission (0x2786870)", start=START, end=START+len(body),
                  bounds="Whole #115 FDE, two direct callers, three admission slots and full Rust function section",
                  source_symbol=symbol, source_offset=0, source_body_sha256=sha(body), source_length=len(body),
                  target_body_sha256=sha(actual), prediction_sha256=sha(linked), comparison=result,
                  relocations=relocations, edges=edges)
    return dict(target_sha256=SHA, build=BUILD, source_sha256=sha(SOURCE.read_bytes()),
                object_sha256=sha(obj.data), records=[record]), body


def main():
    (ROOT / "work").mkdir(exist_ok=True)
    raw = build()
    check(raw == build(), "two compiler runs")
    data, body = compare_wrapper(Target(), raw)
    for name, result in (("records.json", json.dumps(data, indent=2, sort_keys=True)), ("rebuilt.hex", body.hex())):
        path = HERE / name
        if sys.argv[1:] == ["--write"]:
            path.write_text(result + "\n")
        check(path.read_bytes() == (result + "\n").encode(), name)
    print(data["records"][0]["comparison"])
    print("PASS #115 signed block admission, two builds, both callers, 9 operands, instruction and edge controls")


if __name__ == "__main__":
    main()
