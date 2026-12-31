"""RE-008 #3926. Resolve every operand of the #115 RPC prefix collector."""
import json
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.with_name("RE-008-node115-consensus-signing-bindings")))
from verify import Object, Target, SHA, ROOT, compare, check, sha, MD

SOURCE = ROOT / "src/node115-consensus/src/rpc_prefix.rs"
PATH = "node/src/consensus/rpc.rs"
START = 0x5b9cab0
BUILD = ["rustc", "+1.95.0", "--crate-name", "rpc", "--edition=2021", "--crate-type=cdylib",
         "-Copt-level=3", "-Coverflow-checks=yes", "-Ccodegen-units=1", "-Csave-temps",
         "-Crelocation-model=pic", "-Clto=thin", "--out-dir", "obj", "probe.rs"]
LOOKUP = [(2, "path", 0x432e8e), (2, "location", 0x64ab058), (4, "5trace", 0x4f13fd0)]
RELEASE = (9, "release", 0x64e4cb8)
PANIC = (9, "panic_in_cleanup", 0x64df4c0)
EDGES = [*LOOKUP, (9, "_rjem_malloc", 0x64df480), *LOOKUP,
         (4, "do_reserve_and_handle", 0x5963a10), (9, "handle_error", 0x64df498),
         RELEASE, RELEASE, PANIC, (4, "drop_in_place", 0x5b231b0),
         (4, "_Unwind_Resume", 0x63f0a50), PANIC]
GOT = {0x64df480: 0x6355830, 0x64df498: 0x141e264,
       0x64e4cb8: 0x5a8e7c0, 0x64df4c0: 0x1680cab}


def build():
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        path = Path(tmp)
        for file in ("probe.rs", "allocator.rs"):
            shutil.copyfile(HERE / file, path / file)
        lines = SOURCE.read_text().splitlines()
        i, = [i for i, line in enumerate(lines) if ".lookup(key)" in line]
        col = lines[i].index("lookup")
        check(i <= 138 and col <= 50, "source position")
        lines[i] = " " * (50-col) + lines[i]
        (path / PATH).parent.mkdir(parents=True)
        (path / PATH).write_text("\n" * (138-i) + "\n".join(lines) + "\n")
        (path / "obj").mkdir()
        subprocess.run(BUILD, cwd=path, check=True)
        unit, = (path / "obj").glob("rpc.rpc.*.rcgu.o")
        return unit.read_bytes()


def analyze(target, raw):
    body = target.body(START)
    check(len(body) == 567, "RPC collector FDE")
    owner = 0x50f95f0
    call = next(i for i in MD.disasm(target.body(owner), owner) if i.address == 0x50f9628)
    check(call.mnemonic == "call" and call.op_str == hex(START), "collector caller")
    obj = Object(raw)
    symbol, section = obj.function("lookup", len(body))
    source = obj.body(section)
    fields, sites, linked = [], [], bytearray(source)
    previous = {}
    for expected, rela in zip(EDGES, obj.relocs(section), strict=True):
        kind, role, dest = expected
        off, typ, add, sym, idx, value = rela
        check((kind, -4, 0) == (typ, add, value) and source[off:off+4] == bytes(4), role)
        check(previous.setdefault(role, (idx, sym)) == (idx, sym), "repeated binding")
        if kind == 2:
            check(source[off-3:off-1] == b"\x48\x8d", "RIP-relative load")
            if role == "path":
                check(obj.body(idx)[:len(PATH)] == PATH.encode() ==
                      target.read(".rodata", dest, len(PATH)), "path")
            else:
                data = struct.pack("<QQII", 0, len(PATH), 139, 51)
                check(obj.body(idx) == data == target.read(".data.rel.ro", dest, 24), "Location")
                (ptr, rtype, bias, _, string_idx, base), = obj.relocs(idx)
                check((ptr, rtype, bias, string_idx, base) == (0, 1, 0, previous["path"][0], 0)
                      and target.relative[dest] == 0x432e8e, "Location path")
        elif kind == 9:
            check(not idx and role in sym and source[off-2:off] == b"\xff\x15", role)
            check(target.relative[dest] == GOT[dest] and GOT[dest] in target.ends, role)
        else:
            check(role in sym and source[off-1] == 0xe8, role)
            if role == "_Unwind_Resume":
                check(not idx and target.read(".plt", dest, 2) == b"\xff\x25", role)
            else:
                check(idx and dest in target.ends, role)
        struct.pack_into("<i", linked, off, dest+add-START-off)
        fields.append(dict(offset=off, width=4, type=kind, addend=add))
        sites.append(dict(role=role, symbol=sym, destination=dest, got_target=GOT.get(dest)))
    result = compare(source, body, fields)
    check(linked == body and result["relocation_qualified"], "fixed layout")
    for pos in (0x28, 0x48, 0x50, 0x97, 0xe3, 0x119, 0x14b, 0x17f, 0x1a4, 0x1f0, 0x204):
        bad = bytearray(source)
        bad[pos] ^= 1
        check(not compare(bad, body, fields)["relocation_qualified"], "instruction control")
    for field in fields:
        bad = bytearray(body)
        bad[field["offset"]] ^= 1
        check(compare(source, bad, fields)["relocation_qualified"] and bad != linked, "edge control")
    record = dict(name="Consensus RPC handle prefix (0x5b9cab0)", start=START,
                  end=START+len(body), bounds="Whole #115 FDE, RPC caller, trace Locations and complete Rust ThinLTO section",
                  source_symbol=symbol, source_offset=0, source_length=len(source),
                  source_body_sha256=sha(source), target_body_sha256=sha(body),
                  prediction_sha256=sha(linked), comparison=result, relocations=fields, sites=sites)
    return dict(target_sha256=SHA, source_sha256=sha(SOURCE.read_bytes()), build=BUILD,
                object_sha256=sha(raw), records=[record]), source


def main():
    (ROOT / "work").mkdir(exist_ok=True)
    obj = build()
    check(obj == build(), "two fresh builds")
    result, body = analyze(Target(), obj)
    for name, data in (("records.json", json.dumps(result, indent=2, sort_keys=True)), ("rebuilt.hex", body.hex())):
        dest = HERE / name
        if sys.argv[1:] == ["--write"]:
            dest.write_text(data + "\n")
        check(dest.read_bytes() == (data + "\n").encode(), name)
    print(result["records"][0]["comparison"])
    print("PASS #115 RPC prefix, two builds, both lookups, 15 bindings and controls")


if __name__ == "__main__":
    main()
