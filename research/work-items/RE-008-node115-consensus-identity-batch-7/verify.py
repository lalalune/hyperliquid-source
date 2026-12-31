"""RE-008 #3926. Rebuild the certified-block observer and resolve its #115 edges."""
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

SOURCE = ROOT / "src/node115-consensus/src/voting/certified.rs"
PATH = "node/src/consensus/mempool.rs"
START = 0x2e1fe30
FLAGS = ["rustc", "+1.95.0", "--crate-type=rlib", "--edition=2021", "-Copt-level=3"]
BUILD = [FLAGS + ["backend.rs"], FLAGS + [
    "--extern", "backend=libbackend.rlib", "-Cllvm-args=-disable-tail-calls",
    "-Coverflow-checks=yes", "-Ccodegen-units=1", "-Crelocation-model=pie",
    "--emit=obj", "-o", "probe.o", "probe.rs"]]
# Roles and placements observed independently in RE-008-node115-qc-consume-emulation.
EDGES = [
    (4, "6search", 0x24c5f50), (2, "label", 0x6451c48), (2, "RF$T", 0x24a7c50),
    (9, "num3impy", 0x64e87e0), (9, "backend..Hash", 0x64e87e8),
    (2, "inner", 0x449e8c), (2, "..Msg", 0x2600610), (2, "outer", 0x43b857),
    (2, "conflict", 0x6451c58), (9, "log", 0x64e0b18), (2, "insert", 0x6451c70),
    (4, "6insert", 0x2cacdb0)]
GOT = {0x64e87e0: 0x457cee0, 0x64e87e8: 0x5bb78f0, 0x64e0b18: 0x150b310}
SITES = {"conflict": (818, 17), "insert": (826, 44)}
TEMPLATES = {"outer": b"\xc0\0",
             "inner": b"\xc0!: Bad certified hashes for round=\xc0\x02: \xc0\x04 != \xc0\0"}


def build():
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        path = Path(tmp)
        for file in ("probe.rs", "backend.rs"):
            shutil.copyfile(HERE / file, path / file)
        lines = SOURCE.read_text().splitlines()
        for name, (line, col) in SITES.items():
            i, = [i for i, text in enumerate(lines) if "store." + name + "(" in text]
            check(i < line, "source coordinate")
            lines[i] = " " * (col - 1 - len("store.")) + lines[i].lstrip()
            lines[i:i] = [""] * (line - 1 - i)
        dest = path / PATH
        dest.parent.mkdir(parents=True)
        dest.write_text("\n".join(lines) + "\n")
        for command in BUILD:
            subprocess.run(command, cwd=path, check=True)
        return (path / "probe.o").read_bytes()


def data_reference(obj, section, target, dest, role):
    if role == "label":
        text, addr, suffix = b"CONFIGURATION ERROR", 0x61729b, b""
    else:
        text, addr, suffix = PATH.encode(), 0x44f69a, struct.pack("<II", *SITES[role])
    record = struct.pack("<QQ", 0, len(text)) + suffix
    (off, kind, add, _, idx, value), = obj.relocs(section)
    check((off, kind) == (0, 1) and target.relative[dest] == addr, role)
    check(obj.body(idx)[value+add:value+add+len(text)] == text ==
          target.read(".rodata", addr, len(text)), role)
    check(obj.body(section) == target.read(".data.rel.ro", dest, len(record)) == record, role)


def analyze(target, raw):
    actual = target.body(START)
    check(len(actual) == 535, "observer FDE")
    owner = 0x2e08750
    call = next(i for i in MD.disasm(target.body(owner), owner) if i.address == 0x2e0878c)
    check(call.mnemonic == "call" and call.op_str == hex(START), "QC consumer edge")
    obj = Object(raw)
    symbol, section = obj.function("observe", len(actual))
    body = obj.body(section)
    linked, fields, sites = bytearray(body), [], []
    for edge, rela in zip(EDGES, obj.relocs(section), strict=True):
        kind, role, dest = edge
        off, typ, add, sym, idx, value = rela
        check((kind, -4) == (typ, add) and body[off:off+4] == bytes(4), role)
        check(value == 0 or role in TEMPLATES, "unexpected sub-symbol")
        if kind == 9:
            opcode = b"\xff\x15" if role == "log" else b"\x48\x8b\x05"
            check(not idx and role in sym and body[:off].endswith(opcode), role)
            check(target.relative[dest] == GOT[dest] and GOT[dest] in target.ends, role)
        elif kind == 4:
            check(idx and role in sym and body[off-1] == 0xe8 and dest in target.ends, role)
        else:
            check(idx and body[off-3:off-1] == b"\x48\x8d", role)
            if role in TEMPLATES:
                text = TEMPLATES[role]
                check(obj.body(idx)[value:value+len(text)] == text ==
                      target.read(".rodata", dest, len(text)), role)
            elif role == "label" or role in SITES:
                data_reference(obj, idx, target, dest, role)
            else:
                check(role in sym and obj.names[idx].startswith(".text.") and dest in target.ends, role)
        struct.pack_into("<i", linked, off, dest+add-START-off)
        fields.append(dict(offset=off, width=4, type=kind, addend=add))
        sites.append(dict(role=role, symbol=sym, symbol_value=value, destination=dest,
                          got_target=GOT.get(dest)))
    result = compare(body, actual, fields)
    check(result["relocation_qualified"] and linked == actual, "fixed-layout prediction")
    for pos in (0x1d, 0x58, 0xb4, 0xc1, 0xd3, 0x11d, 0x12d, 0x132, 0x154, 0x1fa):
        changed = bytearray(body)
        changed[pos] ^= 1
        check(not compare(changed, actual, fields)["relocation_qualified"], "instruction control")
    for field in fields:
        changed = bytearray(actual)
        changed[field["offset"]] ^= 1
        check(compare(body, changed, fields)["relocation_qualified"] and changed != linked, "edge control")
    record = dict(name="Consensus certified hash observation (0x2e1fe30)", start=START,
                  end=START+len(body), bounds="Whole #115 FDE, process-QC call, mempool Locations and Rust observer section",
                  source_symbol=symbol, source_offset=0, source_length=len(body),
                  source_body_sha256=sha(body), target_body_sha256=sha(actual),
                  prediction_sha256=sha(linked), comparison=result, relocations=fields, sites=sites)
    return dict(target_sha256=SHA, source_sha256=sha(SOURCE.read_bytes()), build=BUILD,
                object_sha256=sha(raw), records=[record]), body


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
    print("PASS #115 certified hashes, two builds, both Locations, templates, 12 edges and controls")


if __name__ == "__main__":
    main()
