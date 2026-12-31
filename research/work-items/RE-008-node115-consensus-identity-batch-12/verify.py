"""RE-008 #3926. Rebuild QC validation and its error drop glue, and compare whole #115 FDEs."""
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-008-node115-consensus-signing-bindings"))
from verify import Object, Target, SHA, ROOT, compare, check, sha

FLAGS = ["rustc", "+1.95.0", "--target=x86_64-unknown-linux-gnu", "--edition=2021", "-Copt-level=3",
         "-Coverflow-checks=yes", "-Crelocation-model=pie", "-Clto=off", "--crate-type=rlib"]
BUILD = [FLAGS+["--crate-name=hardfork", "-o", "libhardfork.rlib", "hardfork.rs"],
         FLAGS+["--crate-name=consensus_types", "--extern", "hardfork=libhardfork.rlib", "--emit=obj",
                "-o", "types.o", "consensus_types.rs"]]
PC32, PLT32, GOTPCREL = 2, 4, 9
SDALLOCX, PANIC_FMT, IN_CLEANUP = 0x64df4a0, 0x64df6b8, 0x64df4c0
HARDFORK_DEBUG, RESUME = 0x64ea6c0, 0x63f0a50
LOCATION, TEMPLATE = 0x64b68b0, 0x437ed9
DROP = 0x59539d0
# One row per relocation, in offset order: symbol fragment, relocation type, #115 address.
VALIDATE = [
    ("verify_signatures", PLT32, 0x595f880),
    ("L1Map", PLT32, 0x4e08870),
    ("verify_signatures", PLT32, 0x595f880),
    ("sdallocx", GOTPCREL, SDALLOCX),
    ("sdallocx", GOTPCREL, SDALLOCX),
    ("Hardfork$u20$as$u20$core..fmt..Debug", GOTPCREL, HARDFORK_DEBUG),
    ("$RF$T$u20$as$u20$core..fmt..Debug", PC32, 0x59406d0),
    ("anon", PC32, TEMPLATE),
    ("anon", PC32, LOCATION),
    ("panic_fmt", GOTPCREL, PANIC_FMT),
    ("drop_in_place$LT$consensus_types..Qc$GT$", PLT32, 0x5953240),
    ("_Unwind_Resume", PLT32, RESUME),
    ("panic_in_cleanup", GOTPCREL, IN_CLEANUP),
    ("drop_in_place$LT$consensus_types..ConsensusError$GT$", PLT32, DROP),
    ("_Unwind_Resume", PLT32, RESUME),
]
UNITS = [
    ("2Qc8validate", 0x595fd20, 749, VALIDATE),
    ("drop_in_place$LT$consensus_types..ConsensusError$GT$", DROP, 92,
     [("sdallocx", GOTPCREL, SDALLOCX)]*2),
]


def build():
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        for name in ("hardfork.rs", "consensus_types.rs"):
            (Path(tmp) / name).write_bytes((HERE / "source" / name).read_bytes())
        for args in BUILD:
            subprocess.run(args, check=True, cwd=tmp)
        return (Path(tmp) / "types.o").read_bytes()


def slots(target):
    """Every GOT slot is a relative pointer to the start of a #115 FDE."""
    out = {}
    for slot in (SDALLOCX, PANIC_FMT, IN_CLEANUP, HARDFORK_DEBUG):
        check(target.relative[slot] in target.ends, f"slot {slot:#x}")
        out[hex(slot)] = hex(target.relative[slot])
    check(out[hex(HARDFORK_DEBUG)] == "0x4303cd0", "Hardfork Debug")
    return out


def data_edges(target, obj, section):
    """Compare the format template bytes and report the panic Location of the target."""
    (_, _, _, _, ti, tv), (_, _, _, _, li, lv) = [r for r in obj.relocs(section) if "anon" in r[3]]
    size, = [n for _, kind, i, v, n in obj.syms if kind == 1 and (i, v) == (ti, tv)]
    template = obj.body(ti)[tv:tv+size]
    check(b"observed qc for newer hardfork, crashing. current=" in template, "template text")
    check(target.read(".rodata", TEMPLATE, size) == template, "template bytes")
    length, line, col = struct.unpack("<QII", target.read(".data.rel.ro", LOCATION+8, 16))
    path = target.read(".rodata", target.relative[LOCATION], length).decode()
    check((path, line, col) == ("node/src/consensus/types.rs", 119, 17), "Location")
    record = obj.body(li)[lv:lv+24]
    _, _, ours, ours_col = struct.unpack("<QQII", record)
    return dict(template_va=TEMPLATE, template_bytes=size, template_sha256=sha(template),
                target_location=f"{path}:{line}:{col}", source_location=[ours, ours_col])


def analyze(target, obj, token, start, size, edges):
    symbol, section = obj.function(token, size)
    body, actual = obj.body(section), target.body(start)
    check(len(actual) == size, "whole FDE")
    linked, fields, sites = bytearray(body), [], []
    for (want, kind, dest), (off, typ, add, sym, idx, _) in zip(edges, obj.relocs(section), strict=True):
        check(typ == kind and add == -4 and body[off:off+4] == bytes(4), "RELA field")
        check(want in sym, (want, sym))
        struct.pack_into("<i", linked, off, dest+add-start-off)
        fields.append(dict(offset=off, type=typ, addend=add, width=4))
        sites.append(dict(symbol=sym, destination=dest))
    result = compare(body, actual, fields)
    check(result["relocation_qualified"] and linked == actual, "S+A-P prediction")
    masked = {i for f in fields for i in range(f["offset"], f["offset"]+4)}
    for pos in range(size):
        changed = bytearray(actual)
        changed[pos] ^= 1
        check(compare(body, changed, fields)["relocation_qualified"] == (pos in masked)
              and changed != linked, "corruption control")
    print(hex(start), size, "bytes,", result["raw_equal_bytes"], "raw,", size-len(masked),
          "unmasked,", len(fields), "edges,", size, "corruption controls")
    return dict(start=start, end=start+size, symbol=symbol, source_body_sha256=sha(body),
                target_body_sha256=sha(actual), prediction_sha256=sha(linked), comparison=result,
                relocations=fields, sites=sites), body


def main():
    (ROOT / "work").mkdir(exist_ok=True)
    target, raw = Target(), build()
    check(raw == build(), "two fresh builds")
    obj = Object(raw)
    records, code = [], b""
    for token, start, size, edges in UNITS:
        record, body = analyze(target, obj, token, start, size, edges)
        record["source_offset"] = len(code)
        records.append(record)
        code += body
    _, section = obj.function("2Qc8validate", 749)
    result = dict(target_sha256=SHA, build=BUILD, object_sha256=sha(raw),
                  source_sha256={p.name: sha(p.read_bytes()) for p in sorted((HERE / "source").iterdir())},
                  got=slots(target), data=data_edges(target, obj, section), records=records)
    for name, text in (("records.json", json.dumps(result, indent=2, sort_keys=True)), ("rebuilt.hex", code.hex())):
        if sys.argv[1:] == ["--write"]:
            (HERE / name).write_text(text+"\n")
        check((HERE / name).read_text() == text+"\n", name)
    print("PASS #115 QC validation and error drop glue,", len(code), "bytes, two builds")


if __name__ == "__main__":
    main()
