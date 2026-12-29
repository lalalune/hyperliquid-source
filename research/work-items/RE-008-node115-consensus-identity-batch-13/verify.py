"""RE-008 #3926. Rebuild QC signature checks and L1Map equality, and compare whole #115 FDEs."""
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
         "-Coverflow-checks=yes", "-Clto=thin", "-Ccodegen-units=1"]
BUILD = [FLAGS+["--crate-type=rlib", "--crate-name=hardfork", "-o", "libhardfork.rlib", "hardfork.rs"],
         FLAGS+["--crate-type=cdylib", "--crate-name=consensus_types", "-Csave-temps", "--extern",
                "hardfork=libhardfork.rlib", "-Clink-arg=-Wl,--unresolved-symbols=ignore-all",
                "--out-dir=thin", "consensus_types.rs"]]
PLT32, GOTPCREL = 4, 9
STAKES, QUORUM, VERIFY_SIGNATURE, IN_CLEANUP = 0x64e64b0, 0x64e8780, 0x64e64b8, 0x64df4c0
SLOTS = {STAKES: 0x595e5c0, QUORUM: 0x595bc40, VERIFY_SIGNATURE: 0x57e8bd0}
# One row per relocation, in offset order: symbol fragment, relocation type, #115 address.
VERIFY = [
    ("stakes_for", GOTPCREL, STAKES),
    ("collect_signers", PLT32, 0x4e00160),
    ("has_quorum", GOTPCREL, QUORUM),
    ("next_large", PLT32, 0x513b200),
    ("verify_signature", GOTPCREL, VERIFY_SIGNATURE),
    ("dying_next", PLT32, 0x51dc470),
    ("dying_next", PLT32, 0x51dc470),
    ("drop_in_place$LT$alloc..collections..btree..set..BTreeSet", PLT32, 0x5242510),
    ("_Unwind_Resume", PLT32, 0x63f0a50),
    ("panic_in_cleanup", GOTPCREL, IN_CLEANUP),
]
UNITS = [
    ("2Qc17verify_signatures", 0x595f880, 1175, VERIFY),
    ("L1Map$LT$K$C$V$GT$$u20$as$u20$core..cmp..PartialEq$GT$2eq", 0x4e08870, 425,
     [("Iterator5eq_by", PLT32, 0x4e550e0)]),
]


def build():
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        for name in ("hardfork.rs", "consensus_types.rs"):
            (Path(tmp) / name).write_bytes((HERE / "source" / name).read_bytes())
        for args in BUILD:
            subprocess.run(args, check=True, cwd=tmp)
        file, = (Path(tmp) / "thin").glob("consensus_types.consensus_types.*.rcgu.o")
        return file.read_bytes()


def slots(target):
    """Every GOT slot is a relative pointer to the start of a #115 FDE."""
    for slot, dest in SLOTS.items():
        check(target.relative[slot] == dest, f"slot {slot:#x}")
    check(all(target.relative[s] in target.ends for s in (*SLOTS, IN_CLEANUP)), "FDE starts")
    return {hex(s): hex(target.relative[s]) for s in (*SLOTS, IN_CLEANUP)}


def caller(target):
    """Both certificate validation calls at 0x595fd20 reach this function."""
    body, start = target.body(0x595fd20), 0x595fd20
    sites = [start+i-1 for i in (0x84, 0x17c)]
    for site in sites:
        off = site-start
        check(body[off] == 0xe8 and site+5+struct.unpack_from("<i", body, off+1)[0] == 0x595f880, "caller")
    equality, = struct.unpack_from("<i", body, 0x151)
    check(body[0x150] == 0xe8 and start+0x155+equality == 0x4e08870, "equality caller")
    return dict(verify=sites, equality=[start+0x150])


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
    result = dict(target_sha256=SHA, build=BUILD, object_sha256=sha(raw),
                  source_sha256={p.name: sha(p.read_bytes()) for p in sorted((HERE / "source").iterdir())},
                  got=slots(target), callers=caller(target), records=records)
    for name, text in (("records.json", json.dumps(result, indent=2)), ("rebuilt.hex", code.hex())):
        if sys.argv[1:] == ["--write"]:
            (HERE / name).write_text(text+"\n", encoding="utf-8")
        check((HERE / name).read_text(encoding="utf-8") == text+"\n", name)
    print("PASS #115 QC signature checks and L1Map equality,", len(code), "bytes, two builds")


if __name__ == "__main__":
    main()
