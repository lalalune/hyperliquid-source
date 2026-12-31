"""RE-008 #3926. Rebuild the QC signer set chain in one four-unit ThinLTO build and compare whole #115 FDEs."""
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
         "-Coverflow-checks=yes", "-Clto=thin", "-Ccodegen-units=4"]
BUILD = [FLAGS+["--crate-type=rlib", "--crate-name=hardfork", "-o", "libhardfork.rlib", "hardfork.rs"],
         FLAGS+["--crate-type=cdylib", "--crate-name=consensus_types", "-Csave-temps", "--extern",
                "hardfork=libhardfork.rlib", "-Clink-arg=-Wl,--unresolved-symbols=ignore-all",
                "--out-dir=thin", "consensus_types.rs"]]
PLT32, GOTPCREL = 4, 9
MALLOC, SDALLOCX, MEMCMP = 0x64df480, 0x64df4a0, 0x64dfb50
RAW_VEC_ERROR, ALLOC_ERROR, DRIFTSORT = 0x64df498, 0x64df490, 0x64e4df8
SLOTS = {MALLOC: 0x6355830, SDALLOCX: 0x635de30, RAW_VEC_ERROR: 0x141e264, ALLOC_ERROR: 0x141e251,
         DRIFTSORT: 0x4f3cef0}
KEY_LIST, SIGNER_SET, INSERTION, NEXT, RESUME = 0x5acc370, 0x53492e0, 0x53e5830, 0x513b200, 0x63f0a50
# One row per relocation, in offset order: symbol fragment, relocation type, #115 address.
UNITS = [
    ("SpecFromIterNested$LT$T$C$I$GT$$GT$9from_iter", KEY_LIST, 856, [
        ("next_large", PLT32, NEXT),
        ("raw_vec12handle_error", GOTPCREL, RAW_VEC_ERROR),
        ("_rjem_malloc", GOTPCREL, MALLOC),
        ("next_large", PLT32, NEXT),
        ("do_reserve_and_handle", PLT32, 0x5963a10),
        ("raw_vec12handle_error", GOTPCREL, RAW_VEC_ERROR),
        ("_rjem_sdallocx", GOTPCREL, SDALLOCX),
        ("_Unwind_Resume", PLT32, RESUME)]),
    ("BTreeSet$LT$T$GT$$u20$as$u20$core..iter..traits..collect..FromIterator", SIGNER_SET, 415, [
        ("SpecFromIterNested", PLT32, KEY_LIST),
        ("_rjem_malloc", GOTPCREL, MALLOC),
        ("bulk_push", PLT32, 0x4ca9730),
        ("_rjem_sdallocx", GOTPCREL, SDALLOCX),
        ("insertion_sort_shift_left", PLT32, INSERTION),
        ("handle_alloc_error", GOTPCREL, ALLOC_ERROR),
        ("driftsort_main", GOTPCREL, DRIFTSORT),
        ("_rjem_sdallocx", GOTPCREL, SDALLOCX),
        ("_Unwind_Resume", PLT32, RESUME)]),
    ("insertion_sort_shift_left", INSERTION, 209, [("memcmp", GOTPCREL, MEMCMP)]),
]
# Registered functions that the same build must also reproduce outside relocations.
COMPANIONS = [
    ("2Qc17verify_signatures", 0x595f880, 1175),
    ("L1Map$LT$K$C$V$GT$$u20$as$u20$core..cmp..PartialEq$GT$2eq", 0x4e08870, 425),
    ("VecDeque$LT$T$C$A$GT$16binary_search_by", 0x57f54e0, 459),
    ("IntoIter$LT$K$C$V$C$A$GT$10dying_next", 0x51dc470, 938),
]


def build():
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        for name in ("hardfork.rs", "consensus_types.rs"):
            (Path(tmp) / name).write_bytes((HERE / "source" / name).read_bytes())
        for args in BUILD:
            subprocess.run(args, check=True, cwd=tmp)
        files = sorted((Path(tmp) / "thin").glob("consensus_types.consensus_types.*.rcgu.o"))
        return [file.read_bytes() for file in files]


def pick(objects, token, size):
    """The one unit that defines a function of this name and size."""
    found = [o for o in objects if any(kind == 2 and token in name and n == size and index
                                       for name, kind, index, _, n in o.syms)]
    check(len(found) == 1, (token, size, len(found)))
    return found[0]


def slots(target):
    """GOT slots lead to FDE starts, except memcmp, which is an import."""
    for slot, dest in SLOTS.items():
        check(target.relative[slot] == dest and dest in target.ends, f"slot {slot:#x}")
    table = target.sections[".rela.dyn"]
    data = target.read(".rela.dyn", table["address"], table["size"])
    (info, add), = [(i, a) for va, i, a in struct.iter_unpack("<QQq", data) if va == MEMCMP]
    check((info & 0xffffffff, add) == (6, 0), "GLOB_DAT")
    at = target.sections[".dynsym"]["address"]+(info >> 32)*24
    name, = struct.unpack("<I", target.read(".dynsym", at, 4))
    check(target.read(".dynstr", target.sections[".dynstr"]["address"]+name, 7) == b"memcmp\0", "memcmp")
    return {hex(slot): hex(dest) for slot, dest in SLOTS.items()} | {hex(MEMCMP): "memcmp"}


def caller(target):
    """The signer collector 0x4e00160 calls the set builder once."""
    start = 0x4e00160
    body, site = target.body(start), 0x4e00673
    off = site-start
    check(body[off] == 0xe8 and site+5+struct.unpack_from("<i", body, off+1)[0] == SIGNER_SET, "caller")
    return dict(collector=start, site=site)


def companion(target, obj, token, start, size):
    _, section = obj.function(token, size)
    masked = {i for off, *_ in obj.relocs(section) for i in range(off, off+4)}
    body, actual = obj.body(section), target.body(start)
    check(len(actual) == size and all(i in masked or body[i] == actual[i] for i in range(size)), token)
    return dict(start=start, bytes=size, relocation_bytes=len(masked), source_body_sha256=sha(body))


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
    objects = [Object(data) for data in raw]
    records, code = [], b""
    for token, start, size, edges in UNITS:
        record, body = analyze(target, pick(objects, token, size), token, start, size, edges)
        record["source_offset"] = len(code)
        records.append(record)
        code += body
    result = dict(target_sha256=SHA, build=BUILD, object_sha256=[sha(data) for data in raw],
                  source_sha256={p.name: sha(p.read_bytes()) for p in sorted((HERE / "source").iterdir())},
                  got=slots(target), callers=caller(target),
                  companions=[companion(target, pick(objects, t, n), t, a, n) for t, a, n in COMPANIONS],
                  records=records)
    for name, text in (("records.json", json.dumps(result, indent=2, sort_keys=True)), ("rebuilt.hex", code.hex())):
        if sys.argv[1:] == ["--write"]:
            (HERE / name).write_text(text+"\n")
        check((HERE / name).read_text() == text+"\n", name)
    print("PASS #115 QC signer set chain,", len(code), "bytes, two builds")


if __name__ == "__main__":
    main()
