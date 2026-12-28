"""RE-012 #3911. Static comparison of the rejection greeting encoder."""
import argparse
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-012-node115-registry-keys"))
from replay import SHA256, Units, compare, displacement, image, require, sha, stable

START, END = 0x58619B0, 0x5861B2F
CALL = 0x5A646B2
TABLE = 0x935DC0
# Effective target operands, observed in #115. These are checks, not placements.
EDGES = {
    28: 0x5C842E0, 49: 0x4E49FC0, 62: 0x5C842E0, 104: 0x5C84210,
    115: 0x64F01D8, 192: TABLE, 227: 0x64DF4A0, 237: 0x57E1970,
    260: 0x64F01C0, 277: 0x64F01D8, 284: 0x63FE250, 291: 0x63FE278,
    307: 0x64DF9F0, 344: 0x64DF4A0, 352: 0x63F0A50, 365: 0x57E1E70,
    373: 0x63F0A50, 379: 0x64DF4C0,
}
GOT = {0x64DF4A0: 0x635DE30, 0x64DF9F0: 0x5C87D50, 0x64DF4C0: 0x1680CAB}


def capture(directory):
    units = Units(directory, "rejection")
    # Both poll instances and both wrappers are byte-identical before relocation.
    # Select by the two driver roots, then check the distinct encoder arguments.
    paths = {}
    for key in ("inline", "shared"):
        name, = (n for n in units.all if n.startswith("_ZN9rejection6" + key))
        root = units.func(None, (name, "", 0, 0, 0))
        poll = units.child(root, 3, "13write_bincode")
        encoder = units.child(poll, 67, "5write6encode")
        helper = units.child(encoder, 49, "15encode_in_place")
        sized = units.child(helper, 19, "12encode_sized")
        paths[key] = (encoder, helper, sized)
    (obj, name, section, source), helper, direct = paths["inline"]
    other, _, shared = paths["shared"]
    require(name != other[1] and source == other[3], "encoder instances")
    require(direct[3][41:44].hex() == "4c8b3e" and
            shared[3][41:52].hex() == "4c8b2e498b75004883c610", "Arc payload adjustment")
    refs, offsets = [], []
    for off, kind, addend, (symbol, sec, value, _, _) in obj.rela(section):
        refs.append(dict(offset=off, kind=kind, addend=addend, symbol=stable(symbol)))
        if off == 192:
            require(sec.startswith(".rodata.") and value == 0 and len(obj.data[sec]) == 32,
                    "cleanup table")
            for pos, k, a, (_, dest, v, _, _) in obj.rela(sec):
                require(pos == 4 * len(offsets) and k == 2 and dest == section, "table PC32")
                offsets.append(v + a - pos)
    return source, dict(symbol=stable(name), relocations=refs, cleanup_offsets=offsets,
                        helper_bytes=len(helper[3]), inline_sized_bytes=len(direct[3]),
                        shared_sized_bytes=len(shared[3]))


def check(source, target, obj, table):
    require(len(source) == len(target) == END - START, "encoder extent")
    refs = obj["relocations"]
    require([r["offset"] for r in refs] == list(EDGES), "relocation set")
    for r in refs:
        off = r["offset"]
        kind = 9 if EDGES[off] in GOT else 2 if off in (115, 192, 260, 277, 284, 291) else 4
        require(r["kind"] == kind and r["addend"] == (20 if off in (115, 277) else -4)
                and source[off:off+4] == bytes(4), "object field")
        require(displacement(START, target, off) == EDGES[off], "redirected operand")
    offsets = [TABLE + d - START for d in struct.unpack("<8i", table)]
    require(offsets == obj["cleanup_offsets"] == [241, 241, 241, 205, 241, 233, 241, 215],
            "error dispatch")
    metrics = compare(source, target, refs)
    require(metrics["relocation_qualified"], "instruction mismatch")
    return metrics


def measure(im, source, obj):
    require(im.exact_fde(START) == (START, END), "encoder FDE")
    call = im.read(CALL, 5)
    require(im.fde(CALL) == (0x5A645E0, 0x5A64A92) and call[0] == 0xe8
            and displacement(CALL, call, 1) == START, "rejection caller")
    slots = im.relative()
    require(all(slots[s] == d for s, d in GOT.items()), "indirect calls")
    target, table = im.read(START, END - START), im.read(TABLE, 32)
    return dict(target_sha256=SHA256, start=START, end=END, caller=CALL,
                source_body_sha256=sha(source), target_body_sha256=sha(target),
                target_operands={str(k): v for k, v in EDGES.items()},
                table=table.hex(), object=obj, comparison=check(source, target, obj, table))


def replay(directory=None, write=False):
    record, code = HERE / "records.json", HERE / "rebuilt.hex"
    if directory:
        source, obj = capture(directory)
    else:
        source, obj = bytes.fromhex(code.read_text(encoding="utf-8")), json.loads(record.read_text(encoding="utf-8"))["object"]
    result = measure(image(), source, obj)
    if write:
        require(directory is not None, "writing requires a rebuild")
        record.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
        code.write_text(source.hex() + "\n", encoding="utf-8")
    require(result == json.loads(record.read_text(encoding="utf-8")) and source == bytes.fromhex(code.read_text(encoding="utf-8")),
            "replay drift")
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target-dir", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    row = replay(args.target_dir, args.write)
    print(HERE.name, SHA256, hex(START), hex(END))
    print(json.dumps(row["comparison"]))
