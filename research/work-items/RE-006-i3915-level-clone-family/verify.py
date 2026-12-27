"""RE-006 #3915: follow the compiled clone's calls, never use a body-size search."""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
PRIOR = HERE.parent / "RE-006-node115-orderbook-holder-clone-51f8a10"
sys.path.insert(0, str(ROOT / "tools"))
import unwind_compare_115 as uc  # noqa: E402
from unwind_registry import frame_digest  # noqa: E402

CLONE = 0x51F8A10
# Parent VA, operand offset, child VA, role. Each operand follows an E8.
EDGES = [
    (CLONE, 93, 0x522A880, "clone_subtree"),
    (CLONE, 109, 0x584E7A0, "ring"),
    (CLONE, 200, 0x58563D0, "queue"),
    (CLONE, 316, 0x51B20B0, "drop_in_place"),
    (0x51B20B0, 151, 0x51DA3A0, "dying_next"),
]


def require(ok, message):
    if not ok:
        raise ValueError(message)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def functions(folder):
    result = {}
    for file in sorted(folder.glob("holder_clone.holder_clone.*.rcgu.o")):
        obj = uc.Object(file.read_bytes())
        for names, section, offset, length in obj.functions():
            for name in names:
                require(name not in result, f"ambiguous definition {name}")
                result[name] = (obj, section, offset, length)
    return result


def child(symbols, parent, at):
    obj, section, offset, _ = symbols[parent]
    kind, index, addend = obj.relocations(section)[offset + at]
    require((kind, addend) == (4, -4), "expected PLT32 relocation")
    return obj.symbol(index)


def extract(folder, target):
    symbols = functions(folder)
    root, = [k for k in symbols if "10copy_level17h" in k]
    names = {CLONE: root}
    for parent, at, dest, role in EDGES:
        name = child(symbols, names[parent], at)
        require(("VecDeque" if role in ("ring", "queue") else role) in name, role)
        names[dest] = name
    require(len(set(names.values())) == 6, "aliased callees")
    records = []
    binary = bytearray()
    for va, name in names.items():
        obj, section, offset, length = symbols[name]
        body, rel = obj.body(section, offset, length)
        fields = [[pos - offset, kind, add] for pos, (kind, _, add) in sorted(obj.relocations(section).items())
                  if offset <= pos < offset + length]
        require(list(rel) == [(pos, 4) for pos, _, _ in fields], "field widths")
        frame = obj.frame(section, offset)
        require(not uc.differences(frame, target.frame(va)), f"compiler unwind {va:#x}")
        records.append(dict(start=va, end=va + length, offset=len(binary), source_sha256=digest(body),
                            symbol=name.split("17h")[0], fields=fields, unwind=frame_digest(frame)))
        binary.extend(body)
    return bytes(binary), records


def check(target, binary, records):
    starts = [CLONE] + [d for _, _, d, _ in EDGES]
    require([r["start"] for r in records] == starts, "function set")
    total = raw = fixed = 0
    targets = {}
    symbols = {CLONE: "copy_level"} | {dest: ("VecDeque" if role in ("ring", "queue") else role)
                                       for _, _, dest, role in EDGES}
    for r in records:
        va = r["start"]
        require(symbols[va] in r["symbol"], f"symbol {va:#x}")
        length = r["end"] - va
        require(target.fdes[va]["end"] == r["end"] and total == r["offset"], "extent")
        body = binary[total:total + length]
        require(digest(body) == r["source_sha256"], "source digest")
        if va == CLONE:
            require(body == (PRIOR / "bodies.bin").read_bytes(), "changed clone section")
        native = targets[va] = target.body(va, length)
        fields = []
        end = 0
        for pos, kind, add in r["fields"]:
            require(kind in (2, 4, 9) and add == -4 and end <= pos <= length - 4, "field")
            require(body[pos:pos + 4] == bytes(4), "filled compiler operand")
            fields.append((pos, 4))
            end = pos + 4
        require(uc.same_code(body, fields, native), f"code {va:#x}")
        require(frame_digest(target.frame(va)) == r["unwind"], f"unwind {va:#x}")
        first = bytearray(body)
        first[0] ^= 1
        require(not uc.same_code(first, fields, native), "accepted changed entry")
        equal = sum(a == b for a, b in zip(body, native, strict=True))
        outside = length - 4 * len(fields)
        print(f"{va:#x}: {equal}/{length} raw, {outside}/{outside} outside fields, unwind {r['unwind']}")
        total += length
        raw += equal
        fixed += outside
    require(total == len(binary), "trailing bytes")
    for parent, at, dest, role in EDGES:
        data = targets[parent]
        require(data[at - 1] == 0xE8, "direct call")
        require([at, 4, -4] in records[starts.index(parent)]["fields"], "call field")
        actual = parent + at + 4 + struct.unpack_from("<i", data, at)[0]
        require(actual == dest, role)
    print(f"6 functions: {raw}/{total} raw, {fixed}/{fixed} outside fields, 5 direct edges")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--objects", type=Path)
    args = parser.parse_args()
    binary = (HERE / "bodies.bin").read_bytes()
    records = json.loads((HERE / "records.json").read_bytes())
    target = uc.load_target()
    if args.objects:
        require(extract(args.objects, target) == (binary, records), "compiler output differs")
    check(target, binary, records)


if __name__ == "__main__":
    main()
