"""Capture coupled Rust type roles for the withheld rows and disjoint anchors."""
from pathlib import Path
import argparse
import json
import struct
import sys

RAY = Path("research/work-items/RE-009-i3910-rayvisit42")
sys.path.insert(0, str(RAY))
from capture import TARGET, dump, frame, require, sha, u

HERE = Path(__file__).resolve().parent
PREFIX = Path("research/work-items") / HERE.name
ROWS = dict(auction=0x3d1ebc0, delayer=0x3d26420, priority=0x3d29410,
            cancel=0x3d38b00, rates=0x3d39030)
EXTERNAL = dict(ema=0x3d2afa0, evm=0x3d27bd0, identifier=0x3d27930,
                meta=0x3d1c950, locus=0x3d24cb0, misc=0x3d25f00, staking=0x3d26c30)
NORMAL = "a87d7a16c316e9770a76b3c555aafe50794a43716b4f34cf9b3bdbf0a7f98d76"
SHIFT = "e9ba9d280e8de4b711a61355e4cc680e2da86419fced01dadc3f26d84c0fe0d2"


def emit(name, raw, save):
    if save:
        (HERE / name).write_bytes(raw)
    require((HERE / name).read_bytes() == raw, "drift in " + name)


def identify(obj, section):
    # Require both emitted Leaf<T, ID> methods to pass the same tag.
    raw = obj.section(section)
    require(obj.section_name(section).startswith(".data.rel.ro") and len(raw) == 40,
            "compiler vtable")
    drop, width, alignment, v, c = struct.unpack("<5Q", raw)
    require((drop, v, c) == (0, 0, 0) and set(obj.relocations(section)) == {24, 32},
            "descriptor method slots")
    tags = set()
    for offset, mov, symbol in [(24, 0xbf, "leaf"), (32, 0xbe, "empty")]:
        kind, ref, addend = obj.relocations(section)[offset]
        method = obj.syms[ref][2]
        code = obj.section(method)
        require((kind, addend) == (1, 0) and code[0] == mov and code[5:] == b"\xff\x25" + bytes(4),
                "method tag and tail call")
        tags.add(struct.unpack_from("<I", code, 1)[0])
        [(k, (kind, ref, addend))] = obj.relocations(method).items()
        require((k, kind, addend) == (7, 9, -4) and obj.text(obj.syms[ref][0]) == symbol,
                "method destination")
    require(len(tags) == 1, "inconsistent tag")
    return [tags.pop(), width, alignment]


def extract(path, pin):
    data = path.read_bytes()
    require(sha(data) == pin, "object digest")
    obj = u.Object(data)
    models, tags = {}, {}
    for name, info, section, off, size in obj.syms:
        key = obj.text(name)
        if key not in ROWS | EXTERNAL:
            continue
        body = obj.section(section)
        require(info & 15 == 2 and off == 0 and len(body) == size, "full function")
        fields = []
        for k, (kind, sym, addend) in sorted(obj.relocations(section).items()):
            _, _, dst, start, _ = obj.syms[sym]
            require(start == 0 and addend == -4 and body[k:k+4] == bytes(4),
                    "empty PC-relative compiler field")
            f = dict(offset=k, kind=kind, addend=addend, section=dst)
            if kind == 2:
                tag, n, z = identify(obj, dst)
                require(tags.setdefault(tag, dst) == dst, "shared role split")
                f["vtable"] = [tag, n, z]
            else:
                require(kind == 4, "non-vtable field")
                f["callee"] = obj.section_name(dst) if dst else obj.text(obj.syms[sym][0])
            fields.append(f)
        models[key] = dict(body=body.hex(), fields=fields, section=section,
                           frame=frame(obj.frame(section, 0)))
    require(set(models) == set(ROWS) | set(EXTERNAL), "fixture completeness")
    require(set(tags) == set(range(1, 45)) and len(set(tags.values())) == len(tags),
            "tag bijection")
    return dict(models=models, object_sha256=pin)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("work", type=Path)
    parser.add_argument("--save", action="store_true")
    arg = parser.parse_args()
    normal = extract(arg.work / "first.o", NORMAL)
    bad = extract(arg.work / "shifted.o", SHIFT)
    emit("compiler.json", dump(dict(normal=normal, shifted=bad)), arg.save)
    print("PASS rustc 1.95.0 normal", NORMAL, "shifted", SHIFT)
    for k, m in normal["models"].items():
        print(k, len(bytes.fromhex(m["body"])), "roles",
              [f["vtable"][0] for f in m["fields"] if f["kind"] == 2])
