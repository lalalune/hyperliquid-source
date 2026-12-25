"""Read the independent Rust object before looking at any matched visitor."""
import argparse
from hashlib import sha256
from pathlib import Path
import json
import re
import struct
import sys

sys.path.insert(0, "tools")
import unwind_compare_115 as u
from unwind_compare_115 import require

HERE = Path(__file__).resolve().parent
ROOT = Path("research/work-items")
VIS = ROOT / "RE-002-node115-elf-root-visitors"
GROUP = ROOT / "RE-002-node115-elf-root-groups"
PREFIX = ROOT / "RE-009-i3910-rayvisit42"
SOURCE = "26b98fe3f48eabf8cef96f1a99c64e7df9617e445f3a42e15a74e964331c4698"
OBJECT = "f29f72170922fed7152809c927ce32b22cf2248823adad63a8af97865338570a"
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


def sha(blob):
    return sha256(blob).hexdigest()


def dump(doc):
    return (json.dumps(doc, separators=(",", ":"), sort_keys=True) + "\n").encode()


def scope():
    roots = json.loads((HERE / "scope.json").read_bytes())
    require(len(roots) == len({r[0] for r in roots}) == 41 and sum(r[1] for r in roots) == 7672,
            "scope")
    return {a: (n, index, group) for a, n, index, group in roots}


def frame(record):
    return {k: record[k].hex() if isinstance(record[k], bytes) else record[k] for k in u.FIELDS}


def capture(path):
    source = (VIS / "visitors.rs").read_bytes()
    require(sha(source) == SOURCE, "source pin")
    rx = r"^row!\(visit_(\d+), (\d+), align\((\d+)\), \{ (.*?) \}, ([f0-9 ]+)\);"
    layouts = {int(k): (int(n), int(z), len(children.split()))
               for k, n, z, _, children in re.findall(rx, source.decode(), re.M)}
    binary = path.read_bytes()
    require(sha(binary) == OBJECT, "ET_REL digest")
    obj = u.Object(binary)
    models = {}
    for name, info, section, off, size in obj.syms:
        match = re.fullmatch(r"visit_(\d+)", obj.text(name))
        if not match:
            continue
        key = int(match[1])
        body = obj.section(section)
        require(info & 15 == 2 and off == 0 and len(body) == size, "whole STT_FUNC")
        fields, names = [], {}
        for k, (kind, sym, add) in sorted(obj.relocations(section).items()):
            _, _, dst, offset, _ = obj.syms[sym]
            require(add == -4 and body[k:k+4] == bytes(4), "nonempty compiler field")
            item = dict(offset=k, kind=kind, addend=add)
            if kind == 2:
                require(obj.section_name(dst).startswith(".data.rel.ro"), "descriptor section")
                length, alignment = struct.unpack_from("<QQ", obj.section(dst), offset+8)
                item["vtable"] = [names.setdefault(dst, len(names)), length, alignment]
            else:
                require(kind == 4 and "visitors5group" in obj.section_name(dst), "group callee")
            fields.append(item)
        n, z, count = layouts[key]
        require(len(names)+1 == len(fields) and fields[-1]["kind"] == 4, "visitor fields")
        models[key] = dict(size=n, align=z, count=count, section=section,
                           body=body.hex(), fields=fields, frame=frame(obj.frame(section, 0)))
    require(set(models) == set(range(212)), "visitor compiler set")
    used = {k for _, k, _ in scope().values()}
    return dict(object_sha256=OBJECT, source_sha256=SOURCE, compiler_functions=len(models),
                models={str(k): models[k] for k in sorted(used)})


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("object", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    data = capture(args.object)
    raw = dump(data)
    output = HERE / "sections.json"
    if args.write:
        output.write_bytes(raw)
    require(raw == output.read_bytes(), "compiler section drift")
    print("PASS ET_REL", OBJECT, "functions", data["compiler_functions"],
          "selected models", len(data["models"]), "sections", sha(raw))
