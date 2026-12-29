"""Compare the three UTC wrappers in a release build of node115-base with node #115."""
import argparse
import hashlib
import json
import re
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(ROOT / "research/work-items/RE-002-node115-std-census"))

from bole_rate115 import load_image
from byte_progress import compare, require
from census import ar_members, object_functions
from elf_index import sections

# Full ELF VAs. The last column is the relocated reference to the wrapper.
WINDOWS = [
    ("unix_millis", 0x1567990, 0x1567A38, 0x64E1268),
    ("utc_now", 0x1567A40, 0x1567A46, 0x64F00F0),
    ("absolute_seconds", 0x1567BA0, 0x1567C0E, 0x64E1278),
]
# Each entry describes a source object relocation, its linked target address,
# and either its callee or the width of its constant.
CALLEES = {
    0x64E0990: (0x1629690, "offset3utc3Utc3now"),
    0x64E0FC0: (0x162A290, "NaiveDateTime21signed_duration_since"),
}
OPERANDS = {
    "unix_millis": [],
    "utc_now": [(2, 9, 0x64E0990, 0)],
    "absolute_seconds": [(3, 9, 0x64E0FC0, 0), (53, 2, 0x458D50, 8), (104, 2, 0x450180, 16)],
}


def digest(data):
    return hashlib.sha256(data).hexdigest()


def payload(blob, section):
    start = section["offset"]
    return blob[start:start + section["size"]]


def object_operands(blob, symbol):
    """Resolve the actual ET_REL referent, including local constant-pool offsets."""
    secs = sections(blob)
    named = {s["name"]: s for s in secs}
    relsec = named.get(".rela.text." + symbol)
    if relsec is None:
        return []
    strings = payload(blob, named[".strtab"])
    symbols = payload(blob, named[".symtab"])
    rows = []
    for offset, info, addend in struct.iter_unpack("<QQq", payload(blob, relsec)):
        name, _, _, index, value, _ = struct.unpack_from("<IBBHQQ", symbols, 24 * (info >> 32))
        label = strings[name:strings.index(0, name)].decode()
        rows.append((offset, info & 0xffffffff, addend, label, payload(blob, secs[index])[value:] if index else b""))
    return rows


def compare_build(deps, image):
    obj, = deps.glob("node115_base-*.o")
    chrono, = deps.glob("libchrono-*.rlib")
    obj = obj.read_bytes()
    functions = list(object_functions(obj))
    chrono_functions = {
        s: (body, relocs)
        for name, member in ar_members(chrono.read_bytes()) if name.endswith(".o")
        for syms, body, relocs in object_functions(member) for s in syms
    }
    source_bytes = bytearray()
    records = []
    for name, start, end, incoming in WINDOWS:
        (syms, body, _), = [f for f in functions if any(f"4time{len(name)}{name}17h" in s for s in f[0])]
        symbol, = syms
        require(image.exact_fde(start) == (start, end), "target extent")
        require(image.relative()[incoming] == start, "wrapper reference")
        captured = image.blob[image.offset(start):image.offset(start) + end - start]
        relocs = []
        bindings = []
        for actual, expected in zip(object_operands(obj, symbol), OPERANDS[name], strict=True):
            off, kind, addend, label, local = actual
            offset, rtype, destination, width = expected
            require((off, kind, addend) == (offset, rtype, -4), "source relocation")
            resolved = start + off + 4 + struct.unpack_from("<i", captured, off)[0]
            require(resolved == destination, "linked operand destination")
            relocs.append(dict(offset=off, kind=kind, addend=addend, width=4))
            binding = dict(address=hex(resolved))
            if width:
                const = image.blob[image.offset(resolved):image.offset(resolved) + width]
                require(local[:width] == const, "constant pool differs")
                binding["constant_hex"] = const.hex()
            else:
                callee, ident = CALLEES[destination]
                require(ident in label and image.relative()[resolved] == callee, "callee identity")
                dep_body, dep_relocs = chrono_functions[label]
                _, dep_end = image.exact_fde(callee)
                native = image.blob[image.offset(callee):image.offset(callee) + dep_end - callee]
                binding.update(callee=hex(callee), symbol=ident, target_bytes=len(native), source_bytes=len(dep_body),
                               target_sha256=digest(native), source_sha256=digest(dep_body))
                if len(native) == len(dep_body):
                    masks = [dict(offset=o, kind=k, addend=a) for o, k, a in dep_relocs]
                    binding["callee_comparison"] = compare(dep_body, native, masks)
            bindings.append(binding)
        result = compare(body, captured, relocs)
        require(result["relocation_qualified"], f"{name} instruction mismatch")
        records.append(dict(name=name, start=start, end=end, incoming_slot=hex(incoming),
                            source_offset=len(source_bytes), source_body_sha256=digest(body),
                            target_body_sha256=digest(captured), target_hex=captured.hex(),
                            relocations=relocs, bindings=bindings, comparison=result))
        source_bytes.extend(body)
    return dict(target_sha256=digest(image.blob), records=records), bytes(source_bytes)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("deps", type=Path, help="clean release/deps build with --emit=obj")
    parser.add_argument("--save", action="store_true", help="write new evidence instead of verifying")
    parser.add_argument("--controls", action="store_true", help="exercise the checks after image authentication")
    args = parser.parse_args()
    image = load_image(ROOT / "artifacts/node/115/hl-node")
    records, bodies = compare_build(args.deps, image)
    outputs = {"records.json": json.dumps(records, indent=2) + "\n", "rebuilt.hex": bodies.hex() + "\n"}
    for name, content in outputs.items():
        if args.save:
            (HERE / name).write_text(content, encoding="utf-8")
        else:
            require((HERE / name).read_text(encoding="utf-8") == content, "saved evidence differs: " + name)
    for r in records["records"]:
        c = r["comparison"]
        print(f'{r["name"]}: {c["raw_equal_bytes"]}/{c["bytes"]} raw; {c["relocation_bytes"]} relocation bytes')
    if args.controls:
        # Exercise the semantic checks underneath the whole-file digest in memory.
        image.blob = bytearray(image.blob)
        for va, message in [(0x1567a35, "unix_millis instruction mismatch"),
                            (0x1567ba3, "linked operand destination"),
                            (0x458d50, "constant pool differs")]:
            at = image.offset(va)
            image.blob[at] ^= 1
            try:
                compare_build(args.deps, image)
            except ValueError as error:
                require(str(error) == message, f"unexpected control failure: {error}")
                print(f"Rejected change at {va:#x}: {error}")
            else:
                raise ValueError(f"missed control at {va:#x}")
            finally:
                image.blob[at] ^= 1


if __name__ == "__main__":
    main()
