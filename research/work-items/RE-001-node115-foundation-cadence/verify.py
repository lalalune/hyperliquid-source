"""Trace the lazy interval, Once vtable and duration conversion on Linux node #115."""
import argparse
import json
from pathlib import Path
import runpy
import struct

HERE = Path(__file__).resolve().parent
shared = runpy.run_path(str(HERE.parent / "RE-001-node115-foundation-map-helpers/verify.py"))
from bole_rate115 import SHA256, load_image
from byte_progress import compare, digest, require

read_at = shared["read_at"]
Build = shared["common"]["Build"]
DURATION = 0x15ed960
CELL = 0x64efce0
VTABLE = 0x63f8d30
CONSTANTS = {19: 0x4599a0, 85: 0x459090, 103: 0x459090, 131: 0x459360, 164: 0x458d58}
ROUND = 0x64e1890


def rel32(image, position):
    return position + 4 + struct.unpack("<i", read_at(image, position, 4))[0]


def context(image):
    relative = image.relative()
    for call, slot, function in [
        (0x14c3c1b, 0x64df9f0, 0x5c87d50), (0x14c478a, 0x64e0040, 0x5c9a340),
        (0x14c47dc, 0x64e0048, 0x16876b0), (0x14c4877, 0x64df830, 0x1680c10),
        (0x14c48a7, 0x64df6a0, 0x1680c30), (0x154ce88, 0x64e0f70, DURATION),
        (0x154cee3, 0x64e0f78, 0x162a9a0), (0x154cf4f, 0x64e0aa0, 0x16290d0),
    ]:
        require(read_at(image, call, 2) == b"\xff\x15" and rel32(image, call+2) == slot
                and relative[slot] == function, "indirect call")
    require(rel32(image, 0x14c3b70) == 0x64e0030 and relative[0x64e0030] == CELL and
            relative[CELL] == 0x14c4770 and rel32(image, 0x14c3c06) == VTABLE, "cell")
    require(rel32(image, 0x14c477c) == 0x464990 and read_at(image, 0x464990, 18) == b"LINER_FLUSH_PERIOD"
            and read_at(image, rel32(image, 0x14c47a0), 8) == struct.pack("<d", 60), "setting")
    require(rel32(image, 0x14c4873) == 0x63f8df8 and rel32(image, 0x14c4899) == 0x63f8de0 and
            image.location(0x63f8df8, relative) == ("base/src/liner.rs", 17, 84) and
            image.location(0x63f8de0, relative) == ("base/src/liner.rs", 17, 74), "location")
    require(rel32(image, 0x14c4892) == 0x63f8e60 and relative[0x63f8e78] == 0x14bb880 and
            read_at(image, rel32(image, 0x14bb897), 15) == b"ParseFloatError" and
            read_at(image, rel32(image, 0x14bb8b4), 4) == b"kind", "parse error formatter")
    require(relative[0x64e0008] == 0x154ce40 and rel32(image, 0x154cf89) == 0x4679d0 and
            read_at(image, 0x4679d0, 12) == struct.pack("<III", 0x7fffd6de, 86399, 999999999), "deadline")
    return [dict(address=a, end=image.exact_fde(a)[1],
                 sha256=digest(read_at(image, a, image.exact_fde(a)[1]-a)))
            for a in (0x14c3b30, 0x14c4770, 0x154ce40, 0x14bb880, 0x63efe40)]


def unique(build, marker):
    require(bool(marker), 'empty marker')
    name, = [s for s in build.functions if marker in s]
    return name


def read_cell(build, image):
    configured = unique(build, "10configured17h")
    operands = {pos: sym[1] for pos, _, _, sym in build.operands(".text." + configured)}
    cell = operands[5]
    require("6PERIOD" in cell and build.data[cell] == read_at(image, CELL, 16)
            == struct.pack("<QII", 0, 3, 0), "initial state")
    (pos, kind, addend, (_, section, value)), = build.operands(cell)
    require((pos, kind, addend, value) == (0, 1, 0, 0), "initializer")
    initializer = section.removeprefix(".text.")
    table = operands[67]
    require(build.data[table] == read_at(image, VTABLE, 40) == struct.pack("<5Q", 0, 8, 8, 0, 0),
            "vtable layout")
    callbacks = []
    for (pos, kind, addend, (_, sec, v)), (offset, address, marker) in zip(
            build.operands(table), [(24, 0x14c3f80, "40call_once"), (32, 0x14c2030, "15call_once_force")],
            strict=True):
        require((pos, kind, addend, v) == (offset, 1, 0, 0) and marker in sec
                and image.relative()[VTABLE + pos] == address, "vtable entry")
        callbacks.append((address, sec.removeprefix(".text.")))
    return initializer, callbacks


def bindings(image, build, start, name):
    links = []
    for pos, kind, addend, (label, sec, value) in build.operands(".text." + name):
        dest = rel32(image, start + pos)
        require(addend == -4, "addend")
        link = dict(offset=pos, destination=dest, symbol=label)
        if start == DURATION and pos in CONSTANTS:
            require(kind == 2 and dest == CONSTANTS[pos], "pool pointer")
            raw = build.data[sec][value:value+8]
            require(read_at(image, dest, 8) == raw, "pool value")
            link["constant_hex"] = raw.hex()
        elif start == DURATION:
            require((pos, kind, label, dest) == (25, 9, "round", ROUND) and
                    image.relative()[dest] == 0x63efe40, "round")
            link["target"] = image.relative()[dest]
        elif pos == 36:
            require(kind == 2 and dest == 0x63f8d98, "location pointer")
            (off, ty, extra, (_, path, idx)), = build.operands(sec)
            _, length, line, col = struct.unpack("<QQII", build.data[sec])
            text = build.data[path][idx+extra:idx+extra+length]
            require((off, ty, line, col) == (0, 1, 219, 49) and
                    read_at(image, image.relative()[dest], length) == text and
                    image.location(dest, image.relative()) == ("library/std/src/sync/once.rs", line, col),
                    "sysroot location")
            link["path"] = text.decode()
        else:
            symbol, target = {42: ("13unwrap_failed", 0x1680c10), 48: ("14panic_poisoned", 0x5c9d1a0)}[pos]
            require(kind == 9 and label.endswith(symbol) and image.relative()[dest] == target, "panic")
            link["target"] = target
        links.append(link)
    require(len(links) == (6 if start == DURATION else 3), "operands")
    return links


def verify(image, build):
    related = context(image)
    initializer, callbacks = read_cell(build, image)
    rows, code = [], bytearray()
    for start, name in [(DURATION, unique(build, "duration_from_seconds17h")), *callbacks]:
        _, end = image.exact_fde(start)
        target = read_at(image, start, end-start)
        body, fields = build.functions[name]
        metrics = compare(body, target, fields)
        require(metrics["relocation_qualified"], "code")
        links = bindings(image, build, start, name)
        dependency = None if start == DURATION else ("rust-core" if start == 0x14c3f80 else "rust-std")
        rows.append(dict(start=start, end=end, symbol=name, dependency=dependency, source_offset=len(code),
                         source_body_sha256=digest(body), target_body_sha256=digest(target),
                         relocations=fields, comparison=metrics, bindings=links))
        code.extend(body)
    other = []
    for address, name in [(0x14c4770, initializer), (0x154ce40, unique(build, "4tick17h"))]:
        body, masks = build.functions[name]
        other.append(dict(address=address, symbol=name, source_hex=body.hex(), source_size=len(body),
                          target_size=image.exact_fde(address)[1]-address, relocations=masks))
    return dict(target_sha256=SHA256, context=related, records=rows, other_bodies=other), code


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("obj", type=Path)
    parser.add_argument("--save", action="store_true")
    args = parser.parse_args()
    build = Build(args.obj.read_bytes())
    image = load_image()
    doc, code = verify(image, build)
    for row in doc["records"]:
        print(f"{row['start']:#x} {row['end']-row['start']} bytes, {row['comparison']['raw_equal_bytes']} raw")
    image.blob = bytearray(image.blob)
    for address, failure in [(0x14c3b70, "cell"), (CELL+8, "initial state"), (VTABLE+8, "vtable layout"),
                             (0x464990, "setting"), (0x459718, "setting"), (0x154ce8a, "indirect call"),
                             (0x4679d0, "deadline"), (DURATION, "code"), (DURATION+25, "round"),
                             (0x4599a0, "pool value"), (0x14c3f80+36, "location pointer"),
                             (0x14c2030, "code")]:
        pos = image.offset(address)
        image.blob[pos] ^= 1
        try:
            verify(image, build)
        except ValueError as exc:
            require(str(exc) == failure, f"unexpected failure at {address:#x}: {exc}")
        else:
            raise ValueError(f"accepted change at {address:#x}")
        finally:
            image.blob[pos] ^= 1
    print("Rejected 12 corruptions of constants, code, state and call destinations.")
    for filename, content in [("records.json", json.dumps(doc, indent=2) + "\n"),
                              ("rebuilt.hex", code.hex() + "\n")]:
        path = HERE / filename
        if args.save:
            path.write_text(content)
        else:
            require(path.read_text() == content, f"changed {filename}")
