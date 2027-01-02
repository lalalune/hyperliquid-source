"""RE-001 #3906. Compare the value selector and both Display callbacks."""
import argparse
import json
from pathlib import Path
import runpy
import struct
import subprocess

HERE = Path(__file__).resolve().parent
v = runpy.run_path(str(HERE.parent / "RE-001-node115-foundation-tar-marker/verify.py"))
read, require, sha = (v[k] for k in ("read", "require", "sha"))
START = 0x565c340
ERROR, LIMITED = 0x4e395b0, 0x582a220
EDGES = {
    START: (ERROR, 0x443c67, LIMITED, 0x43b857, 0x64b0c18, 0x64e0b18),
    ERROR: (0x1456ae0,),
    LIMITED: (0x64e0120, 0x64b0ec0, 0x43b857, 0x64df6f0, 0x9365e2),
}
TEXT = {0x443c67: b"\x28Last load of FileModTimeTracker failed: \xc0\0",
        0x43b857: b"\xc0\0", 0x9365e2: b"[...]"}
SLOTS = {0x64e0b18: 0x150b310, 0x64e0120: 0x1688720, 0x64df6f0: 0x1680500}


def check(image, start, source, fields):
    require(start in EDGES, "unknown start")
    _, end = image.exact_fde(start)
    target = read(image, start, end-start)
    result = v["compare"](source, target, fields)
    require(result["relocation_qualified"], "body mismatch")
    for field, dest in zip(fields, EDGES[start], strict=True):
        kind = 9 if dest in SLOTS else 4 if start == ERROR else 2
        require(field["kind"] == kind and field["addend"] == -4, "relocation")
        require(v["displacement"](target, start, field["offset"]) == dest, "edge")
    return dict(start=start, end=end, source_body_sha256=sha(source), target_body_sha256=sha(target),
                target_hex=target.hex(), relocations=fields, destinations=list(map(hex, EDGES[start])),
                comparison=result)


def check_data(image):
    rel = image.relative()
    for slot, function in SLOTS.items():
        require(rel.get(slot) == function, "GOT")
    for address, data in TEXT.items():
        require(read(image, address, len(data)) == data, "literal")
    require(image.location(0x64b0c18, rel) == ("base/src/file_mod_time_tracker.rs", 62, 13),
            "Location")


def replay(image, obj):
    check_data(image)
    build = v["Build"](obj)
    names = {START: "read_value"}
    records = []
    raw = bytearray()
    for start, destinations in EDGES.items():
        name = names[start]
        code, fields = build.functions[name]
        row = check(image, start, code, fields)
        row.update(source_offset=len(raw), symbol=name)
        raw.extend(code)
        records.append(row)
        for (_, _, _, (symbol, sec, pos)), dest in zip(
                build.operands(".text." + name), destinations, strict=True):
            if dest in TEXT:
                data = TEXT[dest]
                require(build.data[sec][pos:pos+len(data)] == data, "source literal")
            elif dest in (ERROR, LIMITED):
                require(sec.startswith(".text.") and pos == 0, "Display pointer")
                names[dest] = sec.removeprefix(".text.")
            elif dest == 0x64b0c18:
                size, line, col = struct.unpack_from("<QII", build.data[sec], pos+8)
                path = v["pointee"](build, sec, pos, size)
                require(path == b"probe.rs", "source Location")
                row["source_location"] = [path.decode(), line, col]
            elif dest == 0x64b0ec0:
                require(build.data[sec][pos:pos+24] == read(image, dest, 24), "writer layout")
            else:
                token = {0x64e0b18: "6report6report", 0x1456ae0: "ErrorImpl$GT$7display",
                         0x64e0120: "9ArgumentsNtB5_7Display", 0x64df6f0: "4core3fmt5write"}[dest]
                require(token in symbol, "symbol")
    return dict(sha256=v["shared"]["SHA256"], compiler=v["RUST"], records=records), raw


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("obj", type=Path)
    parser.add_argument("--save", action="store_true")
    args = parser.parse_args()
    require(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip() == v["RUST"], "compiler")
    doc, raw = replay(v["load_image"](), args.obj.read_bytes())
    for name, value in [("records.json", json.dumps(doc, indent=2)), ("rebuilt.hex", raw.hex())]:
        if args.save:
            (HERE/name).write_text(value+"\n")
        else:
            require((HERE/name).read_text() == value+"\n", name)
    print(HERE.name, doc["sha256"], doc["compiler"])
    for row in doc["records"]:
        print(hex(row["start"]), row["comparison"])
