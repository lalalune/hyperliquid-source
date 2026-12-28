"""Issue #3911. Static comparison of the complete node #115 greeting decoder."""
import argparse
import json
import re
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-012-node115-tcp-stream-polls"))
from verify import SHA256, compare, displacement, load_image, objects, require, select, sha

START, END = 0x2CE1590, 0x2CE172E
SCALAR = 0x2CD79C0
CALLERS = (0x27000FC, 0x2700195, 0x27003DF)
# The ranges are the 16-byte AllowedEnumVariants values (including padding).
DATA = {
    0x4553C0: bytes(16),
    0x60F742: b"TcpId",
    0x606DC4: b"BroadcastGroup",
    0x451270: struct.pack("<IIII", 0, 0, 0, 1),
}
EDGES = {96: SCALAR, 211: SCALAR, 243: 0x4553C0, 252: 0x60F742,
         352: 0x606DC4, 364: 0x451270}


def check_edges(target, relocs):
    require(len(target) == END - START, "target extent")
    require([r["offset"] for r in relocs] == list(EDGES), "unexpected relocation set")
    for row in relocs:
        at = row["offset"]
        dest = EDGES[at]
        require(row["addend"] == -4 and row["kind"] == (4 if dest == SCALAR else 2),
                "relocation kind or addend")
        require(row["destination"] == dest == displacement(START, target, at),
                "redirected operand")


def capture(directory):
    group = objects(directory, "greetings", "greetings")
    obj, name, section, source = select(group, "TcpGreeting$GT$6decode", START)
    _, _, scalar_section, scalar = select(group, "u32$u20$as$u20$greetings..scalar..Decode", SCALAR)
    relocs = []
    for at, kind, addend, (symbol, sec, value, _, _) in obj.rela(section):
        dest = EDGES[at]
        if dest == SCALAR:
            require(sec == scalar_section and value == 0 and source[at-1] == 0xe8,
                    "u32 call")
        else:
            data = DATA[dest]
            require(sec.startswith(".rodata") and obj.data[sec][value:value+len(data)] == data,
                    "object error metadata")
        relocs.append(dict(offset=at, kind=kind, addend=addend, destination=dest))
    return source, dict(symbol=name, relocations=relocs, scalar_bytes=len(scalar),
                        scalar_sha256=sha(scalar))


def measure(image, source, obj):
    def read(va, length):
        offset = image.offset(va)
        return image.blob[offset:offset+length]

    require(image.exact_fde(START) == (START, END), "decoder FDE")
    require(image.exact_fde(SCALAR) == (SCALAR, SCALAR + 243), "scalar FDE")
    for pc in CALLERS:
        call = read(pc, 5)
        require(image.fde(pc)[0] == 0x2700010 and call[0] == 0xe8
                and displacement(pc, call, 1) == START, "wrapper call")
    for va, data in DATA.items():
        require(read(va, len(data)) == data, "target error metadata")
    target = read(START, END - START)
    check_edges(target, obj["relocations"])
    return dict(target_sha256=SHA256, start=START, end=END, callers=list(CALLERS),
                source_body_sha256=sha(source), target_body_sha256=sha(target),
                object=obj, comparison=compare(source, target, obj["relocations"]))


def symbol_name(symbol):
    # A path dependency change can alter the Rust crate disambiguator.
    match = re.fullmatch(r"(_ZN.+)17h[0-9a-f]{16}E", symbol)
    require(match is not None, "invalid Rust symbol")
    return match[1]


def replay(directory=None, write=False):
    record = HERE / "records.json"
    code = HERE / "rebuilt.hex"
    if directory:
        source, obj = capture(directory)
    else:
        source = bytes.fromhex(code.read_text(encoding="utf-8"))
        obj = json.loads(record.read_text(encoding="utf-8"))["object"]
    result = measure(load_image(), source, obj)
    if write:
        require(directory is not None, "writing requires a rebuild")
        code.write_text(source.hex() + "\n", encoding="utf-8")
        record.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    saved = json.loads(record.read_text(encoding="utf-8"))
    require(symbol_name(saved["object"]["symbol"]) == symbol_name(obj["symbol"]),
            "decoder symbol changed")
    saved["object"]["symbol"] = obj["symbol"]
    require(result == saved and source == bytes.fromhex(code.read_text(encoding="utf-8")),
            "rebuild or comparison drift")
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target-dir", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    row = replay(args.target_dir, args.write)
    print(HERE.name, SHA256)
    print(json.dumps(row["comparison"]))
