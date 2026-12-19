"""RE-002 (11389): quantity formatter that writes NAME(value) for a u64 newtype.

Compares the rebuilt Debug::fmt body with every uncompared #115 FDE of the same length (the
RE-002-i3929-pair-store-json-seq census) and names each window after the string that the #115 copy
loads: --generate DEPS, --verify, --verify --rebuild, --names.
"""
import importlib.util
import re
import struct
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location(
    "psj_census_for_qty_fmt", HERE.parent / "RE-002-i3929-pair-store-json-seq/census.py")
census = importlib.util.module_from_spec(spec)
spec.loader.exec_module(census)

WINDOW_PREFIX = "node115-i11389-qtyfmt-"
PACKET_REL = HERE.relative_to(census.ROOT).as_posix()
census.HERE = HERE
census.PACKET_REL = PACKET_REL
census.WINDOW_PREFIX = WINDOW_PREFIX
census.CRATES = ["hl_i11389_qty_fmt"]
census.SEQ = re.compile(r"^_ZN59_\$LT\$hl_i11389_qty_fmt\.\.Wei\$u20\$as\$u20\$core\.\.fmt\.\.Debug\$GT\$3fmt17h[0-9a-f]{16}E$")


def read(node, va, n):
    data = node.data
    phoff, phentsize, phnum = struct.unpack_from("<Q", data, 32)[0], *struct.unpack_from("<HH", data, 54)
    for i in range(phnum):
        p = struct.unpack_from("<IIQQQQQQ", data, phoff + i * phentsize)
        if p[0] == 1 and p[3] <= va < p[3] + p[5]:
            return data[p[2] + va - p[3]:p[2] + va - p[3] + n]
    raise ValueError(hex(va))


def name_of(node, start, end):
    """The first rip-relative lea loads the name; the store of an imm32 to [rsp+0x10] gives its length."""
    code = node.code(start, end)
    i = code.index(bytes([0x48, 0x8D, 0x05]))
    va = start + i + 7 + struct.unpack_from("<i", code, i + 3)[0]
    j = code.index(bytes([0x48, 0xC7, 0x44, 0x24, 0x10]))
    length = struct.unpack_from("<I", code, j + 5)[0]
    return read(node, va, length).decode()


def build_delta(records, bodies_sha, census_sha):
    delta = BASE_DELTA(records, bodies_sha, census_sha)
    node = census.Node()
    for w, r in zip(delta["windows"], records):
        name = name_of(node, r["start"], r["end"])
        w["component"] = "assets"
        w["label"] = ("Quantity formatter writing %s(value) for a u64 newtype: the name is a runtime str argument, the "
                      "value a u64 temporary, and the closing parenthesis a separate write_str (stand-in source; "
                      "macro and type names not established) (%#x)" % (name, r["start"]))
        w["source_kind"] = "first-party clean-room rebuild (rustc 1.95.0)"
        for key in ("dependency", "dependency_identity"):
            w.pop(key, None)
    return delta


BASE_DELTA = census.build_delta
verify, generate, sha, Node = census.verify, census.generate, census.sha, census.Node

if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--generate", type=Path)
    parser.add_argument("--verify", action="store_true")
    parser.add_argument("--rebuild", action="store_true")
    parser.add_argument("--names", action="store_true")
    a = parser.parse_args()
    if a.names:
        import json
        doc = json.loads((HERE / "census.json").read_text())
        node = census.Node()
        for r in doc["records"]:
            print(hex(r["start"]), name_of(node, r["start"], r["end"]))
    else:
        generate(a.generate) if a.generate else verify(a.rebuild)
