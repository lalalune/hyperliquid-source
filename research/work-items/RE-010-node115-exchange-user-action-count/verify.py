"""Rebuild the serializer harness and compare complete functions with node #115.

Uses the comparison, destination decoding and controls of RE-001-node115-base-l1map-from-iter and adds two
things: the functions come from a cargo build (thin LTO), and every constant that a function points to is
named by its bytes, so the field-name strings are compared with #115 as well.

  verify.py           rebuild twice, compare with the committed bytes and #115, run the controls
  verify.py --static  recheck committed bytes, constants, destinations and controls without rustc
  verify.py --write   rebuild, then rewrite bodies.bin and records.json from spec.json
"""
import importlib.util
import json
import os
import re
import struct
import subprocess
import sys
from pathlib import Path

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
SPEC = importlib.util.spec_from_file_location("l1map_verify", PACKET.parent / "RE-001-node115-base-l1map-from-iter/verify.py")
base = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(base)
BUILD = ["cargo", "+1.95.0", "build", "--release", "--offline", "--locked"]


def _strict_object_pairs_217_2304(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def constants(obj):
    """Read-only data without relocations, by section name."""
    shoff = struct.unpack_from("<Q", obj, 40)[0]
    size, count, names = struct.unpack_from("<HHH", obj, 58)
    secs = [struct.unpack_from("<IIQQQQIIQQ", obj, shoff + i * size) for i in range(count)]
    moved = set(s[7] for s in secs if s[1] == 4)
    table = dict()
    for i, s in enumerate(secs):
        at = secs[names][4] + s[0]
        name = obj[at:obj.index(0, at)].decode()
        if name.startswith(".rodata") and i not in moved:
            table[name] = obj[s[4]:s[4] + s[5]].hex()
    return table


def plain(name):
    """Drop the crate hashes and LLVM module suffixes, which depend on the checkout path."""
    return re.sub(r"\.llvm\.\d+$", "", re.sub(r"Cs[0-9A-Za-z]+_(?=\d)", "Cs_", name))


def build(source, out):
    env = dict(os.environ, CARGO_TARGET_DIR=str(out), RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0")
    subprocess.run(BUILD, check=True, capture_output=True, cwd=source, env=env)
    found = dict()
    for path in sorted((out / "release/deps").glob("user_action_count_bin-*.user_action_count*.rcgu.o.rcgu.o")):
        obj = path.read_bytes()
        table = constants(obj)
        for name, body, rows in base.functions(obj):
            rows = [(o, k, "const:" + table[n] if n in table else plain(n), a) for o, k, n, a in rows]
            found.setdefault(plain(name), (body, rows))
    return found


def check_constants(image, records):
    texts = 0
    for r in records:
        for x in r["relocations"]:
            if x["symbol"].startswith("const:"):
                want = bytes.fromhex(x["symbol"][6:])
                base.require(image.read(int(x["destination"], 16), len(want)) == want, "constant differs")
                texts += 1
                for at in range(len(want)):
                    bad = bytearray(want)
                    bad[at] ^= 1
                    base.require(image.read(int(x["destination"], 16), len(want)) != bytes(bad), "constant control")
    return texts


if __name__ == "__main__":
    base.build, base.FLAGS = build, BUILD
    rows = json.loads((PACKET / "records.json").read_text(), object_pairs_hook=_strict_object_pairs_217_2304)["records"] if "--write" not in sys.argv else []
    print("equal_constants:", check_constants(base.Image(), rows)) if rows else None
    base.main(PACKET, "harness")
