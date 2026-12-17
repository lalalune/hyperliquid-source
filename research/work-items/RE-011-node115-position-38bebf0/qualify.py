"""Relocation-qualified comparison of node 115 0x38bebf0 against the post-ThinLTO object of harness/.
Static only. Builds harness/ with cargo +1.95.0 (-Csave-temps keeps the post-LTO objects), extracts the
position body and its relocation records from the object, masks only those relocation fields, and compares
every other byte with the authenticated target. Each exact object symbol (hash and
.llvm suffix kept, so separate drop-glue copies stay separate) must decode to exactly one target
destination, and distinct symbols to distinct destinations.
Writes object.json (body hex + relocations + mapping) when --write is given; otherwise checks object.json.
"""
import argparse
import hashlib
import importlib.util
import json
import os
import re
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

PACKET = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location("evm_position_38bebf0_verify", PACKET / "verify.py")
verify = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(verify)

CRATE = "evm_position_38bebf0"
OUT = PACKET / "object.json"


def object_function(data, needle):
    shoff = struct.unpack_from("<Q", data, 40)[0]
    entsize, count, shstrndx = struct.unpack_from("<HHH", data, 58)
    heads = [struct.unpack_from("<IIQQQQIIQQ", data, shoff + i * entsize) for i in range(count)]

    def body(i):
        return data[heads[i][4]:heads[i][4] + heads[i][5]]
    symtab = next((i for i, h in enumerate(heads) if h[1] == 2), None)
    if symtab is None:
        return None
    strings = body(heads[symtab][6])

    def name(at, table=strings):
        return table[at:table.index(b"\0", at)].decode()

    def raw(symbol):
        return name(symbol[0]) if symbol[1] & 15 != 3 else name(heads[symbol[3]][0], body(shstrndx))
    symbols = [struct.unpack_from("<IBBHQQ", body(symtab), at) for at in range(0, heads[symtab][5], 24)]
    hits = [s for s in symbols if s[1] & 15 == 2 and s[5] and needle in name(s[0])]
    if not hits:
        return None
    verify.require(len(hits) == 1, "Ambiguous symbol")
    _, _, _, index, value, size = hits[0]
    relocations = []
    for i, head in enumerate(heads):
        if head[1] != 4 or head[7] != index:
            continue
        rows = body(i)
        for at in range(0, len(rows), 24):
            offset, info, addend = struct.unpack_from("<QQq", rows, at)
            if value <= offset < value + size:
                exact = raw(symbols[info >> 32])
                symbol = re.sub(r"17h[0-9a-f]{16}E", "E", exact)
                symbol = re.sub(r"\.llvm\.\d+$", "", re.sub(r"anon\.[0-9a-f]{32}\.", "anon.", symbol))
                relocations.append({"offset": offset - value, "width": 4, "kind": info & 0xffffffff,
                                    "addend": addend, "symbol": symbol, "object_symbol": exact})
    relocations.sort(key=lambda r: r["offset"])
    return {"hex": body(index)[value:value + size].hex(), "relocations": relocations}


def build():
    with tempfile.TemporaryDirectory(prefix="evm-38bebf0-") as tmp:
        env = dict(os.environ, CARGO_TARGET_DIR=tmp)
        subprocess.run(["cargo", "+1.95.0", "rustc", "--offline", "--locked", "--release", "--quiet",
                        "--target", "x86_64-unknown-linux-gnu",
                        "--manifest-path", str(PACKET / "harness/Cargo.toml"), "--bin", CRATE,
                        "--", "-Csave-temps"], check=True, env=env)
        found = None
        for path in sorted((Path(tmp) / "x86_64-unknown-linux-gnu/release/deps").glob(CRATE + "-*.o")):
            item = object_function(path.read_bytes(), verify.NEEDLE)
            if item:
                verify.require(found is None or found == item, "Two bodies for position")
                found = item
        verify.require(found is not None, "position body missing from post-LTO objects")
        return found


SUPPORTED = {2: "R_X86_64_PC32", 4: "R_X86_64_PLT32", 9: "R_X86_64_GOTPCREL", 41: "R_X86_64_GOTPCRELX",
             42: "R_X86_64_REX_GOTPCRELX"}


def compare(image, obj):
    size = image.extent(verify.START)
    size = size["end"] - size["start"]
    target = image.read(verify.START, size)
    built = bytes.fromhex(obj["hex"])
    verify.require(len(built) == size, "length differs")
    mask = set()
    mapping = {}
    for r in obj["relocations"]:
        verify.require(r["kind"] in SUPPORTED, "unsupported relocation kind %d" % r["kind"])
        mask.update(range(r["offset"], r["offset"] + 4))
        field = struct.unpack_from("<i", target, r["offset"])[0]
        place = verify.START + r["offset"]
        dest = place + field - r["addend"]
        mapping.setdefault(r["object_symbol"], set()).add(dest)
    unequal = [i for i in range(size) if i not in mask and built[i] != target[i]]
    one_to_one = all(len(v) == 1 for v in mapping.values())
    dests = [next(iter(v)) for v in mapping.values()]
    return {
        "target": {"start": hex(verify.START), "size": size,
                   "sha256": hashlib.sha256(target).hexdigest()},
        "built_sha256": hashlib.sha256(built).hexdigest(),
        "raw_equal_bytes": sum(1 for i in range(size) if built[i] == target[i]),
        "masked_bytes": len(mask),
        "unmasked_unequal_offsets": unequal,
        "relocations": len(obj["relocations"]),
        "symbol_to_target": {k: [hex(x) for x in sorted(v)] for k, v in sorted(mapping.items())},
        "each_symbol_one_destination": one_to_one,
        "distinct_symbols_distinct_destinations": len(set(dests)) == len(dests),
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true", help="rebuild and write object.json")
    ap.add_argument("--rebuild", action="store_true", help="rebuild and require equality with object.json")
    args = ap.parse_args()
    image = verify.Image(verify.TARGET.read_bytes())
    if args.write or args.rebuild:
        obj = build()
        if args.rebuild:
            verify.require(obj == json.loads(OUT.read_text())["object"], "rebuilt object differs from object.json")
    else:
        obj = json.loads(OUT.read_text())["object"]
    result = compare(image, obj)
    if args.write:
        OUT.write_text(json.dumps({"object": obj, "comparison": result}, indent=1) + "\n")
    print(json.dumps(result, indent=1))


if __name__ == "__main__":
    main()
