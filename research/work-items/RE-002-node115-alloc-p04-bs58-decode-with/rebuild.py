#!/usr/bin/env python3
"""Rebuild bs58 0.5.1 <&mut Vec<u8> as DecodeTarget>::decode_with and compare it with node #115 0x3d9e6a0.

Static only: the probe is compiled, never run, and the node is read as bytes.
  --build DIR   compile with cargo into DIR and take the function from there instead of from bodies.bin
  --write       refresh records.json and bodies.bin (needs --build)

The program is the harness of RE-010-node115-action-dispatch-hash32-parse-44daf80 (parse_hash32, whose base58 arm is
bs58::decode(s).into_vec()), built as that packet builds it. That build already keeps decode_with as a call in another
codegen unit, as #115 does at 0x44daff2. The comparison is the rebuild module of RE-001-node115-alt-l1map-rows.
"""
import importlib.util
import os
from pathlib import Path
import re
import subprocess

HERE = Path(__file__).resolve().parent
HARNESS = HERE.parent/"RE-010-node115-action-dispatch-hash32-parse-44daf80/harness"
spec = importlib.util.spec_from_file_location("l1map_rows_rebuild", HERE.parent/"RE-001-node115-alt-l1map-rows/rebuild.py")
rows = importlib.util.module_from_spec(spec)
spec.loader.exec_module(rows)
rows.HERE = HERE
CRATE = "hash32_parse_44daf80"


def portable(symbol):
    """Legacy symbol without its hash and LLVM suffix, which depend on the checkout path."""
    return re.sub(r"\.llvm\.\d+", "", re.sub(r"17h[0-9a-f]{16}E", "E", symbol))


def compile_probe(directory):
    env = {**os.environ, "CARGO_TARGET_DIR": str(directory), "RUSTFLAGS": "", "CARGO_INCREMENTAL": "0"}
    subprocess.run(["cargo", "+1.95.0", "rustc", "--release", "--offline", "--locked", "--quiet",
                    "--manifest-path", str(HARNESS/"Cargo.toml"), "--bin", CRATE, "--", "-C", "save-temps",
                    "-A", "warnings"], env=env, check=True)


def functions(directory):
    """The decode_with instance of the program, as (code, relocations, exception table, object)."""
    found, objects = {}, []
    for path in sorted((Path(directory)/"release/deps").glob(CRATE+"-*.o")):
        if path.read_bytes()[:4] != b"\x7fELF":
            continue
        obj = rows.insert.Object(path)
        obj.others = objects
        objects.append(obj)
        for name, kind, section, value, size in obj.symbols:
            if kind != 2 or not section or "DecodeTarget" not in name or "11decode_with" not in name:
                continue
            code = obj.content(section)[value:value+size]
            relocs = [(a-value, k, x, n) for a, k, x, n in obj.relocations(section) if value <= a < value+size]
            table = next((i for i, n in enumerate(obj.names) if n == ".gcc_except_table."+name), None)
            entry = (code, relocs, obj.content(table) if table else b"", obj)
            if found.setdefault(portable(name), entry)[0] != code:
                raise ValueError("two bodies for "+name)
    return found


BASE_CONSTANT, BASE_CHECK = rows.constant, rows.check_constant
VENDORED = re.compile(r"^.*/bs58-0\.5\.1/")


def constant(obj, name):
    """A bs58 panic location keeps only its path inside the crate: cargo puts the registry copy under CARGO_HOME."""
    found = BASE_CONSTANT(obj, name)
    if "path" in found and VENDORED.match(found["path"]):
        found["path"] = VENDORED.sub("bs58/", found["path"])
    return found


def check_constant(target, start, row, address):
    """#115 holds its vendored copy, /home/ubuntu/hl/code_Mainnet/z_vendor/bs58/src/...; compare from bs58/ on."""
    want = row["constant"]
    if not want.get("path", "").startswith("bs58/"):
        return BASE_CHECK(target, start, row, address)
    size, line, column = rows.struct.unpack("<QII", target.read(address+8, 16))
    path = target.read(target.relative[address], size).decode()
    if not path.endswith("/"+want["path"]) or (line, column) != (want["line"], want["column"]):
        raise ValueError((hex(start), row["offset"], path, line, column, want))
    return dict(destination=hex(address), location=f"{want['path']}:{line}:{column}")


def kind(symbol):
    if "DecodeTarget" in symbol and "11decode_with" in symbol:
        return "decode_with"
    return "other"


rows.portable, rows.compile_probe, rows.functions, rows.kind = portable, compile_probe, functions, kind
rows.constant, rows.check_constant = constant, check_constant

if __name__ == "__main__":
    rows.main()
