"""Build and place six Rust runtime FMA dispatch functions without executing them."""
import argparse
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tarfile
import tempfile

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[3]
sys.path.insert(0, str(ROOT / "research/work-items/RE-012-keepalive-source-115"))
from compare_sources import Object
from keepalive_source115 import Image, TARGET_SHA, need, sha

RUST_SRC = "67b09138c8db96afc4bbfc69ea771ac9a091fd777698acb43f6dfd9fb7dea363"
PREFIX = "rust-src-1.95.0/rust-src/lib/rustlib/src/rust/library/compiler-builtins/"
# Linked addresses from the existing #115 dispatch packet; _xgetbv is the
# loader's PC-relative call destination, independently checked below as code.
FUNCTIONS = {
    "full_availability3fma": 0x63f0210,
    "fma12fma_with_fma": 0x63f0680,
    "fma13fma_with_fma4": 0x63f0690,
    "fma3fma11initializer": 0x63f06a0,
    "xsave7__xgetbv": 0x63f0720,
    "detect17load_x86_features": 0x63f0730,
}
FALLBACK = "fma12fma_fallback"
SYMBOLS = {**FUNCTIONS, FALLBACK: 0x63f0230,
           "fma3fma4FUNC": 0x64ffe00, "detect16get_cpu_features5CACHE.0": 0x6728920}


def build(archive, scratch):
    need(sha(archive.read_bytes()) == RUST_SRC, "official Rust 1.95.0 source archive")
    with tarfile.open(archive) as tar:
        tar.extractall(scratch, members=(m for m in tar.getmembers() if m.name.startswith(PREFIX)), filter="data")
    args = ["rustc", "+1.95.0", PREFIX + "compiler-builtins/src/lib.rs", "--edition=2024",
            "--target=x86_64-unknown-linux-gnu", "--crate-name", "compiler_builtins", "--crate-type=rlib",
            "--cfg", 'feature="compiler-builtins"', "--cfg", "arch_enabled", "--cfg", "intrinsics_enabled",
            "--cfg", "f16_enabled", "--cfg", "f128_enabled", "--cfg", 'feature="mem"',
            "-Copt-level=3", "-Ccodegen-units=1", "-Zunstable-options", "-Cforce-frame-pointers=non-leaf",
            "--cap-lints", "allow", "--emit=obj", "-o", "builtins.o"]
    subprocess.run(args, env={**os.environ, "RUSTC_BOOTSTRAP":"1"}, cwd=scratch, check=True)
    return Object((scratch / "builtins.o").read_bytes()), args


def function(symbols, suffix):
    symbol, = [s for s in symbols if s["info"] & 15 == 2 and s["name"].endswith(suffix)]
    return symbol


def place(obj, symbols, sym, base, layout):
    section = sym["section"]
    raw = obj.contents(section)
    need(sym["value"] == 0 and sym["size"] == len(raw), "whole source FUNC extent")
    data = bytearray(raw)
    fields = []
    for h in obj.sh:
        if h[1] != 4 or h[7] != section:
            continue
        need(h[9] == 24 and h[6] == obj.names.index(".symtab"), "SHT_RELA entries")
        for pos in range(h[4], h[4]+h[5], 24):
            off, info, addend = struct.unpack_from("<QQq", obj.data, pos)
            kind = info & 0xffffffff
            symbol = symbols[info >> 32]
            ref = symbol["name"] or obj.names[symbol["section"]]
            label, = [s for s in layout if ref.endswith(s)]
            need(kind in (2, 4) and addend == -4 and symbol["value"] == 0, "PC32 or PLT32")
            need(0 <= off <= len(raw)-4 and raw[off:off+4] == bytes(4), "source rel32 field")
            struct.pack_into("<i", data, off, layout[label] + addend - (base + off))
            fields.append({"offset":off, "kind":kind, "addend":addend, "symbol":ref,
                           "placement":hex(layout[label])})
    return raw, bytes(data), fields


def main(archive, output):
    version = subprocess.check_output(["rustc", "+1.95.0", "-vV"], text=True)
    need("59807616e1fa2540724bfbac14d7976d7e4a3860" in version, "compiler commit")
    with tempfile.TemporaryDirectory() as tmp:
        obj, args = build(archive, Path(tmp))
    symbols = obj.symbols(obj.names.index(".symtab"))
    target = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    need(sha(target) == TARGET_SHA, "node #115 digest")
    im = Image(target)
    need(im.relative[SYMBOLS["fma3fma4FUNC"]] == FUNCTIONS["fma3fma11initializer"], "slot initializer")
    cache = SYMBOLS["detect16get_cpu_features5CACHE.0"]
    need(any(s["type"] == 8 and s["address"] <= cache < s["address"]+s["size"]-3 for s in im.secs),
         "four-byte zero-filled cache")
    entries = []
    concatenated = bytearray()
    for suffix, va in FUNCTIONS.items():
        sym = function(symbols, suffix)
        raw, linked, fields = place(obj, symbols, sym, va, SYMBOLS)
        end = va + len(raw)
        need(im.fde_of(va) == (va,end), "target FDE has same extent as source FUNC")
        captured = im.read(va,len(raw))
        need(captured == linked, "all placed bytes match")
        need(bytes([linked[0]^1]) + linked[1:] != captured, "instruction-byte corruption rejected")
        if fields:
            _, wrong, _ = place(obj, symbols, sym, va+1, SYMBOLS)
            need(wrong != captured, "incorrect placement rejected")
        entries.append({"source_symbol":sym["name"], "start":hex(va), "end":hex(end),
                        "bytes":len(raw), "source_body_sha256":sha(raw), "raw_equal":raw==captured,
                        "raw_equal_bytes":sum(a==b for a,b in zip(raw,captured,strict=True)),
                        "placed_equal_bytes":len(linked), "placed_sha256":sha(linked),
                        "source_hex":raw.hex(), "placed_file_offset":len(concatenated), "relocations":fields})
        concatenated.extend(linked)
    negative = function(symbols,FALLBACK)
    source = obj.contents(negative["section"])
    va = SYMBOLS[FALLBACK]
    _, end = im.fde_of(va)
    need(negative["size"] == len(source) and end-va != len(source), "software fallback extent mismatch")
    if output:
        output.write_bytes(concatenated)
    else:
        need((PACKET/"placed.bin").read_bytes() == concatenated, "retained placed source output")
    print(json.dumps({"target_sha256":TARGET_SHA, "rustc":version.splitlines(), "source_archive_sha256":RUST_SRC,
                      "command":args, "environment":{"RUSTC_BOOTSTRAP":"1"}, "entries":entries,
                      "placed_file_sha256":sha(concatenated), "software_fallback":{
                          "start":hex(va), "end":hex(end), "target_bytes":end-va, "source_bytes":len(source),
                          "source_sha256":sha(source), "target_sha256":sha(im.read(va,end-va))}},
                     sort_keys=True, indent=2))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    parser.add_argument("--emit-placed", type=Path)
    arguments = parser.parse_args()
    main(arguments.archive.resolve(), arguments.emit_placed)
