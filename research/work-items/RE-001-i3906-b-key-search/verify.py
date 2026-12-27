#!/usr/bin/env python3
"""Static #115 signed, byte-array and tagged-key ring searches; no ELF execution."""
import argparse
from importlib.util import module_from_spec, spec_from_file_location
import hashlib
import json
import re
from pathlib import Path
import struct
import subprocess

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
SPEC = spec_from_file_location("ring_proof", HERE.parent / "RE-001-i3906-b-ring-search/verify.py")
ring = module_from_spec(SPEC)
SPEC.loader.exec_module(ring)

# One compiler symbol per group; all complete target FDEs.
GROUPS = [(136, 357, [0x57F3CE0]), (16, 378, [0x57FBA40]),
          (40, 373, [0x57F6B50]), (24, 761, [0x57FA110])]
LAYOUTS = {136: "signed i64 key, 136-byte row", 16: "[u8;4] key, 16-byte row",
           40: "[u8;4] key, 40-byte row", 24: "tagged key, 24-byte row"}
CALLERS = [(0x4DC42F0, 0x4DC4438, 0x57F3CE0),
           (0x4D566F0, 0x4D56830, 0x57F6B50),
           (0x5A63100, 0x5A63A48, 0x57FBA40),
           (0x4DD9BD0, 0x4DD9D4F, 0x57FA110)]
SHARD = ROOT / "research/byte-windows/foundation-b-key-search.json"
SOURCE_PATHS = ["src/node115-base/src/ring_search.rs", "src/node115-base/src/tagged_key.rs",
                str(HERE.relative_to(ROOT) / "src/main.rs"),
                str(HERE.relative_to(ROOT) / "Cargo.toml"),
                str(HERE.relative_to(ROOT) / "Cargo.lock")]


def rebuild(out=None):
    ring.require(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip() == ring.COMPILER,
                 "unexpected rustc")
    out = out or ROOT / "work/foundation-b-key-search"
    subprocess.run(["cargo", "+1.95.0", "build", "--release", "--offline", "--locked",
                    "--target", "x86_64-unknown-linux-gnu",
                    "--target-dir", out], cwd=HERE, check=True)
    binary = out / "x86_64-unknown-linux-gnu/release/foundation_key_search"
    data = binary.read_bytes()
    bodies = {}
    for line in subprocess.check_output(["nm", "-S", "-C", binary], text=True).splitlines():
        if line.endswith("alloc::collections::vec_deque::VecDeque<T,A>::binary_search_by"):
            va, size, kind, _ = line.split(maxsplit=3)
            n = int(size, 16)
            ring.require(kind in ("t", "T") and n not in bodies, "ambiguous symbol")
            bodies[n] = ring.text_at(data, int(va, 16), n)
    ring.require(set(bodies) == {n for _, n, _ in GROUPS}, "wrong built extents")
    return b"".join(bodies[n] for _, n, _ in GROUPS)


def call_destination(insn, pc):
    opcode, displacement = struct.unpack("<Bi", insn)
    ring.require(opcode == 0xE8, "expected direct call")
    return pc + 5 + displacement


def compare(image, fdes, compiled):
    rows, calls = [], []
    offset = 0
    for stride, size, starts in GROUPS:
        symbol = compiled[offset:offset + size]
        for start in starts:
            fde = fdes[start]
            ring.require(fde["start"] == start and fde["end"] == start + size
                         and fde["lsda"] is None, "FDE drift")
            target = ring.text_at(image, start, size)
            ring.require(target == symbol, f"raw mismatch at {start:#x}")
            rows.append(dict(start=hex(start), end=hex(start + size), fde=hex(fde["fde"]),
                             offset=offset, size=size, raw_equal_bytes=size,
                             layout=LAYOUTS[stride],
                             target_sha256=ring.digest(target), compiled_sha256=ring.digest(symbol),
                             instructions=ring.check_leaf(symbol), external_references=[],
                             relocations=[]))
        offset += size
    ring.require(len(compiled) == offset, "wrong stream size")
    for caller, pc, dest in CALLERS:
        ring.require(caller <= pc and pc + 5 <= fdes[caller]["end"], "caller extent")
        actual = call_destination(ring.text_at(image, pc, 5), pc)
        ring.require(actual == dest, "redirected call")
        calls.append(dict(caller=hex(caller), pc=hex(pc), destination=hex(actual)))
    return dict(target_sha256=ring.SHA, component="foundation", dependency="rust-alloc",
                compiler=ring.COMPILER, records=rows, incoming_calls=calls, identity=False,
                source_sha256={p: ring.digest((ROOT / p).read_bytes()) for p in SOURCE_PATHS})


def replay(compiled):
    image = ring.TARGET.read_bytes()
    ring.require(len(image) == 105896032 and ring.digest(image) == ring.SHA, "wrong node")
    fdes = {f["start"]: f for f in ring.eh_frame_records(image)[1] if f["start"] >= 0x4000000}
    return compare(image, fdes, compiled)


def check_manifest():
    """Every file the manifest names must exist with its exact committed digest, and every
    packet evidence file must be named by the manifest, so tampering or truncating evidence fails."""
    manifest_path = Path(__file__).resolve().parent / 'MANIFEST.sha256'
    here = manifest_path.parent
    manifest = {}
    for line in manifest_path.read_text().splitlines():
        if not line.strip():
            continue
        digest, name = line.split(None, 1)
        name = name.lstrip('*').strip()
        if name in manifest:
            raise SystemExit('manifest lists %s twice' % name)
        if len(digest) != 64 or not re.fullmatch(r'[0-9a-f]{64}', digest):
            raise SystemExit('malformed manifest digest for %s' % name)
        path = here / name
        if not path.is_file():
            raise SystemExit('manifest names a missing file: %s' % name)
        if hashlib.sha256(path.read_bytes()).hexdigest() != digest:
            raise SystemExit('manifest digest mismatch for %s' % name)
        manifest[name] = digest
    for entry in sorted(here.iterdir()):
        if entry.is_file() and entry.name != 'MANIFEST.sha256' and entry.name not in manifest:
            raise SystemExit('packet file not named by MANIFEST.sha256: %s' % entry.name)
    return manifest


if __name__ == "__main__":
    check_manifest()
    parser = argparse.ArgumentParser()
    parser.add_argument("--rebuild", action="store_true")
    parser.add_argument("--target-dir", type=Path)
    args = parser.parse_args()
    saved = bytes.fromhex((HERE / "rebuilt.hex").read_text())
    if args.rebuild:
        ring.require(rebuild(args.target_dir) == saved, "compiled symbols changed")
        print(ring.COMPILER, "release ThinLTO overflow checks, tikv-jemallocator 0.6.0")
    result = replay(saved)
    ring.require(result == json.loads((HERE / "records.json").read_text()), "record drift")
    for row in result["records"]:
        print(row["start"], row["size"], "raw-equal bytes,", row["layout"])
    for edge in result["incoming_calls"]:
        print(edge["pc"], "calls", edge["destination"])
