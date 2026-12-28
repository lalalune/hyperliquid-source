"""Build the two licensed socket2 keepalive candidates and replay their GOT relocations."""
import argparse
import base64
import gzip
import io
import json
from pathlib import Path
import struct
import subprocess
import sys
import tarfile
import tempfile

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
PREVIOUS = ROOT / "research/work-items/RE-012-keepalive-source-115"
sys.path.insert(0, str(PREVIOUS))
from compare_sources import source_body
from keepalive_source115 import BODIES, CALLERS, Image, TARGET_SHA, need, sha

TARGET = "x86_64-unknown-linux-gnu"
RUSTC = ["rustc", "+1.95.0"]
PAIRS = [("0.4.10", "0.2.149"), ("0.5.7", "0.2.150")]


def build(scratch, archive, provenance, socket, libc):
    packages = [f"socket2-{socket}", f"libc-{libc}"]
    for name in packages:
        file = f"{name}.crate"
        raw = base64.b64decode(archive[f"official-archives/{file}"]["base64"], validate=True)
        need(sha(raw) == provenance["official_archives"][file]["sha256"], f"archive {file}")
        with tarfile.open(fileobj=io.BytesIO(raw)) as crate:
            crate.extractall(scratch, filter="data")

    # The previous packet retains the flags actually selected by each libc build.rs.
    # Both pinned releases select these cfgs on modern Linux rustc. Neither compiler
    # nor rustc source is taken from the captured node.
    label = f"socket2-{socket}-libc-build"
    commands = json.loads(base64.b64decode(archive["source-build/commands.json"]["base64"]))
    earlier = next(row["argv"] for row in commands if row["label"] == label)
    cfg = [part for i, flag in enumerate(earlier) if flag == "--cfg"
           for part in (flag, earlier[i + 1])]
    common = ["--target", TARGET, "-Copt-level=3", "-Ccodegen-units=1",
              "-Cpanic=unwind", "-Cdebug-assertions=no", "-Coverflow-checks=no",
              "-Cdebuginfo=0", "--cap-lints", "allow", "--remap-path-prefix",
              f"{scratch}=/socket2-rebuild"]
    flags = [RUSTC + [f"libc-{libc}/src/lib.rs", "--crate-name=libc", "--crate-type=rlib",
                      "--edition=2015", *cfg, *common, "-o", "liblibc.rlib"],
             RUSTC + [f"socket2-{socket}/src/lib.rs", "--crate-name=socket2", "--crate-type=rlib",
                      "--edition=2018", "--cfg", 'feature="all"', "--extern", "libc=liblibc.rlib",
                      *common, "-Clink-dead-code=yes", "--emit=obj", "-o", "socket2.o"]]
    for command in flags:
        subprocess.run(command, cwd=scratch, check=True)
    data = (scratch / "socket2.o").read_bytes()
    body, entry = source_body(data)
    return body, entry, {
        "object_sha256": sha(data),
        "compile_commands": [[arg.replace(str(scratch), "<scratch>") for arg in cmd] for cmd in flags],
        "archives": {name: provenance["official_archives"][name + ".crate"]["sha256"] for name in packages},
    }


def apply_got(raw, va, fields, slots):
    result = bytearray(raw)
    for field in fields:
        off = field["offset"]
        need(field["kind"] == 9 and field["addend"] == -4, "GOTPCREL relocation and addend")
        need(raw[off-2:off+4] == b"\xff\x15\0\0\0\0", "unrelocated indirect call")
        displacement = slots[field["symbol"]["name"]] + field["addend"] - (va + off)
        struct.pack_into("<i", result, off, displacement)
    return bytes(result)


def compare(im, raw, entry):
    fields = entry["relocations"]
    names = [r["symbol"]["name"] for r in fields]
    need(names == ["setsockopt"] * 3 + ["__errno_location"], "four imported calls")
    slots = {}
    for name in set(names):
        hits = im.named[name]
        need(len(hits) == 1 and im.relocations[hits[0]]["kind"] == 6
             and im.relocations[hits[0]]["addend"] == 0, f"unique named GLOB_DAT for {name}")
        slots[name] = hits[0]
    placements = {va: apply_got(raw, va, fields, slots) for va in sorted(CALLERS)}
    results = []
    for va, linked in placements.items():
        end, digest, _ = BODIES[va]
        need(im.fde_of(va) == (va, end) and len(raw) == end - va, "equal complete extents")
        target = im.read(va, end - va)
        need(sha(target) == digest, "target body hash")
        need(linked == target, "all placed bytes match")
        # Independent faults test opcode, field destination, base and extent.
        bad_opcode = bytes([raw[0] ^ 1]) + raw[1:]
        wrong_slots = {**slots, "setsockopt": slots["__errno_location"]}
        controls = {
            "changed_opcode_rejected": apply_got(bad_opcode, va, fields, slots) != target,
            "wrong_import_rejected": apply_got(raw, va, fields, wrong_slots) != target,
            "incorrect_placement_rejected": apply_got(raw, va+1, fields, slots) != target,
            "truncated_body_rejected": apply_got(raw[:-1], va, fields, slots) != target,
        }
        need(all(controls.values()), "whole-body corruption controls")
        results.append({"start":hex(va), "end":hex(end), "bytes":len(target),
                        "raw_equal_bytes":sum(a == b for a, b in zip(raw, target, strict=True)),
                        "linked_equal_bytes":len(target), "linked_sha256":sha(linked),
                        "target_sha256":digest, "controls":controls})
    imports = {name: im.relocations[slot] for name, slot in sorted(slots.items())}
    return results, imports, b"".join(placements.values())


def main(output):
    version = subprocess.check_output(RUSTC + ["-vV"], text=True)
    need("59807616e1fa2540724bfbac14d7976d7e4a3860" in version, "pinned rustc")
    target = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    need(sha(target) == TARGET_SHA, "node #115 digest")
    im = Image(target)
    provenance = json.loads((PREVIOUS / "source-provenance.json").read_text(encoding="utf-8"))
    archive_path = PREVIOUS / "licensed-evidence.json.gz"
    need(sha(archive_path.read_bytes()) == provenance["licensed_archive"]["sha256"], "archive bundle")
    archive = json.loads(gzip.decompress(archive_path.read_bytes()))["entries"]
    result = {"target":TARGET_SHA, "rustc":version.splitlines(), "builds":[]}
    candidates = []
    for socket, libc in PAIRS:
        with tempfile.TemporaryDirectory() as directory:
            raw, entry, build_info = build(Path(directory), archive, provenance, socket, libc)
        comparisons, imports, placed = compare(im, raw, entry)
        candidates.append(placed)
        result["builds"].append({**build_info, "socket2":socket, "libc":libc,
                                 "source_body_hex":raw.hex(), "source_body_sha256":sha(raw),
                                 "source_symbol":entry["symbol"], "source_fde":entry["fde"],
                                 "source_relocations":entry["relocations"], "target_imports":imports,
                                 "comparisons":comparisons})
    need(candidates[0] == candidates[1], "placed bytes match across both releases")
    if output is not None:
        output.write_bytes(candidates[0])
    else:
        need((PACKET / "placed.bin").read_bytes() == candidates[0], "retained compiled/placed bytes")
    print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--emit-placed", type=Path, help="write the two source-built bodies in ascending VA order")
    main(parser.parse_args().emit_placed)
