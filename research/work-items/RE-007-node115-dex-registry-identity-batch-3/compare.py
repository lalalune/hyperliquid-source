"""Reproduce the prefix selector identified via GOT slot 0x64e6a68."""
from pathlib import Path
import json
import struct
import subprocess
import sys
import tempfile

import census as c

sys.path.insert(0, str(c.HERE.parent / "RE-001-i3920-hip3-check-and-subdeployers"))
import rebuild as elf
import byte_progress as bp

ROOT = c.HERE.parents[2]
START = 0x446AEF0
END = 0x446AF68


def build(out):
    subprocess.run(["cargo", "+1.95.0", "build", "--release", "--offline", "--locked",
                    "--manifest-path", "src/dex-registry/Cargo.toml", "--target-dir", out],
                   cwd=ROOT, check=True)
    cmd = ["rustc", "+1.95.0", "--edition=2021", "-O", "-C", "overflow-checks=yes",
           "-C", "relocation-model=pie", "-C", "codegen-units=16", "--out-dir", out,
           "--extern", f"dex_registry={out}/release/libdex_registry.rlib",
           "-L", f"dependency={out}/release/deps"]
    subprocess.run(cmd + ["--crate-type=rlib", "names.rs"], cwd=c.HERE, check=True)
    subprocess.run(cmd + ["--extern", f"names={out}/libnames.rlib", "--emit=obj", "name.rs"],
                   cwd=c.HERE, check=True)
    result, = [(name, *body) for obj in out.glob("name.*.o")
               for name, body in elf.extract_compiled_functions(obj.read_bytes()).items()
               if "7resolve17h" in name]
    return result


def compare(src, dst, rels):
    bp.require(c.FDE[START] == END and len(src) == END-START, "FDE")
    bp.require([(r["offset"], r["type"], r["addend"]) for r in rels]
               == [(73, 4, -4), (116, 9, -4)], "unexpected relocation")
    refs = [START + i + 4 + struct.unpack_from("<i", dst, i)[0] for i in (73, 116)]
    bp.require(refs == [0x43CD290, 0x64E6A68], "wrong searcher or lookup slot")
    stats = bp.compare(src, dst, rels)
    bp.require(stats["relocation_qualified"], "unmasked difference")
    return stats


def main():
    _, rel, size = c.SECTIONS[".rela.dyn"]
    bp.require((0x64E6A68, 8, 0x446AF70) in struct.iter_unpack("<QQq", c.IMAGE[rel:rel+size]),
               "slot target")
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        first = build(Path(tmp) / "one")
        bp.require(first == build(Path(tmp) / "two"), "unstable build")
    symbol, src, rels = first
    va, offset, _ = c.SECTIONS[".text"]
    dst = c.IMAGE[START-va+offset:END-va+offset]
    stats = compare(src, dst, rels)
    for pos in [0, 0x21, 73, 116, 119]:
        damaged = bytearray(dst)
        damaged[pos] ^= 1
        try:
            compare(src, damaged, rels)
        except ValueError:
            continue
        raise ValueError(f"missed corruption at {pos}")
    row = dict(start=START, end=END, symbol=symbol, source_offset=0,
               target_body_sha256=bp.digest(dst), source_body_sha256=bp.digest(src),
               relocations=rels, **stats)
    result = dict(work_item=c.HERE.name, target_sha256=c.SHA, records=[row])
    for name, data in [("records.json", (json.dumps(result, indent=2, sort_keys=True)+"\n").encode()),
                       ("bodies.bin", src)]:
        path = c.HERE/name
        if sys.argv[1:] == ["--write"]:
            path.write_bytes(data)
        else:
            bp.require(path.read_bytes() == data, "stale " + name)
    print(c.SHA, hex(START), stats, "5 controls rejected")


if __name__ == "__main__":
    main()
