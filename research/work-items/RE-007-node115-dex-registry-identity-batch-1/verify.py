"""Rebuild the zipped #3920 scan and compare two complete node #115 FDEs."""
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(HERE.parent / "RE-001-i3920-hip3-check-and-subdeployers"))
import rebuild as elf
import byte_progress as bp

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
SPEC = {
    0x2C774C0: (0x2D357D0, 0x2D35520),
    0x560F890: (0x5A1D500, 0x5A1D230),
}


def references(start):
    perp, global_lookup = SPEC[start]
    return [0x648B978, 0x64E4EA8, 0x4716BE0, 0x64FDAF8, 0x64FDA80,
            perp, 0x64FDA80, 0x64FDAF8, 0x648C498, 0x648C4C0, 0x64DF9F0, global_lookup]


def digest(data):
    return hashlib.sha256(data).hexdigest()


def build(out):
    subprocess.run(["cargo", "+1.95.0", "build", "--release", "--offline", "--locked",
                    "--manifest-path", "src/dex-registry/Cargo.toml", "--target-dir", out],
                   cwd=ROOT, check=True)
    cmd = ["rustc", "+1.95.0", "--edition=2021", "-O", "-C", "overflow-checks=yes",
           "-C", "relocation-model=pie", "-C", "codegen-units=16", "--out-dir", out,
           "--extern", f"dex_registry={out}/release/libdex_registry.rlib",
           "-L", f"dependency={out}/release/deps"]
    subprocess.run(cmd + ["--crate-type=rlib", "report.rs"], cwd=HERE, check=True)
    subprocess.run(cmd + ["--extern", f"report={out}/libreport.rlib", "--emit=obj", "scan.rs"],
                   cwd=HERE, check=True)
    result, = [(name, *body) for obj in out.glob("scan.*.o")
               for name, body in elf.extract_compiled_functions(obj.read_bytes()).items()
               if "4scan4scan17h" in name]
    return result


def compare(start, end, source, target, rels):
    bp.require(end == start + 384 and len(source) == len(target) == 384, "extent")
    refs = references(start)
    bp.require([r["type"] for r in rels] == [2, 9, 4, 2, 2, 4, 2, 2, 2, 2, 9, 4],
               "relocation kinds")
    bp.require([r["addend"] for r in rels] == [116 if x == 0x64FDAF8 else -4 for x in refs],
               "relocation addends")
    resolved = [start + i + 4 + struct.unpack_from("<i", target, i)[0]
                for i in (r["offset"] for r in rels)]
    bp.require(resolved == refs, "wrong call/data destination")
    stats = bp.compare(source, target, rels)
    bp.require(stats["relocation_qualified"], "unmasked difference")
    return stats


def main():
    image = elf.BINARY_PATH.read_bytes()
    bp.require(digest(image) == SHA, "wrong #115 image")
    fdes = elf.load_fde_map()
    text, = [s for s in bp.sections(image) if s["name"] == ".text"]
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        first = build(Path(tmp) / "one")
        bp.require(first == build(Path(tmp) / "two"), "unstable symbols, bytes or relocations")
    bodies, rows = bytearray(), []
    for start in SPEC:
        end = fdes[start]
        symbol, source, rels = first
        refs = references(start)
        off = text["offset"] + start - text["address"]
        target = image[off:off + 384]
        stats = compare(start, end, source, target, rels)
        for bad_end, index in [(end+1, None), (end, 0), (end, rels[0]["offset"])]:
            damaged = bytearray(target)
            if index is not None:
                damaged[index] ^= 1
            try:
                compare(start, bad_end, source, damaged, rels)
            except ValueError:
                continue
            raise ValueError("missed corruption")
        rows.append(dict(start=start, end=end, va=hex(start), file_offset=off,
                         symbol=symbol, source_offset=len(bodies), source_body_sha256=digest(source),
                         target_body_sha256=digest(target), relocations=rels,
                         destinations=list(map(hex, refs)), **stats))
        bodies.extend(source)
    result = dict(work_item=HERE.name, target_sha256=SHA, records=rows, totals=bp.summarize(rows))
    for path, data in [(HERE/"records.json", (json.dumps(result, indent=2)+"\n").encode()),
                       (HERE/"bodies.bin", bodies)]:
        if sys.argv[1:] == ["--write"]:
            path.write_bytes(data)
        else:
            bp.require(path.read_bytes() == data, "stale " + path.name)
    print(HERE.name, SHA, result["totals"], "6 controls rejected")


if __name__ == "__main__":
    main()
