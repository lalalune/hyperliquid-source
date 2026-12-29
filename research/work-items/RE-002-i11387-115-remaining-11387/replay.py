"""RE-002 #11387. Static arrayvec comparison, Python 3.12 and pyelftools."""
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tarfile
import tempfile

from elftools.elf.elffile import ELFFile

ROOT, CACHE = map(Path, sys.argv[1:])
BASE = ROOT / "research/work-items/RE-002-i11389-p20-decimal-display"
START = 0x5c43040
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
PACKAGES = {
    "arrayvec-0.7.4": "96d30a06541fbafbc7f82ed10c06164cfbd2c401138f6addd8404629c4b16711",
    "arrayvec-0.7.8": "d3fb67a6e08acf24fdeccbac2cb6ac4305825bd1f117462e0e6f2f193345ad56",
    "arrayvec-0.7.9": "47a64a0fd06e123e9e3cf3ad01432af17dcab8185e8023edcf184fe696f9675d",
    "num-traits-0.2.19": "071dfc062690e90b734c0b2273ce72ad0ffa95f0c74596bc250dcfd960262841",
    "rust_decimal-1.36.0": "b082d80e3e3cc52b2ed634388d436fe1f4de6af5786cc2de9ba9737527bdf555",
}


def digest(data):
    return hashlib.sha256(data).hexdigest()


def require(ok):
    if not ok:
        raise ValueError("comparison invariant failed")


def target():
    with (ROOT / "artifacts/node/115/hl-node").open("rb") as f:
        require(hashlib.file_digest(f, "sha256").hexdigest() == SHA)
        elf = ELFFile(f)

        def read(va, n):
            f.seek(next(elf.address_offsets(va, n)))
            return f.read(n)

        fde = 0xfdde30
        size, back, disp, length = struct.unpack("<IIiI", read(fde, 16))
        cie = fde + 4 - back
        require(size == 76 and cie == 0xca6ed8 and read(cie + 8, 9) == b"\x01zR\0\x01\x78\x10\x01\x1b")
        require(fde + 8 + disp == START and length == 1541)
        op, rel = struct.unpack("<Bi", read(0x5c449ef, 5))
        require(op == 0xe8 and 0x5c449f4 + rel == START)
        body = read(START, length)
        loc = START + 0x5ab + struct.unpack_from("<i", body, 0x5a7)[0]
        require(loc == 0x64c13c8 and struct.unpack("<II", read(loc+16, 8)) == (234, 33))
        print("RE-002 #11387 node115", SHA, "FDE", hex(fde), hex(START), length, digest(body))
        print("caller 0x5c449ef", read(0x5c449ef, 5).hex(), "Location", hex(loc), "234:33")
        return body


def compare(label, code, fields, body):
    print(label, len(code), digest(code))
    if len(code) != len(body):
        print("extent mismatch, no alignment")
        return False
    require(fields == expected and len(fields) == 20)
    masked = {i for off, typ, add in fields for i in range(off, off+4)}
    require(len(masked) == 80 and max(masked) < len(body))
    different = {i for i, pair in enumerate(zip(code, body)) if pair[0] != pair[1]}
    print("raw equal", len(body)-len(different), "unmasked differences", sorted(different-masked))
    return not different-masked


def sources(tmp):
    for package, checksum in PACKAGES.items():
        path = CACHE / (package + ".crate")
        require(digest(path.read_bytes()) == checksum)
        with tarfile.open(path) as archive:
            for entry in archive:
                if entry.isfile() and entry.name.startswith(package + "/src/") and entry.name.endswith(".rs"):
                    archive.extract(entry, tmp, filter="data")


def worker(folder):
    found = []
    for obj in folder.glob("*.o"):
        with obj.open("rb") as f:
            elf = ELFFile(f)
            for sec in elf.iter_sections():
                if not sec.name.startswith(".text._ZN12rust_decimal3str15to_str_internal17h"):
                    continue
                symbols = [s for s in elf.get_section_by_name(".symtab").iter_symbols()
                           if s.name == sec.name[6:] and s["st_shndx"] == elf.get_section_index(sec.name)]
                require(len(symbols) == 1 and symbols[0]["st_size"] == sec.data_size and symbols[0]["st_value"] == 0)
                rel = elf.get_section_by_name(".rela" + sec.name)
                fields = [(r["r_offset"], r["r_info_type"], r["r_addend"]) for r in rel.iter_relocations()]
                found.append((sec.data(), fields))
    result, = found
    return result


def run(tmp):
    sources(tmp)
    (tmp / "README-lib.md").touch()
    rustc = subprocess.check_output(["rustup", "which", "--toolchain", "1.95.0", "rustc"], text=True).strip()
    version = subprocess.check_output([rustc, "-V"], text=True).strip()
    require("1.95.0 (59807616e " in version)
    print(version)

    def build(package, name, edition, *opts):
        subprocess.run([rustc, "--target", "x86_64-unknown-linux-gnu", "--crate-type", "lib",
                        "-Copt-level=3", "-Coverflow-checks=yes", "--cap-lints", "allow",
                        "--edition", edition, "--crate-name", name, *opts, package + "/src/lib.rs"],
                       cwd=tmp, env=dict(os.environ, TMPDIR=str(tmp), OUT_DIR=str(tmp)), check=True)

    build("num-traits-0.2.19", "num_traits", "2021", "--cfg", 'feature="i128"', "--cfg", "has_total_cmp", "--emit=link")
    for patch in (4, 8, 9):
        package = f"arrayvec-0.7.{patch}"
        build(package, "arrayvec", "2018", "--emit=link")
        for units in (1, 16):
            folder = tmp / f"v{patch}-{units}"
            folder.mkdir()
            build("rust_decimal-1.36.0", "rust_decimal", "2021", "--extern", "num_traits=libnum_traits.rlib",
                  "--extern", "arrayvec=libarrayvec.rlib", "--emit=obj", f"-Ccodegen-units={units}",
                  "--out-dir", folder.name)
            code, fields = worker(folder)
            fit = compare(f"{package} cgu={units}", code, fields, body)
            require(fit == (patch == 8 and units == 16))
            if fit:
                require(code == prior)
                for off, typ, add in fields:
                    print(hex(off), typ, add, code[off:off+4].hex(), body[off:off+4].hex())
                bad = bytearray(code)
                bad[0x3bb] ^= 1
                require(not compare("opcode flip", bad, fields, body))
                require(not compare("truncated", code[:-1], fields, body))


body = target()
records = json.loads((BASE / "records.json").read_text(encoding="utf-8"))
model = records["models"][0]
prior = (BASE / "bodies.bin").read_bytes()[:model["length"]]
require(records["target_sha256"] == SHA and digest(prior) == model["body_sha256"])
expected = [(r["offset"], r["type"], r["addend"]) for r in model["relocations"]]
require(all(r["width"] == 4 and r["type"] in (2, 9) and r["addend"] == -4 for r in model["relocations"]))
require(compare("retained arrayvec-0.7.6", prior, expected, body))
with tempfile.TemporaryDirectory() as scratch:
    run(Path(scratch).resolve())
