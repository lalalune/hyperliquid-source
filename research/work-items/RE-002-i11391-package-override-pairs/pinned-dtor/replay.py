"""Static #115 comparison of the native pinned iterator destructor."""
from pathlib import Path
from subprocess import check_output
from tempfile import TemporaryDirectory
import hashlib
import struct
import sys

here = Path(__file__).resolve().parent
rocks = Path("src/node115-db/vendor/librocksdb-sys-0.11.0+8.1.1/rocksdb")
node = Path("artifacts/node/115/hl-node")
sha = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
flags = ["-O3", "-std=c++17", "-DNDEBUG", "-DROCKSDB_PLATFORM_POSIX",
         "-DROCKSDB_LIB_IO_POSIX", "-DOS_LINUX", "-I"+str(rocks),
         "-I"+str(rocks/"include"), "-fPIC", "-ffunction-sections"]


def run(*args):
    return check_output(args, text=True).strip()


def digest(data):
    return hashlib.sha256(data).hexdigest()


def target(ranges):
    if not __debug__:
        raise RuntimeError("Assertions required")
    b = node.read_bytes()
    assert digest(b) == sha
    print("Linux x86-64 node #115", sha, sys.version.split()[0])
    for tool in ("g++", "ld", "objcopy", "objdump", "readelf"):
        print(run(tool, "--version").splitlines()[0])
    print("flags", *flags)
    row = next(x.split() for x in run("readelf", "-SW", node).splitlines() if " .text " in x)
    va, off, size = [int(v, 16) for v in row[3:6]]
    assert va-off == 4096
    result = {}
    with open("work/index/node-115-fde.tsv") as stream:
        next(stream)
        for line in stream:
            a, e, n, section, fde, *_ = line.split()
            start = int(a, 16)
            if start not in ranges:
                continue
            assert section == ".text" and va <= start < int(e, 16) <= va+size
            assert int(e, 16)-start == int(n) == ranges[start]
            raw = b[start-4096:int(e, 16)-4096]
            assert start not in result
            result[start] = raw
            print("target", a, e, fde, digest(raw), raw.hex())
    assert result.keys() == ranges.keys()
    return result


def edge(data, start, offset, opcode, dst):
    raw = data[offset:offset+5]
    assert raw == bytes([opcode])+struct.pack("<i", dst-start-offset-5)
    print("edge", hex(start+offset), raw.hex(), hex(dst))


def main(tmp):
    start = 0x5d50470
    body = target({start: 568})[start]
    for path in (rocks/"db/pinned_iterators_manager.h", rocks/"include/rocksdb/cleanable.h"):
        print(path, digest(path.read_bytes()))
    assert "00000000063f0d80 <_ZdlPvm@plt>:" in run("objdump", "-d", "-j", ".plt", node)
    for i, dst in [(42, 0x63f0d80), (60, 0x61bd0e0), (127, 0x5d4a3f0),
                   (159, 0x5d497e0), (358, 0x63f0d80), (406, 0x5d497e0)]:
        edge(body, start, i, 0xe9 if i == 60 else 0xe8, dst)
    obj, elf, raw = [tmp/x for x in ("probe.o", "linked", "body")]
    section = ".text._Z7destroyPN7rocksdb22PinnedIteratorsManagerE"
    for opts in ([], ["-fno-sized-deallocation"]):
        run("g++", *flags, *opts, "-c", here/"probe.cc", "-o", obj)
        print("object", opts, digest(obj.read_bytes()))
        rel = run("objdump", "-r", "-j", section, obj).split("RELOCATION RECORDS FOR ")[1]
        print(rel)
        if opts:
            assert "_ZdlPvm" not in rel and rel.count("_ZdlPv-") == 2
            print("incompatible delete relocations")
            continue
        assert rel.count("_ZdlPvm-") == 2 and rel.count("R_X86_64_") == 6
        run("ld", "-T", here/"layout.ld", obj, "-o", elf)
        run("objcopy", "-O", "binary", "-j", ".destroy", elf, raw)
        data = raw.read_bytes()
        print("linked", digest(elf.read_bytes()), "destroy", len(data), digest(data))
        assert data == body and data[:-1] != body
        for addr in (0x5d5064f, 0x5d506a3, 0x5d50585, 0x5d504ad):
            bad = bytearray(data)
            bad[addr-start] ^= 1
            assert bad != body
            print("reject", hex(addr))
        print("raw equal 568/568, truncation rejected")


if __name__ == "__main__":
    with TemporaryDirectory(dir="work") as folder:
        main(Path(folder))
