#!/usr/bin/env python3
"""Compare the four tested Mio archives. No executables are linked or run. MIT."""
from collections import Counter
from elftools.elf.elffile import ELFFile
import io
import json
import os
from pathlib import Path
import struct
import subprocess
import tarfile
import tempfile

from replay import HERE, INDEX_HASH, MANIFEST, LOCK, TARGET, LINUX, need, pin, scan, sha
from sites import fdes, decode

ROOTS = {"tcp6accept": 0x475b050, "uds4pair": 0x475b160,
         "TcpStream7connect": 0x475b2e0, "TcpListener4bind": 0x475b3f0}


def bodies(rlib, scratch):
    with tempfile.TemporaryDirectory(dir=scratch) as tmp:
        subprocess.run(["ar", "x", rlib.absolute()], check=True, cwd=tmp)
        for f in sorted(Path(tmp).glob("*.o")):
            obj = ELFFile(io.BytesIO(f.read_bytes()))
            for s in obj.get_section_by_name(".symtab").iter_symbols():
                if s["st_size"] and s["st_info"]["type"] == "STT_FUNC":
                    for k in ROOTS:
                        if k+"17h" in s.name:
                            yield k, obj, s


def data(obj, sym):
    offset = sym["st_value"]
    return obj.get_section(sym["st_shndx"]).data()[offset:offset+sym["st_size"]]


def source_file(obj, loc):
    rels = obj.get_section_by_name(".rela"+obj.get_section(loc["st_shndx"]).name)
    edge, = rels.iter_relocations()
    need((edge["r_offset"], edge["r_info_type"], edge["r_addend"]) == (0, 1, 0), "path pointer")
    path = data(obj, obj.get_section_by_name(".symtab").get_symbol(edge["r_info_sym"]))
    ptr, n, line, col = struct.unpack("<QQII", data(obj, loc))
    need(ptr == 0 and len(path.rstrip(b"\0")) == n, "source descriptor")
    return path[:n].split(b"/library/")[-1], line, col


def compare(obj, sym, target, ins, elf, rel, expected):
    sec = obj.get_section(sym["st_shndx"])
    raw = sec.data()
    need(sym["st_value"] == 0 and sym["st_size"] == len(raw) == len(target), "extent")
    fields, paths = [], []
    fixed = set(range(len(raw)))
    for edge in obj.get_section_by_name(".rela"+sec.name).iter_relocations():
        off, kind = edge["r_offset"], edge["r_info_type"]
        ref = obj.get_section_by_name(".symtab").get_symbol(edge["r_info_sym"])
        need(edge["r_addend"] == -4 and kind in (2, 4, 9) and raw[off:off+4] == bytes(4), "field")
        end = next(iter(ins)) + off + 4
        op, = [i for i in ins.values() if i.address + i.size == end]
        need(op.address + (op.imm_offset if kind == 4 else op.disp_offset) == end-4, "operand")
        dest = end + struct.unpack_from("<i", target, off)[0]
        if kind == 9:
            if ref.name.endswith("expect_failed"):
                need(rel[dest] == (8, "", 0x1680bd0), "expect_failed")
            else:
                need(rel[dest][:2] == (6, ref.name), "GLOB_DAT")
        elif kind == 4:
            if ref.name == "_Unwind_Resume":
                stub = elf.read(dest, 6)
                slot = dest+6+struct.unpack_from("<i", stub, 2)[0]
                need(stub[:2] == b"\xff\x25" and rel[slot][:2] == (7, ref.name), "PLT")
            else:
                need("drop_in_place$LT$std..io..error..Error$GT$" in ref.name and dest == 0x475b210, "drop")
        elif ref["st_size"] == 8:
            need(elf.read(dest, 8) == data(obj, ref) == b"fd != -1", "expect text")
        else:
            paths.append(source_file(obj, ref))
            n, line, col = struct.unpack("<QII", elf.read(dest+8, 16))
            need(rel[dest][0] == 8 and (elf.read(rel[dest][2], n).split(b"/library/")[-1], line, col)
                 == (b"std/src/os/unix/net/stream.rs", 707, 61), "target stream location")
        fields.append(f"{off:x}/{kind}@{dest:x}")
        for j in range(off, off+4):
            fixed.remove(j)
    mismatch = [(hex(i), raw[i], target[i]) for i in sorted(fixed) if raw[i] != target[i]]
    need(mismatch == expected, "unexpected fixed-byte differences")
    need(not paths or len(paths) == 2 and paths[0] == paths[1], "source paths")
    return (sha(raw), len(fixed), mismatch, fields, paths[0] if paths else ())


def main():
    pin(LOCK, "ec03b69f3a9fa861f2c3bc5167998262f25faf9cd33d68df111de1baa4484b48")
    index = json.loads(pin(HERE / "index-projection.json", INDEX_HASH))["mio"]
    elf = scan.Node()
    need(sha(elf.data) == TARGET, "target")
    print("RE-002 #11387", TARGET)
    rel = elf.relocations()
    frames = fdes(set(ROOTS.values()))
    instructions = {k: decode(elf, frames, va) for k, va in ROOTS.items()}
    bind = instructions["TcpListener4bind"]
    need(bind[0x475b4d7].bytes == bytes.fromhex("be80000000") and
         bind[0x475b4dc].bytes == bytes.fromhex("ff158efbd801") and
         rel[0x64eb070][:2] == (6, "listen"), "listen backlog")
    print("target 0x475b4d7 be80000000 ff158efbd801 listen via 0x64eb070 backlog 128")
    cache = Path(os.environ.get("CARGO_HOME", Path.home()/".cargo"))/"registry/cache/index.crates.io-1949cf8c6b5b557f"
    scratch = Path(os.environ["CARGO_TARGET_DIR"]).resolve()
    scratch.mkdir(exist_ok=True, parents=True)
    subprocess.run(["cargo", "+1.95.0", "build", "--release", "--lib", "--target", LINUX,
                    "--frozen", "--manifest-path", MANIFEST, "-p", "mio", "-j1"], check=True)
    deps = scratch / LINUX / "release/deps"
    libc, = deps.glob("liblibc-*.rlib")
    locked, = deps.glob("libmio-*.rlib")
    with tempfile.TemporaryDirectory(dir=scratch) as tmp:
        libs = [("locked", locked)]
        for version, item in index.items():
            stem = "mio-" + version
            archive = cache / (stem + ".crate")
            pin(archive, item["archive_sha256"])
            with tarfile.open(archive) as tar:
                tar.extractall(tmp, filter="data")
            out = Path(tmp)/("lib" + stem + ".rlib")
            subprocess.run(["rustc", "+1.95.0", "--crate-name", "mio", "--edition=2021", "--crate-type=lib",
                "--target", LINUX, "--cfg", 'feature="net"', "--cfg", 'feature="os-poll"', "--cfg",
                'feature="os-ext"', "--extern", "libc=" + str(libc), "-Copt-level=3", "-Ccodegen-units=16",
                "-Coverflow-checks=on", "-Cpanic=unwind", "-Cembed-bitcode=no", "-o", out,
                Path(tmp)/stem/"src/lib.rs"], check=True)
            libs.append((version, out))
        for version, rlib in libs:
            records = []
            for k, obj, sym in bodies(rlib, scratch):
                va = ROOTS[k]
                target = elf.read(va, frames[va][0]-va)
                expected = []
                if version == "1.0.2" and k == "TcpListener4bind":
                    expected = [("0xe8", 0, 128), ("0xe9", 4, 0)]
                result = compare(obj, sym, target, instructions[k], elf, rel, expected)
                records.append((k, *result))
                if k == "TcpListener4bind":
                    for off in (0, 0xee):
                        bad = bytearray(target)
                        bad[off] ^= 1
                        try:
                            compare(obj, sym, bad, instructions[k], elf, rel, expected)
                        except (ValueError, KeyError):
                            continue
                        raise ValueError("undetected bind mutation")
            need(Counter(r[0] for r in records) == Counter([*ROOTS, "uds4pair"]), "symbol census")
            need(sorted(x[-1] for x in records if x[-1]) == [
                (b"std/src/os/unix/net/datagram.rs", 976, 63),
                (b"std/src/os/unix/net/stream.rs", 707, 61)], "pair roles")
            for record in sorted(records):
                print(version, *record)
            print(version, "rejected bind +0, +0xee")
    print("PASS 4 distinct windows per build. 1.0.2 bind and datagram Location mismatches retained.")


if __name__ == "__main__":
    main()
