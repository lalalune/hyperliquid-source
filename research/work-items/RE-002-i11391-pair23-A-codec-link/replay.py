"""RE-002 #11391. Read #115 and cross-link only public native sources offline."""
import hashlib
import itertools
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import sys
import tarfile
import tomllib

import capstone
import elftools
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
NODE = Path("artifacts/node/115/hl-node")
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TRIPLE = "x86_64-unknown-linux-gnu"
ROOT = Path("src/hl-node")
CARGO = ["cargo", "+1.95.0"]
RUST = ["rustc", "+1.95.0"]
CODECS = {
    "zstd-sys": ("2.0.13+zstd.1.5.6", "38ff0f21cfee8f97d94cef41359e0c89aa6113028ab0291aa8ca0038995a95aa"),
    "lz4-sys": ("1.9.4", "57d27b317e207b10f69f5e75494119e391a96f48861ae870d1da6edac98ca900"),
    "libz-sys": ("1.1.22", "8b70e7a7df205e92a1a4cd9aaae7898dac0aa555503cc0a649494d0d60e7651d"),
}
CHAIN = ["hl-node", "node115-rocksdb-checkpoint", "rocksdb", "librocksdb-sys"]
CC = ["clang", "--target=" + TRIPLE, "-ffreestanding", "-fcf-protection=branch",
      "-O3", "-fPIC", "-fdata-sections", "-ffunction-sections"]
DIS = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
DIS.detail = True


def digest(path):
    with path.open("rb") as fp:
        return hashlib.file_digest(fp, "sha256").hexdigest()


def run(cmd):
    return subprocess.check_output(cmd, text=True).strip()


def read(elf, name, va, length):
    section = elf.get_section_by_name(name)
    delta = va - section["sh_addr"]
    assert 0 <= delta <= section["sh_size"] - length and length > 0
    elf.stream.seek(section["sh_offset"] + delta)
    data = elf.stream.read(length)
    assert len(data) == length
    return data


def relative(insn):
    assert insn[:1] in (b"\xe8", b"\xe9") or (len(insn) == 7 and insn[1] == 0x8d)
    return struct.unpack("<i", insn[-4:])[0] + len(insn)


def target():
    assert digest(NODE) == SHA
    callers = [(0x5db13b2, 0x5db13c1, 0x5db13cb, 0x5db13d3),
               (0x616c60a, 0x616c619, 0x616c623, 0x616c62b)]
    # From the source-linked RocksDB records, offset points past the e8 opcode.
    zstd_calls = [(0x5d85480, 8232), (0x5d8dcc0, 353), (0x5d8dcc0, 423),
                  (0x5d8dcc0, 1025), (0x5d8dcc0, 1361), (0x5d8dcc0, 1451),
                  (0x60e5610, 507), (0x60e5610, 512), (0x616c010, 1067)]
    lz4_refs = [0x62f3fbc, 0x62f9e2d]
    zstd, lz4, libz = 0x620dd50, 0x9862a0, 0x433f30
    wanted = {zstd, 0x6305810, *lz4_refs, *(x[0] for x in callers), *(x[0] for x in zstd_calls)}
    extents = {}
    with Path("work/index/node-115-fde.tsv").open() as rows:
        next(rows)
        for row in rows:
            a, b, _, name, *_ = row.split()
            start, end = int(a, 16), int(b, 16)
            if name == ".text":
                for va in wanted:
                    if start <= va < end:
                        assert va not in extents
                        extents[va] = [start, end]
    assert set(extents) == wanted
    assert extents[zstd] == [zstd, zstd + 10] and extents[0x6305810] == [0x6305810, 0x630593e]
    xrefs = {}
    with NODE.open("rb") as fp:
        elf = ELFFile(fp)
        for a, off in zstd_calls:
            p = a + off - 1
            call = read(elf, ".text", p, 5)
            assert extents[a][0] == a and p + 5 <= extents[a][1]
            assert call[0] == 0xe8 and p + relative(call) == zstd
            xrefs[hex(p)] = [call.hex(), hex(zstd)]
        for p in lz4_refs:
            op = read(elf, ".text", p, 7)
            assert p + 7 <= extents[p][1] and op[:3].hex() == "488d0d" and p + relative(op) == lz4
            xrefs[hex(p)] = [op.hex(), hex(lz4)]
        for mode, p, size, q in callers:
            assert q + 5 <= extents[mode][1]
            op, call = read(elf, ".text", p, 7), read(elf, ".text", q, 5)
            assert op[:3].hex() == "488d15" and p + relative(op) == libz
            assert read(elf, ".text", mode, 5).hex() == "bef2ffffff"
            assert read(elf, ".text", size, 5).hex() == "b970000000"
            assert call[0] == 0xe8 and q + relative(call) == 0x6305810
            xrefs[hex(p)] = [op.hex(), hex(libz)]
            xrefs[hex(q)] = [call.hex(), "0x6305810"]
        expected = (read(elf, ".text", zstd, 10), read(elf, ".rodata", lz4, 156),
                    read(elf, ".rodata", libz, 6))
    assert expected[0].hex() == "f30f1efab80a290000c3" and expected[2] == b"1.3.1\0"
    return expected, {"sha256": SHA, "fdes": {hex(k): list(map(hex, v)) for k, v in extents.items()},
                      "xrefs": xrefs, "bytes": [raw.hex() for raw in expected]}


def graph(root):
    meta = json.loads(run(CARGO + ["metadata", "--format-version", "1", "--filter-platform", TRIPLE,
                                   "--locked", "--offline", "--manifest-path", root / "Cargo.toml"]))
    nodes = {n["id"]: n for n in meta["resolve"]["nodes"]}
    pkgs = {p["id"]: p for p in meta["packages"]}
    def byname(name):
        p, = [p for p in pkgs.values() if p["name"] == name]
        return p
    for a, b in [*zip(CHAIN, CHAIN[1:]), *((CHAIN[-1], s) for s in CODECS)]:
        assert byname(b)["id"] in nodes[byname(a)["id"]]["dependencies"]
    assert "static" in nodes[byname("libz-sys")["id"]]["features"]
    assert meta["resolve"]["root"] == byname(CHAIN[0])["id"]
    return ({s: Path(byname(s)["manifest_path"]).parent for s in CODECS},
            {s: [byname(s)["version"], nodes[byname(s)["id"]]["features"]] for s in [*CHAIN, *CODECS]})


def alternate(tmp, cache):
    # Copy only the manifest and lock. Keep relative path identities of the real graph.
    dst = tmp / ROOT
    dst.mkdir(parents=True)
    for sibling in ROOT.parent.iterdir():
        if sibling != ROOT and sibling.is_dir():
            (dst.parent / sibling.name).symlink_to(sibling.resolve())
    for name in ("vendor", "src", "tests"):
        (dst / name).symlink_to((ROOT / name).resolve())
    manifest = (ROOT / "Cargo.toml").read_text(encoding="utf-8")
    original = (ROOT / "Cargo.lock").read_text(encoding="utf-8")
    expected = original
    patches = tomllib.loads(manifest)["patch"]["crates-io"]
    sources, stock = graph(ROOT)
    for name, (version, sha) in CODECS.items():
        old_path = patches[name]["path"]
        assert (ROOT / old_path).resolve() == sources[name].resolve()
        archive = cache / f"{name}-{version}.crate"
        assert digest(archive) == sha
        with tarfile.open(archive) as tf:
            tf.extractall(tmp / "public", filter="data")
        assert manifest.count(old_path) == 1
        manifest = manifest.replace(old_path, f"../../public/{name}-{version}")
        before = f'name = "{name}"\nversion = "{stock[name][0]}"'
        assert expected.count(before) == 1
        expected = expected.replace(before, f'name = "{name}"\nversion = "{version}"')
    (dst / "Cargo.toml").write_text(manifest, encoding="utf-8")
    (dst / "Cargo.lock").write_text(expected, encoding="utf-8")
    paths, new = graph(dst)
    for k, (v, _) in CODECS.items():
        assert paths[k].resolve() == (tmp / "public" / f"{k}-{v}").resolve()
        assert new[k] == [v, stock[k][1]]
    assert all(new[x] == stock[x] for x in CHAIN)
    return [sources, paths], {"stock": stock, "alternate": new,
                              "stock_lock": digest(ROOT / "Cargo.lock"),
                              "stock_manifest": digest(ROOT / "Cargo.toml"),
                              "alternate_lock": digest(dst / "Cargo.lock"),
                              "alternate_manifest": digest(dst / "Cargo.toml")}


def compile_group(paths, out):
    out.mkdir()
    z, l, g = (paths[k] / suffix for k, suffix in
               zip(CODECS, ("zstd/lib/common", "liblz4/lib", "src/zlib")))
    zflags = ["-DZSTD_DEPS_COMMON", "-DZSTD_DEPS_MALLOC", "-include", "limits.h", "-include", "stddef.h"]
    lflags = ["-DLZ4_FREESTANDING=1", "-DLZ4HC_HEAPMODE=0"]
    for op in ("memset", "memcpy", "memmove"):
        zflags.append(f"-DZSTD_{op}=__builtin_{op}")
        lflags.append(f"-DLZ4_{op}=__builtin_{op}")
    gflags = ["-DZ_SOLO", "-I", g]
    entries = [(z / "zstd_common.c", zflags), (l / "lz4.c", lflags), (l / "lz4hc.c", lflags),
               (g / "inflate.c", gflags), (g / "zutil.c", gflags), (HERE / "probe.c", gflags)]
    for source, flags in entries:
        run(CC + flags + ["-c", source, "-o", out / (source.stem + ".o")])
    for mode in ("none", "return", "full"):
        run(CC + zflags + ["-fcf-protection=" + mode, "-c", z / "zstd_common.c", "-o", out / (mode + ".o")])
    return {"objects": {p.name: digest(p) for p in sorted(out.glob("*.o"))},
            "sources": {p.name: digest(p) for p, _ in entries},
            "headers": {p.name: digest(p) for p in (z.parent / "zstd.h", l / "lz4hc.h", g / "zlib.h")}}


def linked(path):
    with path.open("rb") as fp:
        elf = ELFFile(fp)
        assert elf["e_machine"] == "EM_X86_64" and elf["e_type"] == "ET_DYN"
        symbols = {sym.name: sym for sym in elf.get_section_by_name(".symtab").iter_symbols() if sym.name}
        imports = sorted(s for s, sym in symbols.items() if sym["st_shndx"] == "SHN_UNDEF")
        assert set(imports) <= {"memset", "memcpy", "memmove"}
        def symbol(key, section=".text"):
            sym = symbols[key]
            assert elf.get_section(sym["st_shndx"]).name == section
            ptr = sym["st_value"]
            return ptr, read(elf, section, ptr, sym["st_size"])
        zva, znum = symbol("ZSTD_versionNumber")
        table, = [s for s in symbols if s.endswith("clTable")]
        lva, levels = symbol(table, ".rodata")
        assert len(levels) == 156
        refs = {}
        for name, sym in symbols.items():
            if sym["st_info"]["type"] != "STT_FUNC" or sym["st_shndx"] == "SHN_UNDEF":
                continue
            p, code = symbol(name)
            for insn in DIS.disasm(code, p):
                if insn.mnemonic == "lea" and insn.size == 7 and insn.operands[1].mem.base == capstone.x86.X86_REG_RIP:
                    if insn.address + relative(insn.bytes) == lva:
                        refs[hex(insn.address)] = [insn.bytes.hex(), name]
        assert refs
        p, code = symbol("check_stream")
        assert len(code) == 26 and code[:7].hex() == "f30f1efa488d15"
        assert code[11:22].hex() == "bef2ffffffb970000000e9"
        assert p + 21 + relative(code[21:]) == symbols["inflateInit2_"]["st_value"]
        gva = p + 4 + relative(code[4:11])
        version = b""
        for i in range(6):
            version += read(elf, ".rodata", gva + i, 1)
            if version.endswith(b"\0"):
                break
        assert version.endswith(b"\0")
        assert read(elf, ".rodata", gva, len(version)) == version
        data = (znum, levels, version)
        return data, {"sha256": digest(path), "imports": imports, "zstd_va": hex(zva),
                      "lz4hc_va": hex(lva), "lz4hc_xrefs": refs, "zlib_va": hex(gva),
                      "probe_va": hex(p), "probe_hex": code.hex(),
                      "inflate_va": hex(symbols["inflateInit2_"]["st_value"]),
                      "bytes": [x.hex() for x in data]}


def main(cache, tmp):
    expected, facts = target()
    paths, inputs = alternate(tmp, cache)
    rust = run(RUST + ["-vV"])
    host = re.search(r"host: (.*)", rust)[1]
    lld = Path(run(RUST + ["--print", "sysroot"])) / "lib/rustlib" / host / "bin/rust-lld"
    outputs = [tmp / "stock", tmp / "alternate"]
    builds = [compile_group(p, out) for p, out in zip(paths, outputs)]
    links = {}
    cet = {2: "none", 3: "return", 4: "full"}
    for bits in [*itertools.product([0, 1], repeat=3), *((key, 1, 1) for key in cet)]:
        a, b, c = bits
        objs = [outputs[a] / "zstd_common.o" if a < 2 else outputs[1] / (cet[a] + ".o"),
                outputs[b] / "lz4hc.o", outputs[b] / "lz4.o", outputs[c] / "probe.o",
                outputs[c] / "inflate.o", outputs[c] / "zutil.o"]
        linked_file = tmp / "probe.so"
        run([lld, "-flavor", "gnu", "-shared", "-z", "relro", "-z", "now", "-Bsymbolic",
             "--gc-sections", "--version-script", HERE / "exports.map", *objs, "-o", linked_file])
        actual, detail = linked(linked_file)
        equal = [x == y for x, y in zip(actual, expected)]
        assert equal == [a in (1, 4), b == 1, c == 1]
        if a in (2, 3):
            assert actual[0] == expected[0][4:]
        if a == 0:
            assert actual[0].hex() == "f30f1efab868290000c3"
        if b == 0:
            assert [i for i, (x, y) in enumerate(zip(actual[1], expected[1])) if x != y] == list(range(36, 156, 12))
        if c == 0:
            assert actual[2] == b"1.4\0"
        links["".join(map(str, bits))] = {**detail, "raw_equal": equal}
    print(json.dumps({"task": "RE-002 #11391 #115", "target": facts, "inputs": inputs,
                      "toolchain": [rust, run(CARGO + ["-V"]), run(CC[:1] + ["--version"]).splitlines()[0],
                                    run([lld, "-flavor", "gnu", "--version"]), sys.version.split()[0],
                                    elftools.__version__, capstone.__version__],
                      "archives": CODECS, "builds": builds, "links": links}, sort_keys=True, indent=2))


if __name__ == "__main__":
    if not __debug__ or len(sys.argv) != 3:
        sys.exit("run without -O: replay.py CRATE_CACHE EMPTY_BUILD_DIRECTORY")
    os.environ["CARGO_BUILD_JOBS"] = "1"
    scratch = Path(sys.argv[2]).resolve()
    scratch.mkdir(parents=True, exist_ok=False)
    main(Path(sys.argv[1]), scratch)
