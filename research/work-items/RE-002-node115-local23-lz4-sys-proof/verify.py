"""Static comparison only. Run from the checkout root."""
import io
import json
import re
import struct
import subprocess
import tempfile
from hashlib import sha256
from pathlib import Path

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile

D = Path("src/node115-db/vendor")
R = D / "librocksdb-sys-0.11.0+8.1.1"
V = D / "lz4-sys-1.11.1+lz4-1.10.0"
L = V / "liblz4/lib"
TU = R / "rocksdb/table/block_based/block_based_table_builder.cc"
BASE = 0x60e40e0
TABLE = 0x979c00
LOAD = 0x62e5cd0
MD = Cs(CS_ARCH_X86, CS_MODE_64)
MD.detail = True


def check(ok, message):
    if not ok:
        raise ValueError(message)


def pinned(path, digest):
    data = Path(path).read_bytes()
    check(sha256(data).hexdigest() == digest, path)
    print(path, digest)
    return data


def elf(data):
    return ELFFile(io.BytesIO(data))


def sources():
    pinned(V / "Cargo.toml", "1acf81d8bef849aa6c9b814dba8063465f945ac600d32f31d56685ea90678be6")
    pinned(V / "build.rs", "1592aae45eff1403059337a9e81eedd5e7d48114b4e296936db011441cf90382")
    pinned(L / "lz4.c", "9396f7de527bc8435de9c7569fb7998e56545a84b4f3c2d808c0235c01774539")
    pinned(L / "lz4.h", "26b82efc53d1570f3b54eef02e9c4764c1ad374ff03cac04e2ced5ea4d4c552f")
    pinned(TU, "b28daf1f8451ec186a77bd4cb28ccb2e1a1ebc14c8d2e1e0e792b11e0797669e")
    pinned(R / "rocksdb/util/compression.h", "c0f49950161c93c0ba7ffa937812ff0520629fdfbf3818eed9acd478fb2b4184")
    tree = subprocess.check_output(["cargo", "+1.95.0", "tree", "--locked", "--offline",
                                    "--manifest-path", "src/hl-node/Cargo.toml",
                                    "-e", "features", "-i", "lz4-sys"], text=True)
    for label in ["hl-node v0.1.0", "node115-rocksdb-checkpoint v0.1.0", 'rocksdb feature "lz4"',
                  'librocksdb-sys feature "lz4"', 'librocksdb-sys feature "lz4-sys"',
                  "lz4-sys v1.11.1+lz4-1.10.0"]:
        check(label in tree, label)
        print("default graph", label)
    check(str(V.resolve()) in tree and str(R.resolve()) in tree, "path patches")


def build(tmp, mode):
    flags = ["-O3", "-fPIC", "-ffunction-sections", "-fdata-sections"]
    src = L / "lz4.c"
    compiler = "gcc-13"
    if mode != "native":
        src = TU
        compiler = "g++-13"
        flags += ["-std=c++17", "-msse2"]
        flags += ["-I" + str(p) for p in [
            R / "rocksdb/include", R / "rocksdb", R / "snappy", L,
            D / "zstd-sys-2.2.0+zstd.1.6.0/zstd/lib", D / "libz-sys-1.1.33/src/zlib",
            D / "bzip2-sys-0.1.13+1.0.8/bzip2-1.0.8", R]]
        flags += "-DSNAPPY=1 -DZSTD=1 -DZLIB=1 -DBZIP2=1 -DNDEBUG=1 -DOS_LINUX -DROCKSDB_PLATFORM_POSIX -DROCKSDB_LIB_IO_POSIX -DROCKSDB_SUPPORT_THREAD_LOCAL".split()
        if mode == "on":
            flags.append("-DLZ4=1")
    out = tmp / (mode + ".o")
    print(mode, compiler, *flags, "-c", src)
    subprocess.run([compiler, *flags, "-c", src, "-o", out], check=True)
    return elf(out.read_bytes())


def fields(obj, sec):
    rel = obj.get_section_by_name(".rela" + sec.name)
    syms = obj.get_section(rel["sh_link"])
    for r in rel.iter_relocations():
        sym = syms.get_symbol(r["r_info_sym"])
        name = sym.name or obj.get_section(sym["st_shndx"]).name
        yield r["r_offset"], r["r_info_type"], name, r["r_addend"]


def body(obj):
    sec, = [s for s in obj.iter_sections() if s.name.startswith(".text._ZN7rocksdb12CompressData")]
    return sec


def read(node, addr, size):
    off, = node.address_offsets(addr, size)
    node.stream.seek(off)
    return node.stream.read(size)


def frame(node, addr, pc, size):
    length, cie, delta, extent = struct.unpack("<IIiI", read(node, addr, 16))
    check(length >= 12 and addr+4-cie == 0xca6ed8 and
          addr+8+delta == pc and extent == size, "FDE")
    print("FDE", hex(addr), hex(pc), extent)


def differences(a, b):
    return [i for i, (x, y) in enumerate(zip(a, b)) if x != y]


def trace(code, start, fmt2, dictionary, success, wide=False):
    # Start at the decoded case entry. Only follow ordinary, non-throwing paths.
    ins = {i.address: i for i in MD.disasm(code, BASE)}
    choices = {0x60e4407: wide, 0x60e4410: fmt2, 0x60e4637: False,
               0x60e4466: dictionary, 0x60e4493: not success, 0x60e4153: False}
    calls = []
    pc = start
    for _ in range(120):
        i = ins[pc]
        pc += i.size
        if i.mnemonic == "call":
            calls.append(i.operands[0].imm)
        elif i.mnemonic == "jmp" or (i.mnemonic.startswith("j") and choices[i.address]):
            pc = i.operands[0].imm
        elif i.mnemonic == "ret":
            return calls
    raise ValueError("path did not return")


def paths(code, table, verbose=True):
    entry = TABLE + struct.unpack_from("<i", table, 16)[0]
    check(entry == 0x60e4400, "case 4")
    ins = {i.address: i.mnemonic+" "+i.op_str for i in MD.disasm(code, BASE)}
    for pc in [0x60e4110, 0x60e4114, 0x60e4127, 0x60e412b, 0x60e412e, 0x60e4403,
               0x60e4407, 0x60e440d, 0x60e4410, 0x60e445a, 0x60e445f, 0x60e4463,
               0x60e4466, 0x60e46a0, 0x60e4476, 0x60e447f, 0x60e448a, 0x60e4491,
               0x60e4493, 0x60e44a1, 0x60e44a6, 0x60e4140, 0x60e4160]:
        if verbose:
            print(hex(pc), ins[pc])
    check(ins[0x60e4476] == "mov r9d, 1", "acceleration")
    check(trace(code, entry, False, False, False, True) == [], "wide size")
    if verbose:
        print("length above u32: no calls")
    resize = 0x63f0ff0
    for fmt in (1, 2):
        for dictionary in (0, 1):
            for success in (0, 1):
                got = trace(code, entry, fmt == 2, dictionary, success)
                want = [resize] if fmt == 1 else [0x61bd410, 0x63f0f40]
                want += [0x62e5bf0, resize, 0x62e5c60] + [LOAD]*dictionary
                want += [0x62e5d90, 0x62e5ca0] + [resize]*success
                check(got == want, "call trace")
                if verbose:
                    print("format dict nonzero", fmt, dictionary, success, *map(hex, got))


def native(obj, node):
    sec = obj.get_section_by_name(".text.LZ4_loadDict")
    raw = sec.data()
    rel = list(fields(obj, sec))
    print(sec.name, raw.hex(), rel)
    check(rel == [(7, 4, "LZ4_loadDict_internal", -4)], "loadDict relocation")
    check(raw[:7].hex() == "f30f1efa31c9e9", "fast mode")
    actual = read(node, LOAD, 182)
    print("target prefix", actual[:len(raw)].hex(), "raw common-span differences",
          differences(raw, actual), "extra target bytes", len(actual)-len(raw))
    check(actual[4:7] != raw[4:7], "pre-relocation divergence")
    helper = obj.get_section_by_name(".text.LZ4_loadDict_internal")
    print(helper.name, helper.data().hex(), list(fields(obj, helper)))
    text = node.get_section_by_name(".text")
    data = text.data()
    sites = [text["sh_addr"] + m.start() for m in re.finditer(b"\xe8", data[:-4])
             if text["sh_addr"] + m.start() + 5 + struct.unpack_from("<i", data, m.start()+1)[0] == LOAD]
    check(sites == [0x5e224ef, 0x60e46a7], "direct candidates")
    print("E8 candidates", *map(hex, sites))


def compare(node, on, off, lib):
    sec = body(on)
    raw = sec.data()
    actual = read(node, BASE, 1608)
    check(sha256(actual).hexdigest() == "e5ede0a1d7e7214d776a64d965d48b582af209b1314f70f50ba42a0848086623", "caller")
    check(sha256(raw).hexdigest() == "d088cd16b370e500bcee1fced669d27752a26cd1dcc9ab672efdee0ed591dd3f", "prior object")
    print("on", len(raw), sha256(raw).hexdigest(), raw.hex())
    disabled = body(off)
    print("off", disabled.data_size, sha256(disabled.data()).hexdigest(), disabled.data().hex())
    for row in fields(off, disabled):
        print("off RELA", *row)
        check(not row[2].startswith("LZ4_"), "disabled import")
    check(sha256(disabled.data()).hexdigest() ==
          "6ec659558f4f602841aa7d791abef9d9ab0c1d8eb48c272acca3770470bcb564", "off")
    off_ins = {i.address: i for i in MD.disasm(disabled.data(), 0)}
    for tag in (4, 5):
        pc = 0x2d
        for _ in range(12):
            i = off_ins[pc]
            print("off", tag, hex(pc), i.mnemonic, i.op_str)
            if pc == 0xf0:
                check(i.mnemonic == "xor" and i.op_str == "ebx, ebx", "false")
                break
            pc += i.size
            if i.mnemonic == "cmp":
                check(i.op_str.startswith("al, "), "selector")
                rhs = i.operands[1].imm
            elif i.mnemonic in ("ja", "je", "jne"):
                if {"ja": tag > rhs, "je": tag == rhs, "jne": tag != rhs}[i.mnemonic]:
                    pc = i.operands[0].imm
            else:
                check(i.mnemonic in ("movzx", "mov"), "disabled path")
        else:
            raise ValueError("disabled path did not reject codec")
    print("off common-span raw differences", len(differences(disabled.data(), actual)),
          "target suffix", len(actual)-disabled.data_size)
    report = json.loads(pinned("research/work-items/RE-002-node115-lz4-source-link/linked-comparison.json",
                               "daf9083edfc3f4b586df1930335d92e0dec6accb4d0f51dc50fbf3376a5a1bdf"))
    peers = {}
    for row in report["records"]:
        data = read(node, row["start"], row["end"]-row["start"])
        check(sha256(data).hexdigest() == row["sha256"], "peer")
        peers[row["builds"][0]["symbol"]] = row["start"]
    bound = lib.get_section_by_name(".text.LZ4_compressBound").data()
    text = node.get_section_by_name(".text")
    code = text.data()
    check(code.count(bound) == 1, "unique bound")
    peers["LZ4_compressBound"] = text["sh_addr"] + code.index(bound)
    print("unique compressBound", bound.hex(), hex(peers["LZ4_compressBound"]))
    diff = differences(raw, actual)
    print("raw differences", len(diff), *diff)
    check(len(diff) == 158 and len(raw) == len(actual), "raw")
    all_fields = set()
    resolved = set()
    calls = 0
    jt = on.get_section_by_name(sec.name.replace(".text.", ".rodata."))
    for off, typ, name, add in fields(on, sec):
        print("on RELA", off, typ, name, add)
        span = set(range(off, off+4))
        all_fields.update(span)
        if name.startswith("LZ4_"):
            check(typ == 4 and raw[off-1] == 0xe8, "PLT32")
            dest = peers[name]
            calls += 1
        elif name == jt.name:
            check(typ == 2, "PC32")
            dest = TABLE
        else:
            continue
        expected = dest + add - (BASE+off)
        check(struct.unpack_from("<i", actual, off)[0] == expected, "displacement")
        print("placed", hex(BASE+off), hex(dest), expected)
        resolved.update(span)
    check(len(all_fields) == 204 and calls == 11 and len(resolved) == 48 and
          set(diff) <= all_fields, "field accounting")
    print("verified field differences", len(set(diff) & resolved),
          "other relocation differences", len(set(diff)-resolved))
    table = read(node, TABLE, 32)
    print("table raw", jt.data().hex())
    for off, typ, name, add in fields(on, jt):
        check(typ == 2 and name == sec.name, "table section")
        delta = BASE + add - (TABLE+off)
        check(struct.unpack_from("<i", table, off)[0] == delta, "case")
        print("table RELA", off, typ, name, add, hex(TABLE+delta))
    paths(actual, table)
    for at, reason in [(0x60e4478, "acceleration"), (0x60e46a8, "call trace")]:
        bad = bytearray(actual)
        bad[at-BASE] ^= 1
        try:
            paths(bytes(bad), table, False)
        except ValueError as error:
            check(str(error) == reason, "unexpected rejection")
            print("rejected", hex(at), reason)
        else:
            raise ValueError("accepted corruption")


def main():
    node = elf(pinned("artifacts/node/115/hl-node", "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"))
    frame(node, 0x1014c40, BASE, 1608)
    frame(node, 0x102a7c4, LOAD, 182)
    sources()
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        lib = build(Path(tmp), "native")
        native(lib, node)
        compare(node, build(Path(tmp), "on"), build(Path(tmp), "off"), lib)


if __name__ == "__main__":
    main()
