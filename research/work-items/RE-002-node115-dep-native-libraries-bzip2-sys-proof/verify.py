"""Static RocksDB -> libbzip2 retry proof. Run from repository root."""
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import tempfile

import capstone as cs
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("verification requires assertions")
HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
V = Path("src/node115-db/vendor")
DB = V / "librocksdb-sys-0.11.0+8.1.1"
BZ = V / "bzip2-sys-0.1.13+1.0.8"
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
FLAGS = "-O3 -fPIC -ffunction-sections -fdata-sections -m64 -std=c++17".split()
FLAGS += ["-D"+x+"=1" for x in
          "NDEBUG SNAPPY LZ4 ZSTD ZLIB BZIP2 OS_LINUX ROCKSDB_PLATFORM_POSIX ROCKSDB_LIB_IO_POSIX ROCKSDB_SUPPORT_THREAD_LOCAL".split()]
FLAGS += ["-I"+str(x) for x in (DB/"rocksdb/include", DB/"rocksdb", DB/"snappy", DB,
                                BZ/"bzip2-1.0.8", V/"lz4-sys-1.11.1+lz4-1.10.0/liblz4/lib",
                                V/"zstd-sys-2.2.0+zstd.1.6.0/zstd/lib", V/"libz-sys-1.1.33/src/zlib")]
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def sha(data):
    return hashlib.sha256(data).hexdigest()


def read(va, n):
    off, = elf.address_offsets(va, n)
    return raw[off:off+n]


def frame(va, n):
    f = frames[va]
    length, cie, delta, size = struct.unpack("<IIiI", read(f, 16))
    assert length >= 12 and read(f+4-cie+4, 4) == bytes(4)
    assert f+8+delta == va and size == n
    print("fde", hex(f), hex(va), n, sha(read(va, n)))


def packet(name):
    return ROOT / ("RE-002-node115-" + name)


def bindings():
    inv = json.loads((packet("vendor-inventory")/"inventory.json").read_bytes())
    prov = json.loads((ROOT/"RE-002-build-provenance/provenance-115.json").read_bytes())
    row, = [r for r in inv["vendored"] if r["directory"] == "bzip2-sys"]
    fact, = [r for r in prov["facts"] if r["key"] == "crate.z_vendor_dir"
             and r["value"]["dir"] == row["directory"]]
    suffix = b"z_vendor/bzip2-sys/lib.rs"
    assert row["version_in_path"] is fact["value"]["version_in_path"] is None
    assert raw.count(suffix) == 1 and not raw.count(b"z_forks/bzip2-sys/")
    assert raw.index(suffix) == int(fact["evidence"]["file_offset"], 16)
    print("unversioned", hex(raw.index(suffix)), row["source_files"])
    p = packet("bzip2-c-link")
    info = json.loads((p/"linked-comparison.json").read_bytes())
    code = (p/"linked-code.bin").read_bytes()
    out = {}
    for r in info["records"]:
        if r["symbol"] not in ("BZ2_bzDecompress", "BZ2_bzDecompressEnd"):
            continue
        o, n = r["offset"], r["length"]
        va = info["sections"][".code"]["va"] + o
        frame(va, n)
        assert read(va, n) == code[o:o+n] and sha(read(va, n)) == r["sha256"]
        out[r["symbol"]] = va
    rel = elf.get_section_by_name(".rela.plt")
    dyn = elf.get_section(rel["sh_link"])
    plt = elf.get_section_by_name(".plt")
    for r in rel.iter_relocations():
        name = dyn.get_symbol(r["r_info_sym"]).name
        if name in ("memcpy", "_Znam", "_ZdaPv"):
            slot = r["r_offset"]
            assert r["r_info_type"] == 7
            va, = [i.address for i in md.disasm(plt.data(), plt["sh_addr"])
                   if i.bytes[:2] == b"\xff\x25" and i.address+i.size+i.disp == slot]
            print("JUMP_SLOT", name, hex(slot), hex(va), read(va, 6).hex())
            out[name] = va
    assert len(out) == 5
    return out


def loop(ins, pc, stream):
    # Include the backward destination, the zero edge, and the common success exit.
    def take(seq, at, mnemonic):
        i = ins[at]
        if i.mnemonic != mnemonic:
            raise ValueError("unexpected instruction")
        seq.append(i)
        return i.address+i.size

    top = []
    at = take(top, pc-7, "mov")
    assert at == pc and top[0].op_str.startswith("rdi, qword ptr [rbp - ")
    for op in ("call", "test", "je", "cmp", "je"):
        at = take(top, at, op)
    assert top[2].op_str == "eax, eax" and top[4].op_str == "eax, 4"
    growth = []
    at = top[3].operands[0].imm
    while len(growth) < 48:
        i = ins[at]
        growth.append(i)
        if i.group(cs.CS_GRP_JUMP):
            if i.mnemonic != "jmp" or i.operands[0].imm != top[0].address:
                raise ValueError("retry destination")
            break
        at += i.size
    else:
        raise ValueError("no retry")
    assert [i.mnemonic for i in growth if i.mnemonic.startswith(("cvt", "muls"))] == [
        "cvtsi2sd", "mulsd", "cvttsd2si"]
    assert [i.operands[0].mem.disp for i in growth[-3:-1]] == [stream+24, stream+32]
    assert [i.operands[0].size for i in growth[-3:-1]] == [8, 4]
    done = []
    at = top[-1].operands[0].imm
    for op in ("mov", "mov", "sub"):
        at = take(done, at, op)
    assert done[0].op_str == top[0].op_str and done[2].operands[1].mem.disp == stream+32
    if ins[at].mnemonic == "mov":
        at = take(done, at, "mov")
    take(done, at, "call")
    return top, growth, done


def compare(source, actual, fields, base):
    # Check each field as a signed equation, without rewriting either input.
    pos = 0
    for off, addr, addend in fields:
        assert pos <= off and source[off:off+4] == bytes(4)
        if source[pos:off] != actual[pos:off]:
            raise ValueError("fixed bytes")
        if struct.unpack_from("<i", actual, off)[0] != addr+addend-(base+off):
            raise ValueError("relocation")
        pos = off+4
    if source[pos:] != actual[pos:]:
        raise ValueError("fixed bytes")


def reject(fn, reason):
    try:
        fn()
    except ValueError as e:
        assert str(e) == reason
        return
    raise AssertionError("control accepted")


def verify(tmp, unit, suffix, base, stream):
    src = DB/"rocksdb"/(unit+".cc")
    obj = tmp/"caller.o"
    subprocess.run(["g++-13", *FLAGS, "-c", src, "-o", obj], check=True)
    p = packet("rocksdb-snappy-"+suffix)
    row, = [r for r in json.loads((p/"linked-comparison.json").read_bytes())["records"]
            if r["start"] == base]
    symbol = row["builds"][0]["symbol"]
    name = ".text."+symbol
    with obj.open("rb") as f:
        e = ELFFile(f)
        source = e.get_section_by_name(name).data()
        rel = e.get_section_by_name(".rela"+name)
        syms = e.get_section(rel["sh_link"])
        fix = {}
        for r in rel.iter_relocations():
            sym = syms.get_symbol(r["r_info_sym"])
            label = sym.name
            if label.startswith(".LC"):
                data = e.get_section(sym["st_shndx"]).data()
                value = data[sym["st_value"]:sym["st_value"]+8]
                if value == struct.pack("<d", 1.2):
                    ro = elf.get_section_by_name(".rodata")
                    assert ro.data().count(value) == 1
                    helpers[label] = ro["sh_addr"] + ro.data().index(value)
                    print("constant", label, value.hex(), hex(helpers[label]))
            fix[base+r["r_offset"]] = (r["r_info_type"], label, r["r_addend"])
    n = row["end"]-base
    actual = read(base, n)
    frame(base, n)
    o = row["offset"]
    assert len(source) == n and actual == (p/"linked-code.bin").read_bytes()[o:o+n]
    assert sha(actual) == row["sha256"]
    print(unit, sha(src.read_bytes()), "object text", sha(source), "raw differences",
          sum(a != b for a, b in zip(source, actual)), "/", n)
    ins = {i.address:i for i in md.disasm(actual, base)}
    assert sum(i.size for i in ins.values()) == n
    calls = sorted(a-1 for a, (_, s, _) in fix.items() if s == "BZ2_bzDecompress")
    assert len(calls) == 2
    windows = {}
    exits = set()
    init, = [a-1 for a, (_, s, _) in fix.items() if s == "BZ2_bzDecompressInit"]
    setup = [i for a, i in ins.items() if init-64 <= a < init]
    lea, = [i for i in setup if i.mnemonic == "lea" and i.op_str == f"rax, [rbp - {-stream:#x}]"]
    save, = [i for i in setup if i.address > lea.address and i.mnemonic == "mov" and i.op_str.endswith("], rax")]
    assert lea.address < save.address
    print("stream", hex(lea.address), lea.op_str, hex(save.address), save.op_str)
    for idx, pc in enumerate(calls):
        top, growth, done = loop(ins, pc, stream)
        assert top[0].op_str.split(", ")[1] == save.op_str.split(", ")[0]
        assert fix[done[-1].address+1][1] == "BZ2_bzDecompressEnd"
        exits.add(done[0].address)
        indirect = [i for i in growth if i.mnemonic == "call" and i.bytes[0] == 255]
        assert [i.disp for i in indirect] == ([152, 160] if idx == 0 else [])
        direct = [fix[i.address+1][1] for i in growth if i.bytes[0] == 0xe8]
        assert direct == (["memcpy"] if idx == 0 else ["_Znam", "memcpy", "_ZdaPv"])
        print("retry", hex(pc), "virtual slots", [hex(i.disp) for i in indirect])
        for block in (top, growth, done):
            windows[block[0].address] = block[-1].address+block[-1].size
        # Change only the low byte of a genuine backedge after ELF authentication.
        j = growth[-1]
        bad = bytearray(j.bytes)
        bad[j.imm_offset] ^= 1
        altered = dict(ins)
        altered[j.address] = next(md.disasm(bytes(bad), j.address))
        reject(lambda: loop(altered, pc, stream), "retry destination")
        print("reject retry", j.bytes.hex(), bad.hex())
    assert len(exits) == 1 and len(windows) == 5
    count = diff = size = 0
    for a, b in sorted(windows.items()):
        x, y = source[a-base:b-base], actual[a-base:b-base]
        print(hex(a), "object", x.hex())
        print(hex(a), "target", y.hex())
        fields = []
        for addr, (kind, label, add) in sorted(fix.items()):
            if a <= addr < b:
                assert kind == (2 if label.startswith(".LC") else 4) and add == -4
                dest = helpers[label]
                fields.append((addr-a, dest, add))
                print(hex(addr), "PC32" if kind == 2 else "PLT32", label, hex(dest), add)
        compare(x, y, fields, a)
        bad = bytearray(y)
        bad[fields[0][0]] ^= 1
        reject(lambda: compare(x, bad, fields, a), "relocation")
        count += len(fields)
        size += len(x)
        diff += sum(u != v for u, v in zip(x, y))
    assert count == 9
    print("selected", size, "raw differences", diff, "fields", count,
          "residual 0 rejected field flips", len(windows))


if __name__ == "__main__":
    path = Path("artifacts/node/115/hl-node")
    raw = path.read_bytes()
    assert sha(raw) == TARGET
    print(TARGET, subprocess.check_output(["g++-13", "--version"], text=True).splitlines()[0])
    print(*FLAGS)
    frames = {int(t[0], 16):int(t[4], 16) for t in
              (line.split() for line in Path("work/index/node-115-fde.tsv").read_text().splitlines()[1:])}
    with path.open("rb") as f, tempfile.TemporaryDirectory(dir="work") as tmp:
        elf = ELFFile(f)
        helpers = bindings()
        for h in (DB/"rocksdb/util/compression.h", BZ/"bzip2-1.0.8/bzlib.h"):
            print(h, sha(h.read_bytes()))
        subprocess.run(["g++-13", *FLAGS, "-x", "c++", "-fsyntax-only", "-"], check=True,
                       input=b"""#include <bzlib.h>
#include <stddef.h>
static_assert(BZ_OK == 0 && BZ_STREAM_END == 4 && sizeof(bz_stream) == 80);
static_assert(offsetof(bz_stream, next_out)==24 && offsetof(bz_stream, avail_out)==32);
""")
        verify(Path(tmp), "db/blob/blob_file_reader", "text-tail", 0x5db0df0, -0xb0)
        verify(Path(tmp), "table/format", "source-link", 0x616c010, -0xd0)
