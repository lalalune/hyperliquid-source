"""Static replay of node 115's native LZ4 frame data."""
import io
import json
import subprocess
import sys
import tarfile
import tempfile
from hashlib import sha256
from pathlib import Path
from struct import pack, unpack_from

from capstone import Cs, CS_ARCH_X86, CS_MODE_64, CS_OP_IMM
from elftools.elf.elffile import ELFFile

TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
CRATE = "57d27b317e207b10f69f5e75494119e391a96f48861ae870d1da6edac98ca900"
PEERS = "86a31e3bec91a69b8e58786cd9fc05d42eea1e2009b1f65f617417a417b8b45e"
HERE = Path(__file__).resolve().parent


def require(ok, what):
    if not ok:
        raise ValueError(what)


def checked(path, expected):
    data = Path(path).read_bytes()
    require(sha256(data).hexdigest() == expected, path)
    return data


def build(tmp):
    peers = HERE.parent / "RE-002-node115-rocksdb-snappy-source-link/linked-comparison.json"
    roots = sorted({f[2] for r in json.loads(checked(peers, PEERS))["records"]
                    for b in r["builds"] for f in b["fields"] if f[2].startswith("LZ4_")})
    require(len(roots) == 14, "RocksDB imports")
    print("roots", *roots)
    with tarfile.open(fileobj=io.BytesIO(checked(sys.argv[1], CRATE))) as archive:
        archive.extractall(tmp, filter="data")
    lib = tmp / "lz4-sys-1.9.4/liblz4/lib"
    objects = []
    for unit in ("lz4", "lz4hc"):
        obj = tmp / (unit + ".o")
        subprocess.run(["gcc-13", "-O3", "-fPIC", "-ffunction-sections", "-fdata-sections",
                        "-c", lib / (unit + ".c"), "-o", obj], check=True)
        objects.append(obj)
    root = subprocess.check_output(["rustc", "+1.95.0", "--print", "sysroot"], text=True).strip()
    linker = Path(root) / "lib/rustlib/x86_64-unknown-linux-gnu/bin/rust-lld"
    subprocess.run([linker, "-flavor", "gnu", "-pie", "--gc-sections", "--eh-frame-hdr",
                    "--unresolved-symbols=ignore-all", "-e", roots[0], *["-u"+s for s in roots[1:]],
                    *objects, "-o", tmp / "probe"], check=True)
    return [ELFFile(io.BytesIO(p.read_bytes())) for p in [tmp / "probe", *objects]]


def u32(data, off):
    return unpack_from("<I", data, off)[0]


def compare(expected, actual, label):
    require(expected == actual, label)


def control(expected, actual, offset, name):
    bad = bytearray(actual)
    bad[offset] ^= 1
    try:
        compare(expected, bad, name)
    except ValueError:
        print("rejected", name, "offset", hex(offset))
        return
    raise ValueError("control accepted")


def verify(node, probe, *objects):
    text = node.get_section_by_name(".text")
    code = text.data()
    symbols = {s.name: s for s in probe.get_section_by_name(".symtab").iter_symbols()
               if s["st_shndx"] == probe.get_section_index(".text") and s["st_size"]}
    require(len(symbols) == 26, "live functions")
    shifts = set()
    for name in ("LZ4_compressBound", "LZ4_setStreamDecode"):
        raw = objects[0].get_section_by_name(".text."+name).data()
        require(code.count(raw) == 1, name)
        va = text["sh_addr"] + code.index(raw)
        shifts.add(va - symbols[name]["st_value"])
        print("unique", name, hex(va), raw.hex())
    shift, = shifts
    start = min(s["st_value"] for s in symbols.values()) + shift
    end = max(s["st_value"] + s["st_size"] for s in symbols.values()) + shift
    region = code[start-text["sh_addr"]:end-text["sh_addr"]]
    print("text", hex(start), hex(end), sha256(region).hexdigest())
    require(sha256(region).hexdigest() == "a4d46fa6211281aa02c01ff2d26ac5df38b0b0cb66ef486c9a72c5fe92b23a71",
            "prior full text interval")

    # Compare direct internal call edges in source-linked and target text.
    decoder = Cs(CS_ARCH_X86, CS_MODE_64)
    decoder.detail = True
    addresses = {s["st_value"]+shift: n for n, s in symbols.items()}

    def calls(blob, origin):
        edges = []
        for pc, name in sorted(addresses.items()):
            size = symbols[name]["st_size"]
            body = blob[pc-origin:pc-origin+size]
            used = 0
            for ins in decoder.disasm(body, pc):
                used += ins.size
                if ins.mnemonic == "call" and ins.operands[0].type == CS_OP_IMM:
                    dest = ins.operands[0].imm
                    if start <= dest < end:
                        edges.append((ins.address, name, addresses[dest]))
            require(used == size, "decode "+name)
        return edges

    linked = probe.get_section_by_name(".text")
    edges = calls(linked.data(), linked["sh_addr"]+shift)
    require(edges and edges == calls(region, start), "internal direct calls")
    for site, caller, callee in edges:
        print("call", hex(site), caller, callee)

    hdr, frame = [node.get_section_by_name(n) for n in (".eh_frame_hdr", ".eh_frame")]
    h, c = hdr["sh_addr"], frame["sh_addr"]
    table, data = hdr.data(), frame.data()
    require(table[:4] == bytes.fromhex("011b033b") and h+4+u32(table, 4) == c, "encoding")
    # Use only the preceding peer for the start. No LZ4 table entry drives placement.
    i = 12 + 8 * 133939
    peer, prev = (h+x for x in unpack_from("<ii", table, i))
    require(peer == 0x62e4190 and prev+8+unpack_from("<i", data, prev-c+8)[0] == peer,
            "previous lookup")
    cold, last = (h+x for x in unpack_from("<ii", table, i-8))
    require(cold == 0x62e4187 and last == prev+4+u32(data, prev-c) and
            last+8+unpack_from("<i", data, last-c+8)[0] == cold and
            cold+u32(data, last-c+12) == peer, "ZSTD cold fragment")
    base = last + 4 + u32(data, last-c)
    print("cold", hex(cold), hex(last), "naive placement error", base-last)
    print("peer", hex(peer), hex(prev), "next", hex(base))
    frames = bytearray()
    entries = bytearray()
    inputs = bytearray()
    live = []
    print("function text_va frame_va object_PC32_offset(+0) original_record placed_record lookup")
    for obj in objects:
        raw = obj.get_section_by_name(".eh_frame").data()
        cie = raw[:4+u32(raw, 0)]
        compare(cie, data[:len(cie)], "shared CIE")
        print("cie", hex(c), cie.hex())
        for rel in obj.get_section_by_name(".rela.eh_frame").iter_relocations():
            sym = obj.get_section_by_name(".symtab").get_symbol(rel["r_info_sym"])
            section = obj.get_section(sym["st_shndx"])
            name = section.name.removeprefix(".text.")
            if name not in symbols:
                continue
            require((rel["r_info_type"], rel["r_addend"], sym["st_value"]) == (2, 0, 0), name)
            off = rel["r_offset"] - 8
            record = raw[off:off+4+u32(raw, off)]
            size = symbols[name]["st_size"]
            require(u32(record, 4) == off+4 and u32(record, 8) == 0 and
                    u32(record, 12) == size == section["sh_size"], "object "+name)
            pc = shift + symbols[name]["st_value"]
            va = base + len(frames)
            placed = record[:4] + pack("<Ii", va+4-c, pc-(va+8)) + record[12:]
            entry = pack("<ii", pc-h, va-h)
            print(name, hex(pc), hex(va), hex(off+8), record.hex(), placed.hex(), entry.hex())
            frames.extend(placed)
            inputs.extend(record)
            entries.extend(entry)
            live.append(pc)
    require(len(live) == 26 and sorted(set(live)) == live, "frame order")
    actual = data[base-c:base-c+len(frames)]
    index = table[i+8:i+8+len(entries)]
    wrong = data[last-c:last-c+len(frames)]
    require(wrong != frames, "naive placement")
    print("naive wrong bytes", sum(a != b for a, b in zip(wrong, frames)))
    compare(frames, actual, "FDEs")
    compare(entries, index, "lookups")
    for label, addr, before, after in (("FDEs", base, inputs, frames),
                                      ("lookup", h+i+8, None, entries)):
        diff = sum(a != b for a, b in zip(before, after)) if before is not None else "n/a"
        print(label, hex(addr), hex(addr+len(after)), "before_diff", diff, "after_diff", 0,
              "bytes", len(after), sha256(after).hexdigest())
    control(frames, actual, 8, "initial_location")
    control(frames, actual, 19, "CFI")
    control(entries, index, 4, "lookup_pointer")


if __name__ == "__main__":
    node = ELFFile(io.BytesIO(checked("artifacts/node/115/hl-node", TARGET)))
    print("node115", TARGET, "lz4-sys-1.9.4", CRATE)
    with tempfile.TemporaryDirectory(dir="work") as directory:
        verify(node, *build(Path(directory)))
