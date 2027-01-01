#!/usr/bin/env python3
"""RE-006 #3915. Verify an unlinked book setter and the shared map probe."""
import io
import json
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare, digest, require
from fde_extents import fde_extents

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
SET, FIND = 0x23ddcc0, 0x26f5c10
PROBE = "<indexmap::map::core::IndexMapCore<u64, usize>>::get_index_of::<u64>"
BOUNDS = "core::panicking::panic_bounds_check"
OVERFLOW = "core::panicking::panic_const::panic_const_add_overflow"
GOT = {0x64df620: 0x1680cbf, 0x64df520: 0x1681da0}
# Location file names are relative to the crate. Require both line and column.
MAP = "indexmap-2.10.0/src/map.rs"
CORE = "indexmap-2.10.0/src/map/core.rs"
RAW = "hashbrown-0.15.2/src/raw/mod.rs"
LOCATIONS = {
    0x644ac08: (MAP, 762, 26),
    0x6437880: (CORE, 59, 35),
    0x64379f0: (RAW, 89, 9),
    0x6437a08: (RAW, 1886, 29),
    0x64379d8: (RAW, 88, 9),
}
# Field offset, ELF relocation kind, source symbol, target ELF VA.
SITES = {
    SET: [(0x66, 4, PROBE, FIND), (0xbd, 2, MAP, 0x644ac08), (0xc9, 9, BOUNDS, 0x64df620)],
    FIND: [(0xae, 2, RAW, 0x64379f0), (0xb4, 9, OVERFLOW, 0x64df520),
           (0xca, 2, RAW, 0x6437a08), (0xd0, 9, OVERFLOW, 0x64df520),
           (0xd7, 2, CORE, 0x6437880), (0xe3, 9, BOUNDS, 0x64df620),
           (0xea, 2, RAW, 0x64379d8), (0xf0, 9, OVERFLOW, 0x64df520)],
}


def demangle(name):
    return subprocess.check_output(["c++filt", "-s", "rust", "-i", name], text=True).strip()


def location(obj, section):
    zero, length, line, col = struct.unpack("<QQII", section.data())
    rela = obj.get_section_by_name(".rela" + section.name)
    ref, = rela.iter_relocations()
    require((zero, ref["r_offset"], ref["r_info_type"]) == (0, 0, 1), "Location pointer")
    sym = obj.get_section(rela["sh_link"]).get_symbol(ref["r_info_sym"])
    pool = obj.get_section(sym["st_shndx"])
    require(pool.name.startswith(".rodata"), "source filename section")
    pos = sym["st_value"] + ref["r_addend"]
    path = pool.data()[pos:pos+length].decode()
    require(len(path.encode()) == length, "filename length")
    # Discard only the local Cargo registry root, retaining the package version.
    name, = [name for name in (MAP, CORE, RAW) if path.endswith("/" + name)]
    return name, line, col


def extract(obj, func):
    section = obj.get_section(func["st_shndx"])
    require(func["st_value"] == 0 and func["st_size"] == section.data_size, "full STT_FUNC")
    rela = obj.get_section_by_name(".rela" + section.name)
    rows = []
    for ref in rela.iter_relocations():
        sym = obj.get_section(rela["sh_link"]).get_symbol(ref["r_info_sym"])
        kind = ref["r_info_type"]
        row = dict(offset=ref["r_offset"], kind=kind, width=4, addend=ref["r_addend"])
        require(sym["st_value"] == 0, "source symbol offset")
        if kind == 9:
            require(sym["st_shndx"] == "SHN_UNDEF", "expected external panic")
            row["symbol"] = demangle(sym.name)
        else:
            dest = obj.get_section(sym["st_shndx"])
            if kind == 2:
                require(dest.name.startswith(".data.rel.ro."), "Location section")
                row["symbol"], row["line"], row["column"] = location(obj, dest)
            else:
                row["symbol"] = demangle(dest.name.removeprefix(".text."))
        rows.append(row)
    return section.data(), rows


def build():
    with tempfile.TemporaryDirectory() as tmp:
        subprocess.run(["cargo", "+1.95.0", "rustc", "--release", "--offline", "--locked",
                        "--target-dir", tmp, "--quiet", "--", "--emit=obj",
                        "-C", "relocation-model=pie", "-C", "symbol-mangling-version=v0"],
                       cwd=HERE, check=True)
        path, = (Path(tmp) / "release/deps").glob("book_original_size-*.o")
        obj = ELFFile(io.BytesIO(path.read_bytes()))
        funcs = {demangle(s.name): s for s in obj.get_section_by_name(".symtab").iter_symbols()
                 if s["st_info"]["type"] == "STT_FUNC"}
        return {SET: extract(obj, funcs["set_original_size"]), FIND: extract(obj, funcs[PROBE])}


def edge(body, base, field, opcode, dest):
    require(body[field-len(opcode):field] == opcode and
            base + field + 4 + struct.unpack_from("<i", body, field)[0] == dest,
            f"wrong edge at {base+field:#x}")


def evidence(node):
    elf = ELFFile(io.BytesIO(node))
    _, ranges, _ = fde_extents(node)
    ends = {r["start"]: r["end"] for r in ranges if r["section"] == ".text"}

    def read(section, va, length):
        sec = elf.get_section_by_name(section)
        delta = va - sec["sh_addr"]
        require(0 <= delta <= sec["sh_size"] - length, f"{va:#x} outside {section}")
        pos = sec["sh_offset"] + delta
        return node[pos:pos+length]

    dyn = {off: value for off, kind, value in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data())
           if kind == 8}
    for slot, function in GOT.items():
        read(".got", slot, 8)
        require(dyn[slot] == function and function in ends, "GOT destination")
    for va, (file, line, col) in LOCATIONS.items():
        length, row, column = struct.unpack("<QII", read(".data.rel.ro", va+8, 16))
        name = "/home/ubuntu/hl/code_Mainnet/z_vendor/" + file.replace("indexmap-2.10.0/", "indexmap/")
        require((read(".rodata", dyn[va], length), row, column) == (name.encode(), line, col),
                "node Location")
    require((ends[SET], ends[FIND], ends[0x2c22790]) == (0x23ddd8d, 0x26f5d04, 0x2c25154), "bounds")
    caller = read(".text", 0x2c24420, 24)
    require(caller[:19] == bytes.fromhex("41f6c4017412b3014c89ef488b7424604c89fa"), "caller guard")
    edge(caller, 0x2c24420, 20, b"\xe8", SET)
    return {start: read(".text", start, ends[start]-start) for start in SITES}, caller


def audit(start, source, rows, target):
    stats = compare(source, target, rows)
    require(stats["relocation_qualified"], "non-relocation difference")
    for row, (off, kind, symbol, dest) in zip(rows, SITES[start], strict=True):
        require((row["offset"], row["kind"], row["symbol"], row["addend"], row["width"]) ==
                (off, kind, symbol, -4, 4), "RELA binding")
        require(source[off:off+4] == bytes(4), "placed operand")
        if kind == 2:
            require((symbol, row["line"], row["column"]) == LOCATIONS[dest], "source Location")
        opcode = {2: b"\x48\x8d\x3d" if symbol == RAW else b"\x48\x8d\x05" if symbol == CORE
                  else b"\x48\x8d\x15", 4: b"\xe8", 9: b"\xff\x15"}[kind]
        edge(target, start, off, opcode, dest)
    return stats


def controls(start, source, rows, target):
    rejected = 0

    def reject(s=source, r=rows, t=target):
        nonlocal rejected
        try:
            audit(start, s, r, t)
        except ValueError:
            rejected += 1
            return
        raise ValueError("corruption accepted")

    reject(s=bytes([source[0] ^ 1]) + source[1:])
    reject(r=rows[:-1])
    for i, row in enumerate(rows):
        off = row["offset"]
        bad = bytearray(target)
        bad[off] ^= 1
        reject(t=bytes(bad))
        reject(s=source[:off] + target[off:off+4] + source[off+4:])
        reject(r=rows[:i] + [dict(row, symbol="wrong")] + rows[i+1:])
        if "line" in row:
            reject(r=rows[:i] + [dict(row, line=row["line"]+1)] + rows[i+1:])
    # Redirect a valid operand to a different FDE or a sibling panic Location.
    off = rows[0]["offset"]
    bad = bytearray(target)
    struct.pack_into("<i", bad, off, (0x23ce3e0 if start == SET else 0x64379d8) - start - off - 4)
    reject(t=bytes(bad))
    return rejected


def main():
    version = subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip()
    require(version.startswith("rustc 1.95.0 "), "toolchain")
    node = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(digest(node) == SHA, "artifact digest")
    print(HERE.name, version, SHA)
    targets, caller = evidence(node)
    built = build()
    require(built == build(), "two clean offline builds differ")
    records = []
    for start, (source, rows) in built.items():
        target = targets[start]
        stats = audit(start, source, rows, target)
        count = controls(start, source, rows, target)
        for row, (_, _, _, dest) in zip(rows, SITES[start], strict=True):
            row["destination"] = hex(dest)
            if dest in GOT:
                row["got_addend"] = hex(GOT[dest])
        records.append(dict(start=start, end=start+len(source), source_offset=0, source_body_sha256=digest(source),
                            target_sha256=digest(target), relocations=rows, comparison=stats,
                            scope="orderbook" if start == SET else "vendored-crates (context only)"))
        print(f"{start:#x} raw {stats['raw_equal_bytes']}/{len(source)}, "
              f"outside RELA {stats['equal_non_relocation_bytes']}/{stats['non_relocation_bytes']}, "
              f"{len(rows)} bindings, {count} corruptions rejected")
    report = dict(node_sha256=SHA, caller_0x2c24420=caller.hex(), records=records)
    for name, data in [("setter.bin", built[SET][0]), ("probe.bin", built[FIND][0]),
                       ("records.json", (json.dumps(report, indent=2, sort_keys=True) + "\n").encode())]:
        path = HERE / name
        if sys.argv[1:] == ["--write"]:
            path.write_bytes(data)
        require(path.read_bytes() == data, name)
        print(name, digest(data))
    print("Two clean locked builds agree. One orderbook window, no placement or dependency credit.")


if __name__ == "__main__":
    main()
