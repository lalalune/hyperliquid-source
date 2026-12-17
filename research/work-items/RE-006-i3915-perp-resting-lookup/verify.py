#!/usr/bin/env python3
"""Compare unlinked Rust sections and audit each relocation separately."""
import hashlib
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
from byte_progress import compare
from fde_extents import fde_extents

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
START = 0x2c2e060
LOCATION = 0x644ac08
GOT = 0x64df620
# RELA field offset, ELF relocation, demangled object binding, node destination.
EDGES = (
    (0x26, 4, "perp_lookup::perp_book", 0x276e000),
    (0x8a, 4, "<perp_lookup::Core>::find", 0x26f5c10),
    (0x12c, 4, "perp_lookup::act", 0x2bc0050),
    (0x1a2, 4, "core::ptr::drop_in_place::<perp_lookup::L1Err>", 0x2c94f00),
    (0x1bd, 2, "lib.rs:64:27", LOCATION),
    (0x1cc, 9, "core::panicking::panic_bounds_check", GOT),
)


def require(ok, message):
    if not ok:
        raise ValueError(message)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def source_location(obj, section):
    pointer, size, line, col = struct.unpack("<QQII", section.data())
    rela = obj.get_section_by_name(".rela" + section.name)
    rel, = rela.iter_relocations()
    require((pointer, rel["r_offset"], rel["r_info_type"], rel["r_addend"]) == (0, 0, 1, 0),
            "source Location pointer")
    sym = obj.get_section(rela["sh_link"]).get_symbol(rel["r_info_sym"])
    data = obj.get_section(sym["st_shndx"]).data()
    path = data[sym["st_value"]:sym["st_value"] + size].decode()
    require((HERE / "lib.rs").read_text().splitlines()[line-1].strip() == "Some(&self.entries[i].value)",
            "source bounds check")
    return f"{path}:{line}:{col}"


def build():
    with tempfile.TemporaryDirectory() as tmp:
        subprocess.run(["cargo", "+1.95.0", "rustc", "--release", "--offline", "--locked",
                        "--target-dir", tmp, "--quiet", "--", "--emit=obj",
                        "-C", "relocation-model=pie", "-C", "symbol-mangling-version=v0"],
                       cwd=HERE, check=True)
        path, = (Path(tmp) / "release/deps").glob("perp_lookup-*.o")
        obj = ELFFile(io.BytesIO(path.read_bytes()))
    section, = [s for s in obj.iter_sections() if s.name.startswith(".text.") and
                s.name.endswith("14perp_order_ref")]
    rela = obj.get_section_by_name(".rela" + section.name)
    symbols = obj.get_section(rela["sh_link"])
    rows = []
    for r in rela.iter_relocations():
        sym = symbols.get_symbol(r["r_info_sym"])
        name = sym.name
        if not name:
            sec = obj.get_section(sym["st_shndx"])
            name = (source_location(obj, sec) if sec.name.startswith(".data.rel.ro.")
                    else sec.name.removeprefix(".text."))
        require(sym["st_value"] == 0, "offset into source section")
        rows.append(dict(offset=r["r_offset"], kind=r["r_info_type"], width=4,
                         addend=r["r_addend"], symbol=name))
    names = subprocess.check_output(["c++filt", "-s", "rust", "-i", *[r["symbol"] for r in rows]],
                                    text=True).splitlines()
    for row, name in zip(rows, names, strict=True):
        row["symbol"] = name
    return section.data(), rows


def edge(data, offset, opcode, pc, dest):
    p = offset + len(opcode)
    require(data[offset:p] == opcode and pc + p + 4 + struct.unpack_from("<i", data, p)[0] == dest,
            f"wrong edge at {pc + offset:#x} to {dest:#x}")


def evidence(node):
    elf = ELFFile(io.BytesIO(node))
    _, ranges, _ = fde_extents(node)
    extents = {r["start"]: r["end"] for r in ranges if r["section"] == ".text"}
    def read(section, va, length):
        sec = elf.get_section_by_name(section)
        delta = va - sec["sh_addr"]
        require(0 <= delta <= sec["sh_size"] - length, f"{va:#x} outside {section}")
        pos = sec["sh_offset"] + delta
        return node[pos:pos + length]

    dyn = {off: value for off, kind, value in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data())
           if kind == 8}
    for pc, length in [(START, 464), (0x2703230, 1969), (0x276e000, 198), (0x26f5c10, 244),
                       (0x2bc0050, 877), (0x2c94f00, 842), (0x1680cbf, 61), (0x2c2de60, 509),
                       (0x2bbfd50, 756)]:
        require(extents[pc] == pc + length, f"FDE {pc:#x}")
    read(".got", GOT, 8)
    require(dyn[GOT] == 0x1680cbf, "bounds panic GOT")
    for addr, expected in [(LOCATION, (b"/home/ubuntu/hl/code_Mainnet/z_vendor/indexmap/src/map.rs", 762, 26)),
                           (0x6437528, (b"l1/src/books.rs", 14, 16))]:
        size, line, col = struct.unpack("<QII", read(".data.rel.ro", addr+8, 16))
        require((read(".rodata", dyn[addr], size), line, col) == expected, "target Location")
    # Collector, perp book accessor, and independent spot lookup as a discriminator.
    for pc, op, dest in [(0x27036d0, "e8", START), (0x276e09d, "488d15", 0x6437528),
                         (0x276e0a7, "ff15", GOT), (0x2c2deff, "e8", 0x26f5c10),
                         (0x2c2dfa5, "e8", 0x2bbfd50), (0x2c2e01b, "e8", 0x2c94f00),
                         (0x2c2e04a, "488d15", LOCATION), (0x2c2e057, "ff15", GOT)]:
        edge(read(".text", pc, 7), 0, bytes.fromhex(op), pc, dest)
    require(read(".text", 0x276e02c, 7) == bytes.fromhex("4969c610270000"), "DEX stride")
    return read(".text", START, 464)


def audit(body, rows, target):
    require(len(body) == len(target) == 464, "extent")
    for row, (offset, kind, symbol, dest) in zip(rows, EDGES, strict=True):
        require((row["offset"], row["kind"], row["symbol"], row["addend"], row["width"]) ==
                (offset, kind, symbol, -4, 4), f"RELA {row} expected {symbol}")
        require(body[offset:offset+4] == bytes(4), "nonzero object field")
        op = {2: b"\x48\x8d\x05", 4: b"\xe8", 9: b"\xff\x15"}[kind]
        edge(target, offset-len(op), op, START, dest)
    stats = compare(body, target, rows)
    require(stats["relocation_qualified"] and stats["non_relocation_bytes"] == 440, "body differs")
    return stats


def controls(body, rows, target):
    def reject(b=body, r=rows, t=target):
        try:
            audit(b, r, t)
        except ValueError:
            return
        raise RuntimeError("corruption accepted")

    reject(b=body[:-1])
    reject(b=bytes([body[0] ^ 1]) + body[1:])
    reject(r=rows[:-1])
    for i, (off, _, _, dest) in enumerate(EDGES):
        bad = bytearray(target)
        swap = {0x2bc0050: 0x2bbfd50, LOCATION: 0x6437528}.get(dest, dest + 1)
        struct.pack_into("<i", bad, off, swap - START - off - 4)
        reject(t=bad)
        reject(r=rows[:i] + [dict(rows[i], symbol=rows[i-1]["symbol"])] + rows[i+1:])


def main():
    version = subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip()
    require(version.startswith("rustc 1.95.0 "), "toolchain")
    node = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(digest(node) == SHA, "wrong target")
    print(version, "node115", SHA)
    target = evidence(node)
    raw, rows = build()
    require((raw, rows) == build(), "two clean builds differ")
    stats = audit(raw, rows, target)
    controls(raw, rows, target)
    for row, (_, _, symbol, dest) in zip(rows, EDGES):
        row["destination"] = hex(dest)
        print(f"+{row['offset']:#x} {symbol} -> {dest:#x}")
    records = [dict(start=START, end=START+len(raw), source_offset=0, source_body_sha256=digest(raw),
                    target_sha256=digest(target), relocations=rows, comparison=stats)]
    print(f"{START:#x} raw {stats['raw_equal_bytes']}/464, outside RELA 440/440, 15 controls rejected")
    report = json.dumps(dict(node_sha256=SHA, records=records), indent=2).encode() + b"\n"
    for name, data in [("bodies.bin", raw), ("records.json", report)]:
        path = HERE / name
        if sys.argv[1:] == ["--write"]:
            path.write_bytes(data)
        require(path.read_bytes() == data, name)
        print(name, digest(data))
    print("Two clean builds agree on section and RELAs. No placement.")


if __name__ == "__main__":
    main()
