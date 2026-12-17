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
# start, caller, formatter reference, top orders, collector, tree builder, eight callbacks
CASES = (
    (0x241e4b0, 0x23d4790, 0x23d753d, 0x22f5f50, 0x2cfd060, 0x23ab790,
     (0x22f4120, 0x2a8d450, 0x2772bc0, 0x2e35db0, 0x241e280, 0x2d49da0, 0x26a0db0, 0x26a0ce0)),
    (0x241f050, 0x23d76c0, 0x23da46d, 0x22f5ff0, 0x2cfb750, 0x23a0970,
     (0x22f4ee0, 0x2a8d450, 0x2772bc0, 0x2e363e0, 0x2d48bf0, 0x2d48240, 0x26a1110, 0x26a0c10)),
)
GOT = {0x64df6f0: 0x1680500, 0x64df4c0: 0x1680cab}
LITERAL = 0x44bac0
RESUME = 0x63f0a50
HALF = (0x2323ca0, 0x2323be0)
SIDE_LITERAL = 0x44317d
STARTS = [case[0] for case in CASES] + [case[-1][0] for case in CASES]


def require(ok, message):
    if not ok:
        raise ValueError(message)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def build():
    with tempfile.TemporaryDirectory() as tmp:
        subprocess.run(["cargo", "+1.95.0", "rustc", "--release", "--offline", "--locked",
                        "--target-dir", tmp, "--quiet", "--", "--emit=obj",
                        "-C", "relocation-model=pie", "-C", "symbol-mangling-version=v0"],
                       cwd=HERE, check=True)
        path, = (Path(tmp) / "release/deps").glob("book_diagnostic-*.o")
        obj = ELFFile(io.BytesIO(path.read_bytes()))
        result = []
        for name in ("book_a", "book_b", "side_a", "side_b"):
            body = obj.get_section_by_name(".text." + name).data()
            rela = obj.get_section_by_name(".rela.text." + name)
            symbols = obj.get_section(rela["sh_link"])
            rows = []
            for r in rela.iter_relocations():
                sym = symbols.get_symbol(r["r_info_sym"])
                section = sym["st_shndx"]
                symbol = sym.name or obj.get_section(section).name.removeprefix(".text.")
                literal = b""
                if symbol.startswith(".Lanon."):
                    data = obj.get_section(section).data()
                    literal = data[sym["st_value"]:sym["st_value"] + sym["st_size"]]
                    symbol = "template"
                rows.append(dict(offset=r["r_offset"], kind=r["r_info_type"], width=4,
                                 addend=r["r_addend"], symbol=symbol, literal=literal.hex()))
            names = subprocess.check_output(["c++filt", "-s", "rust", "-i", *[r["symbol"] for r in rows]],
                                            text=True).splitlines()
            for row, symbol in zip(rows, names, strict=True):
                row["symbol"] = symbol
            result.append((body, rows))
        return result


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
    for slot, function in GOT.items():
        read(".got", slot, 8)
        require(dyn[slot] == function and function in extents, "GOT destination")
    plt = elf.get_section_by_name(".rela.plt")
    symbols = elf.get_section(plt["sh_link"])
    resume, = [r for r in plt.iter_relocations() if r["r_info_type"] == 7 and
               symbols.get_symbol(r["r_info_sym"]).name == "_Unwind_Resume"]
    read(".got.plt", resume["r_offset"], 8)
    edge(read(".plt", RESUME, 6), 0, b"\xff\x25", RESUME, resume["r_offset"])
    size, line, col = struct.unpack("<QII", read(".data.rel.ro", 0x642f890, 16))
    require((read(".rodata", dyn[0x642f888], size), line, col) ==
            (b"l1/src/book/book/mod.rs", 1153, 17), "crossed-book Location")
    message = b"\x15book is crossed book=\xc0\x05 bbo=\xc0\x0c top_orders=\xc0\0"
    require(read(".rodata", 0x43f060, len(message)) == message, "caller template")
    for start, caller, ref, top, collect, tree, callbacks in CASES:
        require(extents[start] == start + 448 and extents[caller] == caller + 12076, "FDE bounds")
        require(all(a in extents for a in (*callbacks, top, tree, 0x242f9d0, 0x235f180)), "helper FDE")
        body = read(".text", caller, extents[caller] - caller)
        for offset, op, dest in [(-21, "e8", top), (0, "488d05", start), (69, "488d3d", 0x43f060),
                                 (76, "488d15", 0x642f888), (91, "ff15", 0x64df6b8)]:
            edge(body, ref - caller + offset, bytes.fromhex(op), caller, dest)
        helper = read(".text", collect, extents[collect] - collect)
        edge(helper, 0x27, b"\xe8", collect, 0x235f180)
        edge(helper, 0x16f, b"\xe8", collect, tree)
        require(helper[0x145:0x14b] == bytes.fromhex("4883f940763b"), "64-entry threshold")
    require(read(".text", 0x235f1c5, 8) == bytes.fromhex("8338024c89e874d3"), "tag 2 skip")
    for start, half in zip(STARTS[2:], HALF):
        require(extents[start] == start + 68 and extents[half] == half + 177, "side FDE")
    return read


def bindings(index):
    if index >= 2:
        yield 0x1a, 2, f"<book_diagnostic::Half<{index+1}> as core::fmt::Debug>::fmt", HALF[index-2]
        yield 0x30, 2, "template", SIDE_LITERAL
        yield 0x3b, 9, "core::fmt::write", 0x64df6f0
        return
    _, _, _, _, collect, _, callbacks = CASES[index]
    v = index + 3
    types = [f"&book_diagnostic::SideMap<{v}>", "&book_diagnostic::Field<7, 1>",
             "&book_diagnostic::Field<9, 2>", f"book_diagnostic::Orders<{v}>",
             f"&book_diagnostic::Field<1, {v}>", f"&book_diagnostic::Field<4, {v}>",
             f"&book_diagnostic::Field<1, {v}, 1>", f"&book_diagnostic::Field<1, {v}, 2>"]
    yield 0xa5, 4, f"book_diagnostic::collect::<{v}>", collect
    for offset, ty, dest in zip((0xb6, 0xcc, 0xe2, 0xf3, 0x10c, 0x128, 0x144, 0x160), types, callbacks):
        yield offset, 2, f"<{ty} as core::fmt::Debug>::fmt", dest
    yield 0x16f, 2, "template", LITERAL
    yield 0x180, 9, "core::fmt::write", 0x64df6f0
    for offset in (0x18f, 0x1ae):
        yield offset, 4, "<book_diagnostic::Orders<3> as core::ops::drop::Drop>::drop", 0x242f9d0
    yield 0x1b6, 4, "_Unwind_Resume", RESUME
    yield 0x1bc, 9, "core::panicking::panic_in_cleanup", 0x64df4c0


def audit(index, source, rows, target, literal):
    start = STARTS[index]
    stats = compare(source, target, rows)
    require(stats["relocation_qualified"], "non-relocation difference")
    for row, (offset, kind, symbol, dest) in zip(rows, bindings(index), strict=True):
        require((row["offset"], row["kind"], row["symbol"], row["addend"], row["width"]) ==
                (offset, kind, symbol, -4, 4), f"RELA {row} expected {symbol}")
        require(source[offset:offset+4] == bytes(4), "nonzero object field")
        if dest in (LITERAL, SIDE_LITERAL):
            require(bytes.fromhex(row["literal"]) == literal, "template mismatch")
        op = {2: b"\x48\x8d\x15" if symbol == "template" else bytes.fromhex("488d0d" if index >= 2 else "488d05"),
              4: b"\xe8", 9: b"\xff\x15"}[kind]
        edge(target, offset - len(op), op, start, dest)
    return stats


def controls(i, source, rows, target, literal):
    def reject(s=source, r=rows, t=target, l=literal):
        try:
            audit(i, s, r, t, l)
        except ValueError:
            return
        raise ValueError("corruption accepted")
    reject(s=bytes([source[0] ^ 1]) + source[1:])
    reject(l=literal[:-1] + b"!")
    reject(r=[dict(rows[0], symbol=rows[1]["symbol"]), *rows[1:]])
    for row in rows:
        bad = bytearray(target)
        bad[row["offset"]] ^= 1
        reject(t=bad)
    bad = bytearray(target)
    offset, twin = (0xb6, STARTS[3-i]) if i < 2 else (0x1a, HALF[3-i])
    struct.pack_into("<i", bad, offset, twin - STARTS[i] - offset - 4)
    reject(t=bad)


def main():
    version = subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip()
    require(version.startswith("rustc 1.95.0 "), "toolchain")
    node = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(digest(node) == SHA, "wrong target")
    print(version, "node115", SHA)
    read = evidence(node)
    built = build()
    require(built == build(), "two clean builds differ")
    raw = b""
    records = []
    for i, (source, rows) in enumerate(built):
        start = STARTS[i]
        target = read(".text", start, 448 if i < 2 else 68)
        literal = read(".rodata", LITERAL, 132) if i < 2 else read(".rodata", SIDE_LITERAL, 31)
        stats = audit(i, source, rows, target, literal)
        controls(i, source, rows, target, literal)
        for row, binding in zip(rows, bindings(i)):
            row["destination"] = hex(binding[-1])
            if not row["literal"]:
                del row["literal"]
        records.append(dict(start=start, end=start+len(source), source_offset=len(raw), source_body_sha256=digest(source),
                            target_sha256=digest(target), relocations=rows, comparison=stats))
        raw += source
        n = stats["non_relocation_bytes"]
        print(f"{start:#x} raw {stats['raw_equal_bytes']}/{len(source)}, outside RELA {n}/{n}, "
              f"{len(rows)} destinations verified, {len(rows)+4} corruptions rejected")
    report = json.dumps(dict(node_sha256=SHA, records=records), indent=2).encode() + b"\n"
    for name, data in [("bodies.bin", raw), ("records.json", report)]:
        path = HERE / name
        if sys.argv[1:] == ["--write"]:
            path.write_bytes(data)
        require(path.read_bytes() == data, name)
        print(name, digest(data))
    print("Two clean builds agree on four sections, RELAs and template. No placement.")


if __name__ == "__main__":
    main()
