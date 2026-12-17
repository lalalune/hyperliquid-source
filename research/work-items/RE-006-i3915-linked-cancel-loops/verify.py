#!/usr/bin/env python3
"""Verify the two lower linked-cancel loops with unlinked compiler output."""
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
BORROW, COPY, DROP = 0x23def70, 0x23df070, 0x243a3f0
GLUE = "core::ptr::drop_in_place::<core::option::Option<(alloc::vec::Vec<[u64; 4]>, [u8; 20], u64)>>"
FUNCTIONS = {BORROW: "cancel_children_ref", COPY: "cancel_children_owned", DROP: GLUE}
DEALLOC = "_rjem_sdallocx"
RESUME = "_Unwind_Resume"
SLOT, PLT = 0x64df4a0, 0x63f0a50
# Offset of the four-byte field, name, linked target. The optional vector
# destructor is checked as dependency context and is already registered.
BINDINGS = {
    BORROW: [(0x65, "cancel_ref", 0x23cdb30), (0x81, DEALLOC, SLOT), (0xb2, DEALLOC, SLOT),
             (0xe0, DEALLOC, SLOT), (0xee, GLUE, DROP), (0xf6, RESUME, PLT)],
    COPY: [(0x7e, "cancel_owned", 0x23cdf70), (0xa2, DEALLOC, SLOT), (0xc5, DEALLOC, SLOT),
           (0xf5, DEALLOC, SLOT), (0x103, GLUE, DROP), (0x10b, RESUME, PLT)],
    DROP: [(0x19, DEALLOC, SLOT)],
}


def demangle(name):
    if name.startswith("_R"):
        return subprocess.check_output(["c++filt", "-s", "rust", "-i", name], text=True).strip()
    return name


def build():
    result = {}
    with tempfile.TemporaryDirectory() as tmp:
        subprocess.run(["cargo", "+1.95.0", "rustc", "--release", "--offline", "--locked",
                        "--target-dir", tmp, "--quiet", "-j4", "--", "-C", "codegen-units=16",
                        "-C", "save-temps", "-C", "relocation-model=pie", "-C", "symbol-mangling-version=v0",
                        "-C", "llvm-args=-inline-cold-callsite-threshold=30"], cwd=HERE, check=True)
        lib = Path(tmp) / "release/libcancel_children.rlib"
        for member in subprocess.check_output(["ar", "t", lib], text=True).splitlines():
            if not member.endswith(".o"):
                continue
            obj = ELFFile(io.BytesIO(subprocess.check_output(["ar", "p", lib, member])))
            for sym in obj.get_section_by_name(".symtab").iter_symbols():
                if sym["st_info"]["type"] != "STT_FUNC" or sym["st_shndx"] == "SHN_UNDEF":
                    continue
                name = demangle(sym.name)
                if name not in FUNCTIONS.values():
                    continue
                start, = [a for a, n in FUNCTIONS.items() if n == name]
                section = obj.get_section(sym["st_shndx"])
                require(start not in result and sym["st_value"] == 0 and
                        sym["st_size"] == section.data_size, "duplicate or partial STT_FUNC")
                rela = obj.get_section_by_name(".rela" + section.name)
                rows = []
                for ref in rela.iter_relocations():
                    dest = obj.get_section(rela["sh_link"]).get_symbol(ref["r_info_sym"])
                    require(dest["st_value"] == 0, "source offset")
                    label = dest.name or obj.get_section(dest["st_shndx"]).name.removeprefix(".text.")
                    rows.append(dict(offset=ref["r_offset"], kind=ref["r_info_type"], addend=ref["r_addend"],
                                     width=4, symbol=demangle(label)))
                result[start] = section.data(), rows
    require(result.keys() == FUNCTIONS.keys(), "missing Rust section")
    return result


def edge(data, base, field, opcode, target):
    require(data[field-len(opcode):field] == opcode and
            base + field + 4 + struct.unpack_from("<i", data, field)[0] == target,
            f"wrong edge at {base+field:#x}")


def evidence(node):
    elf = ELFFile(io.BytesIO(node))
    _, ranges, _ = fde_extents(node)
    extents = {r["start"]: r["end"] for r in ranges if r["section"] == ".text"}

    def read(section, va, length):
        sec = elf.get_section_by_name(section)
        delta = va - sec["sh_addr"]
        require(0 <= delta <= sec["sh_size"] - length, f"{va:#x} outside {section}")
        pos = sec["sh_offset"] + delta
        return node[pos:pos+length]

    dyn = {off: value for off, kind, value in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data())
           if kind == 8}
    read(".got", SLOT, 8)
    require(dyn[SLOT] == 0x635de30 and extents[dyn[SLOT]] == 0x635ded5, "allocator GOT")
    plt = elf.get_section_by_name(".rela.plt")
    resume, = [r for r in plt.iter_relocations() if r["r_info_type"] == 7 and
               elf.get_section(plt["sh_link"]).get_symbol(r["r_info_sym"]).name == RESUME]
    require(resume["r_offset"] == 0x64ee178, "unwind JUMP_SLOT")
    read(".got.plt", resume["r_offset"], 8)
    edge(read(".plt", PLT, 6), PLT, 2, b"\xff\x25", resume["r_offset"])
    ends = {BORROW: 0x23df06a, COPY: 0x23df17f, DROP: 0x243a40e, 0x2c26ca0: 0x2c289a7,
            0x23cdb30: 0x23cdf69, 0x23cdf70: 0x23ce3d6, 0x23ce3e0: 0x23d05fa, 0x23d0600: 0x23d278a}
    require(all(extents[a] == b for a, b in ends.items()), "FDE bounds")
    sites = {}
    for owner, site, target in [(0x2c26ca0, 0x2c27aaa, BORROW), (0x2c26ca0, 0x2c282cc, COPY),
                                (0x23cdb30, 0x23cdf16, 0x23ce3e0), (0x23cdf70, 0x23ce383, 0x23d0600)]:
        require(owner <= site-3 and site+5 <= ends[owner], "site outside FDE")
        data = read(".text", site-3, 8)
        edge(data, site-3, 4, b"\xe8", target)
        require(data[:3] == bytes.fromhex({BORROW:"4d89e8", COPY:"4d89e8",
                                           0x23ce3e0:"4189d9", 0x23d0600:"4189e9"}[target]), "argument")
        sites[hex(site)] = dict(owner=hex(owner), dest=hex(target), from_minus_three=data.hex())
    return {start: read(".text", start, ends[start]-start) for start in FUNCTIONS}, sites


def audit(start, source, rows, target):
    stats = compare(source, target, rows)
    require(stats["relocation_qualified"], "non-relocation difference")
    for row, (off, symbol, dest) in zip(rows, BINDINGS[start], strict=True):
        kind = 9 if symbol == DEALLOC else 4
        require((row["offset"], row["symbol"], row["kind"], row["addend"], row["width"]) ==
                (off, symbol, kind, -4, 4), "RELA binding")
        require(source[off:off+4] == bytes(4), "placed field")
        opcode = b"\xe8"
        if kind == 9:
            opcode = b"\xff\x25" if start == DROP or (start == BORROW and off == 0xb2) else b"\xff\x15"
        edge(target, start, off, opcode, dest)
    return stats


def controls(start, source, rows, target):
    count = 0

    def reject(s=source, r=rows, t=target):
        nonlocal count
        try:
            audit(start, s, r, t)
        except ValueError:
            count += 1
            return
        raise ValueError("corruption accepted")

    reject(s=source[:-1])
    reject(s=bytes([source[0] ^ 1])+source[1:])
    for i, row in enumerate(rows):
        off = row["offset"]
        bad = bytearray(target)
        bad[off] ^= 1
        reject(t=bytes(bad))
        reject(s=source[:off] + target[off:off+4] + source[off+4:])
        reject(r=rows[:i] + [dict(row, symbol="wrong")] + rows[i+1:])
    if start != DROP:
        off = rows[0]["offset"]
        bad = bytearray(target)
        struct.pack_into("<i", bad, off, (0x23cdf70 if start == BORROW else 0x23cdb30) - start - off - 4)
        reject(t=bytes(bad))
        require(source[off-5:off-1] == struct.pack("<I", 2), "reason")
        reject(s=source[:off-5] + bytes(4) + source[off-1:])
    return count


def main():
    version = subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip()
    require(version.startswith("rustc 1.95.0 "), "toolchain")
    node = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(digest(node) == SHA, "artifact digest")
    print(HERE.name, version, SHA, flush=True)
    targets, sites = evidence(node)
    built = build()
    require(built == build(), "two clean offline builds differ")
    records, raw = [], b""
    for start in FUNCTIONS:
        source, rows = built[start]
        target = targets[start]
        stats = audit(start, source, rows, target)
        count = controls(start, source, rows, target)
        for row, (_, _, dest) in zip(rows, BINDINGS[start], strict=True):
            row["destination"] = hex(dest)
            if dest == SLOT:
                row["got_addend"] = "0x635de30"
            elif dest == PLT:
                row["jump_slot"] = "0x64ee178"
        records.append(dict(start=start, end=start+len(source), source_offset=len(raw),
                            source_body_sha256=digest(source), target_sha256=digest(target),
                            relocations=rows, comparison=stats,
                            scope="rust-core (context only)" if start == DROP else "orderbook"))
        raw += source
        print(f"{start:#x} raw {stats['raw_equal_bytes']}/{len(source)}, "
              f"outside RELA {stats['equal_non_relocation_bytes']}/{stats['non_relocation_bytes']}, "
              f"{len(rows)} bindings, {count} corruptions rejected")
    report = dict(node_sha256=SHA, calls=sites, records=records)
    for name, data in [("bodies.bin", raw), ("records.json", (json.dumps(report, indent=2) + "\n").encode())]:
        path = HERE / name
        if sys.argv[1:] == ["--write"]:
            path.write_bytes(data)
        require(path.read_bytes() == data, name)
        print(name, digest(data))
    print("Two clean locked builds agree. Two orderbook windows. No placement or drop glue credit.")


if __name__ == "__main__":
    main()
