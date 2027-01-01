#!/usr/bin/env python3
"""RE-006 #3915. Test four #115 residual attributions through cyclic vtable references."""
import hashlib
import io
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = next(p for p in HERE.parents if (p / "tools/fde_extents.py").exists())
sys.path.insert(0, str(ROOT / "tools"))
from fde_extents import fde_extents
from byte_progress import compare

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
# vtable, destructor, size, alignment, ready, call, duplicate, extent, return LEA, second LEA
ROWS = [
    (0x6451398, 0, 0, 1, 0x2e4c670, 0x2e4c7d0, 0x2e332d0, 13, 0x2e332d0, 0x2cf9f0d),
    (0x64513c8, 0, 0, 1, 0x2e4c670, 0x2e4c9c0, 0x2e33350, 13, 0x2e33350, 0x2a8e151),
    (0x6451368, 0x2deb7d0, 32, 8, 0x2e4c680, 0x2e4c690, 0x2e332e0, 104, 0x2e33310, 0x2dd6b16),
    (0x64513f8, 0x2df3380, 40, 8, 0x2e4c680, 0x2e4c860, 0x2e33360, 172, 0x2e333d2, 0x2dd6b97),
]
TYPES = ["Empty<405>", "Empty<404>", "State", "Flagged"]


def check(ok, msg):
    if not ok:
        raise ValueError(msg)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def build():
    with tempfile.TemporaryDirectory() as tmp:
        subprocess.run(["cargo", "+1.95.0", "rustc", "--release", "--offline", "--locked",
                        "--quiet", "--target-dir", tmp, "--", "--emit=obj", "-C",
                        "relocation-model=pie", "-C", "symbol-mangling-version=v0"], cwd=HERE, check=True)
        path, = (Path(tmp) / "release/deps").glob("service_bracket-*.o")
        obj = ELFFile(io.BytesIO(path.read_bytes()))

    def relas(sec):
        rel = obj.get_section_by_name(".rela" + sec.name)
        symtab = obj.get_section(rel["sh_link"])
        for r in rel.iter_relocations():
            sym = symtab.get_symbol(r["r_info_sym"])
            yield r, sym["st_shndx"]

    out = {}
    for table in obj.iter_sections():
        if not table.name.startswith(".data.rel.ro.") or table["sh_size"] != 48:
            continue
        slots = {}
        for r, idx in relas(table):
            check((r["r_info_type"], r["r_addend"]) == (1, 0), "absolute table pointer")
            slots[r["r_offset"]] = obj.get_section(idx)
        names = subprocess.check_output(["c++filt", "-s", "rust", "-i",
                                         *[s.name.removeprefix(".text.") for s in slots.values()]],
                                        text=True).splitlines()
        methods = dict(zip(slots, names, strict=True))
        ty, = [t for t in TYPES if methods[40] == f"<service_bracket::{t} as service_bracket::Service>::duplicate"]
        index = TYPES.index(ty)
        _, drop, size, align, *_ = ROWS[index]
        check(table.data() == struct.pack("<6Q", 0, size, align, 0, 0, 0), "table header")
        check(set(slots) == ({0, 24, 32, 40} if drop else {24, 32, 40}), "slot offsets")
        check(methods[24].endswith("::ready") and
              methods[32] == f"<service_bracket::{ty} as service_bracket::Service>::call", "method order")
        if drop:
            check("drop_in_place" in methods[0], "drop slot")
        body = slots[40].data()
        relocs = list(relas(slots[40]))
        refs = [r for r, idx in relocs if isinstance(idx, int) and obj.get_section(idx).name == table.name]
        back, = refs
        check((back["r_info_type"], back["r_addend"]) == (2, -4), "return table RELA")
        if not size:
            check(len(relocs) == 1 and back["r_offset"] == 3 and body[3:7] == bytes(4), "ZST relocation")
        out[index] = (body, methods, back["r_offset"])
    check(set(out) == set(range(4)), "missing service")
    return out


def edge(text, pc, opcode, dest):
    prefix = bytes.fromhex(opcode)
    pos = pc + len(prefix)
    check(text[pc:pos] == prefix and pos + 4 + struct.unpack_from("<i", text, pos)[0] == dest,
          f"edge {pc:#x} -> {dest:#x}")


def validate(text, relro, dynamic, fdes):
    def table(addr, expected):
        for i, value in enumerate(expected):
            p = addr + i * 8
            raw, = struct.unpack_from("<Q", relro, p - 0x63f3c20)
            if value in fdes:
                check(dynamic.get(p) == value and raw == 0, f"function slot {p:#x}")
            else:
                check(value <= 128 and p not in dynamic and raw == value, f"layout {p:#x}")
    for addr, drop, size, align, ready, call, clone, length, lea, other in ROWS:
        check(fdes[clone] == clone + length and fdes[ready] == ready + 3, "bounds")
        table(addr, (drop, size, align, ready, call, clone))
        edge(text, lea, "488d15", addr)
        edge(text, other, "488d15" if size else "488d05", addr)
        check(text[ready:ready+3] == bytes.fromhex("31c0c3"), "ready")
    edge(text, 0x2e4c813, "488d15", 0x6452588)
    edge(text, 0x2e4cab6, "488d15", 0x6452568)
    table(0x6452588, (0x2df6930, 2, 1, 0x2cf10a0))
    table(0x6452568, (0x2dfa580, 128, 8, 0x2cf1160))
    check(text[0x2cf1103:0x2cf1109] == bytes.fromhex("66c747689501"), "405")
    check(text[0x2e4ca3b:0x2e4ca42] == bytes.fromhex("66c74424709401"), "404")
    edge(text, 0x2cf113e, "488d3d", 0x6447050)
    edge(text, 0x2e35cef, "e8", 0x2a8e0d0)
    edge(text, 0x2e35d54, "488d05", 0x64513c8)
    for site in (0x2e332eb, 0x2e4c6a3):
        edge(text, site, "e8", 0x2e067c0)
    for site in (0x2e33335, 0x2dd6b3b):
        edge(text, site, "e8", 0x2df56f0)
    for site in (0x2e333f9, 0x2dd6bbc):
        edge(text, site, "e8", 0x2df3380)


def main():
    node = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    check(sha(node) == SHA, "artifact")
    print("node115", SHA)
    version = subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip()
    check(version.startswith("rustc 1.95.0 "), "toolchain")
    print(version)
    ledger = ROOT / "research/work-items/RE-001-node115-fde-residual-ledger-s3/residual.tsv"
    leads = {int(row[0], 16): int(row[1], 16) for line in ledger.read_text().splitlines()
             if (row := line.split("\t"))[-1] == "first-party:orderbook"}
    for row in ROWS:
        check(leads[row[6]] == row[6]+row[7], "historical bracket")
    elf = ELFFile(io.BytesIO(node))
    _, ranges, _ = fde_extents(node)
    fdes = {r["start"]: r["end"] for r in ranges if r["section"] == ".text"}
    code = elf.get_section_by_name(".text")
    text = bytearray(code.data())
    # Keep VA indexing for the original .text while allowing single-byte controls.
    text[:0] = bytes(code["sh_addr"])
    section = elf.get_section_by_name(".data.rel.ro")
    check(section["sh_addr"] == 0x63f3c20, "relro base")
    relro = section.data()
    dynamic = {a: v for a, k, v in struct.iter_unpack("<QQQ", elf.get_section_by_name(".rela.dyn").data()) if k == 8}
    loc = 0x6447050
    n, line, col = struct.unpack_from("<QII", relro, loc + 8 - 0x63f3c20)
    start = dynamic[loc]
    check(node[start:start+n].endswith(b"/axum/src/routing/method_routing.rs") and
          (line, col) == (717, 62), "Axum Location")
    validate(text, relro, dynamic, fdes)
    built = build()
    check(built == build(), "rebuild drift")
    records, raw = [], b""
    for i, (addr, _, size, _, _, _, start, length, lea, _) in enumerate(ROWS):
        source, methods, back = built[i]
        target = bytes(text[start:start+length])
        print(f"{start:#x} -> {addr:#x} -> {dynamic[addr+40]:#x} size={size} target={length} built={len(source)}")
        record = dict(start=start, end=start+length, vtable=[hex(a) for a in ROWS[i][:7]],
                      methods=methods, target_body_sha256=sha(target), source_body_sha256=sha(source),
                      source_length=len(source), source_table_relocation=back)
        if not size:
            rel = [dict(offset=back, kind=2, width=4, addend=-4, destination=hex(addr))]
            result = compare(source, target, rel)
            check(result["relocation_qualified"], "ZST mismatch")
            check(not compare(b"\0"+source[1:], target, rel)["relocation_qualified"], "opcode control")
            record.update(relocations=rel, comparison=result, source_offset=len(raw))
            raw += source
            print("  raw", result["raw_equal_bytes"], "outside PC32", result["equal_non_relocation_bytes"])
        records.append(record)

    def rejected(relocs):
        try:
            validate(text, relro, relocs, fdes)
        except ValueError:
            return
        raise ValueError("accepted corruption")

    for addr, _, _, _, _, _, _, _, lea, _ in ROWS:
        rejected({**dynamic, addr+40: dynamic[addr+32]})
        text[lea+3] ^= 1
        rejected(dynamic)
        text[lea+3] ^= 1
    rejected({**dynamic, 0x64513b8: 0x2e4c9c0, 0x64513e8: 0x2e4c7d0})
    for pos in (0x2cf1107, 0x2e4ca40):
        text[pos] ^= 1
        rejected(dynamic)
        text[pos] ^= 1
    print("two builds agree, 13 controls rejected, zero orderbook bytes")
    report = json.dumps(dict(sha256=SHA, records=records), indent=2, sort_keys=True).encode()+b"\n"
    for name, data in [("records.json", report), ("bodies.bin", raw)]:
        path = HERE / name
        if sys.argv[1:] == ["--write"]:
            path.write_bytes(data)
        check(path.read_bytes() == data, name)
        print(name, sha(data))


if __name__ == "__main__":
    main()
