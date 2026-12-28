"""Offline joint build of the node #115 book callers and risk median."""
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import tempfile

import capstone as cs
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("assertions required")

ROOT = Path("src/node115-risk-median")
BOOK = Path("research/work-items/RE-004-p15-book-reference-price")
NODE = Path("artifacts/node/115/hl-node")
DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
MED = 0x452aec0
# ELF VA, extent, .eh_frame record, LSDA
ROWS = {
    "LevelA": (0x38d26a0, 232, 0x121e884, 0x2d06c0),
    "LevelB": (0x38d2790, 232, 0x121e8b4, 0x2d06d4),
    "median": (MED, 340, 0x12aa968, 0x33e770),
}
MD = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
MD.detail = True


def sha(data):
    return hashlib.sha256(data).hexdigest()


def prepare(d):
    child = (ROOT / "median/lib.rs").read_bytes()
    book = (BOOK / "harness/ob/src/lib.rs").read_bytes()
    assert sha(child) == "fbdffedcc6d34595313f66cbb5ea08c0a735013ea8779df6bac1a7165a33b3be"
    assert sha(book) == "a34c6fa979fa8d563d1fa743f0a1f8cc82ee707e21c8f8719f2b74cf12d4a3f0"
    print("inputs child", sha(child), "book", sha(book))
    (d / "median").mkdir()
    for name in ["median/Cargo.toml", "Cargo.lock", "Cargo.toml"]:
        data = (ROOT / name).read_text(encoding="utf-8")
        if name == "Cargo.toml":
            data = data.replace('path = "../', f'path = "{ROOT.resolve().parent}/')
        (d / name).write_text(data, encoding="utf-8")
    host = (ROOT / "main.rs").read_text(encoding="utf-8").split("fn main()")[0]
    (d / "main.rs").write_text(host + "fn main() { median::exercise(std::env::args().len()); }\n", encoding="utf-8")
    return (child + b"\n" + book[book.index(b"macro_rules! bulk"):book.index(b"fn median")]
            + book[book.index(b"#[inline]"):])


def build(d, source):
    (d / "median/lib.rs").write_bytes(source)
    env = dict(os.environ, CARGO_TARGET_DIR=str(d / "target"),
               RUSTFLAGS="-C symbol-mangling-version=v0 -C save-temps")
    subprocess.run(["cargo", "+1.95.0", "build", "--offline", "--locked", "--release",
                    "-j2", "-q"], cwd=d, env=env, check=True)
    objects = {}
    for path in (d / "target/release/deps").glob("recon-*.median-*.rcgu.o.rcgu.o"):
        with path.open("rb") as f:
            elf = ELFFile(f)
            for sym in elf.get_section_by_name(".symtab").iter_symbols():
                if sym["st_info"]["type"] != "STT_FUNC" or not sym["st_size"]:
                    continue
                for key in ROWS:
                    needle = "6median6median" if key == "median" else key + "E5price"
                    if needle not in sym.name:
                        continue
                    assert key not in objects and sym["st_value"] == 0
                    section = elf.get_section(sym["st_shndx"])
                    assert section.data_size == sym["st_size"]
                    rels = {}
                    for r in elf.get_section_by_name(".rela" + section.name).iter_relocations():
                        name = elf.get_section_by_name(".symtab").get_symbol(r["r_info_sym"]).name
                        assert r["r_addend"] == -4
                        rels[r["r_offset"]] = (r["r_info_type"], name)
                    table = ".gcc_except_table." + sym.name
                    eh = elf.get_section_by_name(".rela.eh_frame")
                    refs = {}
                    for r in eh.iter_relocations():
                        ref = elf.get_section(eh["sh_link"]).get_symbol(r["r_info_sym"])
                        if ref["st_shndx"] in (sym["st_shndx"], elf.get_section_index(table)):
                            assert r["r_info_type"] == 2 and r["r_addend"] == 0
                            refs[elf.get_section(ref["st_shndx"]).name] = r["r_offset"]
                    assert refs[table] == refs[section.name] + 9
                    objects[key] = (sym.name, section.data(), rels, elf.get_section_by_name(table).data())
    assert objects.keys() == ROWS.keys()
    return objects


def read(elf, va, size):
    offset, = elf.address_offsets(va, size)
    elf.stream.seek(offset)
    return elf.stream.read(size)


def unwind(elf, row):
    va, size, fde, table = row
    # zPLR, pcrel sdata4 for LSDA and start, four-byte FDE augmentation.
    _, back, start, span, aug, disp = struct.unpack("<IIiIBi", read(elf, fde, 21))
    cie = fde + 4 - back
    assert read(elf, cie + 4, 10) == b"\0\0\0\0\x01zPLR\0"
    assert read(elf, cie + 23, 2) == b"\x1b\x1b"
    assert (fde + 8 + start, span, aug, fde + 17 + disp) == (va, size, 4, table)
    return read(elf, table, 20)


def cleanup(table, size):
    assert table[:3] == b"\xff\xff\x01"
    data = iter(table[4:4 + table[3]])

    def uleb():
        result = shift = 0
        while True:
            b = next(data)
            result |= (b & 127) << shift
            if b < 128:
                return result
            shift += 7

    entries = [tuple(uleb() for _ in range(4)) for _ in range(3)]
    assert next(data, None) is None
    start, length, pad, action = entries[1]
    end = start + length
    assert entries == [(0, start, 0, 0), (start, length, pad, 0), (end, size - end, 0, 0)]
    assert (start, end, pad) == ((234, 251, 315) if size == 340 else (109, 148, 195))
    return start, end, pad


def calls(body, va):
    ins = list(MD.disasm(body, va))
    starts = {i.address for i in ins}
    assert sum(i.size for i in ins) == len(body)
    result = {}
    for i in ins:
        if i.group(cs.CS_GRP_JUMP):
            assert i.operands[0].type == cs.CS_OP_IMM and i.operands[0].imm in starts
        if i.mnemonic == "call":
            end = i.address + i.size
            if i.bytes[0] == 0xe8:
                result[end - va - 4] = (4, i.operands[0].imm)
            else:
                assert i.bytes[:2] == b"\xff\x15"
                result[end - va - 4] = (9, end + i.disp)
    return starts, result


def check_edge(body, va):
    if calls(body, va)[1][144] != (4, MED):
        raise ValueError("wrong direct callee")


def verify(elf, key, obj, median_name, prior):
    va, size, _, table = ROWS[key]
    name, source, rels, lsda = obj
    target = read(elf, va, size)
    assert len(source) == size
    if va == MED:
        assert sha(source) == "d6a70a7c95d5e7d7843cb094afcf1ff2ead623d4192028129d3f28a4d67af87d"
        assert sha(target) == "db7cad8d7c879f637795e48aa08740aadc3d4f9dc23f4af72576fd15affdd3f7"
        helpers = ["_rjem_malloc", "memcpy", "_rjem_sdallocx", "handle_error",
                   "driftsort_main", "_rjem_sdallocx", "_Unwind_Resume"]
        destinations = [0x64df480, 0x64df508, 0x64df4a0, 0x64df498, 0x64e91d0,
                        0x64df4a0, 0x63f0a50]
    else:
        record = next(r for r in prior if r["start"] == va)
        assert sha(source) == record["source_body_sha256"]
        assert sha(target) == record["target_body_sha256"]
        assert rels[144] == (4, median_name)
        check_edge(target, va)
        helpers = [key + "E4best", "from_iter", "grow_one", "6median6median",
                   "_rjem_sdallocx", "_rjem_sdallocx", "_Unwind_Resume"]
        destinations = [0x46df5c0 if key == "LevelA" else 0x46df360, 0x3dc44c0,
                        0x64e8d40, MED, 0x64df4a0, 0x64df4a0, 0x63f0a50]
    starts, edges = calls(target, va)
    assert edges.keys() == rels.keys() and len(edges) == 7
    mask = set()
    print(key, hex(va), size, "object", sha(source), "target", sha(target))
    print("object hex", source.hex())
    for offset, label, dest in zip(sorted(rels), helpers, destinations):
        kind, symbol = rels[offset]
        assert label in symbol and edges[offset] == (kind, dest)
        assert source[offset:offset + 4] == bytes(4)
        mask.update(range(offset, offset + 4))
        print("rela", offset, {4: "PLT32", 9: "GOTPCREL"}[kind], label, -4, hex(dest))
    diff = [i for i in range(size) if target[i] != source[i]]
    assert set(diff) <= mask and len(mask) == 28
    print("raw differences", diff, "equal outside relocations", size - len(mask))
    assert unwind(elf, ROWS[key]) == lsda
    start, end, pad = cleanup(lsda, size)
    assert {va + start, va + end, va + pad} <= starts
    assert edges[end - 4][1] == (0x64e91d0 if va == MED else MED)
    assert [v for k, v in edges.items() if k >= pad] == [(9, 0x64df4a0), (4, 0x63f0a50)]
    print("LSDA", hex(table), lsda.hex(), "protected", hex(va + start), hex(va + end),
          "cleanup", hex(va + pad))
    if key == "LevelB":
        damaged = bytearray(target)
        damaged[144] ^= 1
        try:
            check_edge(bytes(damaged), va)
        except ValueError:
            print("rejected masked call displacement bit flip")
        else:
            raise AssertionError("accepted wrong median")
        damaged = bytearray(lsda)
        damaged[10] ^= 1
        try:
            cleanup(damaged, size)
        except AssertionError:
            print("rejected LSDA landing pad bit flip")
        else:
            raise AssertionError("accepted wrong landing pad")


def dynamic(elf):
    expected = {0x64df480: 0x6355830, 0x64df498: 0x141e264, 0x64df4a0: 0x635de30,
                0x64e8d40: 0x43bbcd0, 0x64e91d0: 0x36eeba0,
                0x64df508: "memcpy", 0x64ee178: "_Unwind_Resume"}
    assert 0x63f0a56 + struct.unpack("<i", read(elf, 0x63f0a52, 4))[0] == 0x64ee178
    assert read(elf, 0x63f0a50, 2) == b"\xff\x25"
    for name in [".rela.dyn", ".rela.plt"]:
        section = elf.get_section_by_name(name)
        for offset, info, addend in struct.iter_unpack("<QQq", section.data()):
            if offset not in expected:
                continue
            value = expected.pop(offset)
            if isinstance(value, str):
                assert info & 0xffffffff == (6 if value == "memcpy" else 7)
                assert elf.get_section(section["sh_link"]).get_symbol(info >> 32).name == value
            else:
                assert info == 8 and addend == value
            print(name, hex(offset), hex(value) if isinstance(value, int) else value)
    assert not expected


def main():
    assert sha(NODE.read_bytes()) == DIGEST
    print("RE-007 #3916 node #115", DIGEST)
    prior = json.loads((BOOK / "comparison.json").read_text(encoding="utf-8"))["records"]
    with tempfile.TemporaryDirectory(dir="work") as tmp, NODE.open("rb") as f:
        elf = ELFFile(f)
        dynamic(elf)
        d = Path(tmp).resolve()
        source = prepare(d)
        public = build(d, source)
        for key in ("LevelA", "LevelB"):
            _, body, rels, _ = public[key]
            assert len(body) == 233 and rels[145] == (9, public["median"][0])
            print("public control", key, len(body), "GOTPCREL 145 median")
        private = build(d, source.replace(b"pub fn median(", b"fn median("))
        for key in ROWS:
            verify(elf, key, private[key], private["median"][0], prior)
    print("PASS two direct median bindings and three cleanup tables")


if __name__ == "__main__":
    main()
