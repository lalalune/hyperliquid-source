"""Static, bounded comparison for RE-010 #3924. Run from repository root.

Rebuild #115 arm 21 in fresh directories. No linking, execution of built or
captured code, mutation of the target, or registry access.
"""
import hashlib
import json
import re
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
WORK = Path("research/work-items")
ALLOC = WORK / "RE-010-i3917-bridge-rebuild-word-collector/allocator.rs"
OLD = WORK / "RE-010-node115-validator-l1-vote-entry/l1vote.rs"
NODE = Path("artifacts/node/115/hl-node")
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
RUST = ["rustc", "+1.95.0", "--edition=2021", "--target=x86_64-unknown-linux-gnu"]
SIZE = 1071
# Entry, pair of switch tables, outcome converter, apply, direct and wrapped calls.
COPIES = {
    "central":   (0x285C300, 0x5F7A1C, 0x2938C20, 0x2BEF7B0, 0x2BDC48D, 0x2C13877),
    "timed":     (0x50A4F80, 0x919CE8, 0x510E650, 0x54CBC70, 0x55FA389, 0x5538697),
    "recording": (0x50A53B0, 0x919D20, 0x510E650, 0x54CC2E0, 0x55FB459, 0x5530FC7),
}
GOT = {"memcpy": 0x64DF508, "check_token": 0x64E4E58,
       "_rjem_malloc": 0x64DF480, "handle_error": 0x64DF498}
DEST = {0x64E4E58: 0x4308890, 0x64DF480: 0x6355830, 0x64DF498: 0x141E264}
OLD_DIFF = [13, 893, 894, 914, 915, 922, 923, 946, 958, 970, 982, 983,
            990, 991, 998, 999, 1006, 1042]


def check(condition, why):
    if not condition:
        raise ValueError(why)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def relocs(obj, name):
    rela = obj.get_section_by_name(".rela" + name)
    syms = obj.get_section(rela["sh_link"])
    for r in rela.iter_relocations():
        sym = syms.get_symbol(r["r_info_sym"])
        label = sym.name or obj.get_section(sym["st_shndx"]).name
        check(sym["st_value"] == 0, "nonzero symbol offset")
        yield r["r_offset"], r["r_info_type"], r["r_addend"], label


def extract(obj, sym):
    section = obj.get_section(sym["st_shndx"])
    text, tables = section.name, ".rodata." + sym.name
    check(sym["st_value"] == 0 and sym["st_size"] == section.data_size == SIZE, "extent")
    raw = section.data()
    fields = []
    for off, kind, addend, label in relocs(obj, text):
        if kind == 2 and label == tables:
            key = "tables"
        elif kind == 4 and "Outcome$u20$as$u20$core..clone..Clone" in label:
            key = "clone"
        elif kind == 4 and re.fullmatch(r"\.text\._ZN5probe5apply17h[0-9a-f]{16}E", label):
            key = "apply"
        else:
            key = "handle_error" if label.endswith("5alloc7raw_vec12handle_error") else label
            check(kind == 9 and key in GOT, label)
        check(addend == (24 if off == 0x4B else -4), "text addend")
        check(raw[off:off+4] == bytes(4), "nonzero unplaced field")
        fields.append((off, kind, addend, key))
    check([f[0] for f in fields] == [0x3b, 0x4b, 0x67, 0x9b, 0xd5, 0xf0, 0x127, 0x15c,
                                   0x177, 0x1a5, 0x1c0, 0x2bf, 0x2da, 0x38a, 0x42b], "fields")
    check(obj.get_section_by_name(tables).data() == bytes(56), "unplaced tables")
    cells = []
    for off, kind, addend, label in relocs(obj, tables):
        check(kind == 2 and label == text and off == 4*len(cells), "table relocation")
        cells.append(addend)
    check(len(cells) == 14, "table count")
    eh = obj.get_section_by_name(".eh_frame").data()
    (pc,) = [off for off, kind, addend, label in relocs(obj, ".eh_frame")
             if kind == 2 and not addend and label == text]
    fde = eh[pc-8:pc+72]
    check(struct.unpack_from("<IIII", fde) == (76, pc-4, 0, SIZE), "compiled FDE")
    return raw, fields, cells, fde, eh[:24]


def build(source):
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        (root / "l1vote.rs").write_bytes(source)
        subprocess.run([*RUST, "--crate-name=support", "--crate-type=rlib", "-O",
                        "-o", "libsupport.rlib", ALLOC.resolve()], cwd=root, check=True)
        subprocess.run([*RUST, "--extern", "tikv_jemallocator=libsupport.rlib", "l1vote.rs",
                        "--crate-type=bin", "--emit=obj,llvm-ir", "-Copt-level=3",
                        "-Coverflow-checks=yes", "-Ccodegen-units=16", "-Clto=thin",
                        "--crate-name=probe"], cwd=root, check=True)
        found = []
        for path in root.glob("probe.probe.*.rcgu.o"):
            with path.open("rb") as inp:
                obj = ELFFile(inp)
                for s in obj.get_section_by_name(".symtab").iter_symbols():
                    if re.fullmatch(r"_ZN5probe17validator_l1_vote17h[0-9a-f]{16}E", s.name):
                        ir = path.with_suffix(".ll").read_text().split("@" + s.name + "(", 1)[1]
                        ir = ir.split("\n}", 1)[0]
                        (slot,) = re.findall(r"(%[\w.]+) = alloca \[96 x i8\]", ir)
                        markers = [ir.count("llvm.lifetime." + end + ".p0(ptr nonnull " + slot + ")")
                                   for end in ("start", "end")]
                        found.append((*extract(obj, s), markers))
        result, = found
        return result


def read_va(elf, section, address, size):
    sec = elf.get_section_by_name(section)
    delta = address - sec["sh_addr"]
    check(0 <= delta <= sec.data_size-size, "section bounds")
    elf.stream.seek(sec["sh_offset"] + delta)
    return elf.stream.read(size)


def eh_index(elf):
    sec = elf.get_section_by_name(".eh_frame_hdr")
    base, data = sec["sh_addr"], sec.data()
    check(data[:4] == b"\x01\x1b\x03\x3b", "eh encodings")
    count = struct.unpack_from("<I", data, 8)[0]
    check(len(data) == 12 + count*8, "eh search table length")

    def find(start):
        lo, hi = 0, count
        while lo < hi:
            mid = (lo+hi)//2
            pc, fde = struct.unpack_from("<ii", data, 12 + 8*mid)
            if base+pc == start:
                va = base+fde
                raw = read_va(elf, ".eh_frame", va, 16)
                check(va+8+struct.unpack_from("<i", raw, 8)[0] == start, "FDE initial location")
                return va
            if base+pc < start:
                lo = mid+1
            else:
                hi = mid
        raise ValueError(f"no indexed FDE {start:#x}")
    return find


def dynamic(elf, find):
    seen = set()
    for va, info, addend in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data()):
        if va in DEST:
            check(info == 8 and addend == DEST[va], "relative binding")
            find(addend)
        elif va == GOT["memcpy"]:
            sym = elf.get_section_by_name(".dynsym").get_symbol(info >> 32)
            check(info & 0xffffffff == 6 and sym.name == "memcpy" and sym["st_shndx"] == "SHN_UNDEF" and addend == 0, "import")
        else:
            continue
        check(va not in seen, "duplicate slot")
        seen.add(va)
    check(seen == set(GOT.values()), "missing slot")


def place(obj, start, table, clone, apply, fde_va, cie_va):
    raw, fields, cells, fde, cie, _ = obj
    out = bytearray(raw)
    bindings = dict(GOT, tables=table, clone=clone, apply=apply)
    for off, _, addend, key in fields:
        struct.pack_into("<i", out, off, bindings[key]+addend-(start+off))
    data = b"".join(struct.pack("<i", start+a-(table+4*i)) for i, a in enumerate(cells))
    unwind = bytearray(fde)
    struct.pack_into("<Ii", unwind, 4, fde_va+4-cie_va, start-(fde_va+8))
    return (bytes(out), data, bytes(unwind), cie), bindings


def same(placed, target):
    for name, a, b in zip(("text", "tables", "FDE", "CIE"), placed, target, strict=True):
        check(a == b, "mismatched " + name)


def compare(elf, find, path, row, old, new):
    start, table, clone, apply, direct, wrapped = row
    fde_va = find(start)
    find(clone)
    find(apply)
    for call in (direct, wrapped):
        check(read_va(elf, ".text", call, 5) == b"\xe8"+struct.pack("<i", start-call-5), "caller")
    cie_va = 0xCA6ED8
    target = tuple(read_va(elf, section, va, size) for section, va, size in [
        (".text", start, SIZE), (".rodata", table, 56),
        (".eh_frame", fde_va, 80), (".eh_frame", cie_va, 24)])
    args = (start, table, clone, apply, fde_va, cie_va)
    placed, bindings = place(new, *args)
    same(placed, target)
    before, _ = place(old, *args)
    diff = [i for i in range(SIZE) if before[0][i] != target[0][i]]
    check(diff == OLD_DIFF, "prior counterexample")
    mask = {off+i for off, *_ in new[1] for i in range(4)}
    check(len(mask) == 60 and mask.isdisjoint(diff), "prior difference intersects relocations")
    equal = sum(a == b for a, b in zip(new[0], target[0], strict=True))
    controls = 0
    # Corrupt each operand, one branch predicate, every switch cell, frame and CIE.
    for part, positions in enumerate(([13, 0x77, *[r[0] for r in new[1]]], range(0, 56, 4),
                                      [4, 8, 12, 43], [10])):
        for offset in positions:
            corrupt = list(target)
            buf = bytearray(corrupt[part])
            buf[offset] ^= 1
            corrupt[part] = bytes(buf)
            try:
                same(placed, corrupt)
            except ValueError:
                controls += 1
            else:
                raise ValueError("corruption escaped")
    check(controls == 36, "control count")
    print(f"{path} {start:#x} raw {equal}/{SIZE}, outside fields 993 -> 1011/1011, "
          f"placed {SIZE}/{SIZE}, tables 56/56, FDE 80/80, CIE 24/24, rejected {controls}/36")
    return dict(entry=hex(start), callers=[hex(direct), hex(wrapped)], raw_equal=equal,
                start_addresses={k:hex(v) for k,v in bindings.items()}, fde=hex(fde_va),
                cie=hex(cie_va), old_diff=diff, outside_fields=SIZE-len(mask), residual=[],
                controls=controls, sha256={k:sha(v) for k,v in zip(
                    ("text", "tables", "fde", "cie"), target, strict=True)})


def main():
    with NODE.open("rb") as stream:
        check(hashlib.file_digest(stream, "sha256").hexdigest() == SHA, "node digest")
        stream.seek(0)
        elf = ELFFile(stream)
        check(sha(ALLOC.read_bytes()) == "af15bbcf83b2c862d361d190027d907a13dbd4f9c81ca611aed1b3c1107dc089", "allocator")
        check(sha(OLD.read_bytes()) == "3ec88b3524373d10c99fe0002eabe0b4a7f336286a73cddc56f938ac359dca12", "prior probe")
        print(HERE.name, "node #115", SHA)
        print(subprocess.check_output(RUST[:2] + ["-V"], text=True).strip())
        source = (HERE / "entry.rs").read_bytes()
        check(sha((WORK / "RE-010-node115-validator-l1-vote-behaviour/cases.tsv").read_bytes())
              == "56e80cfeac666454fd020445439e00c342b746483f923221dfacc053191e77f0", "cases")
        old = build(OLD.read_bytes())
        new = build(source)
        check(new == build(source), "repeated build")
        # Isolate the new source spelling from unrelated layout and call-boundary changes.
        plain = source.replace(b"""let validation = action.validate();
    if validation.is_err() {
        return errors::report_error(&validation);
    }""", b"action.validate()?;")
        check(plain != source and build(plain)[0] == old[0], "direct propagation control")
        print("Restoring action.validate()? reproduces the original unplaced body.")
        check(old[1:3] == new[1:3], "fields or tables changed")
        print("96-byte stack slot lifetime starts/ends", old[5], "->", new[5])
        check(old[5] == [0, 0] and all(new[5]), "IR lifetime evidence")
        find = eh_index(elf)
        dynamic(elf, find)
        body = {key: compare(elf, find, key, row, old, new) for key, row in COPIES.items()}
    records = dict(node=SHA, source_sha256=sha(source), old_sha256=sha(old[0]),
                   raw_sha256=sha(new[0]), fields=new[1], table_pc32_addends=new[2],
                   fde_unplaced=new[3].hex(), cie=new[4].hex(), copies=body,
                   relative_slots={hex(k):hex(v) for k,v in DEST.items()})
    for name, text in (("records.json", json.dumps(records, indent=2) + "\n"),
                       ("rebuilt.hex", new[0].hex() + "\n")):
        path = HERE / name
        if sys.argv[1:] == ["--emit"]:
            path.write_text(text)
        else:
            check(path.read_text() == text, name)
    print("Two new builds identical. Three entry bodies, six tables and three FDEs verified.")


if __name__ == "__main__":
    main()
