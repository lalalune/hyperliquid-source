"""RE-011 #3922. Run from project root, static ELF reads only."""
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import tempfile

import elftools
from elftools.elf.elffile import ELFFile

packet = Path(__file__).resolve().parent
target = Path("artifacts/node/115/hl-node")
source = Path("src/node115-rpc-store-fifo/lib.rs")
pin = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
slot = 0x64dfb50


def check(ok, label):
    if not ok:
        raise ValueError(label)


def place(raw, start, offsets, destination):
    placed = bytearray(raw)
    for off in offsets:
        prefix = "488b2d" if off == 189 else "ff15"
        check(raw[off-len(prefix)//2:off+4] == bytes.fromhex(prefix+"00000000"), "GOT access")
        struct.pack_into("<i", placed, off, destination - (start + off + 4))
    return bytes(placed)


def compare(obj, name, start, size, offsets, callers):
    window = windows[start]
    check(window["fde"] == [hex(start), hex(start + size)], "full FDE")
    expected = bytes.fromhex("".join(row[1] for row in window["rows"]))
    for owner, call in callers:
        row, = [r for r in windows[owner]["rows"] if int(r[0], 16) == call]
        check(bytes.fromhex(row[1]) == b"\xe8" + struct.pack("<i", start-call-5), "caller")
        print(hex(owner), *row)
    sym, = [s for s in obj.get_section_by_name(".symtab").iter_symbols()
            if s["st_info"]["type"] == "STT_FUNC" and name in s.name]
    section = obj.get_section(sym["st_shndx"])
    check(sym["st_value"] == 0 and sym["st_size"] == len(expected) == size, "extent")
    raw = section.data()
    check(len(raw) == size, "section extent")
    rel = obj.get_section_by_name(".rela" + section.name)
    table = obj.get_section(rel["sh_link"])
    records = [(r["r_offset"], r["r_info_type"], table.get_symbol(r["r_info_sym"]).name,
                r["r_addend"]) for r in rel.iter_relocations()]
    check(records == [(off, 9, "memcmp", -4) for off in offsets], "GOTPCREL")
    linked = place(raw, start, offsets, slot)
    print(name, hex(start), size, records)
    print("target", expected.hex())
    print("object", raw.hex())
    print("placed", linked.hex())
    print("raw equal", sum(a == b for a,b in zip(raw, expected)), "placed equal",
          sum(a == b for a,b in zip(linked, expected)))
    check(linked == expected, "full body")
    check(place(raw, start, offsets, slot+8) != expected, "wrong slot accepted")
    corrupt = bytearray(raw)
    width = 0x39 if name == "block_index" else 0x3a
    check(corrupt[width:width+5] == bytes.fromhex("ba20000000"), "key width")
    corrupt[width+1] = 31
    check(place(corrupt, start, offsets, slot) != expected, "short key accepted")
    print("rejected shifted GOT and 31-byte first comparison")


print("RE-011 #3922", pin, "pyelftools", elftools.__version__, flush=True)
subprocess.run(["python3", "-B", packet.parent/"verify.py", "--target", target], check=True)
records = json.loads((packet.parent/"records.json").read_text(encoding="utf-8"))
check(records["target_sha256"] == pin, "target")
windows = {int(w["start"], 16): w for w in records["windows"]}
with target.open("rb") as file:
    elf = ELFFile(file)
    rela = elf.get_section_by_name(".rela.dyn")
    symbol = elf.get_section(rela["sh_link"]).get_symbol(12)
    check(symbol.name == "memcmp" and symbol["st_shndx"] == "SHN_UNDEF", "import")
    file.seek(rela["sh_offset"])
    entry, = [r for r in struct.iter_unpack("<QQq", file.read(rela["sh_size"])) if r[0] == slot]
    check(entry == (slot, (12 << 32) + 6, 0), "GLOB_DAT")
    print(hex(slot), symbol.name, entry)
subprocess.run(["rustc", "-Vv"], check=True)
with tempfile.TemporaryDirectory(dir="work") as directory:
    objects = []
    for i in range(2):
        path = Path(directory)/f"{i}.o"
        subprocess.run(["rustc", "--edition=2024", "-O", "--crate-type=lib",
                        "--emit=obj", source, "-o", path], check=True)
        objects.append(path.read_bytes())
    check(objects[0] == objects[1], "two builds")
    print("two equal objects", hashlib.sha256(objects[0]).hexdigest())
    with path.open("rb") as file:
        obj = ELFFile(file)
        compare(obj, "transaction_index", 0x57f5ee0, 492, [68,189,281,400,445],
                [(0x4dccbc0,0x4dcccb8), (0x4ddd570,0x4ddd61a)])
        compare(obj, "block_index", 0x57fb730, 477, [68,227,272,384,430],
                [(0x4dcae10,0x4dcae45), (0x4ddf0e0,0x4ddf128)])
