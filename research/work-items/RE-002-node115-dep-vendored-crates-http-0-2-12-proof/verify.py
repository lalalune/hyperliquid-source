"""Static node #115 URI scheme linkage. Run from repository root."""
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys
import tarfile
import tempfile
import tomllib

import capstone as cs
import elftools
from elftools.dwarf.callframe import CallFrameInfo
from elftools.elf.elffile import ELFFile

if not __debug__:
    sys.exit("assertions required")
packet = Path(__file__).resolve().parent
cache = Path(sys.argv[1])
node = Path("artifacts/node/115/hl-node")
digest = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
caller, parser = 0x2e4f160, 0x2e552f0
name = "http-0.2.12"
vendor = packet.parent / "RE-002-node115-vendor-inventory"


def sha(data):
    return hashlib.sha256(data).hexdigest()


def build(root):
    rust = ["rustc", "+1.95.0"]
    print(subprocess.check_output(rust + ["-V"], text=True).strip())
    libs = []
    for line in (packet / "inputs.sha256").read_text().splitlines():
        expected, filename = line.split()
        archive = cache / filename
        assert sha(archive.read_bytes()) == expected
        if archive.stem == name:
            assert expected == json.loads((vendor / "archive-checksums.json").read_text())[name]
        print(filename, expected)
        with tarfile.open(archive) as tar:
            tar.extractall(root, filter="data")
    for package in ("bytes-1.7.1", "fnv-1.0.7", "itoa-1.0.11", name):
        meta = tomllib.loads((root / package / "Cargo.toml").read_text())
        crate = meta["package"]["name"]
        src = meta.get("lib", {}).get("path", "src/lib.rs")
        edition = meta["package"].get("edition", "2015")
        flags = ["--cfg", 'feature="std"'] if crate in ("bytes", "fnv") else []
        if crate == "http":
            flags = ["-Ccodegen-units=16", "--cap-lints", "allow", *libs]
        subprocess.run(rust + ["--edition=" + edition, "--crate-type", "rlib", "-O",
                               "--crate-name", crate, package + "/" + src, *flags],
                       cwd=root, check=True)
        libs.extend(["--extern", f"{crate}=lib{crate}.rlib"])
    subprocess.run(["ar", "x", "libhttp.rlib"], cwd=root, check=True)
    methods = []
    calls = []
    for obj in root.glob("*.o"):
        with obj.open("rb") as stream:
            file = ELFFile(stream)
            for section in file.iter_sections():
                if not section.name.startswith(".rela.text._ZN4http3uri"):
                    continue
                symbols = file.get_section(section["sh_link"])
                body = file.get_section(section["sh_info"]).data()
                if "3Uri11from_shared17h" in section.name:
                    for rel in section.iter_relocations():
                        dest = symbols.get_symbol(rel["r_info_sym"]).name
                        if "Scheme2$LT$usize$GT$5parse17h" in dest:
                            calls.append((dest, body, rel["r_offset"]))
                if "Scheme2$LT$usize$GT$5parse17h" in section.name:
                    rel, = section.iter_relocations()
                    assert (rel["r_info_type"], rel["r_addend"]) == (2, -4)
                    sym = symbols.get_symbol(rel["r_info_sym"])
                    data = file.get_section(sym["st_shndx"])
                    assert sym["st_value"] == 0 and data.name.startswith(".rodata")
                    methods.append((section.name.removeprefix(".rela.text."), body,
                                    rel["r_offset"], data.data()))
    method, body, pos, table = methods[0]
    assert len(methods) == len(calls) == 1 and calls[0][0] == method
    _, outer, field = calls[0]
    print(method, "raw", sha(body), "caller bytes/relocation", len(outer), field)
    return body, pos, table, outer, field


assert sha(node.read_bytes()) == digest
print("node115", digest, "capstone", cs.__version__, "pyelftools", elftools.__version__)
elf = ELFFile(node.open("rb"))
ro = elf.get_section_by_name(".rodata")
strings = ro.data()
storage = elf.get_section_by_name(".data.rel.ro")
dynamic = {a: v for a, kind, v in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data())
           if kind == 8 and storage["sh_addr"] <= a <= storage["sh_addr"] + storage["sh_size"] - 24}


def location(a):
    length, line, col = struct.unpack_from("<QII", records, a - storage["sh_addr"] + 8)
    return length, line, col


records = storage.data()
with tempfile.TemporaryDirectory(dir="work") as tmp:
    root = Path(tmp)
    body, pos, table, outer, field = build(root)
    inventory = json.loads((vendor / "inventory.json").read_text())
    dep, = [d for d in inventory["vendored"] if d["directory"] == name]
    provenance = json.loads((packet.parent / "RE-002-build-provenance/provenance-115.json").read_text())
    fact, = [f for f in provenance["facts"] if f["key"] == "crate.z_vendor_dir"
             and f["value"]["dir"] == name]
    prefix = b"z_vendor/http-0.2.12/"
    assert strings.count(prefix) == fact["evidence"]["occurrences"] == 9
    assert strings.index(prefix) + ro["sh_offset"] == int(fact["evidence"]["file_offset"], 16)
    paths = {}
    for source in dep["source_files"]:
        path = (inventory["build_root"] + "/").encode() + prefix + source.encode()
        assert strings.count(path) == 1
        paths[ro["sh_addr"] + strings.index(path)] = (source, len(path))
    coords = set()
    for slot, va in dynamic.items():
        if va in paths:
            source, size = paths[va]
            length, line, col = location(slot)
            if length == size and line and col:
                lines = (root / name / source).read_text().splitlines()
                assert col <= len(lines[line - 1])
                coords.add((source, line, col))
    assert len(paths) == 9 and len(coords) == 87
    print("vendor paths", len(paths), "distinct in-line coordinates", len(coords))

md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
dwarf = elf.get_dwarf_info()
eh = dwarf.eh_frame_sec
frames = CallFrameInfo(eh.stream, eh.size, eh.address, dwarf.structs, for_eh_frame=True)
text = elf.get_section_by_name(".text")
code = text.data()


def decode(start, end, fde):
    frame = frames._parse_entry_at(fde - eh.address)
    assert (frame["initial_location"], frame["address_range"]) == (start, end - start)
    raw = code[start - text["sh_addr"]:end - text["sh_addr"]]
    ins = {i.address: i for i in md.disasm(raw, start)}
    assert sum(i.size for i in ins.values()) == len(raw)
    jumps = [i for i in ins.values() if i.group(cs.CS_GRP_JUMP)]
    for i in jumps:
        if i.operands[0].type == cs.CS_OP_IMM:
            assert i.operands[0].imm in ins
        else:
            assert i.address == 0x2e4f4fb and i.bytes == bytes.fromhex("ffe1")
            assert ins[0x2e4f4ef].operands[1].imm == 58 and ins[0x2e4f4f2].mnemonic == "ja"
            base = rip(ins[0x2e4f4b1])
            offsets = struct.unpack_from("<59i", strings, base - ro["sh_addr"])
            assert all(base + offset in ins for offset in offsets)
            print("caller jump table", hex(base), len(offsets), "entries", len(set(offsets)), "targets")
    print(hex(start), "FDE", hex(fde), len(raw), sha(raw), "instructions/jumps", len(ins), len(jumps))
    return raw, ins


def rip(i):
    mem, = [o.mem for o in i.operands if o.type == cs.CS_OP_MEM and o.mem.base == cs.x86.X86_REG_RIP]
    return i.address + i.size + mem.disp


actual, parsed = decode(parser, 0x2e554fd, 0xd9aa28)
native, parent = decode(caller, 0x2e4f8ae, 0x11b38c8)
call = parent[0x2e4f293]
assert call.mnemonic == "call" and call.bytes[0] == 0xe8 and call.operands[0].imm == parser
index = call.address + 1 - caller
assert field == index and outer[index-12:index] == native[index-12:index]
assert outer[index+4:index+23] == native[index+4:index+23]
print("matching caller flanks", native[index-12:index].hex(), native[index+4:index+23].hex())
print(hex(call.address), call.bytes.hex(), "->", hex(parser))
for address, expected in [(0x2e4f769, (332, 12)), (0x2e4f77c, (834, 41))]:
    inst = parent[address]
    assert inst.mnemonic == "lea"
    slot = rip(inst)
    size, line, col = location(slot)
    assert paths[dynamic[slot]] == ("src/uri/mod.rs", size) and (line, col) == expected
    print(hex(address), hex(slot), hex(dynamic[slot]), name, "src/uri/mod.rs", line, col)


def compare(raw, data):
    assert len(table) == 256 and data.count(table) == 1, "table"
    dest = ro["sh_addr"] + data.index(table)
    assert pos == 260 and len(body) == 525
    linked = bytearray(body)
    struct.pack_into("<i", linked, pos, dest - 4 - (parser + pos))
    assert linked == raw, "linked code"
    return dest


dest = compare(actual, strings)
lea = parsed[0x2e553f1]
assert lea.address + lea.disp_offset == parser + pos and rip(lea) == dest
assert not any(i.group(cs.CS_GRP_CALL) for i in parsed.values())
print("SCHEME_CHARS", hex(dest), sha(table), "256/256 PC32", pos, actual[pos:pos+4].hex(),
      "raw differences", [n for n, pair in enumerate(zip(body, actual)) if pair[0] != pair[1]],
      "linked 525/525")
for what, raw, data, offset in [
        ("limit", bytearray(actual), strings, 0x2e55438 - parser),
        ("PC32", bytearray(actual), strings, pos),
        ("tilde", actual, bytearray(strings), dest - ro["sh_addr"] + 126)]:
    buf = data if what == "tilde" else raw
    buf[offset] ^= 1
    try:
        compare(raw, data)
    except AssertionError as exc:
        assert str(exc) == ("table" if what == "tilde" else "linked code")
        print("rejected", what, str(exc))
    else:
        raise RuntimeError("accepted mutation " + what)
