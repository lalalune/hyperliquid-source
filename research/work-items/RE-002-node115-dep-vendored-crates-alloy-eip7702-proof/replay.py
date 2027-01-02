"""Static #115 decoder comparison. Optional fresh ThinLTO object argument."""
import hashlib
import json
import struct
import sys
import tarfile
from pathlib import Path

import capstone as cs
from elftools.elf.elffile import ELFFile

def _strict_object_pairs_264_2334(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate JSON key: %r" % (key,))
        obj[key] = value
    return obj



if not __debug__:
    raise SystemExit("enable assertions")

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
PRIOR = HERE.parent / "RE-002-i3929-alloy-rlp-vendor-census"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
DEC = 0x143c5e0
UINT = 0x143c180
PATH = b"/home/ubuntu/hl/code_Mainnet/z_vendor/alloy-eip7702/src/auth_list.rs"
LOC = 0x63f5380


def digest(data):
    return hashlib.sha256(data).hexdigest()


def read(path):
    return json.loads(path.read_bytes(), object_pairs_hook=_strict_object_pairs_264_2334)


def sources(obj):
    for version, checksum, expected in [
        ("0.6.3", "2919c5a56a1007492da313e7a3b6d45ef5edc5d33416fdec63c0d7a2702a0d20", [155, 212]),
        ("0.6.4", "515c4fa7c8247e02225201e31986552d903af033c8108a554a48af750eb6df7d", [168, 225]),
    ]:
        archive = ROOT / "work/7702" / (version + ".crate")
        assert digest(archive.read_bytes()) == checksum
        with tarfile.open(archive) as tar:
            prefix = "alloy-eip7702-" + version + "/"
            src = tar.extractfile(prefix + "src/auth_list.rs").read()
            vcs = json.load(tar.extractfile(prefix + ".cargo_vcs_info.json"), object_pairs_hook=_strict_object_pairs_264_2334)
        lines = src.splitlines()
        for token, line in zip((b"self.y_parity.to()", b"let consumed = started_len - buf.len();"), expected):
            assert [i for i, s in enumerate(lines, 1) if token in s] == [line]
        print(version, vcs["git"]["sha1"], "auth_list.rs", digest(src), expected)

    elf = ELFFile(open(obj, "rb"))
    section, = [s for s in elf.iter_sections() if s.name.startswith(".text.") and
                "SignedAuthorization" in s.name and "Decodable" in s.name]
    assert section.data() == source
    table = elf.get_section_by_name(".rela" + section.name)
    fields = []
    for r in table.iter_relocations():
        sym = elf.get_section(table["sh_link"]).get_symbol(r["r_info_sym"])
        off = r["r_offset"]
        fields.append((off, r["r_info_type"], r["r_addend"]))
        if off in (355, 1052, 1971):
            helper = elf.get_section(sym["st_shndx"])
            assert "ruint7support9alloy_rlp" in helper.name and "Decodable" in helper.name
            assert helper.data_size == 682
        elif off == 2447:
            location = elf.get_section(sym["st_shndx"])
            assert struct.unpack_from("<QII", location.data(), 8) == (16, 212, 24)
        elif off == 2453:
            assert sym.name.endswith("panic_const_sub_overflow")
        else:
            assert sym.name == "memcpy"
    assert fields == expected_fields
    print("fresh decoder", digest(section.data()), "location 212:24")
    print("fresh ruint", helper.data_size, digest(helper.data()), "target 681 DIFFERENT")


binary = ROOT / "artifacts/node/115/hl-node"
raw = binary.read_bytes()
assert digest(raw) == SHA
elf = ELFFile(binary.open("rb"))
print("node115", SHA)
inventory = read(HERE.parent / "RE-002-node115-vendor-inventory/inventory.json")
prov = read(HERE.parent / "RE-002-build-provenance/provenance-115.json")
assert inventory["target"]["sha256"] == prov["sha256"] == SHA
entry, = [v for v in inventory["vendored"] if v["directory"] == "alloy-eip7702"]
assert entry["source_files"] == ["src/auth_list.rs"] and entry["version_in_path"] is None
fact, = [f for f in prov["facts"] if f["key"] == "crate.z_vendor_dir"
         and f["value"]["dir"] == entry["directory"]]
assert fact["value"]["version_in_path"] is None
assert raw.count(PATH) == 1 and raw.index(PATH) == 0x442cf8
assert raw.index(b"z_vendor/alloy-eip7702/") == int(fact["evidence"]["file_offset"], 16)


def data(va, length):
    offset, = elf.address_offsets(va, length)
    return raw[offset:offset + length]


rel = {r["r_offset"]: r for r in elf.get_section_by_name(".rela.dyn").iter_relocations()}
for slot, dest in [(0x64df8d0, DEC), (0x64df848, 0x1681e40),
                   (LOC, 0x442cf8), (0x63f52a0, 0x442cf8)]:
    assert rel[slot]["r_info_type"] == 8 and rel[slot]["r_addend"] == dest
mem = rel[0x64df508]
assert mem["r_info_type"] == 6
assert elf.get_section_by_name(".dynsym").get_symbol(mem["r_info_sym"]).name == "memcpy"
for va, line, col in [(LOC, 212, 24), (0x63f52a0, 155, 23)]:
    assert struct.unpack("<QII", data(va + 8, 16)) == (len(PATH), line, col)
    print(hex(va), PATH.decode(), line, col)

md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
instructions = {}
# .eh_frame CIEs here use signed PC-relative 32-bit initial_location.
for fde, begin, size in [(0x103e02c, 0x1427e80, 1493), (0x103e080, 0x1429a90, 904),
                         (0xca910c, DEC, 2457), (0xca9050, UINT, 681),
                         (0xcc3320, 0x1681e40, 25), (0x1080814, 0x1769260, 452)]:
    length, back, delta, extent = struct.unpack("<IIiI", data(fde, 16))
    cie = fde + 4 - back
    assert length >= 12 and data(cie + 4, 4) == bytes(4)
    encoding = {0xca6ed8: 16, 0x103d604: 24}[cie]
    assert data(cie + encoding, 1) == bytes([0x1b])
    assert fde + 8 + delta == begin and extent == size
    decoded = list(md.disasm(data(begin, size), begin))
    assert sum(i.size for i in decoded) == size
    instructions.update((i.address, i) for i in decoded)
    print("FDE", hex(fde), hex(begin), size, len(decoded), "instructions")


def edge(pc, mnemonic, target=None):
    i = instructions[pc]
    assert i.mnemonic == mnemonic
    if target is not None:
        assert i.op_str == hex(target) and target in instructions
    print(hex(pc), i.mnemonic, i.op_str)


edge(0x17693ed, "lea")
assert 0x17693f4 + struct.unpack("<i", data(0x17693f0, 4))[0] == 0x63f52a0
edge(0x142827f, "call", 0x1429a90)
edge(0x1429cd8, "je", 0x1429d8f)
edge(0x1429cde, "lea")
edge(0x1429ce6, "lea")
edge(0x1429ceb, "call")
edge(0x1429d09, "cmp")
edge(0x1429d11, "jne", 0x1429d89)
edge(0x1429d69, "jne", 0x1429c60)
edge(0x1429c68, "shl")
edge(0x1429c6c, "lea")
edge(0x143ce6f, "sub")
edge(0x143ce73, "jb", 0x143cf6c)
edge(0x143cf6c, "lea")
edge(0x143cf73, "call")
assert data(0x1681e47, 3) == bytes.fromhex("488d3d")
assert data(0x1681e4e + struct.unpack("<i", data(0x1681e4a, 4))[0], 33) == b"attempt to subtract with overflow"

text = elf.get_section_by_name(".text")
code = text.data()
hits = []
pos = code.find(b"\xff\x15")
while pos >= 0:
    pc = text["sh_addr"] + pos
    if pc + 6 + struct.unpack_from("<i", code, pos + 2)[0] == 0x64df8d0:
        hits.append(pc)
    pos = code.find(b"\xff\x15", pos + 2)
assert hits == [0x1429ceb]
print("ff15 -> 0x64df8d0 ->", hex(DEC), "sites", len(hits))

prior = read(PRIOR / "census.json")
assert prior["target_sha256"] == SHA
bodies = (PRIOR / "bodies.bin").read_bytes()
assert digest(bodies) == prior["bodies_sha256"]
for addr in (UINT, DEC):
    record, = [r for r in prior["records"] if r["start"] == addr]
    start = record["source_offset"]
    source = bodies[start:start + record["bytes"]]
    target = data(addr, len(source))
    assert digest(source) == record["source_body_sha256"]
    assert digest(target) == record["target_body_sha256"]
    gaps = {j for r in record["relocations"] for j in range(r["offset"], r["offset"] + r["width"])}
    differences = {j for j, (a, b) in enumerate(zip(source, target)) if a != b}
    assert differences <= gaps
    print(record["crate"], record["crate_version"], hex(addr), "raw equal",
          len(source) - len(differences), "/", len(source), digest(target))

expected_fields = [(r["offset"], r["kind"], r["addend"]) for r in record["relocations"]]
if len(sys.argv) > 1:
    sources(sys.argv[1])

# Fixed placements from the helper FDEs, dynamic symbols and location records.
def link(body, verbose=False):
    linked = bytearray(body)
    for off, kind, addend in expected_fields:
        assert addend == -4
        if kind == 4:
            dest = UINT
        elif kind == 2:
            dest = LOC
        else:
            assert kind == 9
            dest = 0x64df848 if off == 2453 else 0x64df508
        struct.pack_into("<i", linked, off, dest + addend - (DEC + off))
        if verbose:
            print("+%04x type=%d -> %#x" % (off, kind, dest), linked[off:off+4].hex())
    return linked


def check(candidate, verbose=False):
    rebuilt = link(source, verbose)
    if rebuilt != candidate:
        offset = next(i for i, pair in enumerate(zip(rebuilt, candidate)) if pair[0] != pair[1])
        raise ValueError(offset)
    return rebuilt


linked = check(target, True)
print("linked exact", len(linked), digest(linked))
bad = bytearray(target)
bad[355] ^= 1
try:
    check(bad)
except ValueError as error:
    assert error.args == (355,)
else:
    raise AssertionError("accepted redirected call")
assert DEC + 359 + struct.unpack_from("<i", bad, 355)[0] != UINT
print("corrupt first direct-call displacement rejected, destination",
      hex(DEC + 359 + struct.unpack_from("<i", bad, 355)[0]))
