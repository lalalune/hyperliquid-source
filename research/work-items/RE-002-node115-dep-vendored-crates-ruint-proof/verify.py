"""Static #115 comparison. Run through replay.sh in a clean build directory."""
import json
import re
import struct
import sys
from hashlib import sha256
from io import BytesIO
from pathlib import Path

from capstone import Cs, CS_ARCH_X86, CS_MODE_64, CS_GRP_JUMP
from capstone.x86 import X86_OP_IMM
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("assertions required")

packet = Path(__file__).resolve().parent
root = packet.parents[2]
prior = packet.parent / "RE-002-node115-ruint-div-link"
start = 0x43C1F50
digest = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
image = (root / "artifacts/node/115/hl-node").read_bytes()
assert sha256(image).hexdigest() == digest
print("node115", digest)
node = ELFFile(BytesIO(image))
report = (prior / "linked-comparison.json").read_bytes()
assert sha256(report).hexdigest() == "62a8f31a92affb01ba2275c683636c916bac0bf691e9c4f60e2e1794b9570fa9"
data = json.loads(report)
assert data["target_sha256"] == digest


def read(section, va, size):
    s = node.get_section_by_name(section)
    off = va - s["sh_addr"]
    assert 0 <= off <= s["sh_size"] - size
    pos = off + s["sh_offset"]
    return image[pos:pos + size]


inventory = json.loads((packet.parent / "RE-002-node115-vendor-inventory/inventory.json").read_bytes())
provenance = json.loads((packet.parent / "RE-002-build-provenance/provenance-115.json").read_bytes())
vendor, = [r for r in inventory["vendored"] if r["directory"] == "ruint"]
fact, = [r for r in provenance["facts"] if r["key"] == "crate.z_vendor_dir"
         and r["value"]["dir"] == "ruint"]
paths = re.findall(rb"z_vendor/ruint/([^\0]{1,70}?\.rs)", image)
assert sorted(p.decode() for p in paths) == sorted(vendor["source_files"])
assert vendor["version_in_path"] is fact["value"]["version_in_path"] is None
assert len(paths) == fact["evidence"]["occurrences"] == 11
assert image.index(b"z_vendor/ruint/") == int(fact["evidence"]["file_offset"], 16) == 0x433a50
print("inventory 11 paths, first 0x433a50, version absent")

slots = {}
imports = {}
dyn = node.get_section_by_name(".dynsym")
for r in node.get_section_by_name(".rela.dyn").iter_relocations():
    if r["r_info_type"] == 8:
        slots[r["r_offset"]] = r["r_addend"]
    elif r["r_info_type"] == 6:
        imports[r["r_offset"]] = dyn.get_symbol(r["r_info_sym"]).name

# Validate the actual pcrel/sdata4 FDEs at the indexed addresses.
md = Cs(CS_ARCH_X86, CS_MODE_64)
md.detail = True


def frame(va, size, fde):
    _, cie, delta, length = struct.unpack("<IIiI", read(".eh_frame", fde, 16))
    assert fde + 4 - cie == 0xca6ed8
    assert (fde + 8 + delta, length) == (va, size)
    body = read(".text", va, size)
    ins = {i.address: i for i in md.disasm(body, va)}
    assert sum(i.size for i in ins.values()) == size
    jumps = [i for i in ins.values() if i.group(CS_GRP_JUMP)]
    indirect = [i.address for i in jumps if i.operands[0].type != X86_OP_IMM]
    assert all(i.operands[0].imm in ins for i in jumps if i.address not in indirect)
    if va == start:
        assert indirect == [0x43c2eb3, 0x43c36db]
        for address in (0x43c2eb3, 0x43c36ad):
            i = ins[address]
            assert imports[i.address + i.size + i.disp] == "memset"
        assert ins[0x43c36ad].op_str.startswith("r13, ")
        assert ins[0x43c36c7].op_str == "rax, r13" and ins[0x43c36db].op_str == "rax"
        print("memset tails via GOT and r13 -> rax")
    else:
        assert not indirect
    print(f"FDE {fde:#x} start={va:#x} bytes={size} insns={len(ins)} jumps={len(jumps)}")
    return body, ins


target, _ = frame(start, 6477, 0xea5900)
text = node.get_section_by_name(".text")
code_bytes = text.data()
sites = [text["sh_addr"] + m.start() for m in re.finditer(b"\xff\x15", code_bytes)
         if text["sh_addr"] + m.start() + 6 + struct.unpack_from("<i", code_bytes, m.start()+2)[0]
         == 0x64e6f50]
assert sites == [0x29fe567, 0x43c39d7, 0x546b192]
old = data["records"][1]
assert sha256(read(".text", 0x144dde0, 5874)).hexdigest() == old["sha256"]
for va, size, fde, call, limb in [
    (0x29fe430, 343, 0xd786dc, 0x29fe567, 32),
    (0x43c38a0, 343, 0xea5984, 0x43c39d7, 32),
    (0x546b020, 429, 0xf8235c, 0x546b192, 64),
]:
    _, ins = frame(va, size, fde)
    edges = {a: a + 6 + i.disp for a, i in ins.items() if i.bytes.startswith(b"\xff\x15")}
    assert list(edges.values()) == [0x64dfb80, 0x64e6f50] and edges[call] == 0x64e6f50
    assert [slots[v] for v in edges.values()] == [0x144dde0, start]
    store, = [i for i in ins.values() if i.mnemonic == "mov" and
              i.op_str == f"qword ptr [rsp + {limb:#x}], 1"]
    assert call - 24 <= store.address < call
    print("calls", " ".join(f"{a:#x}->{g:#x}->{slots[g]:#x}" for a, g in edges.items()),
          f"carry={store.address:#x} [rsp+{limb}]=1")


def symbol(pattern, fragment):
    found = []
    for path in Path(".").glob(pattern):
        obj = ELFFile(BytesIO(path.read_bytes()))
        for sym in obj.get_section_by_name(".symtab").iter_symbols():
            if fragment in sym.name and isinstance(sym["st_shndx"], int):
                found.append((obj, sym))
    result, = found
    return result


obj, fn = symbol("main.main.*.o", "div_rem_bits_plus_one")
code = obj.get_section(fn["st_shndx"])
raw = code.data()
assert fn["st_value"] == 0 and fn["st_size"] == len(raw) == len(target)
tab_obj, tab = symbol("main.ruint.*.o", "reciprocal_mg105TABLE")
table = tab_obj.get_section(tab["st_shndx"]).data()
assert len(table) == 512 and sha256(table).hexdigest() == data["reciprocal"]["sha256"]
assert read(".rodata", slots[0x64dfa58], 512) == table
print("source", fn.name, sha256(raw).hexdigest())
print("reciprocal", hex(slots[0x64dfa58]), sha256(table).hexdigest())
fields = {f["name"]: f for f in old["fields"]}
symbols = obj.get_section_by_name(".symtab")


def locations(ref):
    record = obj.get_section(ref["st_shndx"])
    ptr, = obj.get_section_by_name(".rela" + record.name).iter_relocations()
    assert ptr["r_offset"] == 0 and ptr["r_info_type"] == 1
    sym = symbols.get_symbol(ptr["r_info_sym"])
    pos = sym["st_value"] + ptr["r_addend"]
    _, n, line, col = struct.unpack("<QQII", record.data())
    path = obj.get_section(sym["st_shndx"]).data()[pos:pos + n].decode()
    assert path.startswith("ruint-1.20.0/src/algorithms/div/")
    suffix = "/z_vendor/ruint/" + path.split("/", 1)[1]
    key = f"{suffix}:{line}:{col}"
    choices = fields[key]["placements"]
    assert len(choices) == 3 and choices == sorted(choices)
    for addr in choices:
        zero, size, l, c = struct.unpack("<QQII", read(".data.rel.ro", addr, 24))
        assert (zero, l, c) == (0, line, col)
        assert read(".rodata", slots[addr], size).endswith(suffix.encode())
    return key, choices


copies = [bytearray(raw) for _ in range(3)]
used = set()
records = set()
for r in obj.get_section_by_name(".rela" + code.name).iter_relocations():
    off, kind = r["r_offset"], r["r_info_type"]
    ref = symbols.get_symbol(r["r_info_sym"])
    assert r["r_addend"] == -4 and raw[off:off+4] == bytes(4)
    assert not used.intersection(range(off, off + 4))
    used.update(range(off, off + 4))
    if kind == 2:
        name, addresses = locations(ref)
        records.add(addresses[2])
    else:
        assert kind == 9
        name = ref.name
        if "reciprocal_mg105TABLE" in name:
            addr = 0x64dfa58
        else:
            addr = fields[name]["destination"]
            if name.startswith("_R"):
                assert "panic_const" in name and addr in slots
            else:
                assert imports[addr] == name
        addresses = [addr] * 3
    for dest, buf in zip(addresses, copies):
        struct.pack_into("<i", buf, off, dest + r["r_addend"] - start - off)
    print(f"+{off:04x} type={kind} {addresses[2]:#x} {name}")


def differences(buf, expected=target):
    return sum(x != y for x, y in zip(buf, expected, strict=True))


assert sorted(records) == [min(records) + 24*i for i in range(13)]
assert len(used) == 144
print("mismatching bytes raw/run1/run2/run3", differences(raw), *map(differences, copies))
linked = copies[2]
assert differences(linked) == 0 and list(map(differences, copies[:2])) == [39, 39]
bad = bytearray(target)
bad[min(used)] ^= 1
assert differences(linked, bad) == 1
print(f"corrupt displacement +{min(used):#x} rejected")
print("unmasked 6477/6477", sha256(linked).hexdigest())
if sys.argv[1:] == ["--emit"]:
    (packet / "linked-code.bin").write_bytes(linked)
else:
    assert not sys.argv[1:] and (packet / "linked-code.bin").read_bytes() == linked
