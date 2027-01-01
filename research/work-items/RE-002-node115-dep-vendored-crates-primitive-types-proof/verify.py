"""Run from repository root, offline. No target code is executed."""
import hashlib
import io
import json
from pathlib import Path
import struct
import subprocess
import tempfile

import capstone as cs
from elftools.elf.elffile import ELFFile

def _strict_object_pairs_262_2234(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate JSON key: %r" % (key,))
        obj[key] = value
    return obj



if not __debug__:
    raise RuntimeError("assertions required")

packet = Path(__file__).resolve().parent
prior = packet.parent / "RE-002-node115-primitive-types-link"
sha = lambda b: hashlib.sha256(b).hexdigest()
node = Path("artifacts/node/115/hl-node").read_bytes()
digest = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
assert sha(node) == digest
elf = ELFFile(io.BytesIO(node))
print("node115", digest, "capstone", cs.__version__)
path = b"/home/ubuntu/hl/code_Mainnet/z_vendor/primitive-types/src/lib.rs"
assert node.count(path) == 1 and node.index(path) + path.index(b"z_vendor") == 0x44f0b5
print("vendor path offset", hex(node.index(path)))
report = json.loads((prior / "linked-comparison.json").read_text(), object_pairs_hook=_strict_object_pairs_262_2234)
image = (prior / "linked-code.bin").read_bytes()
assert report["target_sha256"] == digest and sha(image) == report["code_sha256"]
windows = {w["start"]: w for w in json.load(open("research/catalogue/byte-coverage.json"), object_pairs_hook=_strict_object_pairs_262_2234)["windows"]}
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def read(va, n):
    off, = elf.address_offsets(va, n)
    return node[off:off+n]


def decode(va, n):
    ins = list(md.disasm(read(va, n), va))
    assert sum(i.size for i in ins) == n
    return ins


# Only the disjoint print-address peer supplies the literal placement.
peer = decode(0x4301af0, 51)
lea, = [i for i in peer if i.mnemonic == "lea" and i.op_str.startswith("rdx, [rip")]
template = lea.address + lea.size + lea.disp
got = elf.get_section_by_name(".got")
base = got["sh_addr"]
slots = {}
locations = {}
for va, kind, target in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data()):
    if kind == 8 and target == node.index(path):
        locations[va] = struct.unpack("<QII", read(va+8, 16))
    if kind == 8 and base <= va < base + got["sh_size"]:
        slots.setdefault(target, []).append(va)

bindings = {"primitive_types..H160": 0x5bb78a0, "primitive_types..U256": 0x5bb7a30,
            "pt_boundary..Address": 0x150d0c0, "4core3fmt5write": 0x1680500}
for name, va in bindings.items():
    slot, = slots[va]
    w = windows[va]
    assert sha(read(va, w["bytes"])) == w["target_body_sha256"]
    print(name, hex(slot), "RELATIVE", hex(va), w["bytes"], w["target_body_sha256"])
assert windows[0x1680500]["raw_equal"] and "4core3fmt5write" in windows[0x1680500]["label"]

triple = "x86_64-unknown-linux-gnu"
print(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip(), triple)
with tempfile.TemporaryDirectory(dir="work") as tmp:
    subprocess.run(["cargo", "+1.95.0", "rustc", "--quiet", "--offline", "--locked",
                    "-j2", "--release", "--target", triple, "--target-dir", tmp,
                    "--manifest-path", packet / "Cargo.toml", "--", "--emit=obj"], check=True)
    deps = Path(tmp) / triple / "release/deps"
    obj, = deps.glob("pt_boundary-*.o")
    lib, = deps.glob("libprimitive_types-*.rlib")
    member, = [x for x in subprocess.check_output(["ar","t",lib], text=True).splitlines()
               if x.endswith(".o")]
    vendor = ELFFile(io.BytesIO(subprocess.check_output(["ar","p",lib,member])))
    probe = ELFFile(io.BytesIO(obj.read_bytes()))


def fields(file, section):
    rels = file.get_section_by_name(".rela" + section.name)
    syms = file.get_section(rels["sh_link"])
    for r in rels.iter_relocations():
        sym = syms.get_symbol(r["r_info_sym"])
        yield r["r_offset"], r["r_info_type"], r["r_addend"], sym


def helper(symbol, va):
    record, = [x for x in report["records"] if x["start"] == va]
    assert symbol.startswith(record["builds"][0]["symbol"] + "17h")
    size = windows[va]["bytes"]
    offset = record["offset"]
    linked = image[offset:offset+size]
    assert linked == read(va, size) and sha(linked) == record["sha256"]
    section = vendor.get_section_by_name(".text." + symbol)
    raw = section.data()
    print("helper", symbol, "same unlinked hash", sha(raw) == record["unlinked_sha256"])
    print("helper hex", raw.hex())
    prior_fields = record["builds"][0]["fields"]
    for field, old in zip(fields(vendor, section), prior_fields, strict=True):
        off, kind, add, sym = field
        assert [off, kind, add] == [old[0], old[1], old[4]]
        assert linked[off:off+4] == struct.pack("<i", old[3]+add-va-off)
        if kind == 9:
            assert sym.name.startswith(old[2])
        if old[3] in locations:
            loc = vendor.get_section(sym["st_shndx"])
            assert struct.unpack_from("<II", loc.data(), 16) == locations[old[3]][1:] == (38, 1)
            assert locations[old[3]][0] == len(path)
            print(" lib.rs location", hex(old[3]), locations[old[3]], "path refs", len(locations))
        print(" helper rela", off, kind, add, sym.name or vendor.get_section(sym["st_shndx"]).name)
    assert sha(raw) == record["unlinked_sha256"]


cie = 0xca6ed8
eh = probe.get_section_by_name(".eh_frame")
assert eh.data()[:24] == read(cie, 24) and read(cie+16, 1) == b"\x1b"
frames = {}
for off, kind, add, sym in fields(probe, eh):
    assert (kind, add) == (2, 0)
    frames[sym["st_shndx"]] = off - 8


def unwind(section_index, fde, va, n):
    start = frames[section_index]
    raw = eh.data()
    length, back, pc, size = struct.unpack_from("<IIiI", raw, start)
    assert (back, pc, size) == (start+4, 0, n)
    length2, back2, disp, size2 = struct.unpack("<IIiI", read(fde, 16))
    assert (fde+4-back2, fde+8+disp, size2) == (cie, va, n)
    # LLVM pads the last input FDE with extra DW_CFA_nop bytes.
    cfi = raw[start+16:start+4+length]
    actual = read(fde+16, length2-12)
    assert cfi.rstrip(b"\0") == actual.rstrip(b"\0")
    print(" FDE", hex(fde), "input/target tail", cfi.hex(), actual.hex())


cases = [(0x150d0c0, 0xcb1b08, "pt_boundary..Address", "primitive_types..H160"),
         (0x4228d20, 0xe8c5bc, ".text.borrowed", "pt_boundary..Address"),
         (0x4228da0, 0xe8c5ec, ".text.debug_address", "primitive_types..H160"),
         (0x169caf0, 0xcc5514, ".text.amount", "primitive_types..U256")]
checked = set()
for va, fde, key, expected in cases:
    index, = [i for i,s in enumerate(probe.iter_sections())
              if s.name.startswith(".text.") and key in s.name]
    section = probe.get_section(index)
    code = section.data()
    n = len(code)
    target = read(va, n)
    ins = decode(va, n)
    assert ins[-1].mnemonic == ("jmp" if n == 9 else "ret")
    assert not any(i.group(cs.CS_GRP_JUMP) or i.group(cs.CS_GRP_RET) for i in ins[:-1])
    assert sum(i.mnemonic == "call" for i in ins) == int(n != 9)
    print(hex(va), section.name, n, "object", code.hex())
    print(" target", target.hex(), sha(target))
    unwind(index, fde, va, n)
    predictions = {}
    roles = []
    for off, kind, add, sym in fields(probe, section):
        assert add == -4 and code[off:off+4] == bytes(4)
        inst, = [i for i in ins if i.address+i.disp_offset == va+off and i.disp_size == 4]
        if kind == 9:
            role, = [k for k in bindings if k in sym.name]
            dest, = slots[bindings[role]]
            if role.startswith("primitive") and role not in checked:
                helper(sym.name, bindings[role])
                checked.add(role)
        else:
            assert kind == 2
            role = "template"
            literal = probe.get_section(sym["st_shndx"]).data()
            assert sym["st_value"] == 0 and literal == read(template, 2) == b"\xc0\0"
            dest = template
        roles.append(role)
        predictions[off] = struct.pack("<i", dest + add - (va + off))
        print(" rela", off, kind, add, sym.name, hex(dest), predictions[off].hex(), inst.mnemonic)
    assert roles == ([expected] if n == 9 else [expected, "template", "4core3fmt5write"])

    def agrees(candidate):
        pos = 0
        for off, value in sorted(predictions.items()):
            if candidate[pos:off] != code[pos:off] or candidate[off:off+4] != value:
                return False
            pos = off + 4
        return candidate[pos:] == code[pos:]

    assert agrees(target)
    if n == 54:
        other = "pt_boundary..Address" if expected.startswith("primitive") else "primitive_types..H160"
        wrong = struct.pack("<i", slots[bindings[other]][0] - 4 - va - 15)
        assert wrong != target[15:19]
        print(" rejected alternate callback", other, wrong.hex())
    # Corrupt the comparison input only. Predictions stay fixed.
    for off in [0, *predictions]:
        bad = bytearray(target)
        bad[off] ^= 1
        assert not agrees(bad)
    diffs = [i for i in range(n) if code[i] != target[i]]
    print(" raw equal", n-len(diffs), "catalogue", windows[va]["raw_equal_bytes"],
          "diff offsets", diffs, "verified", n, "rejected flips", [0, *predictions])
assert not agrees(read(0x169caf0, 9)[:-1])
print("PASS four callers, truncated U256 adapter rejected")
