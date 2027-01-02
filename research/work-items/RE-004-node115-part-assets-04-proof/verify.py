"""Offline #115 spot size placement. Run from the repository root."""
import hashlib
import io
from pathlib import Path
import struct
import subprocess
import tempfile

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("checks require assertions")

source = Path("research/work-items/RE-004-node115-stream-e1-orderbook-assets-logic-byte-matches/main.rs")
target = Path("artifacts/node/115/hl-node").read_bytes()
digest = hashlib.sha256(target).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
assert hashlib.sha256(source.read_bytes()).hexdigest() == "0c31b5ccab19554442639e6d39abed0a43034d1589ec05cd5ed05e8b0b2ca33e"
print("node115", digest, "capstone", cs.__version__, "pyelftools", elftools.__version__)
elf = ELFFile(io.BytesIO(target))
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def read(section, addr, n):
    s = elf.get_section_by_name(section)
    delta = addr - s["sh_addr"]
    assert 0 <= delta <= s["sh_size"] - n
    pos = s["sh_offset"] + delta
    return target[pos:pos+n]


def frame(addr):
    size, = struct.unpack("<I", read(".eh_frame", addr, 4))
    return read(".eh_frame", addr, size + 4)


def extent(addr):
    f = frame(addr)
    cie, rel, size = struct.unpack_from("<IiI", f, 4)
    assert frame(addr + 4 - cie)[4:8] == bytes(4)
    return addr + 8 + rel, size


def decode(addr):
    base, size = extent(addr)
    instructions = list(md.disasm(read(".text", base, size), base))
    assert sum(i.size for i in instructions) == size
    print("FDE", hex(addr), hex(base), size, "instructions", len(instructions))
    return instructions


def show(i):
    print(hex(i.address), i.bytes.hex(), (i.mnemonic + " " + i.op_str).rstrip())


def rip(i):
    assert any(o.type == cs.CS_OP_MEM and o.mem.base == cs.x86.X86_REG_RIP
               for o in i.operands)
    return i.address + i.size + i.disp


# Recover both location/GOT pairs solely from the disjoint quote lookup.
peer = decode(0xe54074)
assert extent(0xe54074) == (0x3c47ae0, 121)
for i in peer[-4:]:
    show(i)
assert [i.mnemonic for i in peer[-4:]] == ["lea", "call"] * 2
sites = list(map(rip, peer[-4:]))
rela = elf.get_section_by_name(".rela.dyn")
dynamic = {}
for at in range(rela["sh_offset"], rela["sh_offset"] + rela["sh_size"], 24):
    pos, info, add = struct.unpack_from("<QQq", target, at)
    if pos in sites:
        assert info == 8 and pos not in dynamic
        dynamic[pos] = add
assert len(dynamic) == 4

bindings = {}
for loc, slot, coords, helper, name, message in [
    (*sites[:2], (119, 33), 0xcc3008, "unwrap_failed", b"called `Option::unwrap()` on a `None` value"),
    (*sites[2:], (590, 25), 0xcc3078, "panic_bounds_check", b" index out of bounds: the len is \xc0\x12 but the index is \xc0\x00"),
]:
    zero, length, line, col = struct.unpack("<QQII", read(".data.rel.ro", loc, 24))
    assert zero == 0 and (line, col) == coords
    assert read(".rodata", dynamic[loc], length) == b"l1/src/spot_meta.rs"
    assert read(".got", slot, 8) == bytes(8) and dynamic[slot] == extent(helper)[0]
    code = decode(helper)
    literal, = [i for i in code if i.mnemonic == "lea" and i.op_str.startswith("rdi, [rip")]
    assert read(".rodata", rip(literal), len(message)) == message
    show(literal)
    print("RELATIVE", hex(loc), hex(dynamic[loc]), coords, hex(slot), hex(dynamic[slot]), message)
    bindings[coords] = loc
    bindings[name] = slot

rust = ["rustc", "+1.95.0"]
print(subprocess.check_output(rust + ["-V"], text=True).strip())
with tempfile.TemporaryDirectory(dir="work") as tmp:
    subprocess.run(rust + ["--edition=2021", "--crate-name", "e1_s18_main",
                   "-C", "opt-level=3", "-C", "overflow-checks=yes", "-C", "lto=thin",
                   "-C", "save-temps", "-C", "codegen-units=1", str(source),
                   "-o", tmp + "/e1_s18_main"], check=True)
    path, = Path(tmp).glob("e1_s18_main.e1_s18_main.*.rcgu.o")
    obj = ELFFile(io.BytesIO(path.read_bytes()))

section, = [s for s in obj.iter_sections() if s.name.startswith(".text.") and
            "e1_spot_meta_sz_from_wire" in s.name]
body = section.data()
assert len(body) == 242
print("object", section.name, body.hex())
symtab = obj.get_section_by_name(".symtab")
fields = {}
for r in obj.get_section_by_name(".rela" + section.name).iter_relocations():
    sym = symtab.get_symbol(r["r_info_sym"])
    kind, off, add = r["r_info_type"], r["r_offset"], r["r_addend"]
    assert add == -4 and sym["st_value"] == 0
    if kind == 2:
        data = obj.get_section(sym["st_shndx"])
        assert data.name.startswith(".data.rel.ro.")
        coord = struct.unpack_from("<II", data.data(), 16)
        key = {(246, 9): (119, 33), (255, 31): (590, 25)}[coord]
        label = (data.name, coord, key)
    else:
        assert kind == 9 and sym["st_shndx"] == "SHN_UNDEF"
        key, = [k for k in bindings if isinstance(k, str) and sym.name.endswith(k)]
        label = sym.name
    print("RELA", hex(off), kind, label, add, "binding", hex(bindings[key]))
    fields[off] = (bindings[key], add)
assert sorted(fields) == [210, 216, 223, 238]
eh = obj.get_section_by_name(".eh_frame").data()
rel, = [r for r in obj.get_section_by_name(".rela.eh_frame").iter_relocations()
        if symtab.get_symbol(r["r_info_sym"])["st_shndx"] == obj.get_section_index(section.name)]
assert rel["r_info_type"] == 2 and rel["r_addend"] == 0
start = rel["r_offset"] - 8
fde = eh[start:start+4+struct.unpack_from("<I", eh, start)[0]]
assert start + 4 == struct.unpack_from("<I", fde, 4)[0]
assert eh[:24] == frame(0xca6ed8)
print("CIE", eh[:24].hex(), "object FDE", fde.hex(), "RELA PC32", hex(start+8), section.name, 0)


def compare(raw, actual, expected):
    # Compare integer fields separately. Never rewrite either input.
    last = 0
    for offset, value in sorted(expected.items()):
        assert raw[last:offset] == actual[last:offset]
        assert struct.unpack_from("<i", actual, offset)[0] == value
        last = offset + 4
    assert raw[last:] == actual[last:]


def reject(raw, actual, expected, offsets):
    if not offsets:
        raise AssertionError("no mutation offsets")
    for off in offsets:
        corrupt = bytearray(actual)
        corrupt[off] ^= 1
        try:
            compare(raw, corrupt, expected)
        except AssertionError:
            continue
        raise AssertionError(f"accepted mutation {off}")


for caller, site, prev, entry, expected_diff in [
    (0xcfa2dc, 0x22e50f2, 0xd752b8, 0x29aea00, 16),
    (0xf58b04, 0x517b04f, 0xfb791c, 0x593da30, 12),
]:
    calls = decode(caller)
    idx, = [j for j, i in enumerate(calls) if i.address == site]
    call = calls[idx]
    assert call.mnemonic == "call" and call.operands[0].type == cs.CS_OP_IMM
    base = call.operands[0].imm
    assert base == entry and calls[idx+2].op_str == "eax, 0x1a2"
    for i in calls[idx:idx+4]:
        show(i)
    fa = prev + len(frame(prev))
    assert extent(fa) == (base, len(body))
    actual = read(".text", base, len(body))
    predicted = {o: dest + a - (base + o) for o, (dest, a) in fields.items()}
    compare(body, actual, predicted)
    unwind = {4: fa + 4 - 0xca6ed8, 8: base - (fa + 8)}
    compare(fde, frame(fa), unwind)
    diffs = [i for i, (x, y) in enumerate(zip(body, actual)) if x != y]
    assert len(diffs) == expected_diff
    print("raw differences", diffs, "predicted disp32", predicted, "checked", len(body))
    print("target FDE", frame(fa).hex(), "predicted", unwind, "checked", len(fde))
    ins = decode(fa)
    starts = {i.address for i in ins}
    branches = [i for i in ins if i.group(cs.CS_GRP_JUMP)]
    assert all(i.operands[0].imm in starts for i in branches)
    assert [i.operands[0].imm-base for i in branches[:2]] == [220, 207]
    assert sum(i.mnemonic == "ret" for i in ins) == 2
    for i in ins:
        if i in branches[:2] or i.mnemonic in ("div", "call", "lea", "ret"):
            show(i)
    reject(body, actual, predicted, range(len(body)))
    reject(fde, frame(fa), unwind, range(len(fde)))
    print("rejected one-bit corruptions: text 242 (including 16 relocation bytes per body), FDE 36")

# The logical crate and input-only driver have a different ABI from the probe.
crate = Path("src/node115-spot-decimal")
rows = (source.parent.parent / "RE-004-spot-decimal-115/target-smoke.tsv").read_text().splitlines()
inputs, expected = zip(*(row.rsplit("\t", 1) for row in rows))
with tempfile.TemporaryDirectory(dir="work") as tmp:
    lib = tmp + "/libnode115_spot_decimal.rlib"
    flags = rust + ["--edition=2021", "-O", "-C", "overflow-checks=yes"]
    subprocess.run(flags + ["--crate-name", "node115_spot_decimal", "--crate-type=rlib",
                            str(crate / "lib.rs"), "-o", lib], check=True)
    subprocess.run(flags + [str(crate / "input_only_driver.rs"), "--extern",
                            "node115_spot_decimal=" + lib, "-o", tmp + "/driver"], check=True)
    results = subprocess.check_output([tmp + "/driver"], text=True, input="\n".join(inputs)+"\n")
    assert results.splitlines() == list(expected)
    print("logical driver matched frozen rows", len(rows), "A", expected.count("A"),
          "B", expected.count("B"), "returned", sum(x.startswith("O:") for x in expected))
