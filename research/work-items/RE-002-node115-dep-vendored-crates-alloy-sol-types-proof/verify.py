"""Static comparison only. Run from repository root after build.sh."""
import hashlib
import json
import re
import struct
import subprocess
from pathlib import Path

import capstone
import elftools
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise SystemExit("assertions required")
items = Path("research/work-items")
batch = items / "RE-011-node115-evm-identity-batch-6"
old = batch / "harness/vendor/alloy-sol-types-1.6.1"
new = Path("src/node115-l1-block-number-precompile/vendor/alloy-sol-types-1.7.3")
digest = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
sha = lambda b: hashlib.sha256(b).hexdigest()
node = Path("artifacts/node/115/hl-node")
data = node.read_bytes()
assert sha(data) == digest
print("RE-002 #3929 node115", digest)
print(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip(),
      "capstone", capstone.__version__, "pyelftools", elftools.__version__)
elf = ELFFile(node.open("rb"))
assert elf["e_machine"] == "EM_X86_64"
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True


def read(va, size):
    off, = elf.address_offsets(va, size)
    return data[off:off+size]


def body(start, end, fde):
    # #115 .eh_frame uses pcrel sdata4, followed by a four-byte range.
    eh = elf.get_section_by_name(".eh_frame")
    assert eh["sh_addr"] <= fde < eh["sh_addr"] + eh["sh_size"]
    length, back, delta, span = struct.unpack("<IIiI", read(fde, 16))
    assert length >= 12 and fde + 4 - back in (0xca6ed8, 0x103d604)
    assert (fde + 8 + delta, span) == (start, end-start)
    code = read(start, span)
    ins = {i.address: i for i in md.disasm(code, start)}
    assert sum(i.size for i in ins.values()) == span
    print("FDE", hex(fde), hex(start), hex(end), span, sha(code))
    return code, ins


def rip(i):
    assert i.operands[-1].mem.base == capstone.x86.X86_REG_RIP
    return i.address + i.size + i.disp


name = "alloy-sol-types"
inv = json.loads((items / "RE-002-node115-vendor-inventory/inventory.json").read_text())
prov = json.loads((items / "RE-002-build-provenance/provenance-115.json").read_text())
row, = [r for r in inv["vendored"] if r["directory"] == name]
fact, = [r for r in prov["facts"] if r["key"] == "crate.z_vendor_dir" and r["value"]["dir"] == name]
assert row["version_in_path"] is fact["value"]["version_in_path"] is None
prefix = b"z_vendor/alloy-sol-types/"
paths = {m.start(): data[m.end():data.index(0, m.end())].decode()
         for m in re.finditer(prefix, data)}
assert sorted(paths.values()) == row["source_files"]
assert fact["evidence"] == dict(file_offset=hex(min(paths)), occurrences=len(paths), section=".rodata")
ro = elf.get_section_by_name(".rodata")
for off, path in paths.items():
    assert ro["sh_offset"] <= off < ro["sh_offset"] + ro["sh_size"]
    print(hex(off), path)
manifest = {f: h for h, f in (s.split(maxsplit=1) for s in
            (batch / "MANIFEST.sha256").read_text().splitlines())}
for file in sorted(old.rglob("*")):
    if file.is_file():
        assert sha(file.read_bytes()) == manifest[str(file.relative_to(batch))]
print("batch6 tree verified, Cargo.lock", sha((batch / "harness/Cargo.lock").read_bytes()))
for tree, expected in [(old, [90, 702]), (new, [93, 761])]:
    token = (tree / "src/abi/token.rs").read_bytes()
    lines = token.decode().splitlines()
    coords = [next(i for i, line in enumerate(lines, 1) if line.strip() == s)
              for s in ("self.head_words() + self.tail_words()", "all_the_tuples!(tuple_impls);")]
    assert coords == expected
    print(tree.name, "token.rs", sha(token), coords)

rel = {a: t for a, kind, t in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data())
       if kind == 8}
locations = {}
starts = {data.rindex(b"\0", 0, off)+1: off for off in paths}
for a, t in rel.items():
    if t in starts:
        n, line, col = struct.unpack("<QII", read(a+8, 16))
        path = paths[starts[t]]
        assert read(t, n) == read(t, starts[t]-t) + prefix + path.encode()
        locations[a] = (path, line, col)
        print("location", hex(a), path, line, col)
assert len(locations) == 7
for slot, addr, fde, op in [(0x64df520, 0x1681da0, 0xcc3294, "add"),
                             (0x64df870, 0x1681dc0, 0xcc32b0, "multiply")]:
    assert rel[slot] == addr
    _, helper = body(addr, addr+25, fde)
    msg = f"attempt to {op} with overflow".encode()
    assert read(rip(helper[addr+7]), len(msg)) == msg
    assert helper[addr+14].operands[1].imm == 2*len(msg)+1
    assert rip(helper[addr+19]) == 0x64df6b8
    print(hex(slot), hex(addr), msg.decode(), "next", hex(rel[0x64df6b8]))

base = 0x37be710
target, ins = body(base, 0x37be78e, 0xe07b94)
branches = [(i.address-base, i.mnemonic, i.operands[0].imm-base)
            for i in ins.values() if i.group(capstone.CS_GRP_JUMP)]
assert branches == [(5, "jae", 100), (11, "je", 113), (28, "jb", 87),
                    (34, "je", 87), (40, "je", 87), (53, "jb", 87),
                    (62, "jb", 87), (71, "jb", 87), (80, "jb", 87)]
assert ins[base+86].mnemonic == "ret"
print("branches (decimal offsets)", branches)
_, caller = body(0x38e93e0, 0x38ea5b4, 0x121fddc)
calls = [a for a, i in caller.items() if i.mnemonic == "call" and
         i.operands[0].type == capstone.CS_OP_IMM and i.operands[0].imm == base]
assert calls == [0x38e9bb0, 0x38e9cca]
for lo, hi in [(0x38e9ba5, 0x38e9bd4), (0x38e9cbf, 0x38e9d05)]:
    for a, i in caller.items():
        if lo <= a < hi:
            print(hex(a), i.mnemonic, i.op_str)
for branch, dest, loc, call, slot in [
        (0x38e9bc4, 0x38ea3fa, 0x646e200, 0x38ea409, 0x64df520),
        (0x38e9ce6, 0x38ea411, 0x646e218, 0x38ea418, 0x64df870),
        (0x38e9cfa, 0x38ea44f, 0x646e230, 0x38ea459, 0x64df520)]:
    assert caller[branch].operands[0].imm == dest
    assert rip(caller[dest]) == loc and rip(caller[call]) == slot
    print("caller", hex(branch), hex(dest), locations[loc], hex(slot))


def load_obj(file):
    obj = ELFFile((Path("work/sol-count") / file).open("rb"))
    section, = [s for s in obj.iter_sections() if s.name.startswith(".text._ZN5probe5count")]
    return obj, section


obj, section = load_obj("probe.o")
sym = obj.get_section_by_name(".symtab").get_symbol
rebuilt = section.data()
assert rebuilt == bytes.fromhex(Path(__file__).with_name("rebuilt.hex").read_text())
print("rebuilt", len(rebuilt), sha(rebuilt))
relocs = list(obj.get_section_by_name(".rela" + section.name).iter_relocations())
assert [r["r_offset"] for r in relocs] == [90, 96, 103, 109, 116, 122]
mask = set()
for j, r in enumerate(relocs):
    off = r["r_offset"]
    assert r["r_addend"] == -4 and r["r_info_type"] == (2 if j % 2 == 0 else 9)
    ref = sym(r["r_info_sym"])
    i = ins[base + off - (3 if j % 2 == 0 else 2)]
    assert i.disp_offset + i.address == base + off and i.disp_size == 4
    dest = rip(i)
    if j % 2:
        assert ref.name.endswith("panic_const_add_overflow") and dest == 0x64df520
    else:
        record = obj.get_section(ref["st_shndx"])
        ptr, = obj.get_section_by_name(".rela" + record.name).iter_relocations()
        assert ptr["r_offset"] == 0 and ptr["r_info_type"] == 1
        strings = obj.get_section(sym(ptr["r_info_sym"])["st_shndx"]).data()
        n, line, col = struct.unpack_from("<QII", record.data(), 8)
        pos = ptr["r_addend"]
        path = strings[pos:pos+n].decode().split("/src/")[-1]
        assert locations[dest] == ("src/" + path, line, col)
    print("relocation", off, r["r_info_type"], hex(dest))
    mask.update(range(off, off+4))


def compare(candidate):
    assert len(candidate) == len(rebuilt) == 126
    for index, (x, y) in enumerate(zip(candidate, rebuilt)):
        if index not in mask and x != y:
            raise ValueError(f"unmasked mismatch +{index:#x}")


compare(target)
print("equal outside six disp32 fields", len(target)-len(mask), "/", len(target))
bad = bytearray(target)
bad[6] ^= 1
try:
    compare(bad)
except ValueError as exc:
    print("corrupt branch rejected", exc)
else:
    raise AssertionError("corruption accepted")
reverse = load_obj("reversed.o")[1].data()
assert len(reverse) == 130 and reverse != target
print("reversed fields", len(reverse), sha(reverse), "different")
