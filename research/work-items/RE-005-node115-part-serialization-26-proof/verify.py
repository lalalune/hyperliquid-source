"""Run with Python 3 from the checkout root. Only project Rust is executed."""
from hashlib import sha256
from pathlib import Path
from struct import unpack
from subprocess import check_output
from tempfile import TemporaryDirectory
import platform

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationSection

if not __debug__:
    raise SystemExit("assertions required")

node = Path("artifacts/node/115/hl-node")
crate = Path("src/bincode-fork")
digest = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("Python", platform.python_version(), "capstone", cs.__version__, "pyelftools", elftools.__version__)
for path in [node, crate / "src/abci.rs", crate / "tests/abci_map_normalization.rs"]:
    h = sha256(path.read_bytes()).hexdigest()
    print(h, path)
    if path == node:
        assert h == digest

leaf = 0x2318520
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
ins = {}
with node.open("rb") as stream:
    elf = ELFFile(stream)
    assert elf["e_machine"] == "EM_X86_64"

    def read(section, va, size):
        sec = elf.get_section_by_name(section)
        off = va - sec["sh_addr"]
        assert 0 <= off <= sec["sh_size"] - size
        stream.seek(sec["sh_offset"] + off)
        return stream.read(size)

    # Verify actual pcrel sdata4 encodings from both CIE augmentation records.
    for cie, prefix in [
        (0xca6ed8, "1400000000000000017a5200017810011b"),
        (0x103d604, "1c00000000000000017a504c5200017810079b11244b051b1b"),
    ]:
        assert read(".eh_frame", cie, len(prefix)//2) == bytes.fromhex(prefix)
    for fde, entry, end in [
        (0x11987e4, 0x2ce1dc0, 0x2ce2a32),
        (0x1136548, 0x27392f0, 0x273956a),
        (0x11a39e8, 0x2dafd30, 0x2dafe59),
        (0x11a6320, 0x2dd25f0, 0x2dd27b5),
        (0xd4207c, 0x26c75f0, 0x26c7787),
        (0xcff2b8, leaf, 0x2318713),
    ]:
        length, back, delta, size = unpack("<IIii", read(".eh_frame", fde, 16))
        assert length >= 12 and fde + 4 - back in (0xca6ed8, 0x103d604)
        assert fde + 8 + delta == entry and entry + size == end
        print(f"FDE {fde:x} [{entry:x},{end:x}) {size}")
        body = read(".text", entry, size)
        decoded = list(md.disasm(body, entry))
        assert sum(i.size for i in decoded) == size
        ins.update((i.address, i) for i in decoded)

# Check the shared leaf's entire direct CFG including both returns and loop backedges.
todo, seen, returns = [leaf], set(), set()
while todo:
    pc = todo.pop()
    if pc in seen:
        continue
    assert leaf <= pc < leaf + len(body)
    seen.add(pc)
    i = ins[pc]
    assert not i.group(cs.CS_GRP_CALL)
    if i.mnemonic == "ret":
        returns.add(pc)
        continue
    if i.group(cs.CS_GRP_JUMP):
        assert i.operands[0].type == cs.CS_OP_IMM
        todo.append(i.operands[0].imm)
    if i.mnemonic != "jmp":
        todo.append(pc + i.size)
assert returns == {0x2318581, 0x2318712}
assert all(i.address in seen or i.mnemonic == "nop" for i in decoded)
print("leaf reachable instructions", len(seen), "returns", len(returns))

edges = {
    0x2ce1e0c: 0x2cd79c0, 0x2ce1f2a: 0x27392f0,
    0x273935b: 0x232c5f0, 0x27393a7: 0x2dafd30, 0x27393d7: 0x2dd25f0,
    0x2dd2609: 0x232be90, 0x2dafe02: 0x26c75f0, 0x2dd275c: 0x26c75f0,
    0x2dafd5e: leaf, 0x2dd265a: leaf,
}
for pc, target in edges.items():
    assert ins[pc].mnemonic == "call" and ins[pc].operands[0].imm == target
for pc in sorted(set(edges) | {
    0x2ce1e30, 0x2ce1e33, 0x2dafdef, 0x2dafe14, 0x2dafd6e, 0x2dafd72,
    0x2dd2749, 0x2dd276e, 0x2dd266e, 0x2dd2672, 0x26c76a9, 0x26c76b1, 0x26c76b5,
    0x2318540, 0x2318548, 0x2318551, 0x2318556, 0x231856b, 0x2318572,
    0x23185a3, 0x23185a7, 0x2318646, 0x2318691, 0x23186a2, 0x231870e,
}):
    i = ins[pc]
    print(f"{pc:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}")
for line in check_output(["readelf", "-rW", node], text=True).splitlines():
    if line.startswith(("00000000064dfb50 ", "00000000064e8640 ", "00000000064e8668 ")):
        print(line)

print(check_output(["rustc", "+1.95.0", "-V"], text=True).strip())
with TemporaryDirectory(dir="work") as tmp:
    def cargo(action, *extra):
        return check_output(["cargo", "+1.95.0", action, "--quiet", "--offline", "--locked",
                             "--release", "-j2", "--manifest-path", crate / "Cargo.toml",
                             "--target-dir", tmp, *extra], text=True)

    cargo("rustc", "--lib", "--", "--emit=obj")
    obj, = Path(tmp).glob("release/deps/bincode_fork-*.o")
    with obj.open("rb") as stream:
        elf = ELFFile(stream)
        sym, = (s for s in elf.get_section_by_name(".symtab").iter_symbols()
                if s["st_info"]["type"] == "STT_FUNC" and "compact_signatures" in s.name)
        idx = sym["st_shndx"]
        rust = elf.get_section(idx).data()
        assert sym["st_value"] == 0 and sym["st_size"] == len(rust)
        assert not any(isinstance(s, RelocationSection) and s["sh_info"] == idx
                       and s.num_relocations() for s in elf.iter_sections())
        print(sym.name, "relocations=0")
    for name, data in [("target", body), ("rust", rust)]:
        print(name, len(data), sha256(data).hexdigest())
    assert body == rust
    print("raw equal", len(body), "mask=none")
    changed = bytearray(body)
    offset = 0x2318572 - leaf
    assert changed[offset] == 0x74
    changed[offset] ^= 1
    assert changed != rust
    print("JE to JNE at 2318572 rejected")
    print(cargo("test", "--test", "abci_map_normalization", "--", "--format=pretty").rstrip())
