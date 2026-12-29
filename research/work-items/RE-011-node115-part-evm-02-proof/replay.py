"""Run from the repository root. Only the independent crate is executed."""
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import tempfile

import capstone
import elftools
from elftools.elf.elffile import ELFFile

assert __debug__, "use python3 without -O"
crate = Path("src/node115-alt-chain-fields")
prior = Path(__file__).resolve().parent.parent / "RE-008-alt-state-type-decoders"
node = Path("artifacts/node/115/hl-node")
digest = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
sha = lambda data: hashlib.sha256(data).hexdigest()
with node.open("rb") as stream:
    assert hashlib.file_digest(stream, "sha256").hexdigest() == digest
    elf = ELFFile(stream)
    sections = [elf.get_section_by_name(n) for n in (".text", ".rodata", ".eh_frame")]
    memory = {s["sh_addr"]: s.data() for s in sections}
    base = sections[0]["sh_addr"]
print("node #115", digest, "capstone", capstone.__version__, "pyelftools", elftools.__version__)


def at(addr, size):
    for start, data in memory.items():
        if start <= addr and addr + size <= start + len(data):
            return data[addr-start:addr-start+size]
    raise ValueError(hex(addr))


def fde(addr, pc, size):
    # Both CIEs use signed PC-relative four-byte initial_location.
    delta, extent = struct.unpack("<iI", at(addr+8, 8))
    assert (addr+8+delta, extent) == (pc, size)
    print(f"FDE {addr:#x} {pc:#x}..{pc+extent:#x}")


def build(tmp):
    rustc = ["rustc", "+1.95.0"]
    print(subprocess.check_output(rustc + ["-V"], text=True).strip())
    obj = tmp / "fields.o"
    subprocess.run(rustc + ["--crate-name", "node115_alt_chain_fields", "--edition=2021",
                   "--crate-type=rlib", "-C", "opt-level=3", "-C", "overflow-checks=yes",
                   "-C", "codegen-units=1", "--emit=obj", "-o", obj, crate/"src/adapter.rs"], check=True)
    with obj.open("rb") as stream:
        e = ELFFile(stream)
        symbols = e.get_section_by_name(".symtab")
        def function(fragment):
            sym, = [s for s in symbols.iter_symbols()
                    if fragment in s.name and s["st_info"]["type"] == "STT_FUNC"]
            section = e.get_section(sym["st_shndx"])
            code = section.data()
            assert len(code) == sym["st_size"] and sym["st_value"] == 0
            print(sym.name, len(code), code.hex())
            return section, code
        sel, key = function("9lt_hashes6select")
        assert not e.get_section_by_name(".rela"+sel.name)
        reader, code = function("13lt_hashes_bin4read")
        refs = []
        for r in e.get_section_by_name(".rela"+reader.name).iter_relocations():
            target = e.get_section(symbols.get_symbol(r["r_info_sym"])["st_shndx"])
            pos, kind = r["r_offset"], r["r_info_type"]
            print(f"+{pos:#x} type={kind} {target.name} {r['r_addend']}")
            assert r["r_addend"] == -4
            if kind == 2:
                assert struct.unpack("<3Q", target.data()) == (1, 2, 4)
                print("widths", target.data().hex())
            else:
                assert target.name == sel.name and code[pos-1] == 0xe8
            refs.append(kind)
        assert refs == [2, 4]
    return key


with tempfile.TemporaryDirectory(dir="work") as tmp:
    key = build(Path(tmp))
assert memory[base].count(key) == 1
selector = base + memory[base].index(key)
fde(0xda9154, selector, len(key))
owner = 0x3332c00
fde(0x11dd34c, owner, 5670)
fde(0xdb6a40, 0x31d5e50, 1553)
fde(0x11d9864, 0x326a460, 6358)
body = at(owner, 5670)
row, = [w for w in json.loads((prior/"census.json").read_text(encoding="utf-8"))["windows"] if w["start"] == owner]
raw = (prior/"bodies.bin").read_bytes()[row["offset"]:row["offset"]+len(body)]
assert sha(raw) == row["body_sha256"] and sha(body) == row["target_body_sha256"]
fields = {r["offset"]: r for r in row["relocations"]}
different = {i for i, (a, b) in enumerate(zip(raw, body)) if a != b}
assert different <= {i+j for i in fields for j in range(4)}
print("caller", sha(body), "raw differences", len(different), "relocations", len(fields))
cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
cs.detail = True
ins = {i.address: i for i in cs.disasm(body, owner)}
assert sum(i.size for i in ins.values()) == len(body)
calls = [a for a, i in ins.items() if i.mnemonic == "call" and i.op_str == hex(selector)]
assert calls == [0x33331b6, 0x33333b7]
for a in calls:
    pos = a+1-owner
    assert fields[pos] == dict(offset=pos, type=4, addend=-4)
    predicted = struct.pack("<i", selector-4-(owner+pos))
    assert predicted == body[pos:pos+4]
    print(f"{a:#x} PLT32 {selector:#x} predicted={predicted.hex()} raw={raw[pos:pos+4].hex()}")
    different.difference_update(range(pos, pos+4))
print("remaining differing bytes", len(different))


def switch(lea, indices):
    i = ins[lea]
    table = lea+i.size+i.disp
    targets = [table+struct.unpack("<i", at(table+4*n, 4))[0] for n in indices]
    assert all(t in ins for t in targets)
    print(f"{table:#x}", " ".join(f"{n:#x}->{t:#x}" for n, t in zip(indices, targets)))
    return targets


assert switch(0x3332e1d, range(196, 199)) == [0x3333373, 0x3333134, 0x33330a1]
assert switch(0x3332e57, range(4)) == [0x3332e67, 0x3332f1f, 0x3332ec3, 0x3332d76]
for start, last in [(0x3332e1a, 0x3332e2b), (0x3333373, 0x33333bc),
                    (0x3333134, 0x3333160), (0x33330a1, 0x33330bf),
                    (0x3333fea, 0x3333ff1), (0x3333fb8, 0x3333fc2),
                    (0x3334063, 0x3334079), (0x3332e45, 0x3332e65)]:
    assert start in ins and last in ins
    for a, i in ins.items():
        if start <= a <= last:
            print(f"{a:x} {i.mnemonic} {i.op_str}")
for a in [0x3332e80, 0x3332f38, 0x3332edc, 0x3332d86]:
    print(f"{a:x} {ins[a].mnemonic} {ins[a].op_str}")
    assert ins[a].op_str == ("0x31d5e50" if a == 0x3332d86 else "0x326a460")
tests = subprocess.check_output(["cargo", "+1.95.0", "test", "--offline", "--locked",
    "--release", "-j2", "--manifest-path", crate/"Cargo.toml", "--target-dir", "work/ev02test",
    "--lib", "--", "--test-threads=1"], text=True)
assert "14 passed; 0 failed" in tests
print(tests.split("; finished in")[0].strip())
