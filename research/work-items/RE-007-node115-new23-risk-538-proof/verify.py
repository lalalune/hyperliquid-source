"""Static #115 branch comparison, plus offline tests of the reconstructed writer."""
import hashlib
import io
import os
from pathlib import Path
import subprocess

from capstone import Cs, CS_ARCH_X86, CS_MODE_64, CS_GRP_JUMP, CS_OP_IMM
from elftools.dwarf.callframe import CallFrameInfo
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("assertions required")
node = Path("artifacts/node/115/hl-node")
digest = hashlib.sha256(node.read_bytes()).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("node115", digest)
elf = ELFFile(node.open("rb"))
text = elf.get_section_by_name(".text")
code = text.data()
eh = elf.get_section_by_name(".eh_frame")
frames = CallFrameInfo(io.BytesIO(eh.data()), eh.data_size, eh["sh_addr"],
                       elf.get_dwarf_info().structs, for_eh_frame=True)
md = Cs(CS_ARCH_X86, CS_MODE_64)
md.detail = True


def body(start, size, fde):
    entry = frames._parse_entry_at(fde - eh["sh_addr"])
    assert (entry["initial_location"], entry["address_range"]) == (start, size)
    off = start - text["sh_addr"]
    raw = code[off:off + size]
    ins = {i.address: i for i in md.disasm(raw, start)}
    assert sum(i.size for i in ins.values()) == size
    for i in ins.values():
        if i.group(CS_GRP_JUMP):
            assert i.operands[0].type == CS_OP_IMM and i.operands[0].imm in ins
    print(f"FDE {fde:#x} {start:#x}+{size} instructions={len(ins)}")
    return raw, ins


def show(i):
    print(f"{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}")


def call(i, dest):
    assert i.mnemonic == "call" and i.operands[0].imm == dest
    show(i)


def gate(raw, base, site, skip):
    i, j = list(md.disasm(raw[site-base:], site, count=2))
    assert (i.mnemonic, i.op_str) == ("test", "r13, r13")
    if j.mnemonic != "je" or j.operands[0].imm != skip:
        raise ValueError("incorrect empty branch")
    return i, j


def relocations(obj, section):
    rel = obj.get_section_by_name(".rela" + section.name)
    symbols = obj.get_section(rel["sh_link"])
    return {r["r_offset"]: (r, symbols.get_symbol(r["r_info_sym"]))
            for r in rel.iter_relocations()}


def compare(obj, parent, borrowed):
    if borrowed:
        src, n, f, field = 0x2d18e80, 1243, 0xd911d8, 0x130
        dst, length, unwind = 0x25d63c0, 853, 0xd2b018
        site, skip, key = 0x25d667c, 0x25d66bd, 0x25d6688
        calls = {0x25d6403: 0x25e7670, 0x25d643a: 0x25e7940, 0x25d666c: 0x2752810,
                 0x25d6697: 0x25e8750, 0x25d66b1: 0x2a80bc0}
    else:
        src, n, f, field = 0x2d18590, 1535, 0xd9114c, 0x170
        dst, length, unwind = 0x25d5e70, 1345, 0xd2afc8
        site, skip, key = 0x25d6191, 0x25d62b5, 0x25d61b8
        calls = {0x25d5eb3: 0x25e7540, 0x25d5ee4: 0x25e7c10, 0x25d6185: 0x2751fa0,
                 0x25d61b3: 0x2317660, 0x25d61c7: 0x2317660, 0x25d62a9: 0x22096a0}
    target, x = body(src, n, f)
    built = parent.data()
    prior = Path(__file__).resolve().parents[1] / "RE-007-i3916-risk-oracle-writer-inline"
    saved = (prior / "bodies.bin").read_bytes()
    assert built == (saved[1535:] if borrowed else saved[:1535])
    print("parent object identical to prior packet")
    rel = relocations(obj, parent)
    mask = {k for o in rel for k in range(o, o+4)}
    diff = {k for k, (a, b) in enumerate(zip(target, built)) if a != b}
    assert len(built) == n and diff <= mask
    print(f"parent raw differences={len(diff)} relocation bytes={len(mask)} outside=0")
    call(x[src+field-1], dst)
    r, sym = rel[field]
    assert (r["r_info_type"], r["r_addend"], sym["st_value"]) == (4, -4, 0)
    child = obj.get_section(sym["st_shndx"])
    assert "3RorNt" in child.name and ("FallibleWriter" in child.name) == borrowed
    print(f"Oracle+{field-1:#x} {built[field-1:field+4].hex()} PLT32 -4 Ror")
    raw, ins = body(dst, length, unwind)
    for addr, helper in calls.items():
        call(ins[addr], helper)
    for i in gate(raw, dst, site, skip):
        show(i)
    show(ins[skip])
    assert ins[skip].op_str.startswith("qword ptr [rbx],")
    bad = bytearray(raw)
    bad[site-dst+(3 if borrowed else 4)] ^= 1  # JE to JNE
    try:
        gate(bad, dst, site, skip)
    except ValueError:
        print("inverted target JE rejected")
    else:
        raise AssertionError("accepted corrupt branch")
    i = ins[key]
    show(i)
    addr = key + i.size + i.disp
    assert i.mnemonic == "lea" and "rip" in i.op_str
    offset = next(elf.address_offsets(addr, 4))
    elf.stream.seek(offset)
    assert elf.stream.read(4) == b"pxdg"
    print(f"{addr:#x} pxdg")
    data = child.data()
    print(f"Ror object={len(data)} target={length} extent mismatch")
    count = raw[0x21:0x34]
    idx = list(md.disasm(count, dst+0x21))
    assert [(i.mnemonic, i.op_str) for i in idx] == [
        ("mov", "r13, qword ptr [rsi + 0x90]"), ("cmp", "r13, 1"),
        ("mov", "edx, 4"), ("sbb", "edx, 0")]
    for i in idx:
        show(i)
    assert data.count(count) == 1
    print(f"Ror+{data.index(count):#x} {count.hex()} raw equal, no relocations")
    rel = relocations(obj, child)
    assert not any(data.index(count)-3 <= o < data.index(count)+len(count) for o in rel)
    decoded = list(md.disasm(data, 0))
    j, = [k for k, i in enumerate(decoded) if i.mnemonic == "test" and i.op_str == "r13, r13"]
    test, branch = decoded[j:j+2]
    assert branch.mnemonic == "je" and branch.operands[0].imm in {i.address for i in decoded}
    end = next(i.address for i in decoded[j:] if i.op_str == "rsi, [r15 + 0x78]")
    assert end < branch.operands[0].imm
    print(f"Ror+{test.address:#x} {data[test.address:end].hex()} skip=+{branch.operands[0].imm:#x}")
    kinds = []
    for o, (r, sym) in rel.items():
        if test.address <= o < end:
            kind = r["r_info_type"]
            assert r["r_addend"] == -4
            kinds.append(kind)
            if kind == 2:
                pos = sym["st_value"]
                assert obj.get_section(sym["st_shndx"]).data()[pos:pos+4] == b"pxdg"
                label = "PC32 pxdg"
            else:
                assert "write_str" in sym.name
                label = "PLT32 rmp::encode::write_str"
            print(f"  +{o:#x} {label} -4")
    assert kinds == [2, 4]


out = Path("work/538-proof").resolve()
env = dict(os.environ, CARGO_TARGET_DIR=str(out), CARGO_BUILD_JOBS="2",
           RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0 -A warnings")
args = ["-q", "--release", "--locked", "--offline", "--bin", "recon",
        "--manifest-path", "src/node115-risk-oracle-writer-inline/Cargo.toml"]
print(subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip())
subprocess.run(["cargo", "+1.95.0", "build", *args], env=env, check=True)
seen = []
for path in sorted((out/"release/deps").glob("recon*.rcgu.o")):
    with path.open("rb") as stream:
        if stream.read(4) != b"\x7fELF":
            continue
        obj = ELFFile(stream)
        for section in obj.iter_sections():
            if section.name.startswith(".text.") and "6OracleNt" in section.name:
                borrowed = "FallibleWriter" in section.name
                compare(obj, section, borrowed)
                seen.append(borrowed)
assert sorted(seen) == [False, True]
result = subprocess.run(["cargo", "+1.95.0", "test", *args, "--", "--exact",
                "tests::reference_guard_count_and_payload"], env=env, check=True,
               stdout=subprocess.PIPE, text=True)
assert "1 passed; 0 failed" in result.stdout
print("Rust reference_guard_count_and_payload PASS")
