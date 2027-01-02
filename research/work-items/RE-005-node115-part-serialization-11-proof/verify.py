"""Run from repo root. Static #115 ELF inspection and independent Rust builds."""
import hashlib
import io
import struct
import subprocess
import sys
from pathlib import Path

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

if not __debug__:
    sys.exit("disable Python optimization")
crate = Path("src/node115-client-block-success")
source = crate / "tests/replay_variant.rs"
scratch = Path("work/part-serialization-11")
scratch.mkdir(parents=True, exist_ok=True)
binary = Path("artifacts/node/115/hl-node")
digest = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
assert hashlib.sha256(binary.read_bytes()).hexdigest() == digest
print("RE-005 #3907 Linux AMD64 #115", digest)
print("Python", sys.version.split()[0], "capstone", cs.__version__, "pyelftools", elftools.__version__)
for path in [source, crate / "Cargo.lock", crate / "src/lib.rs"]:
    print(hashlib.sha256(path.read_bytes()).hexdigest(), path)
elf = ELFFile(binary.open("rb"))
assert elf["e_machine"] == "EM_X86_64"
decoder = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
decoder.detail = True


def read(section, va, n):
    sec = elf.get_section_by_name(section)
    off = va - sec["sh_addr"]
    assert 0 <= off <= sec["sh_size"] - n
    elf.stream.seek(sec["sh_offset"] + off)
    return elf.stream.read(n)


def decode(data, va):
    decoded = list(decoder.disasm(data, va))
    rows = {i.address: i for i in decoded}
    if len(rows) != len(decoded):
        raise ValueError("duplicate instruction address in decode")
    assert sum(i.size for i in rows.values()) == len(data)
    return rows


def fde(addr, start, end):
    size, back, delta, span = struct.unpack("<IIiI", read(".eh_frame", addr, 16))
    cie = addr + 4 - back
    # zPLR, P=indirect pcrel sdata4, L and R=pcrel sdata4.
    header = read(".eh_frame", cie, 25)
    assert header[4:15] == b"\0\0\0\0\x01zPLR\0\x01"
    assert header[18] == 0x9b and header[23:25] == b"\x1b\x1b"
    assert size == 80 and addr + 8 + delta == start and span == end - start
    body = read(".text", start, span)
    rows = decode(body, start)
    print("FDE", hex(addr), hex(start), hex(end), span, len(rows), hashlib.sha256(body).hexdigest())
    return rows


def show(i):
    print(f"{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}")


caller = fde(0x1303f8c, 0x4e49490, 0x4e49960)
target = fde(0x130928c, 0x4eff5f0, 0x4eff946)
refs = [i for i in caller.values() if i.mnemonic == "call" and i.op_str == "0x4eff5f0"]
assert [i.address for i in refs] == [0x4e49570, 0x4e495f8, 0x4e49767]
for i in refs:
    show(i)
for addr, op in [(0x4eff604, "mov rbx, rdi"), (0x4eff60c, "call 0x5821150"),
                 (0x4eff616, "cmp al, 0x12"), (0x4eff618, "jne 0x4eff69f"),
                 (0x4eff61e, "mov eax, dword ptr [rsp + 0x2c]"),
                 (0x4eff642, "call 0x5824b60"), (0x4eff6db, "call 0x4fb7760"),
                 (0x4eff76c, "jmp 0x4eff8b3"), (0x4eff8b3, "mov rax, rbx")]:
    i = target[addr]
    assert i.mnemonic + " " + i.op_str == op
    show(i)


def arm(rows, start, zero, invalid):
    route = [rows[a] for a in sorted(rows) if a >= start][:4]
    assert [(i.mnemonic, i.op_str) for i in route] == [
        ("test", "eax, eax"), ("je", hex(zero)), ("cmp", "eax, 1"), ("jne", hex(invalid))]
    for i in route:
        show(i)
    stores = [rows[a] for a in sorted(rows) if a >= invalid][:7]
    for i in stores:
        show(i)
    data = b"".join(i.bytes for i in stores)
    assert len(data) == 36 and rows[invalid + 36].mnemonic == "jmp"
    return data


va = 0x4eff748
native = arm(target, 0x4eff622, 0x4eff6d0, va)
print(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip())
objects = []
for n in range(2):
    out = scratch / f"probe{n}.o"
    cmd = ["rustc", "+1.95.0", "--edition=2024", "--crate-type", "lib", "--emit",
           "obj", "-C", "opt-level=3", str(source), "-o", str(out)]
    print(*cmd)
    subprocess.run(cmd, check=True)
    objects.append(out.read_bytes())
    print("object", hashlib.sha256(objects[-1]).hexdigest())
assert objects[0] == objects[1]
obj = ELFFile(io.BytesIO(objects[0]))
section = ".text.replay_dispatch"
compiled = decode(obj.get_section_by_name(section).data(), 0)
offset = 0x69
rust = arm(compiled, 0x4a, 0x5e, offset)
show(compiled[offset + 36])
relocs = obj.get_section_by_name(".rela" + section)
symbols = obj.get_section(relocs["sh_link"])
assert obj.get_section(relocs["sh_info"]).name == section
bindings = {}
for r in relocs.iter_relocations():
    assert r["r_info_type"] == 2 and r["r_addend"] == -4
    pos = r["r_offset"] - offset
    sym = symbols.get_symbol(r["r_info_sym"])
    data = obj.get_section(sym["st_shndx"])
    assert data.name.startswith(".rodata") and sym["st_value"] == 0
    bindings[pos] = data.data()
assert sorted(bindings) == [9, 28]


def compare(code, literals):
    # Compare PC32 expressions independently. Never write target bytes to the object.
    cursor = 0
    for pos, address in [(9, 0x919611), (28, 0x451270)]:
        assert code[cursor:pos] == rust[cursor:pos]
        assert rust[pos:pos+4] == bytes(4)
        assert struct.unpack_from("<i", code, pos)[0] == address - 4 - (va + pos)
        assert read(".rodata", address, len(literals[pos])) == literals[pos]
        cursor = pos + 4
    assert code[cursor:] == rust[cursor:]


assert [len(bindings[k]) for k in (9, 28)] == [19, 16]
print("target", native.hex(), "object", rust.hex())
compare(native, bindings)
for pos in sorted(bindings):
    print("PC32", pos, "addend -4 data", bindings[pos].hex())
print("raw equal", sum(a == b for a, b in zip(native, rust)), "/36; PC32 checked 8; normalized 36/36")
for pos in [2, 9, 28]:
    damaged = bytearray(native)
    damaged[pos] ^= 1
    try:
        compare(damaged, bindings)
    except AssertionError:
        print("rejected corrupt target arm byte", pos)
    else:
        raise AssertionError("corruption survived")
try:
    compare(native, {**bindings, 28: bindings[28][:12] + struct.pack("<I", 2)})
except AssertionError:
    print("rejected corrupt range endpoint 2")
else:
    raise AssertionError("range corruption survived")

for profile in [[], ["--release"]]:
    cmd = ["cargo", "+1.95.0", "test", "--locked", "--offline", "-j2", "--manifest-path",
           str(crate / "Cargo.toml"), "--target-dir", str(scratch / "target"), *profile]
    print(*cmd)
    log = subprocess.check_output(cmd, text=True)
    assert "test tests::rejected_tags_preserve_all_bits_and_the_suffix ... ok" in log
    assert "test tests::tag_mutation_and_budget_precedence ... ok" in log
    for line in log.splitlines():
        if line.startswith("test result:") or "test tests::" in line:
            print(line)
