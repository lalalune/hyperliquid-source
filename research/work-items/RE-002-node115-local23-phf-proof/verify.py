"""Offline PHF consumer test and static EXCHANGE relocation trace."""
import hashlib
import os
from pathlib import Path
import re
import struct
import subprocess
import tempfile

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("Assertions required")

packet = Path(__file__).parent
vendor = Path("src/node115-db/vendor")
node = Path("artifacts/node/115/hl-node")
blob = node.read_bytes()


def digest(data):
    return hashlib.sha256(data).hexdigest()


assert digest(blob) == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("node115", digest(blob))


def lookup():
    source = vendor / "revm-bytecode-41.0.0/src/opcode.rs"
    rows = re.findall(r"^\s*0x([0-9a-fA-F]{2})\s*=>\s*(\w+)\s*=>", source.read_text(), re.M)
    assert len(rows) == len(set(k for _, k in rows)) == 154
    crates = [
        ("siphasher-1.0.4", "2018", []),
        ("fastrand-2.5.0", "2018", []),
        ("phf_shared-0.13.1", "2021", ["siphasher"]),
        ("phf_generator-0.13.1", "2021", ["phf_shared", "fastrand"]),
        ("phf-0.13.1", "2021", ["phf_shared"]),
    ]
    sources = [source, source.parent / "opcode/parse.rs"]
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        out = Path(tmp).resolve()

        def build(path, edition, deps, *flags):
            cmd = ["rustc", "+1.95.0", "--edition", edition, "-L", out, path, *flags]
            for dep in deps:
                cmd.extend(["--extern", f"{dep}={out}/lib{dep}.rlib"])
            subprocess.run(cmd, check=True, env=dict(os.environ, TMPDIR=str(out)))

        for package, edition, deps in crates:
            root = vendor / package
            sources.extend([root / "Cargo.toml", *sorted((root / "src").rglob("*.rs"))])
            build(root / "src/lib.rs", edition, deps, "--crate-name", package.split("-")[0],
                  "--crate-type", "rlib", "--out-dir", out)
        build(packet / "probe.rs", "2021", ["phf", "phf_shared", "phf_generator"],
              "-o", out / "probe")
        args = [v for number, name in rows for v in (name, number)]
        value, slot, miss = subprocess.check_output([out / "probe", *args], text=True).split()
    print("sources", digest(b"".join(p.as_posix().encode() + hashlib.sha256(p.read_bytes()).digest()
                                     for p in sources)))
    assert int(value) == 232 and b"EXCHANGE" not in blob
    print("Map.get 154/154 EXCHANGE", hex(int(value)), "slot", slot,
          "same-index miss", miss, "ELF EXCHANGE occurrences 0")
    return int(value)


opcode = lookup()
with node.open("rb") as file:
    elf = ELFFile(file)
    assert elf["e_machine"] == "EM_X86_64" and elf.little_endian
    sections = [elf.get_section_by_name(n) for n in
                (".text", ".eh_frame", ".data.rel.ro", ".rodata", ".rela.dyn")]


def read(name, va, size):
    section = next(s for s in sections if s.name == name)
    delta = va - section["sh_addr"]
    assert 0 <= delta <= section["sh_size"] - size
    off = section["sh_offset"] + delta
    return blob[off:off + size]


rela = read(".rela.dyn", sections[-1]["sh_addr"], sections[-1]["sh_size"])
rel = {a: v for a, info, v in struct.iter_unpack("<QQq", rela) if info == 8}
decoder = Cs(CS_ARCH_X86, CS_MODE_64)
decoder.detail = True


def body(va, fde, size):
    length, back, delta, span = struct.unpack("<IIiI", read(".eh_frame", fde, 16))
    assert length >= 12 and fde + 4 - back == 0xca6ed8
    assert (fde + 8 + delta, span) == (va, size)
    raw = read(".text", va, size)
    ins = {i.address - va: i for i in decoder.disasm(raw, va)}
    assert sum(i.size for i in ins.values()) == size
    print(f"FDE {fde:#x} text {va:#x}+{size}", digest(raw))
    return raw, ins


def rip(i):
    assert i.disp_size == 4 and "rip" in i.op_str
    return i.address + i.size + i.disp


owners = {
    0x2997120: (0xd73f64, 0x6443850),
    0x4333570: (0xe9cc60, 0x6486ab0),
    0x50b5f00: (0xf4f058, 0x64a0e38),
}
targets = []
for base in (0x6441210, 0x6441f00, 0x6485ef8, 0x6486c60, 0x649eea0):
    slot = base + 8 * opcode
    read(".data.rel.ro", slot, 8)
    targets.append(rel[slot])
    print(f"table {base:#x} slot {slot:#x} -> {rel[slot]:#x}")
assert targets == [0x2997120] * 2 + [0x4333570] * 2 + [0x50b5f00]
assert sorted(a for a, v in rel.items() if v == 0x43094e) == sorted(v for _, v in owners.values())
reference = None
for va, (fde, location) in owners.items():
    raw, ins = body(va, fde, 190)
    if reference is None:
        reference = raw
        for offset, i in ins.items():
            if offset <= 0x4c or offset >= 0xb0:
                print(f"+{offset:02x}", i.bytes.hex(), i.mnemonic, i.op_str)
    diffs = [k for k, (x, y) in enumerate(zip(raw, reference)) if x != y]
    assert set(diffs) <= {180, 181, 182, 183, 186, 187, 188, 189}
    assert ins[0x1c].mnemonic == "jge" and ins[0x1c].operands[0].imm == va + 0xa9
    assert ins[0x4c].mnemonic == "jbe" and ins[0x4c].operands[0].imm == va + 0xb0
    assert rip(ins[0xb1]) == location and rip(ins[0xb8]) == 0x64df848
    _, size, line, col = struct.unpack("<QQII", read(".data.rel.ro", location, 24))
    assert (rel[location], size, line, col) == (0x43094e, 80, 100, 51)
    assert read(".rodata", rel[location], size).endswith(b"/revm-interpreter/src/instructions/stack.rs")
    print("raw differences", diffs, f"lea {va+177:#x} -> {location:#x} -> 0x43094e stack.rs:100:51",
          f"call {va+184:#x} -> 0x64df848")

assert rel[0x64df848] == 0x1681e40
_, helper = body(rel[0x64df848], 0xcc3320, 25)
for i in helper.values():
    print(hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str)
assert helper[4].op_str == "rdx, rdi" and rip(helper[7]) == 0x46eb80
assert helper[14].operands[1].imm == 67
message = read(".rodata", rip(helper[7]), 33)
assert message == b"attempt to subtract with overflow"
assert rip(helper[19]) == 0x64df6b8 and rel[0x64df6b8] == 0x1680e80
print(message.decode(), "0x64df6b8 -> 0x1680e80")


def cold_edges(code):
    # Static truth table for the decoded compare, cmov pair and unsigned jbe.
    ops = {i.address: i for i in decoder.disasm(code, 0)}
    bound, xor, shift, mask, bias = (ops[p].operands[1].imm for p in (25, 34, 43, 46, 49))
    assert [ops[p].mnemonic for p in (65, 69, 76)] == ["cmovb", "cmovae", "jbe"]
    admitted = 0
    cold = []
    for byte in range(256):
        if (byte if byte < 128 else byte - 256) >= bound:
            continue
        admitted += 1
        hi, lo = (byte ^ xor) >> shift, (byte ^ xor) & mask
        rax, rdx = (lo + 1, hi) if hi < lo else (bias - hi, lo)
        if rax <= rdx:
            cold.append(hex(byte))
    return admitted, cold


assert cold_edges(reference) == (210, [])
print("signed bound 0x52 admitted 210/256 cold 0/210")
bad = bytearray(reference)
assert bad[27] == 0x52
bad[27] = 0x71
assert cold_edges(bytes(bad)) == (241, ["0x70"])
print("corrupt +0x1b bound 0x71 admitted 241/256 cold 0x70 rejected")
