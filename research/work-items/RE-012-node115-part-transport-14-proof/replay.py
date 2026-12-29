"""Run from repository root. Only the independent crate is executed."""
import hashlib
import platform
import shutil
import tempfile
import struct
import subprocess
from pathlib import Path

import capstone
import elftools
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("enable assertions")
print("RE-012 #3911 python3 -B research/work-items/RE-012-node115-part-transport-14-proof/replay.py")
print(platform.python_version(), capstone.__version__, elftools.__version__)
node = Path("artifacts/node/115/hl-node")
data = node.read_bytes()
digest = hashlib.sha256(data).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print(node, digest)
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True
ins = {}
with node.open("rb") as stream:
    elf = ELFFile(stream)

    def read(va, size):
        pos, = elf.address_offsets(va, size)
        return data[pos:pos + size]

    for fde, start, size in [(0x118578c, 0x2b698f0, 497),
                             (0x1185f50, 0x2b788e0, 5454),
                             (0xfe5a24, 0x5cdfa50, 576),
                             (0x13d3334, 0x5ce94c0, 247)]:
        rel, length = struct.unpack("<iI", read(fde + 8, 8))
        assert (fde + 8 + rel, length) == (start, size)
        body = read(start, size)
        print("FDE", hex(fde), hex(start), size, hashlib.sha256(body).hexdigest())
        for item in md.disasm(body, start):
            ins[item.address] = item
    table = read(0x604b28, 16)
    relocs = elf.get_section_by_name(".rela.dyn")
    slots = {}
    for offset in range(0, relocs["sh_size"], 24):
        va, info, addend = struct.unpack_from("<QQq", data, relocs["sh_offset"] + offset)
        if va == 0x64e1358:
            assert info == 8 and addend == 0x5ce94c0
            slots[va] = hex(addend)
        if va == 0x64eb080:
            assert info & 0xffffffff == 6
            slots[va] = elf.get_section_by_name(".dynsym").get_symbol(info >> 32).name
    assert slots == {0x64e1358: "0x5ce94c0", 0x64eb080: "recv"}


def check(entries, retry):
    targets = [0x604b28 + x for x in struct.unpack("<4i", entries)]
    assert targets == [0x2b69964, 0x2b69aa7, 0x2b69a9a, 0x2b699a0]
    branch, = md.disasm(retry, 0x2b69a0a)
    assert branch.mnemonic == "jne" and branch.operands[0].imm == 0x2b699c0
    return list(map(hex, targets))


raw = bytes(ins[0x2b69a0a].bytes)
print("states", check(table, raw))
for label, entries, retry in [
    ("resume as fresh", table[:12] + table[:4], raw),
    ("retry on equality", table, bytes([raw[0] ^ 1]) + raw[1:]),
]:
    try:
        check(entries, retry)
    except AssertionError:
        print("rejected", label)
    else:
        raise AssertionError(label)

for va, op, target in [
    (0x2b7971a, "call", 0x2b698f0), (0x2b79726, "je", 0x2b79b0c),
    (0x2b7976f, "jne", 0x2b797c7), (0x2b79832, "jne", 0x2b79af1),
    (0x2b699cc, "je", 0x2b69a45), (0x2b699db, "call", 0x5cdfa50),
    (0x2b699e2, "jne", 0x2b69a77), (0x2b699eb, "jne", 0x2b69a26),
    (0x2b69a87, "je", 0x2b69a54),
]:
    assert ins[va].mnemonic == op and ins[va].operands[0].imm == target
for va, addr in [(0x2b69954, 0x604b28), (0x2b69a61, 0x64e1358), (0x5cdfb29, 0x64eb080)]:
    i = ins[va]
    assert va + i.size + i.disp == addr
    print(hex(va), "->", hex(addr), slots.get(addr, "dispatch"))
assert ins[0x2b69977].mnemonic == "lock add"
assert ins[0x2b69977].op_str == "qword ptr [rdx + 0x10], rcx"
for va, i in sorted(ins.items()):
    if (0x2b6994d <= va <= 0x2b69a0a or 0x2b69a31 <= va <= 0x2b69a6a
            or 0x2b69a77 <= va <= 0x2b69a87 or 0x2b7971a <= va <= 0x2b79726
            or 0x2b7982f <= va <= 0x2b79852 or va in
            (0x2b7976b, 0x2b7976f, 0x2b797bd, 0x2b79b0c, 0x5cdfb29)):
        print(f"{va:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}")

crate = Path("src/node115-owned-tcp-receive")
for path in [crate / "src/lib.rs", crate / "tests/poll_chunk.rs",
             Path("src/node115-tcp-frame-plan/lib.rs")]:
    print(path, hashlib.sha256(path.read_bytes()).hexdigest())
print("Rust checks", flush=True)
subprocess.run(["rustc", "+1.95.0", "-V"], check=True)
subprocess.run(["rustfmt", "+1.95.0", "--edition", "2024", "--check",
                crate / "src/lib.rs", crate / "tests/poll_chunk.rs"], check=True)
subprocess.run(["cargo", "+1.95.0", "test", "--offline", "--locked", "-j2",
                "--manifest-path", crate / "Cargo.toml", "--target-dir", "work/t14",
                "--", "--test-threads=1"], check=True)

# Exercise a plausible wrong reconstruction using exactly the same Rust test.
with tempfile.TemporaryDirectory(dir="work") as tmp:
    root = Path(tmp)
    for src in [crate / "Cargo.toml", crate / "Cargo.lock", crate / "src/lib.rs",
                crate / "tests/poll_chunk.rs", Path("src/node115-tcp-frame-plan/lib.rs"),
                Path("src/node115-tcp-frame-plan/Cargo.toml")]:
        dst = root / src
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(src, dst)
    lib = root / crate / "src/lib.rs"
    original = lib.read_text(encoding="utf-8")
    guard = "!self.waiting && self.chunk_filled == 0"
    assert original.count(guard) == 1
    lib.write_text(original.replace(guard, "self.chunk_filled == 0"), encoding="utf-8")
    result = subprocess.run(
        ["cargo", "+1.95.0", "test", "--offline", "--locked", "-j2",
         "--manifest-path", root / crate / "Cargo.toml", "--test", "poll_chunk",
         "charge_before_first_read_then_retry_without_recharging"],
        capture_output=True, text=True)
    assert result.returncode == 101 and "1 failed" in result.stdout, result.stderr
    assert "left: (4, 5)" in result.stdout and "right: (4, 1)" in result.stdout
    print("Rejected Rust mutant charging again after zero-fill suspension")
    print(result.stdout.strip())
