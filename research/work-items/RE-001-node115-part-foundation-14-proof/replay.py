"""Run from repository root. Only the newly compiled Rust probe is executed."""
import hashlib
import struct
import subprocess
import tempfile
from pathlib import Path

import capstone

packet = Path(__file__).resolve().parent
source = Path("src/node115-date-time-display/src")


def build(root):
    run = subprocess.check_call
    run(["cargo", "+1.95.0", "build", "-j2", "--offline", "--locked",
         "--manifest-path", "src/node-runtime/Cargo.toml", "--release",
         "-p", "serde_json", "-p", "rmp-serde", "-p", "serde_core", "-p", "chrono",
         "--target-dir", root.resolve()])
    libs = root / "release/deps"
    cmd = ["rustc", "+1.95.0", "--edition=2024", "-O", "-Cpanic=abort",
           "-Coverflow-checks=yes", "-L", libs, "-L", root, "--out-dir", root]
    for name in ("serde_json", "serde", "serde_core", "rmp_serde", "chrono"):
        lib, = libs.glob(f"lib{name}-*.rlib")
        cmd.extend(["--extern", f"{name}={lib}"])
    for name in ("node115_daycount_date signed_days clock_shift clock_writer date_writer "
                 "stamp_writer stamp_subtract epoch_fallback parsed_stamp ordinal_stamp "
                 "civil_stamp split_stamp iso_stamp week_stamp parsed_record fixed_items "
                 "parse_message expected_stamp").split():
        unit = source / (name + ".rs")
        if name == "node115_daycount_date":
            unit = Path("src/node115-daycount-date/src/lib.rs")
        run([*cmd, "--crate-name", name, "--crate-type=rlib", unit])
        cmd.extend(["--extern", f"{name}={root}/lib{name}.rlib"])
    run([*cmd, "-Adead_code", packet / "check.rs"])
    run([root / "check"])


def verify():
    if not (__debug__):
        raise AssertionError()
    image = Path("artifacts/node/115/hl-node").read_bytes()
    sha = hashlib.sha256(image).hexdigest()
    if not (sha == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"):
        raise AssertionError()
    print("RE-001 #3906 Linux AMD64 node #115", sha, "Capstone", capstone.__version__)
    print(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip())
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    decoder.detail = True
    instructions = {}
    for fde, start, end in [(0x104ffb0, 0x1549950, 0x1549e18),
                            (0x104b350, 0x15039e0, 0x1503d45),
                            (0xcb1430, 0x15027d0, 0x15028e1),
                            (0xcb1618, 0x1507f10, 0x1508af7)]:
        delta, size = struct.unpack_from("<iI", image, fde + 8)
        if not (fde + 8 + delta == start and start + size == end):
            raise AssertionError()
        body = image[start-4096:end-4096]
        code = {i.address: i for i in decoder.disasm(body, start)}
        if not (sum(i.size for i in code.values()) == size):
            raise AssertionError()
        jumps = [i for i in code.values() if i.group(capstone.CS_GRP_JUMP)
                 and i.operands[0].type == capstone.CS_OP_IMM]
        if not (all(i.operands[0].imm in code for i in jumps)):
            raise AssertionError()
        print(f"FDE {fde:#x} [{start:#x},{end:#x}) {size} bytes",
              hashlib.sha256(body).hexdigest(), len(jumps), "local direct branches")
        instructions.update(code)

    for addr, expected in {
        0x1549b10: "jne 0x1549b20", 0x1549b34: "setg al", 0x1549b37: "jne 0x1549b5f",
        0x1549b3d: "seta al", 0x1549b40: "jne 0x1549b5f", 0x1549b61: "je 0x1549b4b",
        0x1549b79: "call 0x15039e0", 0x1549b88: "jno 0x1549c53",
        0x1549c48: "mov qword ptr [r15 + 0x48], rbx",
        0x1549d42: "mov dword ptr [rbx + 0x50], eax",
        0x1549d49: "mov dword ptr [rbx + 0x54], eax",
        0x1549d50: "mov dword ptr [rbx + 0x58], eax",
        0x1549d61: "mov qword ptr [rbx + 0x48], 0", 0x1549d84: "mov al, 1",
        0x1503b82: "call 0x1504130", 0x1503bfb: "call 0x1574840",
    }.items():
        i = instructions[addr]
        if not (f"{i.mnemonic} {i.op_str}" == expected):
            raise AssertionError((hex(addr), i.op_str))
    i = instructions[0x1549b05]
    slot = i.address + i.size + i.disp
    if not (slot == 0x64e0a10 and struct.unpack_from("<QQQ", image, 0x138690) == (slot, 8, 0x15027d0)):
        raise AssertionError()
    print(f"RELA {slot:#x} -> 0x15027d0")
    if not (image[0x432625:0x43264c] == b"&Error updating FileModTimeTracker for "):
        raise AssertionError()
    for a, b in [(0x1549af2, 0x1549b8e), (0x1549c2f, 0x1549c60),
                 (0x1549d22, 0x1549d69), (0x1549d84, 0x1549d8b),
                 (0x1503b3c, 0x1503b45), (0x1503b82, 0x1503b87),
                 (0x1503bfb, 0x1503c00), (0x1507fbb, 0x1507fdd)]:
        for addr, i in instructions.items():
            if a <= addr < b:
                print(f"{addr:x} {i.bytes.hex():18} {i.mnemonic} {i.op_str}".rstrip())
    edge = instructions[0x1549b49]

    def strict(data):
        j, = decoder.disasm(data, edge.address)
        return j.mnemonic == "ja" and j.operands[0].imm == 0x1549b63

    if not (strict(edge.bytes)):
        raise AssertionError()
    if not (not strict(b"\x73" + edge.bytes[1:])):
        raise AssertionError()
    print("Rejected ja -> jae mutation at 0x1549b49", flush=True)


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("assertions required")
    verify()
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        build(Path(tmp))
