"""Check the two complete #115 EncryptedFileSystemImpl destructors without execution."""
from hashlib import sha256
from pathlib import Path
import sys

from capstone import Cs, CS_ARCH_X86, CS_MODE_64

sys.path.insert(0, str(Path.cwd() / "tools"))
from encrypted_fs_factory_115 import ControlBlock, OutSlot, SharedPtr, create_encrypted_fs

from bole_rate115 import load_image, SHA256
from byte_progress import require

image = load_image()
print("node #115", SHA256, flush=True)
decoder = Cs(CS_ARCH_X86, CS_MODE_64)
for base, end in ((0x5ff3000, 0x5ff3045), (0x5ff3050, 0x5ff30a2)):
    require(image.exact_fde(base) == (base, end), "FDE")
    start = image.offset(base)
    data = image.blob[start:start + end-base]
    print(hex(base), hex(end), sha256(data).hexdigest(), flush=True)
    instructions = {i.address-base: i for i in decoder.disasm(data, base)}
    require(sum(i.size for i in instructions.values()) == len(data), "extent")
    controls = {
        0x12: "mov rdi, qword ptr [rdi + 0x38]",
        0x16: "test rdi, rdi",
        0x19: f"je {base + 0x20:#x}",
        0x1b: "call 0x5d350c0",
        0x27: "mov rdi, qword ptr [rbx + 0x28]",
        0x32: "test rdi, rdi",
        0x35: f"je {base + 0x3c:#x}",
        0x37: "call 0x5d350c0",
    }
    deleting = base == 0x5ff3050
    if deleting:
        controls.update({0x3f: "call 0x5fe70b0", 0x47: "mov esi, 0x40", 0x4d: "jmp 0x63f0d80"})
    else:
        controls[0x40] = "jmp 0x5fe70b0"

    def check(mapping):
        for off, expected in controls.items():
            i = mapping[off]
            require(i.mnemonic + " " + i.op_str == expected, f"site {base+off:#x}")

    check(instructions)
    for off, ins in instructions.items():
        print(f"{ins.address:#x} {ins.bytes.hex()} {ins.mnemonic} {ins.op_str}".rstrip(), flush=True)
    for off, byte in ((0x12, 3), (0x19, 0), (0x27, 3), (0x35, 0)):
        edited = bytearray(instructions[off].bytes)
        edited[byte] ^= 8 if byte else 1  # select the object pointer or invert JE
        replacement, = decoder.disasm(edited, base+off)
        try:
            check(instructions | {off: replacement})
        except ValueError:
            print(f"rejected {base+off:#x} {replacement.mnemonic} {replacement.op_str}", flush=True)
        else:
            raise ValueError("accepted changed load or condition")

    for bits in range(16):
        fs = SharedPtr("fs" if bits & 1 else 0, ControlBlock() if bits & 2 else 0)
        cipher = SharedPtr("cipher" if bits & 4 else 0, ControlBlock() if bits & 8 else 0)
        _, obj = create_encrypted_fs(fs, cipher, OutSlot())
        if deleting:
            obj.deleting_destroy()
        else:
            obj.destroy()
        expected = [name for mask, name in [(8, "release cipher"), (2, "release wrapped fs")] if bits & mask]
        actual = [entry for entry in obj.destroy_log if entry.startswith("release")]
        require(actual == expected, f"{base:#x} mask {bits:#x}")
        print(f"row {bits:02d}", int("release cipher" in actual), int("release wrapped fs" in actual), flush=True)
    print("passed all 16 masks", flush=True)
