"""Compare synthetic Rust images with byte origins from #115 stores."""
from pathlib import Path
import runpy
import subprocess

import capstone as cs

# Recheck the digest, ELF coordinates, call slot, FDEs, branch and all
# overlapping copy origins. The prior replay also rejects optimized Python.
entry = runpy.run_path(str(Path(__file__).parents[1] / "withdrawal-entry/replay.py"))
code = entry["ins"]
va = 0x44d7d90
op = next(entry["decoder"].disasm(entry["image"][va-4096:va-4096+5], va))
print(hex(va), op.bytes.hex(), op.mnemonic, op.op_str)
code[va] = op
assert code[0x44d7b21].op_str == "rbx, rdi"
assert code[0x44d7cb8].operands[0].imm == code[0x44d7d0e].operands[0].imm == va + op.size
assert code[va + op.size].op_str == "rax, rbx"


def images(ins):
    entry["check"](ins)
    for amount, tag in [(922337203685477580, 43), (0xfedcba9876543210, 155),
                        (922337203685477579, 418), (0, 43), (1, 155)]:
        for seed in [128, 64]:
            buf = bytearray(i ^ seed for i in range(112))
            if amount >= ins[0x44d7b43].operands[1].imm:
                stores = [0x44d7caf, 0x44d7cb4]
            elif tag == ins[0x44d7b95].operands[1].imm:
                stores = [va]  # empty request collection
            else:
                buf[:] = tag.to_bytes(2, "little") + bytes(range(2, 112))
                stores = []
            for pc in stores:
                i = ins[pc]
                dst, src = i.operands
                assert i.mnemonic == "mov" and i.reg_name(dst.mem.base) == "rbx"
                value = src.imm if src.type == cs.CS_OP_IMM else amount
                buf[dst.mem.disp:dst.mem.disp+dst.size] = value.to_bytes(dst.size, "little")
            yield buf


expected = list(images(code))
for pc, index in [(va, 3), (0x44d7cb4, 3), (0x44d7cc5, 3)]:
    raw = code[pc].bytes.copy()
    raw[index] ^= 1
    changed = next(entry["decoder"].disasm(bytes(raw), pc))
    try:
        assert list(images({**code, pc: changed})) == expected
    except AssertionError:
        print("rejected store", hex(pc), raw.hex())
    else:
        raise RuntimeError(hex(pc))
print(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip())
for flag in [[], ["--release"]]:
    args = ["cargo", "+1.95.0", "test", "--offline", "--locked", "--manifest-path",
            "src/bridge/Cargo.toml", *flag, "--test", "withdrawal_error_stores",
            "--", "--nocapture"]
    print(*args)
    out = subprocess.check_output(args, text=True)
    actual = [bytes.fromhex(line[7:-1].replace(",", "")) for line in out.splitlines()
              if line.startswith("image [")]
    assert actual == expected
    for buf in actual:
        print(buf.hex())
    print("PASS images=10/10 bytes=1120/1120")
