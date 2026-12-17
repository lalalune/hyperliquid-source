"""Static callback slices. Read the tuple descriptors and error stores from #115."""
from pathlib import Path
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
import sys

assert __debug__
data = Path("artifacts/node/115/hl-node").read_bytes()
cs = Cs(CS_ARCH_X86, CS_MODE_64)
cs.detail = True
print("vector mask 454f90", data[0x454f90:0x454fa0].hex())
with open(sys.argv[1], "w") as cases:
    for key, start, end, cold, cold_end, helper in [
        ("0800", 0x38e1060, 0x38e1424, 0x38e15f9, 0x38e1685, 0x38984a0),
        ("0813", 0x38e41f0, 0x38e455c, 0x38e472b, 0x38e47ab, 0x38988b0),
    ]:
        error = bytearray(13)
        calls = []
        for lo, hi in [(start, end), (cold, cold_end), (helper, helper + 0xf9)]:
            ops = list(cs.disasm(data[lo-4096:hi-4096], lo))
            assert ops[-1].address + ops[-1].size == hi
            for n, i in enumerate(ops):
                print(f"{i.address:x}", i.bytes.hex(), i.mnemonic, i.op_str or "-")
                if i.mnemonic == "call":
                    calls.append(i.op_str)
                if i.mnemonic == "lea" and i.op_str.startswith("rax, [rip"):
                    va = i.address + i.size + i.operands[1].mem.disp
                    schema = data[va:va+16].decode()
                if i.mnemonic == "movabs" and i.op_str.startswith("rcx,") and ops[n+1].op_str.endswith("], rcx"):
                    off = ops[n+1].operands[0].mem.disp
                    assert off in (0, 5)
                    error[off:off+8] = i.operands[1].imm.to_bytes(8, "little")
        assert hex(helper) in calls and "0x38bebf0" in calls
        print(key, hex(va), schema, error.hex())
        print(key, schema, error.decode(), file=cases)
