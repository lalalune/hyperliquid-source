"""Trace non-success decoder tags, assuming successful allocation."""
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from pathlib import Path
import sys

assert __debug__
image = Path("artifacts/node/115/hl-node").read_bytes()
cs = Cs(CS_ARCH_X86, CS_MODE_64)
cs.detail = True
table = {}
for row in Path(sys.argv[1]).read_text().splitlines():
    if row.startswith("08"):
        key,slot,_,lo,hi = row.split()
        table[key] = int(lo,16),int(hi,16)
with open(sys.argv[3],"w") as cases:
    for row in Path(sys.argv[2]).read_text().splitlines():
        key,call,_,_,_,schema = row.split()
        pc = int(call,16)
        lo,hi = table[key]
        ops = {i.address:i for i in cs.disasm(image[lo-4096:hi-4096],lo)}
        print(row)
        path = []
        while len(path)<150:
            op = ops[pc]
            path.append(op)
            pc += op.size
            if op.mnemonic == "jne":
                assert path[-2].mnemonic=="cmp" and path[-2].op_str.endswith(", 0xc")
                pc = op.operands[0].imm
            elif op.mnemonic == "je":
                assert path[-2].op_str=="rax, rax"
            elif op.mnemonic == "jmp":
                pc = op.operands[0].imm
            elif op.mnemonic.startswith("j"):
                raise ValueError(op.op_str)
            if op.mnemonic=="ret":
                break
        assert path[-1].mnemonic=="ret"
        # Log branches and the entire error construction after decoder cleanup.
        cleanup = next(j for j,i in enumerate(path) if i.op_str=="0x38f9750")
        out = bytearray(13)
        for j,i in enumerate(path):
            if j>=cleanup or i.mnemonic in ("call","cmp","jne","jmp"):
                print(hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str or "-")
            if j>=cleanup and i.mnemonic=="movabs" and i.op_str.startswith("rcx,"):
                store=path[j+1]
                assert store.op_str in ("qword ptr [rax + 5], rcx","qword ptr [rax], rcx")
                off=store.operands[0].mem.disp
                out[off:off+8]=i.operands[1].imm.to_bytes(8,"little")
        stores = {i.op_str for i in path[cleanup:] if i.mnemonic=="mov"}
        assert {"edi, 0xd", "qword ptr [rbx + 8], 0xd", "qword ptr [rbx + 0x10], rax",
                "qword ptr [rbx + 0x18], 0xd", "qword ptr [rbx], 0"} <= stores
        assert out==b"Invalid input"
        print(key,schema,out.decode(),file=cases)
