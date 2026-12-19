"""List every .text instruction of node 115 that addresses TP-0x638 (an fs: operand with that displacement or a mov of that immediate)."""
import io, re, sys, hashlib
from pathlib import Path
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile

ROOT = Path(__file__).resolve().parents[3]
data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
assert hashlib.sha256(data).hexdigest() == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
t = ELFFile(io.BytesIO(data)).get_section_by_name(".text")
base, code = t["sh_addr"], data[t["sh_offset"]:t["sh_offset"] + t["sh_size"]]
md = Cs(CS_ARCH_X86, CS_MODE_64)
for m in re.finditer(rb"\xc8\xf9\xff\xff", code):
    for back in range(3, 9):
        s = m.start() - back
        ins = next(md.disasm(code[s:s + 15], base + s), None)
        if ins and back + 4 <= ins.size and ("fs:" in ins.op_str or (ins.mnemonic == "mov" and "0xfffffffffffff9c8" in ins.op_str)):
            print(hex(ins.address), ins.mnemonic, ins.op_str)
            break
