"""Generate Rust assertions from static decoding of the post-writeback CFG."""
from pathlib import Path
from itertools import product
import capstone as cs

data = Path("artifacts/node/115/hl-node").read_bytes()
decoder = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
code = {}
for lo, hi in [(0x4206040, 0x4206056), (0x4206228, 0x420626f)]:
    for ins in decoder.disasm(data[lo-4096:hi-4096], lo):
        code[ins.address] = ins
    assert ins.address + ins.size == hi

mask = 2**64 - 1
cell = "qword ptr [rbx + 0x20]"


def store(old, new, count):
    regs = {"rbp": old & mask, "qword ptr [rsp + 0x138]": new & mask,
            cell: count, hex(mask): mask}
    pc = 0x4206228
    wrote = False
    while pc != 0x4206056:
        ins = code[pc]
        pc += ins.size
        op = ins.mnemonic
        a, _, b = ins.op_str.partition(", ")
        if op == "mov":
            regs[a] = regs[b]
            wrote |= a == cell
        elif op in ("inc", "dec"):
            regs[a] = (regs[a] + (1 if op == "inc" else -1)) & mask
            zero = regs[a] == 0
        elif op == "cmove":
            if zero:
                regs[a] = regs[b]
        elif op in ("test", "and"):
            v = regs[a] & regs[b]
            zero = v == 0
            if op == "and":
                regs[a] = v
        elif op in ("sete", "setne"):
            regs[a] = int(zero == (op == "sete"))
        elif op in ("jmp", "je", "jne"):
            if op == "jmp" or zero == (op == "je"):
                pc = int(a, 16)
        else:
            raise ValueError(ins)
    return f"Some({regs[cell]})" if wrote else "None"


print('''use node115_position_transition::{book::merge_occupied, merge::Position};
fn row(size:i64)->Position {Position{size,header:[0;16],adjustments:[0;3],value:0,tail:[0;8]}}
fn main(){for (old,add,count,expected) in [''')
limit = 2**63
sizes = [-limit, -limit+1, -2, -1, 0, 1, 2, limit-1]
for old, add, count in product(sizes, sizes, [0, 1, 2, mask-1, mask]):
    new = max(-limit, min(limit-1, old + add))
    print(f"({old},{add},{count},{store(old,new,count)}),")
print('''] { assert_eq!(merge_occupied(&mut row(old),Some(&row(add)),count,|_|{}),
expected,"old={old} add={add} count={count}"); }}''')
