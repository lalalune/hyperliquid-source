"""RE-012 #3927. The code of node #115 that sets initial_height, the context field +0x10. Read only; the target is never run."""
import importlib.util
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("startup_panic", HERE.parent/"RE-012-i3927-validator-home-checks/startup_panic.py")
S = importlib.util.module_from_spec(spec)
spec.loader.exec_module(S)
L, check, target = S.L, S.check, S.target

FROZEN = b"applying hardfork to frozen local abci_state"
ASSERTION = b"assertion failed: freeze_height >= self.locus.context.height()"
# Per function: the state register, the first and the last store of the block, and the version load.
RESTORE, LOCAL, PEERS = 0x3c12800, 0x2adce40, 0x2cc1120
BLOCKS = {RESTORE: (0x3c128dd, 0x3c1296f), LOCAL: (0x2addb7e, 0x2addc04), PEERS: (0x2cc1c65, 0x2cc1ced)}
# What each block does to the state, in any order of the instructions between: (offset, stored text or None).
STORES = {0x10, 0x18, 0x20, 0x10e8, 0xdf0, 0xef8, 0x3e28, 0x3ee0, 0x39b0}
# The condition of the two startup futures: tag, height, freeze height, then below (panic) and not equal (skip).
CONDITION = {
    LOCAL: [(0x2add9ef, "cmp dword ptr [rax + 0x10e8], 1", None), (0x2add9f6, "jne", 0x2addc54), (0x2add9fc, "mov rcx, qword ptr [rax + 0x28]", None),
            (0x2adda00, "cmp qword ptr [rax + 0x10f0], rcx", None), (0x2adda11, "jb", 0x2ade561), (0x2adda17, "jne", 0x2addc5e)],
    PEERS: [(0x2cc1aa6, "cmp dword ptr [rax + 0x10e8], 1", None), (0x2cc1aad, "jne", 0x2cc1cfd), (0x2cc1ab3, "mov rcx, qword ptr [rax + 0x28]", None),
            (0x2cc1ab7, "cmp qword ptr [rax + 0x10f0], rcx", None), (0x2cc1abe, "jb", 0x2cc3dde), (0x2cc1ac4, "jne", 0x2cc1cfd)],
}
TEXTS = [(LOCAL, 0x2adda94, FROZEN), (PEERS, 0x2cc1b63, FROZEN), (PEERS, 0x2cc3de3, ASSERTION)]
CALLERS = {RESTORE: {0x2b41f2d}, LOCAL: {0x2af4797, 0x2b41c63}, PEERS: {0x2cbc4b4}}


def block(img, code, first, last):
    """The registers of the block, followed in a straight line. A call keeps only the callee-saved ones."""
    regs, stores = {}, {}
    base = next(i.reg_name(i.operands[0].mem.base) for a, i in sorted(code.items()) if a == last)
    for at in sorted(a for a in code if first <= a <= last):
        ins, ops = code[at], code[at].operands
        check(not ins.mnemonic.startswith("j"), f"branch {at:#x}")
        if ins.mnemonic == "call":
            regs = {r: v for r, v in regs.items() if r in ("rbx", "r12", "r13", "r14", "r15", "rbp")}
        elif len(ops) == 2 and ops[0].type == L.X86_OP_MEM and ins.reg_name(ops[0].mem.base) == base:
            src = ins.reg_name(ops[1].reg) if ops[1].type == 1 else None
            stores[ops[0].mem.disp] = regs.get(src, src) if src else ops[1].imm
        elif ins.mnemonic == "mov" and ops[1].type == L.X86_OP_MEM and ins.reg_name(ops[1].mem.base) == base:
            regs[ins.reg_name(ops[0].reg)] = f"state+{ops[1].mem.disp:#x}"
        elif ins.mnemonic == "mov" and ops[1].type == L.X86_OP_IMM:
            regs[ins.reg_name(ops[0].reg)] = ops[1].imm & (1 << 64)-1
        elif ins.mnemonic == "inc":
            reg = ins.reg_name(ops[0].reg)
            regs[reg] = f"{regs.get(reg)} + 1"
        elif ins.mnemonic == "cmovne":
            dst, src = (ins.reg_name(o.reg) for o in ops)
            check(regs.get(dst) == (1 << 64)-1, f"saturation {at:#x}")
            regs[dst] = f"{regs.get(src)}, saturating"
    return {k: v for k, v in stores.items() if k in STORES}


def verify(img):
    code = {f: {i.address: i for i in img.insns(f)} for f in BLOCKS}
    seen = {}
    for function, (first, last) in BLOCKS.items():
        seen[function] = block(img, code[function], first, last)
        height = "r15" if function == RESTORE else "state+0x28"
        want = {0x10: height, 0x18: "state+0x18 + 1, saturating", 0x20: "state+0x30", 0x10e8: 0, 0xdf0: "state+0x30",
                0xef8: "state+0x30", 0x3e28: 0, 0x3ee0: 0, 0x39b0: 2}
        check(seen[function] == want, f"block of {function:#x}: {seen[function]}")
    # There, r15 is the requested height, which was just compared with the loaded one.
    for at, text in [(0x3c128ca, "mov rax, qword ptr [r12 + 0x28]"), (0x3c128d4, "cmp rax, r15")]:
        ins = code[RESTORE].get(at)
        check(ins is not None and f"{ins.mnemonic} {ins.op_str}" == text, f"instruction {at:#x}")
    for function, pins in CONDITION.items():
        for at, text, to in pins:
            ins = code[function].get(at)
            check(ins is not None, f"instruction {at:#x}")
            check(f"{ins.mnemonic} {ins.op_str}" == text if to is None else ins.mnemonic == text and target(img, ins) == to, f"condition {at:#x}")
    for function, at, text in TEXTS:
        ins = code[function][at]
        check(ins.mnemonic == "lea" and img.read(img.rip_target(ins, ins.operands[1]), len(text)) == text, f"text {at:#x}")
    refs = img.refs_many(list(CALLERS))
    for function, sites in CALLERS.items():
        check({at for kind, at, _ in refs[function] if kind != "word"} == sites, f"callers of {function:#x}")
    return dict(blocks={hex(f): {hex(k): v for k, v in sorted(s.items())} for f, s in seen.items()},
                callers={hex(f): sorted(map(hex, s)) for f, s in CALLERS.items()})


# (instruction, its bytes, new bytes, error, what it stands for)
CONTROLS = [
    (0x2addb82, "488b4b28", "488b4b30", "block of", "the round in place of the height"),
    (0x2cc1c75, "48ffc0", "48ffc8", "block of", "a lower version"),
    (0x2adda17, "0f8541020000", "0f8441020000", "condition 0x2adda17", "every other height"),
    (0x2cc1aa6, "83b8e810000001", "83b8e810000000", "condition 0x2cc1aa6", "a state without a freeze height"),
    (0x3c128d4, "4c39f8", "4c39f9", "instruction 0x3c128d4", "another comparison"),
]


def main():
    data = (HERE.parents[2]/"artifacts/node/115/hl-node").read_bytes()
    img = L.Image(data)
    record = verify(img)
    record["controls"] = []
    for at, old, new, error, what in CONTROLS:
        where = img.off(at)
        check(data[where:where+len(old)//2].hex() == old, f"control {at:#x} {data[where:where+8].hex()}")
        changed = data[:where]+bytes.fromhex(new)+data[where+len(new)//2:]
        try:
            verify(L.Image(changed, check_digest=False))
        except ValueError as failure:
            check(str(failure).startswith(error), f"control {at:#x}: {failure}")
        else:
            raise ValueError(f"insensitive {at:#x}")
        record["controls"].append(dict(va=hex(at), what=what, rejected=error))
    print(json.dumps(record, indent=1, sort_keys=True))


if __name__ == "__main__":
    main()
