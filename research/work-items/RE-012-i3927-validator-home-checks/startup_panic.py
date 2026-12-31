"""RE-012 #3927. What a panic of the wallet checks passes on its way from 0x24b7920 out of main. Read only."""
import importlib.util
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
SOURCE = HERE.parent/"RE-008-node115-link-staking-second-write-exits/verify.py"
spec = importlib.util.spec_from_file_location("link_staking_exits", SOURCE)
L = importlib.util.module_from_spec(spec)
spec.loader.exec_module(L)

# (callee, call, caller), from the checks to Rust main. 0x2ae548c is the call of run-validator.
FRAMES = [(0x24b7920, 0x2af0df0, 0x2af0660), (0x2af0660, 0x2aec151, 0x2aeaef0), (0x2aeaef0, 0x2ae548c, 0x2ae41e0),
          (0x2ae41e0, 0x2ae1a47, 0x2ae1690), (0x2ae1690, 0x2cd83a2, 0x2cd8370)]
DISPATCH, RESUME, DROP_RUNTIME = 0x2ae1690, 0x63f0a50, 0x2ae277c
# Instructions by function: the text, and the function behind a call or jump.
PINS = {
    0x2ae1690: [
        (0x2ae16cc, "mov esi, 1", None), (0x2ae16d1, "call", 0x5cf93f0),  # Builder::new(MultiThread)
        (0x2ae16f2, "call", 0x5cf9600), (0x2ae174e, "movaps xmmword ptr [rsp + 0xe0], xmm0", None),
        (0x2ae18cb, "cmp qword ptr [rsp + 0xe0], 1", None), (0x2ae18d9, "jne", 0x2ae1b0a),
        (0x2ae2774, "lea rdi, [rsp + 0xe0]", None), (DROP_RUNTIME, "call", 0x2ab7090)],
    0x5cf93f0: [(0x5cf93fc, "mov ebp, esi", None), (0x5cf948e, "mov byte ptr [rbx + 0xe4], bpl", None)],
    0x2ab7090: [(0x2ab7094, "mov rbx, rdi", None), (0x2ab7097, "call", 0x5cf2c40), (0x2ab70d5, "add rbx, 0x40", None),
                (0x2ab70d9, "mov rdi, rbx", None), (0x2ab70e3, "jmp", 0x2abbaf0)],
    # Tells the workers to stop. It does not wait.
    0x5cf2c40: [(0x5cf2c52, "cmp dword ptr [rbx], 1", None), (0x5cf2c69, "jmp", 0x5cfadf0)],
    0x5cfadf0: [(0x5cfae7b, "mov byte ptr [rbx + 0x138], 1", None), (0x5cfaec8, "call", 0x5ce3580)],
    # The blocking pool, which also holds the threads of the workers. 1,000,000,000 ns is Option::None.
    0x2abbaf0: [(0x2abbaf8, "mov edx, 0x3b9aca00", None), (0x2abbafd, "call", 0x5cf3fe0)],
    0x5cf3fe0: [(0x5cf3ff1, "mov ebp, edx", None), (0x5cf405d, "mov byte ptr [r13 + 0xc4], 1", None),
                (0x5cf414c, "mov edx, ebp", None), (0x5cf414e, "call", 0x5cf6a90), (0x5cf4321, "call", 0x5cf7550)],
    0x5cf6a90: [(0x5cf6a9a, "cmp edx, 0x3b9aca00", None), (0x5cf6aa0, "jne", 0x5cf6af5),
                (0x5cf6ad8, "cmp byte ptr fs:[r14 + 0x46], 2", None), (0x5cf6aec, "call", 0x5cfd6a0)],
}


def check(ok, what):
    if not ok:
        raise ValueError(what)


def target(img, ins):
    """The function or address that a call or jump goes to, through a relocated slot too."""
    op = ins.operands[0]
    if op.type == L.X86_OP_IMM:
        return op.imm
    if op.type == L.X86_OP_MEM and op.mem.base == L.X86_REG_RIP:
        slot = img.slot(ins.address+ins.size+op.mem.disp)
        return slot[1] if slot and slot[0] == "RELATIVE" else None
    return None


def reaches(img, start, goal, avoid):
    """Whether normal flow in the dispatcher gets from `start` to a call of `goal` without `avoid`."""
    code = {i.address:i for i in img.insns(DISPATCH)}
    todo, seen = [start], set()
    while todo:
        at = todo.pop()
        if at in seen or at not in code or at == avoid:
            continue
        seen.add(at)
        ins = code[at]
        if ins.mnemonic == "call" and target(img, ins) == goal:
            return True
        if ins.mnemonic.startswith("j"):
            check(ins.operands[0].type == L.X86_OP_IMM, f"indirect jump {at:#x}")
            todo.append(ins.operands[0].imm)
        if ins.mnemonic not in ("jmp", "ud2", "ret"):
            todo.append(at+ins.size)
    return False


def verify(img):
    pads = []
    for callee, site, caller in FRAMES:
        fde = img.fde_at(site)
        code = {i.address:i for i in img.insns(caller)}
        check(fde["start"] == caller and target(img, code[site]) == callee, f"call {site:#x}")
        kind, pad, _ = img.row_class(fde, site+code[site].size)
        check(kind == ("no-lsda" if caller == 0x2cd8370 else "cleanup"), f"catch at {site:#x}")
        pads.append(pad)
    for function, pins in PINS.items():
        code = {i.address:i for i in img.insns(function)}
        for at, text, to in pins:
            ins = code.get(at)
            check(ins is not None, f"instruction {at:#x}")
            if to is None:
                check(f"{ins.mnemonic} {ins.op_str}" == text, f"instruction {at:#x}")
            else:
                check(ins.mnemonic == text and target(img, ins) == to, f"target {at:#x}")
    pad = pads[FRAMES.index((0x2ae41e0, 0x2ae1a47, DISPATCH))]
    check(reaches(img, pad, RESUME, None), "unwinding goes on")
    check(not reaches(img, pad, RESUME, DROP_RUNTIME), "a way around the drop of the runtime")
    return dict(frames=[[hex(v) for v in row] for row in FRAMES], landing_pads=[hex(p) for p in pads],
                pins=sum(map(len, PINS.values())))


CONTROLS = [
    (0x2ae16cc, "be01000000", "be00000000", "instruction 0x2ae16cc", "a current-thread runtime"),
    (0x2abbaf8, "ba00ca9a3b", "ba00ca9a3a", "instruction 0x2abbaf8", "a timeout for the blocking pool"),
    (0x2ae25b8, "740e488dbc", "e9e1010000", "a way around the drop of the runtime", "a jump past the drop of the runtime"),
]


def main():
    data = (HERE.parents[2]/"artifacts/node/115/hl-node").read_bytes()
    record = verify(L.Image(data))
    record["controls"] = []
    for at, old, new, error, what in CONTROLS:
        where = L.Image.off(L.Image(data), at)
        check(data[where:where+5].hex() == old, f"control {at:#x}")
        changed = data[:where]+bytes.fromhex(new)+data[where+5:]
        try:
            verify(L.Image(changed, check_digest=False))
        except ValueError as failure:
            check(str(failure) == error, f"control {at:#x}: {failure}")
        else:
            raise ValueError(f"insensitive {at:#x}")
        record["controls"].append(dict(va=hex(at), what=what, rejected=error))
    print(json.dumps(record, indent=1, sort_keys=True))


if __name__ == "__main__":
    main()
