"""RE-009. Trace metadata probes and argument-cache reads around marker discovery."""
import argparse
import json
from pathlib import Path
import sys

import capstone as cs

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-009-node115-db-shard-guards"))
from verify import SHA256, at, load_image, require, sha

DIR, FILE, OWNER, EXACT, SCAN = 0x1500a60, 0x1500d20, 0x1696780, 0x4468c20, 0x4468e30
CACHE, STATE, ONCE = 0x64f01c0, 0x64f01d8, 0x64df9f0
META, IS_DIR, IS_FILE, LIST, NORMALIZE = 0x64e0930, 0x64e0928, 0x64e0950, 0x64e0968, 0x64e1208
SLOTS = {CACHE: 0x1568de0, ONCE: 0x5c87d50, META: 0x5c9c810, IS_DIR: DIR, IS_FILE: FILE,
         LIST: 0x1501290, NORMALIZE: 0x15623e0}
READS = {
    DIR: [0x1500b09], FILE: [0x1500dc9], OWNER: [0x169678c], EXACT: [0x4468c34, 0x4468c68],
    SCAN: [0x4469394, 0x446939e, 0x4469473],
    0x25d3f20: [0x25d3f3c, 0x25d408f, 0x25d44be, 0x25d44c8, 0x25d4590],
    0x59ffa30: [0x59ffa4c, 0x59ffb9f, 0x59fffce, 0x59fffd8, 0x5a000a0],
}


def trace(base, ins):
    refs = {}
    for pc, i in ins.items():
        if "[rip" in i.op_str:
            refs.setdefault(pc+i.size+i.disp, []).append(pc)
    observed = [pc for pc in refs[STATE] if ins[pc].mnemonic == "mov"]
    require(observed == READS[base], "state observations")
    require(len(refs[ONCE]) == len(refs[CACHE]) == len(observed), "cold initialization sites")
    for pc in observed:
        require(ins[pc].op_str.startswith("eax, dword") and ins[pc+6].op_str == "eax, eax",
                "state read and test")

    def op(pc, text):
        i = ins[pc]
        require(i.mnemonic+" "+i.op_str == text, f"{pc:#x} {text}")

    def branch(pc, dest, mnemonic="je"):
        op(pc, f"{mnemonic} {dest:#x}")

    if base in (DIR, FILE):
        require(refs[META] == [base+0x1d, base+0x92], "metadata call pair")
        for pc in refs[META]:
            require(ins[pc].mnemonic == "call", "metadata dispatch")
            op(pc+6, "cmp dword ptr [rsp + 0x10], 2")
        branch(base+0x28, base+0x45, "jne")
        branch(base+0x43, base+0x6b, "jmp")
        op(base+0x73, "call 0x150c590")
        op(base+0x78, "xor eax, eax")
        branch(base+0x9d, base+0xba, "jne")
        branch(base+0xb8, base+0x73, "jmp")
        op(base+0xba, "mov eax, 0xf000")
        op(base+0xbf, "and eax, dword ptr [rsp + 0x48]")
        op(base+0xc3, "cmp eax, 0x4000" if base == DIR else "cmp eax, 0x8000")
        op(base+0xc8, "sete al")
    elif base == EXACT:
        op(0x4468c51, "call 0x4468e30")
        branch(0x4468c66, 0x4468c83, "jno")
        op(0x4468cca, "cmp qword ptr [rbp - 8], r12")
    elif base != OWNER:
        full = base == SCAN
        directory, = refs[IS_DIR]
        listing, = refs[LIST]
        normalize, = refs[NORMALIZE]
        first, second = refs[IS_FILE]
        reject, again, success = observed[-3:]
        require(directory < listing < normalize < first < second < reject < again < success, "scan order")
        op(normalize-3, "xor r8d, r8d")
        op(first+6, "test al, al")
        branch(first+8, first+0x21)
        accepted = second + (0x23 if full else 0x2d)
        branch(first+0x12, accepted)
        branch(first+0x1f, accepted, "jmp")
        op(second-0x17, "mov esi, 2")
        op(second-0x12, "call 0x1696b90")
        op(second+6, "mov r12d, eax")
        op(second+0x1e, "test r12b, r12b")
        branch(accepted-2, reject)
        branch(success-2, success+(0x3d if full else 0x40))
        if not full:
            require(observed[0] < directory < listing < observed[1] < normalize, "exact error read")
    return dict(state=observed, operands={hex(k): refs[k] for k in SLOTS if k in refs})


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    im = load_image()
    rel = im.relative()
    require(all(rel[a] == b for a, b in SLOTS.items()), "slot bindings")
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    md.detail = True
    records = []
    for base in READS:
        _, end = im.exact_fde(base)
        data = at(im, base, end-base)
        ins = {i.address: i for i in md.disasm(data, base)}
        require(sum(i.size for i in ins.values()) == len(data), "full decode")
        checks = trace(base, ins)
        for pc in checks["state"]:
            raw = bytearray(ins[pc].bytes)
            raw[ins[pc].disp_offset] ^= 8
            replacement, = md.disasm(bytes(raw), pc)
            try:
                trace(base, ins | {pc: replacement})
            except (KeyError, ValueError):
                pass
            else:
                raise ValueError("accepted redirected state word")
        print(hex(base), len(data), len(ins), "state reads", len(checks["state"]))
        records.append(dict(start=base, end=end, instructions=len(ins), sha256=sha(data), **checks))
    result = dict(target_sha256=SHA256, slots={hex(a): b for a,b in SLOTS.items()}, records=records)
    text = json.dumps(result, indent=2, sort_keys=True)+"\n"
    report = HERE / "trace.json"
    if args.write:
        report.write_text(text)
    require(report.read_text() == text, "record drift")
    print(SHA256, "Capstone", cs.__version__, "redirected state-word controls passed")


if __name__ == "__main__":
    main()
