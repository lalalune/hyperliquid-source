"""RE-009. Recheck the #115 copy, sidecar, touch and move paths offline."""
import argparse
import json
from pathlib import Path
import sys

import capstone as cs

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-009-node115-checkpoint-probes"))
from verify_probes import (SHA256, DIR, FILE, IS_DIR, IS_FILE, META, STATE,
                           at, load_image, require, sha, trace)

RESTORE, COPY, TOUCH, HASHES = 0x44681e0, 0x15028f0, 0x1505a50, 0x1505de0
HEIGHT, PARENT, WRITE, TEMP, MOVE = 0x422f320, 0x15020f0, 0x15024a0, 0x1502f90, 0x1502da0
SLOTS = {
    IS_DIR: (DIR, [0x1502178, 0x1502603, 0x1502920, 0x15029b7, 0x15030d9, 0x15031dc,
                   0x1505afa, 0x1505e96, 0x44682ad]),
    IS_FILE: (FILE, [0x1505a69, 0x1505e04, 0x4468494, 0x44685a6]),
    META: (0x5c9c810, [0x1502dcf]),
    0x64e0940: (0x5c8f4c0, [0x150219a, 0x1502625, 0x15029d9, 0x15030ff,
                           0x15031fe, 0x1505b1c, 0x1505eb8, 0x44682cf]),
    0x64dfca8: (0x16815e0, [0x1502153, 0x15025dc, 0x1502990, 0x15030b2,
                           0x15031b5, 0x1505ad7, 0x1505e6f]),
    0x64e09e0: (TOUCH, [0x446851e]),
    0x64e09e8: (WRITE, [0x1505b37, 0x422f532]),
    0x64e0a18: (COPY, [0x4468379, 0x44684dc, 0x4468700]),
    0x64e0a58: (HASHES, [0x446860a]),
    0x64e0028: (PARENT, [0x422f510]),
    0x64e0a00: (MOVE, [0x150264b]),
    0x64e09f0: (TEMP, [0x150252e]),
}
READS = [0x446827f, 0x4468546, 0x44687b4]
BRANCHES = {
    0x4468287: "jne 0x4468841", 0x44682b5: "jne 0x44682de", 0x44682d8: "jne 0x446897c",
    0x44682e9: "je 0x4468692", 0x4468382: "jne 0x446887c", 0x44684b4: "jne 0x4468643",
    0x44684ef: "jne 0x44688e6", 0x4468527: "je 0x4468531", 0x446854e: "jne 0x4468915",
    0x44685ae: "je 0x446862e", 0x4468613: "jne 0x4468950", 0x4468797: "je 0x44687a1",
    0x44687bc: "jne 0x44688ab", 0x1502928: "je 0x1502aeb", 0x1505a71: "je 0x1505a7a",
    0x1505a75: "jmp 0x1505b3d", 0x1505e0c: "je 0x1505f1a", 0x1502dda: "je 0x1502ebf",
    0x150215d: "je 0x1502169", 0x15025e7: "jne 0x150267e", 0x150299b: "jne 0x1502ac6",
    0x15030bd: "je 0x15030c9", 0x15031c0: "jne 0x150328f", 0x1505ae2: "jne 0x1505b4e",
    0x1505e7a: "je 0x1505e86",
}
ERRORS = [
    (0x1502b04, 0x438840, b"\x16copy_dir_with_options \xc0\0", 0x1502b24, 0x1502b50),
    (0x1505f33, 0x43fe7b, b"\x17copy_file: source file \xc0\x0e doesn't exist\0", 0x1505f53, 0x1505f7f),
    (0x1502f01, 0x446b0f, b"\x03mv \xc0\0", 0x1502f24, 0x1502f50),
]


def rip(ins):
    return ins.address + ins.size + ins.disp


def validate(image, code):
    rel = image.relative()
    calls = {slot: [] for slot in SLOTS}
    reads = []
    for pc in sorted(code):
        i = code[pc]
        if "[rip" not in i.op_str:
            continue
        if i.mnemonic == "call" and rip(i) in calls:
            calls[rip(i)].append(pc)
        if i.mnemonic == "mov" and rip(i) == STATE:
            reads.append(pc)
    require(reads == READS, "mode reads")
    for slot, (address, sites) in SLOTS.items():
        require(rel[slot] == address and calls[slot] == sites, f"call sites {slot:#x}")
    for pc in SLOTS[0x64dfca8][1]:
        check = code[pc+6]
        require(check.mnemonic == "cmp" and check.op_str.startswith("dword ptr [rsp")
                and check.op_str.endswith("], 1") and pc+6+check.size in BRANCHES, "UTF-8 tag")
    for pc, text in BRANCHES.items():
        require(code[pc].mnemonic + " " + code[pc].op_str == text, f"branch {pc:#x}")
    for site, data, raw, writer, call in ERRORS:
        require(rip(code[site]) == data and at(image, data, len(raw)) == raw, "format literal")
        require(rip(code[writer]) == 0x14ce760 and code[call].mnemonic == "call"
                and code[call].op_str == "0x14cbdd0", "bounded Display and anyhow")
    for pc in [0x15021b5, 0x1502638, 0x1502ae4, 0x1503116, 0x1503211,
               0x1505b62, 0x1505f0a, 0x4468984]:
        require(code[pc].mnemonic == "call" and code[pc].op_str == "0x1500b90", "parent error")
    require(code[0x446878f].op_str == hex(HEIGHT), "height publication")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    image = load_image()
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    md.detail = True
    code, bodies = {}, []
    for base in (DIR, FILE, RESTORE, COPY, TOUCH, HASHES, HEIGHT, PARENT, WRITE, TEMP, MOVE):
        end = image.exact_fde(base)[1]
        data = at(image, base, end-base)
        ins = {i.address: i for i in md.disasm(data, base)}
        require(sum(i.size for i in ins.values()) == len(data), "decode short")
        if base in (DIR, FILE):
            trace(base, ins)
        else:
            code.update(ins)
        bodies.append(dict(start=base, end=end, instructions=len(ins), sha256=sha(data)))
    validate(image, code)
    sites = READS + [pc for _, group in SLOTS.values() for pc in group] + list(BRANCHES)
    for pc in sites:
        original = code[pc]
        raw = bytearray(original.bytes)
        raw[original.imm_offset if pc in BRANCHES else original.disp_offset] ^= 8
        bad, = md.disasm(bytes(raw), pc)
        try:
            validate(image, code | {pc: bad})
        except ValueError:
            continue
        raise ValueError(f"accepted redirect {pc:#x}")
    result = dict(target_sha256=SHA256, bodies=bodies, slots={hex(k): v for k, v in SLOTS.items()},
                  branches={hex(k): v for k, v in BRANCHES.items()}, reads=READS)
    report = HERE / "trace.json"
    content = json.dumps(result, indent=2)+"\n"
    if args.write:
        report.write_text(content)
    require(report.read_text() == content, "trace drift")
    print(SHA256, "Capstone", cs.__version__, len(bodies), "full decodes",
          len(sites), "redirects rejected")


if __name__ == "__main__":
    main()
