"""RE-008 #3926. Attribute the row held across the vector's grow_one call."""
from collections import Counter, defaultdict
import runpy
import sys
from pathlib import Path

import capstone
from capstone import x86

sys.path.insert(0, str(Path(__file__).resolve().parent))
from linked import ROOT, VECTOR, ROW, EACH, LIST, rel32, imported  # noqa: E402
from byte_progress import digest, load_registry, require  # noqa: E402

SCOPE = ROOT / "research/work-items/RE-005-i3907-serialization-dispatch-tables/verify.py"
RPC, RECORD = 0x4E05020, 0x5B56660


def instructions(image, start):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    n = image.frame(start)["range"]
    ops = list(md.disasm(image.body(start, n), start))
    require(sum(ins.size for ins in ops) == n, "incomplete FDE decode")
    return ops


def landing(image, start, pc):
    sites = [(start + pad, action) for a, n, pad, action in image.frame(start)["sites"]
             if start + a <= pc < start + a + n and pad]
    require(len(sites) == 1, "landing pad")
    return sites[0]


def ownership(image):
    ops = {op.address: op for a in (RPC, RECORD, VECTOR, ROW, EACH, LIST) for op in instructions(image, a)}
    evidence = {}
    # The two LEAs pass element callbacks via RDX. Follow the nested buffer
    # list as well as the outer Vec<Loaded> through their actual call sites.
    for pc, target in ((0x4E05081, RECORD), (0x5B56853, 0x4E05F10)):
        ins = ops[pc]
        require(ins.mnemonic == "lea" and ins.op_str.startswith("rdx, [rip") and
                pc + ins.size + ins.disp == target and target in image.fdes, "callback")
        evidence[hex(pc)] = f"lea rdx -> {target:#x}"
    for pc, expected in {
        0x4E05079: "cmp ecx, 1", 0x4E0507C: "jne 0x4e050ee", 0x4E0508D: "call 0x5824570",
        0x5B5668C: "call 0x5821020", 0x5B566FF: "call 0x59d5ea0", 0x5B56865: "call 0x5824c60",
        0x5B568B0: "mov edx, 0x178", 0x5B568BB: "mov edx, 0x190", 0x5B56924: "call 0x5b1fc50",
        0x5824581: "mov qword ptr [rsp + 0x28], rdx", 0x58245FE: "cmp r12, 0xa3d",
        0x5824660: "imul rdi, r14, 0x190", 0x582466C: "mov edx, 0x190",
        0x5824671: "lea rsi, [rsp + 0x1e8]", 0x5824679: "call rbx",
        0x582467B: "inc r14", 0x582467E: "mov qword ptr [rsp + 0x18], r14",
        0x58246AC: "lea rdi, [rsp + 0x58]", 0x58246B4: "call qword ptr [rsp + 0x28]",
        0x58246D7: "jo 0x582476e", 0x58246F4: "mov qword ptr [rsp + 0x1e8], r14",
        0x5824713: "cmp r14, qword ptr [rsp + 8]", 0x5824718: "jne 0x5824660",
        0x5824729: "jmp 0x5824660", 0x5824784: "lea rdi, [rsp + 8]", 0x5824789: "call 0x5b50990",
        0x582480A: "lea rdi, [rsp + 0x1e8]", 0x5824812: "call 0x57dbf80", 0x5824817: "jmp 0x5824824",
        0x5824824: "lea rdi, [rsp + 8]", 0x5824829: "call 0x57dd6f0",
        0x57DBFA4: "lea rdi, [rbx + 0x18]", 0x57DBFA8: "call 0x57e26f0",
        0x57DBFAD: "mov rax, qword ptr [rbx + 0x188]", 0x57DBFF9: "call r13",
        0x57DC033: "add rbx, 0x178", 0x57DC03D: "call 0x57e36f0", 0x57DC0A5: "call r13",
        0x5B5099D: "mov r13d, 0x190", 0x5B509D8: "lea rdi, [rbx - 0x178]",
        0x5B509DF: "call 0x5b1fc50", 0x5B509EB: "lea rdi, [rbx - 0x18]", 0x5B509EF: "call 0x5b231b0",
    }.items():
        ins = ops[pc]
        require(ins.mnemonic + " " + ins.op_str == expected, f"instruction {pc:#x}")
        evidence[hex(pc)] = expected
    require(rel32(image, VECTOR, 437) == 0x64EBB98 and image.slots[0x64EBB98] == "0x59633b0", "growth slot")
    for (va, pc), pair in {
        (VECTOR, 0x58246B4): (0x5824821, 0), (VECTOR, 0x5824723): (0x5824807, 0),
        (VECTOR, 0x5824789): (0x58247DE, 0), (VECTOR, 0x5824812): (0x5824819, 1),
        (VECTOR, 0x5824829): (0x5824836, 1), (ROW, 0x57DBFA8): (0x57DC030, 0),
        (ROW, 0x57DBFF9): (0x57DC04A, 0), (ROW, 0x57DC0A5): (0x57DC0AA, 1),
    }.items():
        require(landing(image, va, pc) == pair, "wrong landing pad")
    return evidence


def destinations(image):
    """Recheck the single-hop code references of the fixed 193-window scope."""
    inventory = runpy.run_path(str(SCOPE))["inventory"]()
    external = {imported(image, name, ".rela.dyn", 6): name for name in ("memcpy", "memcmp")}
    got = image.secs[".got"]
    uses, counts, slots, taken = defaultdict(list), Counter(), set(), set()
    for va, end in sorted(inventory.items()):
        require(va + image.frame(va)["range"] == end, "owner extent")
        for op in instructions(image, va):
            if any(arg.type == x86.X86_OP_MEM and arg.mem.base == x86.X86_REG_RIP for arg in op.operands):
                dest = op.address + op.size + op.disp
                if got["address"] <= dest < got["address"] + got["size"]:
                    slots.add(dest)
                    if dest not in image.slots:
                        require(dest in external, "unidentified import")
                        counts[external[dest]] += 1
                        continue
                    kind = "via_got"
                    dest = int(image.slots[dest], 16)
                elif dest in image.fdes:
                    kind = "address_taken"
                    taken.add(dest)
                else:
                    text = image.secs[".text"]
                    require(not text["address"] <= dest < text["address"] + text["size"], "non-FDE .text")
                    continue
            elif (op.group(capstone.CS_GRP_JUMP) or op.group(capstone.CS_GRP_CALL)) and (
                    op.operands[0].type == x86.X86_OP_IMM):
                dest = op.operands[0].imm
                if va <= dest < end:
                    continue
                if dest == 0x63F0A50:
                    counts["resume_plt"] += 1
                    continue
                kind = "direct"
            else:
                continue
            require(dest in image.fdes, "non-FDE destination")
            uses[dest].append((va, op.address, kind))
            counts[kind] += 1
    require(uses[ROW] == [(VECTOR, 0x5824812, "direct")], "row use")
    # The previous registration audit found one gap. Check all the other
    # full extents as well, even when this script runs before registration.
    current = {w["start"]: w for w in load_registry(ROOT)["windows"] if w["target"] == "node115"}
    for va in uses.keys() - {ROW}:
        w = current[va]
        length = image.frame(va)["range"]
        require(va + length == w["end"] and digest(image.body(va, length)) == w["target_body_sha256"],
                "other destination span")
    summary = dict(owners=len(inventory), unique_targets=len(uses), other_registered=len(uses)-1,
                   got_slots=len(slots), address_taken_targets=len(taken), **counts)
    return summary, {hex(a): [[hex(f), hex(pc), kind] for f, pc, kind in sites] for a, sites in sorted(uses.items())}
