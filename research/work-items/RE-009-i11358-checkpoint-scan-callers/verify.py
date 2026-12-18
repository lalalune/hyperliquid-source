"""RE-009 #11358. Resolve the callers of all three checkpoint scans in the static #115 ELF."""
import bisect
import hashlib
import struct
import sys
from pathlib import Path

import capstone

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))
from elf_index import sections
from fde_extents import eh_frame_records

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TARGET = ROOT / "artifacts/node/115/hl-node"
# Full .eh_frame extents, including the maintenance dispatcher and state path builder.
ENDS = {
    0x25d3f20: 0x25d4cab, 0x4468e30: 0x44699c0, 0x59ffa30: 0x5a007bb,
    0x2adce40: 0x2ae00f8, 0x2cc1120: 0x2cc971b, 0x56467d0: 0x56471a8,
    0x38c40f0: 0x38c51ee, 0x38c51f0: 0x38c56e4, 0x38c56f0: 0x38c6589,
    0x3915d30: 0x391601f, 0x4468c20: 0x4468e26, 0x4d98c40: 0x4d98f80,
    0x2c7d5f0: 0x2c7d751, 0x26a3610: 0x26a392c,
}
# Numeric provider, global marker, typed path, typed marker.
SCANS = {
    0x4468e30: (0x4468ff1, 0x44692a6, 0x44692f6, 0x4469308),
    0x25d3f20: (0x25d410d, 0x25d43c6, 0x25d4416, 0x25d4428),
    0x59ffa30: (0x59ffc1d, 0x59ffed6, 0x59fff26, 0x59fff38),
}
# (containing FDE, direct call VA) -> callee.
CALLERS = {
    (0x38c40f0, 0x38c42bb): 0x4468e30, (0x38c51f0, 0x38c5217): 0x4468e30,
    (0x38c56f0, 0x38c5908): 0x4468e30, (0x3915d30, 0x3915d6d): 0x4468e30,
    (0x4468c20, 0x4468c51): 0x4468e30, (0x2adce40, 0x2add106): 0x25d3f20,
    (0x2cc1120, 0x2cc15de): 0x25d3f20, (0x56467d0, 0x5646a27): 0x59ffa30,
}
SLOTS = {
    0x64e1208: 0x15623e0, 0x64e0950: 0x1500d20,
    0x64e9540: 0x38c40f0, 0x64e9548: 0x38c51f0, 0x64e9550: 0x38c56f0,
    0x64479d0: 0x605925, 0x644dae0: 0x60eb53, 0x64479e0: 0x44ac48, 0x644de70: 0x44ac48,
}
DATA = {
    0x605925: b"abci_state", 0x60eb53: b"abci_state", 0x60eb5d: b"rmp",
    0x64479d8: struct.pack("<Q", 10), 0x644dae8: struct.pack("<Q", 10),
    0x44ac48: b"node/src/local_abci_state.rs", 0x64479e8: struct.pack("<QII", 28, 32, 30),
    0x644de78: struct.pack("<QII", 28, 32, 30), 0x438f1d: b"/data/daily_evm_checkpoints/",
    0x44bb46: b"/CHECKPOINT_COMPLETE",
}
FACTS = {
    # Standalone scan appends a path and a height at stride 32, and returns a vector.
    0x44690dd: "shl rcx, 5", 0x44690e1: "mov qword ptr [rax + rcx], r12",
    0x44690ef: "mov qword ptr [rax + rcx + 0x18], r13", 0x44690f4: "inc r14",
    0x44690f7: "mov qword ptr [rsp + 0x78], r14", 0x4469481: "mov rax, qword ptr [rsp + 0x78]",
    0x4469486: "mov qword ptr [r12 + 0x10], rax", 0x446948b: "movups xmm0, xmmword ptr [rsp + 0x68]",
    0x4469490: "movups xmmword ptr [r12], xmm0",
    0x4469284: "lea rsi, [0x44bb44]", 0x25d43a4: "lea rsi, [0x44bb44]", 0x59ffeb4: "lea rsi, [0x44bb44]",
    # Three maintenance consumers and two requested-height comparisons.
    0x4d98c63: "je 0x4d98d51", 0x4d98d51: "mov esi, 0x64",
    0x4d98cab: "call [0x64e9540]", 0x4d98d59: "call [0x64e9548]", 0x4d98e7d: "call [0x64e9550]",
    0x38c4478: "lea rsi, [0x438f1b]", 0x38c529f: "call 0x3d5dab0", 0x38c615e: "call 0x3d5dca0",
    0x3915d44: "mov rbp, rdx", 0x3915df7: "cmp qword ptr [r13 + r12 + 0x18], rbp",
    0x3915dfc: "je 0x3915de0", 0x4468c2e: "mov r12, rdx", 0x4468cca: "cmp qword ptr [rbp - 8], r12",
    0x4468cce: "je 0x4468cb0",
    0x3915d9a: "shl rbx, 5", 0x4468c8b: "shl r13, 5",
    # Both inlined scans save the third argument, then compare it to row +24.
    0x25d3f31: "mov qword ptr [rsp + 0xe8], rdx", 0x25d4962: "mov rbp, qword ptr [rsp + 0xe8]",
    0x25d4979: "shl r14, 5", 0x5a00489: "shl r14, 5",
    0x25d49cf: "cmp qword ptr [rax - 8], rbp", 0x25d49d3: "je 0x25d49a0",
    0x59ffa41: "mov qword ptr [rsp + 0xe8], rdx", 0x5a00472: "mov rbp, qword ptr [rsp + 0xe8]",
    0x5a004df: "cmp qword ptr [rax - 8], rbp", 0x5a004e3: "je 0x5a004b0",
    0x56467ec: "mov r12, rdx", 0x564687a: "mov r14, r12", 0x56469fe: "mov rbx, qword ptr [r12 + 0x28]",
    0x5646a03: "mov rbp, r14", 0x5646a06: "cmp rbx, r14", 0x5646a09: "jne 0x5646b07",
    0x5646a24: "mov rdx, rbp",
    # Two different key descriptors, same state path builder and reader.
    0x2c7d60d: "cmp qword ptr [rsi + 8], 0xa", 0x2c7d617: "movabs rcx, 0x6174735f69636261",
    0x2c7d621: "xor rcx, qword ptr [rax]", 0x2c7d624: "movzx edx, word ptr [rax + 8]",
    0x2c7d628: "xor rdx, 0x6574", 0x2c7d631: "or rdx, rcx", 0x2c7d634: "lea rdx, [0x60eb5d]",
    0x2c7d642: "cmove rcx, rdx", 0x2c7d646: "setne al", 0x2c7d649: "add rax, 3",
    0x26a38aa: "call 0x1b44f30", 0x26a38af: "cmp byte ptr [rsp + 0x68], 9",
    0x2adcea7: "lea rsi, [0x64479d0]", 0x2adceb9: "call 0x2c7d5f0",
    0x2adcebe: "mov rbp, qword ptr [rsp + 0xe8]", 0x2adcec6: "mov r14, qword ptr [rsp + 0xf0]",
    0x2adcece: "mov rdi, rbp", 0x2adced1: "mov rsi, r14", 0x2adceda: "test al, al",
    0x2adcee9: "mov rdi, rbp", 0x2adceec: "mov rsi, r14",
    0x2adced4: "call [0x64e0950]", 0x2adcedc: "je 0x2add148", 0x2adcee2: "lea rdx, [0x64479e0]",
    0x2adceef: "call 0x26a3610", 0x2adcef4: "mov r14, rdx", 0x2adcef7: "test al, 1",
    0x2adcef9: "je 0x2add0e5", 0x2add0e5: "mov r15, qword ptr [r14 + 0x28]", 0x2add103: "mov rdx, r15",
    0x2cc1205: "lea rsi, [0x644dae0]", 0x2cc1217: "call 0x2c7d5f0",
    0x2cc121c: "mov rbx, qword ptr [rsp + 0xec8]", 0x2cc1224: "mov r14, qword ptr [rsp + 0xed0]",
    0x2cc122c: "mov rdi, rbx", 0x2cc122f: "mov rsi, r14", 0x2cc1238: "test al, al",
    0x2cc1243: "mov rdi, rbx", 0x2cc1246: "mov rsi, r14",
    0x2cc1232: "call [0x64e0950]", 0x2cc123a: "je 0x2cc1261", 0x2cc123c: "lea rdx, [0x644de70]",
    0x2cc1249: "call 0x26a3610", 0x2cc124e: "mov r15, rdx", 0x2cc1251: "test al, 1",
    0x2cc1253: "je 0x2cc15ba", 0x2cc15ba: "mov r14, qword ptr [r15 + 0x28]", 0x2cc15db: "mov rdx, r14",
}
for numeric, marker, typed, fallback in SCANS.values():
    FACTS.update({numeric - 3: "xor r8d, r8d", numeric: "call [0x64e1208]", marker: "call [0x64e0950]",
                  typed - 5: "mov esi, 2", typed: "call 0x1696b90", fallback: "call [0x64e0950]"})
for (_, site), dest in CALLERS.items():
    FACTS[site] = f"call {dest:#x}"


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def render(ins):
    # Resolve RIP-relative addresses, preserving the operand type and destination register.
    if "rip" in ins.op_str and ins.mnemonic in ("lea", "call"):
        dest = ins.address + ins.size + ins.disp
        left = ins.op_str.split(", ")[0] + ", " if ins.mnemonic == "lea" else ""
        return f"{ins.mnemonic} {left}[{dest:#x}]"
    return f"{ins.mnemonic} {ins.op_str}"


def observe():
    raw = TARGET.read_bytes()
    require(hashlib.sha256(raw).hexdigest() == SHA, "wrong target")
    print("Linux x86-64 #115", SHA, "Capstone", capstone.__version__)
    secs = sections(raw)
    text, = [s for s in secs if s["name"] == ".text" and s["flags"] & 4]
    base = text["address"]
    code = raw[text["offset"]:text["offset"] + text["size"]]
    rela, = [s for s in secs if s["name"] == ".rela.dyn"]
    entries = struct.iter_unpack("<QQq", raw[rela["offset"]:rela["offset"] + rela["size"]])
    slots = {va: add for va, info, add in entries if info == 8 and (va in SLOTS or add in SCANS)}
    data = {}
    for va, expected in DATA.items():
        s, = [s for s in secs if s["type"] != 8 and s["address"] and
              s["address"] <= va and va + len(expected) <= s["address"] + s["size"]]
        off = s["offset"] + va - s["address"]
        data[va] = raw[off:off + len(expected)]
    extents = {r["start"]: r["end"] for r in eh_frame_records(raw, secs)[1]}
    starts = sorted(extents)
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    instructions, boundaries = {}, {}
    for start, stop in ENDS.items():
        require(extents[start] == stop and base <= start < stop <= base + len(code), f"FDE {start:#x}")
        body = code[start-base:stop-base]
        decoded = list(md.disasm(body, start))
        require(sum(i.size for i in decoded) == len(body), f"decode {start:#x}")
        print(f"FDE {start:#x}..{stop:#x}", len(decoded), hashlib.sha256(body).hexdigest())
        boundaries[start] = {i.address for i in decoded}
        instructions.update({i.address: render(i) for i in decoded if i.address in FACTS})
        if start in SCANS:
            found = [i.address for i in decoded if render(i) == "call [0x64e0950]"]
            require(found == [SCANS[start][1], SCANS[start][3]], "marker probe count")

    # Search every byte, fail closed on an ambiguous new candidate, then check boundaries.
    calls = {}
    for opcode in (b"\xe8", b"\xe9"):
        pos = code.find(opcode)
        while 0 <= pos <= len(code) - 5:
            pc = base + pos
            dest = pc + 5 + struct.unpack_from("<i", code, pos + 1)[0]
            if dest in SCANS:
                start = starts[bisect.bisect_right(starts, pc) - 1]
                require(pc in boundaries.get(start, ()), f"unresolved candidate {pc:#x}")
                require(opcode == b"\xe8", f"unexpected jump {pc:#x}")
                calls[start, pc] = dest
            pos = code.find(opcode, pos + 1)
    return calls, slots, data, instructions


def check(calls, slots, data, instructions):
    require(calls == CALLERS, "direct scanner calls")
    require(slots == SLOTS, "relative slots")
    require(data == DATA, "path data")
    for va, expected in FACTS.items():
        require(instructions.get(va) == expected, f"{va:#x} expected {expected}, got {instructions.get(va)}")


if __name__ == "__main__":
    calls, slots, data, instructions = observe()
    check(calls, slots, data, instructions)
    for (start, pc), dest in calls.items():
        print(f"caller {start:#x} at {pc:#x} -> {dest:#x}")
    for va, value in slots.items():
        print(f"RELATIVE {va:#x} -> {value:#x}")
    for va, value in data.items():
        print(f"{va:#x} {value!r}")
    for va, value in sorted(instructions.items()):
        print(f"{va:#x} {value}")
    print(len(calls), "direct calls,", len(instructions), "instruction checks")
