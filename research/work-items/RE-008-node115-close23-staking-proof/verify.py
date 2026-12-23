"""Static signer allocation closure for Linux #115."""
import io
import json
import runpy
import struct
import subprocess
from pathlib import Path

import capstone
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
OLD = HERE.parent / "RE-008-staking-signer-rows-3dbfff0"
signer = runpy.run_path(str(OLD / "census.py"))
lib = signer["lib"]
check = lib.check
up, original = [(OLD / k).read_text() for k in ("bridge.rs", "probe.rs")]
marker = "    #[inline]\n    unsafe fn dealloc"
down = original.replace(marker, (HERE / "realloc.rs").read_text() + marker)
rust = ["rustc", "+1.95.0"]
sysroot = subprocess.check_output(rust + ["--print", "sysroot"], text=True).strip()
remap = "--remap-path-prefix=" + sysroot + "/lib/rustlib/src/rust=/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860"
lib.UP.append(remap)
lib.DOWN.append(remap)
node = lib.Node()
frames = {r["start"]: r for r in lib.frames_of(node.data)[1]}
check(lib.sha(node.data) == lib.NODE, "node")
check(lib.sha(up.encode()) == "99a719df444d48e907636f1fa0e6528bda9ad72e2fbd3659ccf44578772eb33d"
      and lib.sha(original.encode()) == "b8e6a3abfa6cb8f0d9f6a8167543855a14f6ad4a6d3039c4a815cfc8836e9dd8",
      "signer inputs")
MAP, COL, SHRINK = signer["MAP"], signer["COL"], signer["SHRINK"]
GUARD, GROW = 0x4520530, 0x43bd550
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True


def calls(start):
    data = node.read(start, frames[start]["end"] - start)
    ins = {i.address: i for i in md.disasm(data, start)}
    check(sum(i.size for i in ins.values()) == len(data), "decode")
    todo, seen, edges = [start], set(), {}
    while todo:
        pc = todo.pop()
        if pc in seen:
            continue
        seen.add(pc)
        i = ins[pc]
        if i.mnemonic in ("ret", "ud2", "int3"):
            continue
        if i.group(capstone.CS_GRP_JUMP):
            check(i.operands[0].type == capstone.x86.X86_OP_IMM, "indirect branch")
            dst = i.operands[0].imm
            if dst in ins:
                todo.append(dst)
            if i.mnemonic == "jmp":
                continue
        if i.mnemonic == "call" and i.bytes[0] == 0xe8:
            edges[pc] = i.operands[0].imm
        if pc + i.size in ins:
            todo.append(pc + i.size)
    return edges


def imports():
    elf = ELFFile(io.BytesIO(node.data))
    symbols = elf.get_section_by_name(".dynsym")
    result = {}
    for section, kind in ((".rela.dyn", 6), (".rela.plt", 7)):
        for r in elf.get_section_by_name(section).iter_relocations():
            if r["r_info_type"] != kind:
                continue
            name = symbols.get_symbol(r["r_info_sym"]).name
            if (kind == 6 and name in ("memcpy", "memmove")) or (kind == 7 and name == "_Unwind_Resume"):
                check(name not in result and r["r_addend"] == 0, "import")
                result[name] = r["r_offset"]
    plt = lib.RESUME
    check(node.read(plt, 6) == b"\xff\x25" + struct.pack("<i", result["_Unwind_Resume"]-plt-6),
          "resume PLT")
    print("dynamic", {k: hex(v) for k, v in result.items()})
    return result


def peer(fn, start):
    # Resolve GOT bindings in a disjoint instance. No destination from the
    # signer helper under test enters this calculation.
    raw = fn[3].data()
    check(frames[start]["end"] == start + len(raw), "peer extent")
    data = node.read(start, len(raw))
    refs = lib.fields(fn)
    slots = []
    for r in refs:
        p = r["offset"]
        check(r["kind"] == 9 and raw[p-2:p] == b"\xff\x15", "peer GOT")
        slots.append(start + p + 4 + struct.unpack_from("<i", data, p)[0])
    check(lib.place(raw, start, len(raw), refs, slots) == data, "peer instructions")
    lib.cfi(node, frames[start], fn)
    return slots


def children(pair):
    fs, _ = pair
    root = signer["root"](fs)

    def child(fn, index):
        return lib.follow(fs, fn, lib.fields(fn)[index])

    shrink = child(root, 3)
    reserve = child(child(root, 0), 9)
    return shrink, child(shrink, -2), child(reserve, 1)


def verify(pair):
    shrink, guard, grow = children(pair)
    dyn = imports()
    copy, move = dyn["memcpy"], dyn["memmove"]
    rx, re, mx, ma = peer(grow, 0x141af60)
    # Same stride, distinct cleanup call. Compare all other fields against
    # the selected bindings, including its error and free services.
    err, free = lib.ERR, lib.FREE
    slots = {rx: 0x635a790, re: 0x635a7a0, mx: 0x63577f0, ma: 0x6355830,
             err: 0x141e264, free: 0x635de30}
    check(len(slots) == 6 and ma == lib.MALLOC, "service slots")
    for slot, value in slots.items():
        check(node.relative(slot) == value, "relative")
    print("relative", {hex(k): hex(v) for k, v in slots.items()})
    lib.SLOTS.update(slots)
    lib.NAMES.update({rx: "_rjem_rallocx", re: "_rjem_realloc", mx: "_rjem_mallocx",
                      GUARD: "shrink_to..Guard", 0x4521cc0: "shrink_to..Guard"})
    plan = [copy, copy, move, re, err, free, GUARD, lib.RESUME]
    lib.PLAN.update({SHRINK: plan, GUARD: [move, copy], 0x4521cc0: [move, copy], GROW: [rx, re, mx, ma],
                     0x4563a70: plan[:6] + [0x4521cc0, lib.RESUME]})
    lib.compare(node, frames, 0x4563a70, shrink)
    lib.compare(node, frames, 0x4521cc0, guard)
    outer = calls(0x4224b30)
    eligibility = outer[0x4224d7a]
    check(outer[0x42254aa] == MAP and eligibility == 0x3bcc5b0, "snapshot branches")
    other = calls(eligibility)
    check(other[0x3bcc5e7] == 0x3d5d540 and other[0x3bcc680] == SHRINK, "eligibility")
    check(calls(MAP)[MAP+0xd9] == SHRINK and calls(MAP)[MAP+0x40] == COL, "signer map")
    check(lib.RESERVE in calls(COL).values() and GROW in calls(lib.RESERVE).values(), "growth")
    matches, gaps, _, _ = signer["run"](node, frames, pair)
    matches[hex(GUARD)] = lib.compare(node, frames, GUARD, guard)
    check(set(gaps) == {"0x3905690"} and len(matches) == 13, "comparison set")
    gap = gaps["0x3905690"]
    print("dying_next unmatched", len(gap["raw"])//2, len(gap["target"])//2,
          "non-field differences", len(gap["non_field_differences"]))
    print("reachable", hex(eligibility), "and", hex(MAP), "share", hex(SHRINK),
          "collector", hex(COL), "via", hex(lib.RESERVE), "to", hex(GROW))
    for key, rec in matches.items():
        print(key, rec["raw_equal"], rec["end"]-rec["start"], len(rec["relocations"]),
              "LSDA", len(rec["unwind"]["lsda"])//2, "CFI nops", rec["unwind"]["extra_nops"])
    for a in (SHRINK, GUARD, GROW):
        row = matches[hex(a)]
        print(hex(a), row["raw"])
        print(json.dumps(row["relocations"], sort_keys=True, separators=(",", ":")))
    # A real same-shape guard would pass a masked comparison.
    wrong = lib.PLAN[0x4563a70]
    raw = shrink[3].data()
    check(lib.place(raw, SHRINK, len(raw), lib.fields(shrink), wrong) != node.read(SHRINK, len(raw)),
          "peer guard substituted")
    corrupt = bytearray(raw)
    corrupt[lib.fields(shrink)[3]["offset"]] ^= 1
    try:
        lib.place(corrupt, SHRINK, len(raw), lib.fields(shrink), plan)
    except ValueError as exc:
        check(str(exc) == "field", "unexpected rejection")
    else:
        raise ValueError("corrupt realloc field accepted")
    print("wrong guard and corrupt realloc RELA input rejected; byte, destination and extent controls passed")
    return matches


print(lib.NODE, subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip())
print(" ".join(lib.UP).replace(sysroot, "$SYSROOT"))
print(" ".join(lib.DOWN).replace(sysroot, "$SYSROOT"))
base = children(lib.build(up, original))
sizes = [len(fn[3].data()) for fn in (base[0], base[2])]
check(sizes == [357, 349], "default realloc control")
print("default realloc shrink/grow", sizes)
verify(lib.build(up, down))
