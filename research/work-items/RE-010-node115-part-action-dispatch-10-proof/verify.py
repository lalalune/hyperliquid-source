"""Static #115 tag 26 placement and CFI comparison. Run from repository root."""
import hashlib
import io
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

import capstone
import elftools
from elftools.elf.elffile import ELFFile

sys.path.insert(0, "tools")
from fde_extents import eh_frame_records

HERE = Path(__file__).resolve().parent
SOURCE = HERE.parent / "RE-010-node115-name-stamp-532ebc0"
DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
CORE = 0x3c17590
ROUTER = 0x55faa80
PEERS = (0x23853b0, 0x532ec80)
MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
MD.detail = True


def check(condition, why):
    if not condition:
        raise ValueError(why)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def run(*args):
    return subprocess.check_output(args, text=True).strip()


def build(work, start, slot):
    flags = ["rustc", "+1.95.0", "-Copt-level=3", "-Coverflow-checks=yes",
             "--edition=2021", "-Ccodegen-units=16", "-Clto=thin", "--out-dir", work]
    run(*flags, "--crate-type=rlib", "--crate-name=ext", SOURCE / "ext.rs")
    run(*flags, "--extern", f"ext={work}/libext.rlib", "--crate-type=bin",
        "--crate-name=ns", "--emit=obj", "-Csave-temps", "-Awarnings", SOURCE / "main.rs")
    obj, = work.glob("ns.ns.*-cgu.0.rcgu.o")
    elf = ELFFile(io.BytesIO(obj.read_bytes()))
    code, = [s for s in elf.iter_sections() if s.name.startswith(".text.") and
             "18name_stamp_handler17h" in s.name]
    raw = code.data()
    rel = elf.get_section_by_name(".rela" + code.name)
    r, = rel.iter_relocations()
    helper = elf.get_section(rel["sh_link"]).get_symbol(r["r_info_sym"]).name
    check("3ext12set_name_ref17h" in helper and
          (r["r_offset"], r["r_info_type"], r["r_addend"]) == (75, 9, -4), "code RELA")
    print("object", code.name, raw.hex())
    print("RELA +75 R_X86_64_GOTPCREL", helper, "-4")
    frames = elf.get_section_by_name(".eh_frame").data()
    frel = elf.get_section_by_name(".rela.eh_frame")
    fr, = [x for x in frel.iter_relocations() if
           elf.get_section(frel["sh_link"]).get_symbol(x["r_info_sym"])["st_shndx"]
           == elf.get_section_index(code.name)]
    check((fr["r_offset"], fr["r_info_type"], fr["r_addend"]) == (32, 2, 0), "frame RELA")
    check(struct.unpack_from("<III", frames, 24) == (40, 28, 0), "object FDE")
    print("object CIE+FDE", frames[:68].hex(), "RELA +32 R_X86_64_PC32", code.name, "+0")
    script = work / "layout.ld"
    script.write_text(f"""SECTIONS {{
    .text {start:#x} : {{ KEEP(*(.text.*name_stamp_handler*)) }}
    .got {slot:#x} : {{ *(.got) }}
    /DISCARD/ : {{ *(.text*) *(.data*) *(.rodata*) *(.eh_frame*) }}
}}""")
    out = work / "window.so"
    run("ld", "-shared", "--gc-sections", "-T", script, *sorted(work.glob("ns.ns.*.rcgu.o")), "-o", out)
    linked = ELFFile(io.BytesIO(out.read_bytes()))
    text = linked.get_section_by_name(".text")
    dyn = linked.get_section_by_name(".rela.dyn")
    entry, = dyn.iter_relocations()
    check(text["sh_addr"] == start and (entry["r_offset"], entry["r_info_type"],
          entry["r_addend"]) == (slot, 6, 0) and
          linked.get_section(dyn["sh_link"]).get_symbol(entry["r_info_sym"]).name == helper,
          "linked GOT")
    print("ld .text", hex(start), text.data().hex())
    print("ld R_X86_64_GLOB_DAT", hex(slot), helper, "+0")
    return raw, text.data(), frames[:68]

def main():
    data = Path("artifacts/node/115/hl-node").read_bytes()
    check(sha(data) == DIGEST, "target digest")
    print("node115", DIGEST)
    print(run("rustc", "+1.95.0", "-V"), run("ld", "-v"), "capstone", capstone.__version__,
          "pyelftools", elftools.__version__)
    elf = ELFFile(io.BytesIO(data))
    sections = [s for s in elf.iter_sections() if s["sh_flags"] & 2 and s["sh_type"] != "SHT_NOBITS"]

    def read(va, n):
        s, = [s for s in sections if s["sh_addr"] <= va and va+n <= s["sh_addr"]+s["sh_size"]]
        p = va - s["sh_addr"] + s["sh_offset"]
        return data[p:p+n]

    _, rows = eh_frame_records(data)
    fdes = {r["start"]: r for r in rows}

    def decode(start, end):
        row = fdes[start]
        check(row["end"] == end, "FDE extent")
        body = read(start, end-start)
        ins = {i.address: i for i in MD.disasm(body, start)}
        check(sum(i.size for i in ins.values()) == len(body), "decode coverage")
        print("FDE", hex(row["fde"]), hex(start), hex(end), len(ins), "instructions", sha(body))
        return ins

    def show(i):
        print(f"{i.address:#x} {i.bytes.hex()} {i.mnemonic} {i.op_str}".rstrip())

    router = decode(ROUTER, 0x55fbb49)
    switch = [i for a, i in router.items() if 0x55faad8 <= a <= 0x55faaf9]
    for i in switch:
        show(i)
    check([i.mnemonic for i in switch] ==
          "mov sub mov cmovae lea movsxd add jmp".split() and
          switch[1].operands[1].imm + 26 == 0xa0, "tag normalization")
    lea = switch[4]
    table = lea.address + lea.size + lea.disp
    word = read(table+26*4, 4)
    call = router[0x55fb771]

    def route(w):
        arm = table + int.from_bytes(w, "little", signed=True)
        check(arm == 0x55fb74e and all(i.mnemonic in ("add", "mov", "movups", "movaps", "lea")
              for a, i in router.items() if arm <= a < call.address), "route")
        check(call.mnemonic == "call" and call.operands[0].type == capstone.CS_OP_IMM, "direct")
        return call.operands[0].imm

    start = route(word)
    print("table[26]", hex(table+104), word.hex())
    for a, i in router.items():
        if 0x55fb74e <= a <= call.address:
            show(i)
    slots = []
    for peer in PEERS:
        instructions = decode(peer, peer+181)
        edge, = [i for i in instructions.values() if i.mnemonic == "call"]
        show(edge)
        check(edge.operands[0].mem.base == capstone.x86.X86_REG_RIP, "peer call")
        slots.append(edge.address + edge.size + edge.disp)
    slot, = set(slots)
    rela = elf.get_section_by_name(".rela.dyn")
    n, = [n for n, r in enumerate(rela.iter_relocations()) if r["r_offset"] == slot]
    binding = read(rela["sh_addr"] + n*24, 24)

    def bind(b):
        check(struct.unpack("<QQq", b) == (slot, 8, CORE), "peer RELATIVE")

    bind(binding)
    print("target R_X86_64_RELATIVE", hex(slot), hex(CORE), binding.hex())
    core = decode(CORE, 0x3c17fb9)
    for a in (CORE+17, 0x3c176c9, 0x3c176ce, 0x3c177f5, 0x3c1784e,
              0x3c179fe, 0x3c17eca, 0x3c17f0f):
        show(core[a])
    with tempfile.TemporaryDirectory(dir="work") as temp:
        raw, linked, frame = build(Path(temp), start, slot)
    ins = decode(start, start+len(linked))
    for i in ins.values():
        show(i)
    # Traverse both conditional edges without running native instructions.
    paths = []
    reached = set()

    def walk(pc, visited, calls, result):
        check(pc in ins and pc not in visited, "CFG boundary")
        reached.add(pc)
        i = ins[pc]
        seen = visited | {pc}
        if i.mnemonic == "ret":
            paths.append((calls, result))
            return
        if i.mnemonic == "call":
            check(i.address + i.size + i.disp == slot, "caller slot")
            calls += 1
        if i.mnemonic == "mov" and i.op_str.startswith("byte ptr [rbx],"):
            result = i.operands[1].imm
        if i.group(capstone.CS_GRP_JUMP):
            walk(i.operands[0].imm, seen, calls, result)
            if i.mnemonic == "jmp":
                return
        walk(pc+i.size, seen, calls, result)

    walk(start, set(), 0, None)
    check(reached == set(ins) and sorted(paths) == [(0, 15), (1, 14), (1, 15)], "CFG paths")
    print("CFG (calls, result byte)", sorted(paths))
    body = read(start, len(linked))
    diffs = [j for j, (x, y) in enumerate(zip(raw, body)) if x != y]
    print("raw differences", diffs)
    check(len(raw) == len(linked) == 181 and diffs == [75, 76, 77, 78], "raw")

    def compare(candidate):
        check(candidate == linked, "linked body")

    compare(body)
    va = fdes[start]["fde"]
    target_frame = read(va, 44)

    def unwind(record):
        length, back, pc, size = struct.unpack_from("<IIiI", record)
        check(length == 40 and va+4-back == fdes[PEERS[1]]["cie"] and
              read(va+4-back, 24) == frame[:24] and va+8+pc == start and
              size == len(linked) and record[12:] == frame[36:], "unwind")

    unwind(target_frame)
    print("target FDE", target_frame.hex(), "raw differing offsets",
          [i for i, (a,b) in enumerate(zip(target_frame, frame[24:])) if a != b])
    print("PASS ld 181/181 unmasked, CIE 24/24, FDE length + range + augmentation/CFI 36/36, both pointers resolved")
    for name, fn, original, offset, error in [
        ("switch", route, word, 0, "route"),
        ("helper", bind, binding, 16, "peer RELATIVE"),
        ("CFA", unwind, target_frame, 21, "unwind"),
        ("start PC", unwind, target_frame, 8, "unwind"),
        ("CIE", unwind, target_frame, 4, "unwind"),
        ("length threshold", compare, body, 33, "linked body"),
        ("call displacement", compare, body, 75, "linked body"),
    ]:
        bad = bytearray(original)
        bad[offset] ^= 1
        try:
            fn(bytes(bad))
        except ValueError as exc:
            check(str(exc) == error, "wrong rejection")
            print("rejected", name, "+", offset, original[offset], "->", bad[offset])
        else:
            raise ValueError("accepted mutation " + name)


if __name__ == "__main__":
    main()
