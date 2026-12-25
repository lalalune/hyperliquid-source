"""Offline RE-007 #3916. Validate target basic blocks and compare Rust events."""
import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

sys.path.insert(0, "tools")
from fde_extents import eh_frame_records

PACKET = Path("research/work-items/RE-007-node115-new23-risk-523-proof")
CRATE = Path("src/node115-risk-adl-slice-drop")
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
LOOP, ENTRY, OUTER, FREE = 0x3da3bd0, 0x3d96a20, 0x446c200, 0x635de30
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def check(ok, reason):
    if not ok:
        raise ValueError(reason)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def target():
    data = Path("artifacts/node/115/hl-node").read_bytes()
    check(digest(data) == SHA, "node digest")
    elf = ELFFile(io.BytesIO(data))
    text = elf.get_section_by_name(".text")
    fdes = {r["start"]: r["end"] for r in eh_frame_records(data)[1]}

    def body(start, end):
        check(fdes[start] == end, "FDE extent")
        print(f"FDE {start:#x}..{end:#x}")
        pos = text["sh_offset"] + start - text["sh_addr"]
        return data[pos:pos + end - start]

    caller = body(OUTER, 0x4472001)
    ins = {i.address: i for i in md.disasm(caller, OUTER)}
    for addr in (0x44713ab, 0x44713b0, 0x44713b5, 0x44713bd, 0x44713c0,
                 0x44713c2, 0x44713c9, 0x44713cc, 0x44713ce):
        print(hex(addr), ins[addr].mnemonic, ins[addr].op_str)
    check(ins[0x44713b0].mnemonic == "call" and
          ins[0x44713b0].operands[0].imm == LOOP, "outer xref")
    loop = body(LOOP, 0x3da3c0c)
    for i in md.disasm(loop, LOOP):
        print(hex(i.address), (i.mnemonic + " " + i.op_str).rstrip())
        if i.address == LOOP + 35:
            check(i.mnemonic == "call" and i.operands[0].imm == ENTRY, "loop edge")
    entry = body(ENTRY, 0x3d96ad9)
    free = body(FREE, 0x635ded5)
    link = PACKET.parent / "RE-002-node115-jemalloc-source-link/linked-comparison.json"
    proof = json.loads(link.read_text())
    row, = [r for r in proof["records"] if r["start"] == FREE]
    check(proof["target_sha256"] == SHA and row["sha256"] == digest(free)
          and row["builds"][0]["symbol"] == "_rjem_sdallocx", "allocator peer")
    slot = 0x64df4a0
    rela, = [r for r in elf.get_section_by_name(".rela.dyn").iter_relocations()
             if r["r_offset"] == slot]
    check(rela["r_info"] == 8 and rela["r_addend"] == FREE, "allocator RELATIVE")
    print(f"R_X86_64_RELATIVE {slot:#x} -> {FREE:#x} _rjem_sdallocx", digest(free))
    return loop, entry


def blocks(raw, show=True):
    # Extract the two tag offsets and all four pointer/size pairs from
    # instruction operands. Require each skip edge to reach the next block.
    code = iter(md.disasm(raw, ENTRY))
    def take(op, args=None):
        i = next(code)
        if show:
            print(hex(i.address), (i.mnemonic + " " + i.op_str).rstrip())
        check(i.mnemonic == op and (args is None or i.op_str == args),
              f"unexpected {op} at {i.address:#x}")
        return i

    def load(reg, base):
        i = take("mov")
        d = i.disp
        check(i.op_str == f"{reg}, qword ptr [{base} + {d:#x}]", "load width/base")
        return d

    def restore():
        take("add", "rsp, 8")
        take("pop", "rbx")
        take("pop", "r14")

    take("push", "r14")
    take("push", "rbx")
    take("push", "rax")
    take("mov", "rbx, rdi")
    result = []
    for n, end in enumerate([0x2b, 0x59, 0x7d, 0xb1]):
        skip = hex(ENTRY + end)
        tag = None
        if n == 1:
            take("movabs", "r14, 0x8000000000000000")
        if n in (1, 3):
            cmp = take("cmp")
            tag = cmp.disp
            check(cmp.op_str == f"dword ptr [rbx + {tag:#x}], 2", "tag test")
            take("je", skip)
        size = load("rsi", "rbx" if n else "rdi")
        if n == 0:
            take("mov", "rax, rsi")
            take("neg", "rax")
            take("jo", skip)
            take("jae", skip)
        else:
            take("cmp", "rsi, r14")
            take("je", skip)
            take("test", "rsi, rsi")
            take("je", skip)
        ptr = load("rdi", "rbx")
        take("shl", "rsi, 5")
        take("xor", "edx, edx")
        if n == 3:
            restore()
        edge = take("jmp" if n == 3 else "call")
        check(edge.address + edge.size == ENTRY + end and
              edge.operands[0].mem.base == cs.x86.X86_REG_RIP and
              edge.address + edge.size + edge.disp == 0x64df4a0, "allocator edge")
        result.append((tag, size, ptr))
    restore()
    ret = take("ret")
    check(ret.address + ret.size == ENTRY + len(raw), "entry end")
    return result


def oracle(fields):
    # Fixture encoding in physical order, traversed in decoded block order.
    for case in range(1024):
        words = {48: 1 + ((case >> 8) & 1), 336: 1 + (case >> 9)}
        for j, off in enumerate([88, 184, 376, 472]):
            words[off] = [0, 2**63, 1, 17+j][case >> (2*j) & 3]
            words[off+8] = (4*case + j + 1)*4096
        for tag, count, pointer in fields:
            if tag is not None and words[tag] == 2:
                continue
            if words[count] not in (0, 2**63):
                yield f"release {words[pointer]} {words[count] << 5} 0"


def object_body(path, name, symbol, offsets):
    elf = ELFFile(io.BytesIO(path.read_bytes()))
    sec = elf.get_section_by_name(".text." + name)
    sym, = elf.get_section_by_name(".symtab").get_symbol_by_name(name)
    check(sym["st_size"] == sec.data_size and sym["st_value"] == 0, "symbol extent")
    rela = elf.get_section_by_name(".rela.text." + name)
    symbols = elf.get_section(rela["sh_link"])
    rows = [(r["r_offset"], r["r_info_type"], symbols.get_symbol(r["r_info_sym"]).name,
             r["r_addend"]) for r in rela.iter_relocations()]
    print(name, sec.data_size, sec.data().hex())
    print("RELA (offset,type,symbol,addend)", rows)
    check(rows == [(o, 4, symbol, -4) for o in offsets], "PLT32 fields")
    return sec.data()


def build(tmp, loop, entry, fields):
    def run(*cmd):
        print(" ".join(map(str, cmd)).replace(str(tmp), "WORK"))
        return subprocess.check_output(cmd, text=True, env=dict(os.environ, ADL_TRACE="1"))

    version = run("rustc", "+1.95.0", "--version").strip()
    print(version)
    args = ["--offline", "--locked", "-j2", "--release", "--manifest-path",
            CRATE / "Cargo.toml", "--target-dir", tmp]
    out = run("cargo", "+1.95.0", "test", *args, "--", "--nocapture")
    for line in out.splitlines():
        if line.startswith("test ") and line.endswith(" ... ok"):
            print(line)
    events = [v for v in out.splitlines() if v.startswith("release ")]
    check(len(events) == 1536 and events == list(oracle(fields)), "Rust trace")
    print("1024 entries, ordered events", len(events), digest("\n".join(events).encode()))
    flags = ["-C", "relocation-model=static"]
    run("cargo", "+1.95.0", "rustc", *args, "--lib", "--", "--emit=obj", *flags)
    obj, = (tmp / "release/deps").glob("*.o")
    src = object_body(obj, "drop_elements", "entry_drop", [36])
    check(len(src) == len(loop) and [i for i in range(len(src)) if src[i] != loop[i]]
          == [36, 37, 38, 39], "loop raw differences")
    print("loop 56/60 raw, differences 36..39, 56/56 outside RELA")
    run("rustc", "+1.95.0", "--edition=2021", "--crate-type=lib", "-O", "-C",
        "panic=abort", *flags, "--emit=obj", "--extern",
        f"node115_risk_adl_slice_drop={tmp}/release/libnode115_risk_adl_slice_drop.rlib",
        CRATE / "src/cleanup.rs", "-o", tmp / "entry.o")
    helper = object_body(tmp / "entry.o", "entry_drop", "_rjem_sdallocx",
                         [46, 115, 153, 203])
    print("entry positional raw equal", sum(x == y for x, y in zip(helper, entry)),
          "of", len(entry), "target bytes, extra source bytes", len(helper)-len(entry))
    check([helper[i-1] for i in (46, 115, 153, 203)] == [232, 232, 232, 233],
          "three calls and tail jump")


if __name__ == "__main__":
    print("RE-007 #3916", SHA, "python3", PACKET / "verify.py")
    print("capstone", cs.__version__, "pyelftools", elftools.__version__)
    loop, entry = target()
    fields = blocks(entry)
    print("decoded (tag, capacity, pointer)", fields)
    for pos, why in [(0x15, "jo"), (0x38, "tag test"), (0xad, "allocator edge")]:
        bad = bytearray(entry)
        bad[pos] ^= 1
        try:
            blocks(bytes(bad), False)
        except ValueError as exc:
            check(why in str(exc), "unexpected control rejection")
            print(f"rejected entry+{pos:#x} xor 1:", exc)
        else:
            raise ValueError("corruption accepted")
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        build(Path(tmp), loop, entry, fields)
    print("PASS")
