"""Static #115 result stores versus the independent Rust implementation."""
import hashlib
import struct
import subprocess
import tempfile
from pathlib import Path

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile
from elftools.dwarf.callframe import CallFrameInfo, FDE

packet = Path(__file__).resolve().parent
target = Path("artifacts/node/115/hl-node")
digest = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def check(ok, reason):
    if not ok:
        raise ValueError(reason)


def decode(raw, start):
    ins = {i.address: i for i in md.disasm(raw, start)}
    check(sum(i.size for i in ins.values()) == len(raw), "incomplete decode")
    for i in ins.values():
        if i.group(cs.CS_GRP_JUMP) and i.operands[0].type == cs.CS_OP_IMM:
            if i.operands[0].imm not in ins:
                check(i.mnemonic == "jmp" and (i.address, i.operands[0].imm) in {
                    (0x36daf64, 0x36db3e0), (0x36dafb5, 0x36db3e0),
                    (0x36db021, 0x36dfe60), (0x36db12f, 0x36dfe60)}, "external branch")
                print(hex(i.address), i.mnemonic, i.op_str)
    return ins


def stores(ins):
    # Extract only the result writes. The two XMM sources correspond to
    # the two halves of the candidate staged at rsp+0x50 and rsp+0x60.
    plans = [[], [], []]
    for pc, i in ins.items():
        if not i.operands:
            continue
        dst = i.operands[0]
        if dst.type != cs.CS_OP_MEM or dst.mem.base != cs.x86.X86_REG_RBX:
            continue
        check(i.mnemonic in ("mov", "movups") and not dst.mem.index, "unexpected RBX use")
        src = i.operands[1]
        if src.type == cs.CS_OP_IMM:
            data = src.imm.to_bytes(dst.size, "little")
        else:
            off = {"xmm0": 0, "xmm1": 16}[i.reg_name(src.reg)]
            data = bytes(range(off, off + dst.size))
        group = 0 if pc < 0x36ca906 else 1 if pc == 0x36ca925 else 2
        plans[group].append((dst.mem.disp, data))
    return plans


def compare(ins, outputs):
    plans = stores(ins)
    expected = []
    for fill in (0xa5, 0x5a):
        for plan in plans:
            buf = bytearray([fill] * 34)
            for offset, data in plan:
                buf[offset:offset+len(data)] = data
            expected.append(buf.hex())
    check(expected == outputs, "result prefix mismatch")


def run(*args):
    return subprocess.check_output(args, text=True).strip()


print("RE-008 #3926", run("rustc", "+1.95.0", "-V"), cs.__version__, elftools.__version__)
with target.open("rb") as f:
    check(hashlib.file_digest(f, "sha256").hexdigest() == digest, "target")
    print(target, digest)
    elf = ELFFile(f)
    eh = elf.get_dwarf_info().eh_frame_sec
    cfi = CallFrameInfo(eh.stream, eh.size, eh.address, elf.get_dwarf_info().structs, True)

    def read(va, n):
        offset, = elf.address_offsets(va, n)
        f.seek(offset)
        return f.read(n)

    code = {}
    for addr, start, end in [(0xe02a20, 0x36ca5b0, 0x36ca93b),
                             (0x11375bc, 0x2760bc0, 0x27610ac),
                             (0xe06c3c, 0x37141b0, 0x371438a),
                             (0x11f3da0, 0x36dae30, 0x36db17a),
                             (0xecfbd0, 0x4551810, 0x455192b)]:
        entry = cfi._parse_entry_at(addr - eh.address)
        check(isinstance(entry, FDE) and entry["initial_location"] == start
              and entry["address_range"] == end-start, "FDE")
        raw = read(start, end-start)
        body = decode(raw, start)
        print(f"FDE {addr:x} [{start:x},{end:x}) {len(body)} instructions")
        code.update(body)
        if start == 0x36ca5b0:
            lookup, original = body, raw
        if start == 0x4551810:
            ring = raw
    call = code[0x2760dbb]
    slot = call.address + call.size + call.operands[0].mem.disp
    rel = [(r["r_info_type"], r["r_addend"]) for r in
           elf.get_section_by_name(".rela.dyn").iter_relocations() if r["r_offset"] == slot]
    check(slot == 0x64e6478 and rel == [(8, 0x36ca5b0)], "reverse xref")
    print(f"RELATIVE {slot:x} -> {rel[0][1]:x}")
    for a, b in [(0x2760daa, 0x2760dd6), (0x36ca5c3, 0x36ca5cb),
                 (0x36ca667, 0x36ca67e), (0x36ca6e1, 0x36ca6f3),
                 (0x36ca906, 0x36ca92d), (0x371426b, 0x371427a),
                 (0x37142bc, 0x37142d4), (0x36dae30, 0x36dae5d),
                 (0x36dafea, 0x36daff0)]:
        while a < b:
            i = code[a]
            print(f"{a:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}".rstrip())
            a += i.size
    table = 0x36dae54 + code[0x36dae4d].operands[1].mem.disp
    index = code[0x37142bc].operands[1].imm - 0x3d
    dest = table + struct.unpack("<i", read(table + index*4, 4))[0]
    check((table, index, dest) == (0x79b9c0, 94, 0x36dafea), "drop arm")
    print(f"table {table:x}[{index}] -> {dest:x}")

with tempfile.TemporaryDirectory(dir="work") as tmp:
    lib = Path(tmp) / "libnode115_vote_eligibility.rlib"
    exe = Path(tmp) / "probe"
    rust = ["rustc", "+1.95.0", "--edition=2024", "-O"]
    run(*rust, "--crate-name=node115_vote_eligibility", "--crate-type=lib",
        "src/node115-vote-eligibility/src/lib.rs", "-o", lib)
    run(*rust, packet/"probe.rs", "--extern", f"node115_vote_eligibility={lib}", "-o", exe)
    results = run(exe).splitlines()
    compare(lookup, results)
    print("Rust matched stores for two fills x history miss/address miss/hit")
    print(*results, sep="\n")
    mutated = bytearray(original)
    mutated[0x36ca6e6 - 0x36ca5b0 + 3] ^= 4  # +8 -> +12
    changed = decode(mutated, 0x36ca5b0)
    try:
        compare(changed, results)
    except ValueError as err:
        check(str(err) == "result prefix mismatch", "unexpected rejection")
        print("corrupt history zero-store offset rejected:", err)
    else:
        raise ValueError("mutant accepted")
    obj = Path(tmp)/"trial.o"
    run("rustc", "+1.95.0", "--crate-type=lib", "-O", "--emit=obj", packet/"trial.rs", "-o", obj)
    with obj.open("rb") as f:
        trial = ELFFile(f).get_section_by_name(".text.search").data()
    print("ring trial bytes", len(trial), "native", len(ring), "identical", trial == ring)
