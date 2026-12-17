"""RE-010 #3919. Run from repository root. Only the rebuilt Rust is compiled."""
import hashlib
from pathlib import Path
import struct
import subprocess
import tempfile

import capstone as cs
import elftools
from elftools.dwarf.callframe import CallFrameInfo
from elftools.elf.elffile import ELFFile

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
NODE = Path("artifacts/node/115/hl-node")
START, SIDE = 0x3c049a0, 0x46dfab0
GOT = 0x64e69e8
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def check(ok, why):
    if not ok:
        raise ValueError(why)


def extent(addr, size):
    entry = frames._parse_entry_at(records[addr] - eh.address)
    check((entry["initial_location"], entry["address_range"]) == (addr, size), "FDE")
    data = node.stream
    data.seek(text["sh_offset"] + addr - text["sh_addr"])
    body = data.read(size)
    print(f"FDE {records[addr]:#x} covers {addr:#x}..{addr+size:#x}")
    return body


def show(i):
    print(f"{i.address:x} {i.bytes.hex():16} {i.mnemonic} {i.op_str}".rstrip())


def callers():
    rela = node.get_section_by_name(".rela.dyn")
    check((GOT, 8, START) in struct.iter_unpack("<QQq", rela.data()), "GOT RELATIVE")
    print(f"R_X86_64_RELATIVE {GOT:#x} -> {START:#x}")
    for start in (0x283b5b0, 0x567c830, 0x567d220):
        body = extent(start, 2541)
        site = start + 0x1b6
        block = list(md.disasm(body[0x1a9:0x1d6], site - 13))
        call = next(i for i in block if i.address == site)
        check(call.bytes[:2] == b"\xff\x15" and site + 6 + call.disp == GOT, "xref")
        check([i.mnemonic for i in block[3:9]] == ["call", "cmp", "jne", "mov", "mov", "mov"]
              and block[4].op_str == "byte ptr [rsp + 0x20], 1"
              and block[5].operands[0].imm == start + 0x8f2
              and block[7].op_str == "word ptr [rax + 0x10], 0x193"
              and block[8].op_str == "byte ptr [rax + 0x12], 8", "caller error path")
        for i in block[3:9]:
            show(i)


def extract(obj, name):
    section, = [s for s in obj.iter_sections() if s.name.startswith(".text.")
                and f"{len(name)}{name}17h" in s.name]
    table = obj.get_section_by_name(".rela" + section.name)
    symbols = obj.get_section(table["sh_link"])
    rels = []
    for r in table.iter_relocations():
        sym = symbols.get_symbol(r["r_info_sym"])
        dest = sym.name or obj.get_section(sym["st_shndx"]).name
        check(r["r_addend"] == -4 and sym["st_value"] == 0, "relocation base")
        rels.append((r["r_offset"], r["r_info_type"], dest))
    return section.name, section.data(), rels


def compare(built, target, fields):
    check(len(built) == len(target), "extent mismatch")
    masked = {j for off in fields for j in range(off, off + 4)}
    diff = [k for k, (a, b) in enumerate(zip(built, target)) if a != b]
    check(set(diff) <= masked, f"non-relocation differences {sorted(set(diff) - masked)}")
    print(f"raw_equal={len(target)-len(diff)}/{len(target)} diff={diff} "
          f"outside_equal={len(target)-len(masked)} non_relocation_differences=[]")


def prove(obj):
    side_name, side, rels = extract(obj, "side_slots")
    check([(o, t) for o, t, _ in rels] ==
          [(169, 2), (175, 9), (182, 2), (194, 9), (201, 2), (210, 9)], "side fields")
    print("side_slots PC32/GOTPCREL", [hex(o) for o, _, _ in rels])
    compare(side, extent(SIDE, 214), [o for o, _, _ in rels])
    _, built, rels = extract(obj, "same_slot")
    check(rels == [(12, 4, side_name)] and built[11:16] == b"\xe8" + bytes(4), "PLT32")
    target = extent(START, 86)
    print("same_slot object", built.hex())
    print("R_X86_64_PLT32 +0xc addend -4", side_name)
    decoded = {i.address: i for i in md.disasm(target, START)}
    pending, seen = [START], set()
    while pending:
        pc = pending.pop()
        if pc in seen:
            continue
        seen.add(pc)
        i = decoded[pc]
        if i.group(cs.CS_GRP_JUMP):
            pending.append(i.operands[0].imm)
        if i.mnemonic not in ("jmp", "ret"):
            pending.append(pc + i.size)
    check(seen == set(decoded) and sum(i.size for i in decoded.values()) == 86, "CFG")
    for i in decoded.values():
        show(i)
    print("reachable instructions", len(seen))

    def resolve(body):
        check(body[11] == 0xe8 and START + 16 + struct.unpack_from("<i", body, 12)[0]
              == SIDE, "wrong call target")
        compare(built, body, [12])

    resolve(target)
    for off, reason in [(0x53, "non-relocation differences [83]"), (12, "wrong call target")]:
        damaged = bytearray(target)
        damaged[off] ^= 1
        try:
            resolve(damaged)
        except ValueError as e:
            check(str(e) == reason, str(e))
            print(f"rejected target XOR 1 at +{off:#x}: {e}")
        else:
            raise ValueError("accepted mutation")


with NODE.open("rb") as f, tempfile.TemporaryDirectory(dir="work") as tmp:
    check(hashlib.file_digest(f, "sha256").hexdigest() == SHA, "node digest")
    print("RE-010 #3919 node #115", SHA, "capstone", cs.__version__, "pyelftools", elftools.__version__)
    node = ELFFile(f)
    text = node.get_section_by_name(".text")
    dwarf = node.get_dwarf_info()
    eh = dwarf.eh_frame_sec
    frames = CallFrameInfo(eh.stream, eh.size, eh.address, dwarf.structs, for_eh_frame=True)
    with open("work/index/node-115-fde.tsv") as index:
        records = {int(row[0], 16): int(row[4], 16) for row in
                   (line.split() for line in index if line.startswith("0x"))}
    callers()
    version = subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip()
    print(version)
    check(version.startswith("rustc 1.95.0 (59807616e "), "compiler")
    subprocess.run(["cargo", "+1.95.0", "rustc", "-q", "-j2", "--offline", "--locked",
                    "--release", "--bin", "quote_agreement", "--manifest-path", "src/node115-risk-question-outcome/Cargo.toml",
                    "--target-dir", tmp, "--", "--emit=obj"], check=True)
    path, = Path(tmp, "release/deps").glob("quote_agreement-*.o")
    with path.open("rb") as obj:
        prove(ELFFile(obj))
