"""Run from repository root. Only independently built Rust tests execute."""
from hashlib import sha256
from pathlib import Path
from struct import unpack_from
from subprocess import run
from tempfile import TemporaryDirectory

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

SRC = Path("src/node115-bole-entry-prefix")
NODE = Path("artifacts/node/115/hl-node")
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
ENTRY, SEARCH = 0x2c80670, 0x4556410
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def require(ok, msg):
    if not ok:
        raise ValueError(msg)


def body(elf, fde, start, size):
    # Shared zR CIE, pcrel sdata4. Decode actual FDE fields.
    frame = elf.get_section_by_name(".eh_frame")
    data = frame.data()
    at = fde - frame["sh_addr"]
    length, back, delta, span = unpack_from("<IIiI", data, at)
    cie = at + 4 - back
    require(data[cie+4:cie+17] == bytes.fromhex("00000000 01 7a5200 01 78 10 01 1b"),
            "CIE encoding")
    require(12 <= length <= len(data)-at-4 and
            (fde + 8 + delta, span) == (start, size), "FDE range")
    text = elf.get_section_by_name(".text")
    offset = start - text["sh_addr"]
    elf.stream.seek(text["sh_offset"] + offset)
    raw = elf.stream.read(size)
    print(f"FDE {fde:#x} [{start:#x},{start+size:#x}) {size}B {sha256(raw).hexdigest()}")
    return raw


def decode(raw, base):
    ins = {i.address: i for i in md.disasm(raw, base)}
    require(sum(i.size for i in ins.values()) == len(raw), "incomplete decode")
    for i in ins.values():
        if i.group(cs.CS_GRP_JUMP):
            require(i.operands[0].type == cs.CS_OP_IMM and
                    i.operands[0].imm in ins, "branch outside instruction boundaries")
    return ins


def compare(native, built):
    # Compare all reachable instruction pairs, following direct jumps through
    # shared tails. Both conditional successors must correspond in order.
    maps = [decode(native, SEARCH), decode(built, 0)]
    visited = [set(), set()]
    pairs = set()
    pending = [(SEARCH, 0)]
    while pending:
        pair = pending.pop()
        current = []
        for addr, code, seen in zip(pair, maps, visited):
            for _ in range(len(code)):
                i = code[addr]
                seen.add(addr)
                if i.mnemonic == "jmp":
                    addr = i.operands[0].imm
                elif i.id == cs.x86.X86_INS_NOP:
                    addr += i.size
                else:
                    current.append(i)
                    break
            else:
                raise ValueError("jump cycle")
        a, b = current
        if (a.address, b.address) in pairs:
            continue
        pairs.add((a.address, b.address))
        if a.group(cs.CS_GRP_JUMP):
            require(b.group(cs.CS_GRP_JUMP) and a.mnemonic == b.mnemonic,
                    f"condition {a.address:#x}")
            pending.append((a.operands[0].imm, b.operands[0].imm))
        else:
            require(a.bytes == b.bytes, f"instruction {a.address:#x}")
        if a.mnemonic != "ret":
            pending.append((a.address+a.size, b.address+b.size))
    require(all(set(code) == seen for code, seen in zip(maps, visited)), "unvisited code")
    return len(pairs)


def build(d):
    def command(*args):
        return run(args, check=True, capture_output=True, text=True).stdout

    print(command("rustc", "+1.95.0", "-Vv").strip())
    rust = ["rustc", "+1.95.0", "--edition=2021", "-O", "--crate-type=lib", "--out-dir", d]
    command(*rust, "--crate-name", "node115_bole_entry_prefix", SRC/"lib.rs")
    command(*rust, "--emit=obj", "--extern",
            f"node115_bole_entry_prefix={d}/libnode115_bole_entry_prefix.rlib",
            SRC/"deque_entry.rs")
    with open(Path(d)/"deque_entry.o", "rb") as f:
        elf = ELFFile(f)
        symbol, = [s for s in elf.get_section_by_name(".symtab").iter_symbols()
                   if "deque_entry6search" in s.name and s["st_info"]["type"] == "STT_FUNC"]
        section = elf.get_section(symbol["st_shndx"])
        require(symbol["st_value"] == 0 and symbol["st_size"] == section["sh_size"]
                and not any(s["sh_type"] in ("SHT_REL", "SHT_RELA")
                            and s["sh_info"] == symbol["st_shndx"] for s in elf.iter_sections()),
                "unexpected section or relocations")
        return section.data()


def main():
    require(sha256(NODE.read_bytes()).hexdigest() == SHA, "target")
    print("RE-010 #3919 node115", SHA, "capstone", cs.__version__, "pyelftools", elftools.__version__)
    with NODE.open("rb") as f:
        elf = ELFFile(f)
        caller = decode(body(elf, 0xd87d80, ENTRY, 973), ENTRY)
        native = body(elf, 0xed0598, SEARCH, 308)
    require(caller[0x2c80780].mnemonic == "call" and
            caller[0x2c80780].operands[0].imm == SEARCH, "lane B xref")
    for i in caller.values():
        if (0x2c80774 <= i.address <= 0x2c807ec or 0x2c809c5 <= i.address <= 0x2c809ca
                or i.address in (0x2c80713, 0x2c80718, 0x2c80725)):
            print(f"{i.address:x} {i.mnemonic} {i.op_str}".rstrip())
    for i in decode(native, SEARCH).values():
        if 0x4556443 <= i.address <= 0x4556456 or i.address in (0x455652c, 0x4556487, 0x4556507):
            print(f"{i.address:x} {i.mnemonic} {i.op_str}".rstrip())
    with TemporaryDirectory(dir="work") as d:
        built = build(d)
    print("search", len(built), "bytes", sha256(built).hexdigest(), "raw_equal", native == built)
    print("matched CFG pairs", compare(native, built))
    for addr, offset in ((0x4556456, 1), (0x4556487, 2)):
        corrupt = bytearray(native)
        corrupt[addr-SEARCH + offset] ^= 1
        try:
            compare(bytes(corrupt), built)
        except ValueError as e:
            require(hex(addr) in str(e), "unexpected rejection")
            print("rejected", e)
        else:
            raise ValueError("accepted mutation")


if __name__ == "__main__":
    main()
