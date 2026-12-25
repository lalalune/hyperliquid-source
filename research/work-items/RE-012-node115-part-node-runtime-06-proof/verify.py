"""Replay from the repository root. Only the independently built Rust probe runs."""
import hashlib
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

import capstone
import elftools
from elftools.elf.elffile import ELFFile

PACKET = Path(__file__).resolve().parent
SRC = Path("src/node115-gossip-reload/lib.rs")
TARGET = Path("artifacts/node/115/hl-node")
DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
OWNER = 0x57D2F80
FDE = 0x13770A8
MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
MD.detail = True


def check(condition, reason):
    if not condition:
        raise ValueError(reason)


def cleanup_rows(table):
    check(table[:4] == bytes.fromhex("ff9b3d01"), "unexpected LSDA encoding")
    pos = 4

    def leb():
        nonlocal pos
        value = 0
        for shift in range(0, 64, 7):
            byte = table[pos]
            pos += 1
            value |= (byte & 127) << shift
            if byte < 128:
                return value
        raise ValueError("bad ULEB")

    length = leb()
    end = pos + length
    rows = {}
    while pos < end:
        start, size, pad, action = leb(), leb(), leb(), leb()
        if pad and not action:
            rows[OWNER + start] = (size, OWNER + pad)
    check(pos == end, "truncated call site")
    for call, expected in [(0x57D3102, (2, 0x57D3218)), (0x57D313B, (5, 0x57D3224)),
                           (0x57D31A4, (2, 0x57D3208))]:
        check(rows.get(call) == expected, f"cleanup mismatch at {call:x}")
    return rows


def inspect(elf):
    def read(addr, size):
        offset, = elf.address_offsets(addr, size)
        elf.stream.seek(offset)
        return elf.stream.read(size)

    def relative(addr):
        return addr + struct.unpack("<i", read(addr, 4))[0]

    cie = FDE + 4 - int.from_bytes(read(FDE + 4, 4), "little")
    check(cie == 0x103D604 and read(cie + 8, 9) == b"\x01zPLR\0\x01x\x10"
          and read(cie + 17, 2) == b"\x07\x9b" and read(cie + 23, 2) == b"\x1b\x1b",
          "CIE encodings")
    start = relative(FDE + 8)
    size, aug = struct.unpack("<IB", read(FDE + 12, 5))
    lsda = relative(FDE + 17)
    check((start, size, aug, lsda) == (OWNER, 795, 4, 0x3CE244), "FDE")
    table = bytearray(read(lsda, 62))
    print(f"FDE {FDE:x} [{start:x},{start+size:x}) LSDA {lsda:x}", table.hex())
    rows = cleanup_rows(table)
    table[table.index(bytes.fromhex("bb0305a40500")) + 3] ^= 1
    try:
        cleanup_rows(table)
    except ValueError as error:
        check(str(error) == "cleanup mismatch at 57d313b", "wrong rejection")
        print("mutated payload landing pad +1 rejected", error)
    else:
        raise ValueError("corruption accepted")

    code = {i.address: i for i in MD.disasm(read(start, size), start)}
    check(sum(i.size for i in code.values()) == size, "incomplete decode")
    caller, = MD.disasm(read(0x5A62925, 5), 0x5A62925)
    check((caller.mnemonic, caller.operands[0].imm) == ("call", start), "xref")
    print(hex(caller.address), caller.bytes.hex(), caller.mnemonic, caller.op_str)
    for pc, ins in code.items():
        if (0x57D304D <= pc <= 0x57D306C or 0x57D30F1 <= pc <= 0x57D3108
                or 0x57D3137 <= pc <= 0x57D31A6 or 0x57D3208 <= pc <= 0x57D3265):
            print(f"{pc:x} {ins.bytes.hex()} {ins.mnemonic} {ins.op_str}")
    check(code[0x57D304D].op_str == "0x50dbcb0" and
          code[0x57D3052].op_str == "dword ptr [rsp + 0x80], 2" and
          code[0x57D305A].mnemonic == "jne" and code[0x57D305A].op_str == "0x57d311e",
          "parser dispatch")
    check(code[0x57D313B].op_str == "0x5249e80", "payload cleanup")
    for pc in (0x57D3102, 0x57D31A4):
        check(code[pc].bytes == b"\xff\x10", "indirect cleanup")
    plt, = MD.disasm(read(0x63F0A50, 6), 0x63F0A50)
    slot = plt.address + plt.size + plt.operands[0].mem.disp
    rel = elf.get_section_by_name(".rela.plt")
    sym, = [r["r_info_sym"] for r in rel.iter_relocations() if r["r_offset"] == slot]
    name = elf.get_section(rel["sh_link"]).get_symbol(sym).name
    check(plt.mnemonic == "jmp" and name == "_Unwind_Resume", "resume")
    print(f"63f0a50 -> {slot:x} -> {name}")

    def stores(pc, stop=None):
        # Follow straight-line stores back to stack offsets or the saved carrier.
        regs = {capstone.x86.X86_REG_R15: "carrier"}
        writes = []
        while pc != stop:
            i = code[pc]
            pc += i.size
            if i.mnemonic == "call":
                check(stop is None and i.op_str == "0x63f0a50", "unexpected call")
                break
            check(i.mnemonic in ("mov", "movups"), "unexpected control flow")
            dst, src = i.operands
            if src.type == capstone.CS_OP_MEM:
                check(i.reg_name(src.mem.base) == "rsp", "stack source")
                regs[dst.reg] = src.mem.disp
            elif dst.type == capstone.CS_OP_MEM:
                check(i.reg_name(dst.mem.base) == "rbx", "object destination")
                origin = regs[src.reg] if src.type == capstone.CS_OP_REG else src.imm
                writes.append((dst.mem.disp, dst.size, origin))
            else:
                regs[dst.reg] = regs.get(src.reg)
        return writes

    payload = stores(0x57D3140, 0x57D317B)
    meta = stores(0x57D317B, 0x57D3198)
    clear = stores(0x57D31A6, 0x57D31AE)
    replace = stores(0x57D3104, 0x57D3108)
    check(payload == [(64, 8, 192)] + [(n, 16, 128+n) for n in (48, 32, 16, 0)], "payload")
    check(meta == [(128, 4, 36), (132, 4, 4), (136, 4, 0)], "metadata")
    check(clear == [(120, 8, 0)] and replace == [(120, 8, "carrier")], "carrier")
    expected = []
    for tag, fault, prefix, call in [
        (0, "none", payload + meta + clear, None),
        (0, "payload", [], 0x57D313B),
        (0, "carrier", payload + meta, 0x57D31A4),
        (2, "none", replace, None),
        (2, "carrier", [], 0x57D3102),
    ]:
        writes = prefix + (stores(rows[call][1]) if call else [])
        check(writes in (payload, payload + meta + clear, replace), "unexpected stores")
        value = 3 if payload[0] in writes else 1
        stamp = [1, 3, 4] if meta[0] in writes else [0, 1, 2]
        carrier = 4 if replace[0] in writes else 0 if clear[0] in writes else 2
        expected.append(f"{tag} {fault} {str(bool(call)).lower()} {value} {stamp} {carrier}")
    return expected


def main():
    print(sys.version.split()[0], capstone.__version__, elftools.__version__)
    with TARGET.open("rb") as stream:
        check(hashlib.file_digest(stream, "sha256").hexdigest() == DIGEST, "target")
        print(DIGEST)
        stream.seek(0)
        expected = inspect(ELFFile(stream))
    print("lib.rs", hashlib.sha256(SRC.read_bytes()).hexdigest())
    print("reload_cache.rs", hashlib.sha256(SRC.with_name("reload_cache.rs").read_bytes()).hexdigest())
    rust = ["rustc", "+1.95.0", "--edition=2021", "-Cpanic=unwind"]
    print(subprocess.check_output(rust + ["--version"], text=True).strip())
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        lib = Path(tmp) / "libnode115_gossip_reload.rlib"
        exe = Path(tmp) / "probe"
        for opt in ("-Copt-level=0", "-Copt-level=3"):
            subprocess.run(rust + [opt, "--crate-name=node115_gossip_reload",
                                   "--crate-type=rlib", SRC, "-o", lib], check=True)
            subprocess.run(rust + [opt, PACKET / "probe.rs", "--extern",
                                   f"node115_gossip_reload={lib}", "-o", exe], check=True)
            actual = subprocess.check_output([exe], text=True).splitlines()
            print(opt, "tag fault unwound payload metadata carrier", *actual, sep="\n")
            check(actual == expected, f"expected {expected}")
    print("PASS 5 paths x 2 builds")


if __name__ == "__main__":
    main()
