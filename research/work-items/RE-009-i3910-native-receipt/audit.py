"""Static receiver / native RocksDB comparison for Linux x86-64 #115."""
import csv
from hashlib import sha256
from pathlib import Path
from struct import iter_unpack, unpack

import capstone as cs
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_OP_REG, X86_REG_RDI, X86_REG_RIP
import elftools
from elftools.elf.elffile import ELFFile


PACKET = Path(__file__).resolve().parent
NODE = Path("artifacts/node/115/hl-node")
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
# Complete unwind extents. Only the instruction sites below are claimed.
EXTENTS = {
    0x2ad7140: 0x2adce3a, 0x25d3e50: 0x25d3f19, 0x1692ab0: 0x1692b79,
    0x1696b90: 0x1696d23, 0x1505a50: 0x1505b69, 0x15024a0: 0x15026d1,
    0x1561530: 0x1561968, 0x1500a60: 0x1500b83, 0x1500d20: 0x1500e43,
    0x2a0e110: 0x2a0e680, 0x2a0e800: 0x2a0e9f0, 0x2a0e680: 0x2a0e7f2,
    0x5d34c50: 0x5d34c5b, 0x5d34c70: 0x5d34c79, 0x60b2170: 0x60b21ea,
    0x5d34700: 0x5d347e0, 0x5d34a50: 0x5d34abf, 0x5d34410: 0x5d34519,
}
# Use the displacements AND the .rela.dyn bindings, including the shared
# predicates, error branches, staging path and the C API shims.
SLOTS = {
    0x2ad8fde: (0x64e0928, 0x1500a60), 0x2ad90ac: (0x64e0928, 0x1500a60),
    0x2ad9d52: (0x64e0928, 0x1500a60), 0x2ada3d2: (0x64e0928, 0x1500a60),
    0x2ad9155: (0x64e6c58, 0x5d35660), 0x2ad918a: (0x64e7378, 0x5d34c50),
    0x2ad9197: (0x64e7380, 0x5d34c70), 0x2adafaa: (0x64e7390, 0x5d34a00),
    0x2adb052: (0x64e7398, 0x5d34a50), 0x2ad965e: (0x64e6f68, 0x5d34700),
    0x2ad9768: (0x64e09e0, 0x1505a50), 0x1505a69: (0x64e0950, 0x1500d20),
    0x1505afa: (0x64e0928, 0x1500a60), 0x1505b1c: (0x64e0940, 0x5c8f4c0),
    0x1505b37: (0x64e09e8, 0x15024a0), 0x150252e: (0x64e09f0, 0x1502f90),
    0x150255d: (0x64e09f8, 0x5ca5110), 0x150264b: (0x64e0a00, 0x1502da0),
    0x2a0e845: (0x64e6f90, 0x5d33cb0), 0x2a0e697: (0x64e6f70, 0x5d34d60),
    0x2a0e6c2: (0x64e6f78, 0x5d34410), 0x2a0e77b: (0x64e6f80, 0x5d3a910),
    0x2a0e784: (0x64e6f88, 0x5d34da0),
}
DIRECT = {
    0x2ad8f28: 0x2d46f90, 0x2ad8fcb: 0x25d3e50, 0x2ad91b3: 0x1692ab0,
    0x2ad9269: 0x2a0e110, 0x2a0e327: 0x2a0e800, 0x2adbd48: 0x2a0e680,
    0x2ad9724: 0x25d3e50, 0x2ad9749: 0x1696b90,
    0x2ad90dc: 0x1561530, 0x2ad9d82: 0x1561530, 0x2ada402: 0x1561530,
}
BRANCH = {
    0x2ad8fe6: ("je", 0x2ad90ee), 0x2ad90b4: ("je", 0x2ad90ee),
    0x2ad9283: ("jne", 0x2ad92a2), 0x2adbd62: ("je", 0x2ad9366),
    0x2adbd78: ("jmp", 0x2ad9a46), 0x2ad9771: ("je", 0x2ad977b),
    0x2ad9d5a: ("je", 0x2ad9d94), 0x2ada3da: ("je", 0x2ada414),
    0x1505a71: ("je", 0x1505a7a), 0x1505a75: ("jmp", 0x1505b3d),
    0x1505b25: ("jne", 0x1505b5a), 0x5d34c74: ("jmp", 0x60b2170),
}
DATA = {
    0x25d3e7c: 0x434739, 0x1692adc: 0x434739, 0x25d3ec1: 0x43aa84,
    0x1692b21: 0x43aa84, 0x2ad921f: 0x43aa84,
    0x2ad90c6: 0x4659e8, 0x2ad9d6c: 0x4659e8, 0x2ada3ec: 0x4659e8,
    0x1696be7: 0x6408c50, 0x1696bf2: 0x47b450, 0x1696c61: 0x442eac,
    0x60b2174: 0x459960, 0x60b219d: 0x4591d8,
}
LITERALS = {
    0x434739: b"\xc0\x0b/checkpoint\0", 0x43aa84: b"\xc0\1/\xc0\0",
    0x442eac: b"\xc0\x15/CHECKPOINT_COMPLETE_\xc0\0", 0x4659e8: b"remove_dir",
}
ABI = {
    0x2ad9185: "mov esi, 1", 0x5d34c54: "test sil, sil",
    0x5d34c57: "setne byte ptr [rdi]", 0x5d34c5a: "ret",
    0x2ad91cf: "mov byte ptr [rsp + 0x50], 2", 0x2ad9741: "mov esi, 2",
    0x2ad9655: "xor esi, esi", 0x2ad9657: "xor edx, edx",
    0x2ad9659: "xor ecx, ecx", 0x2ad965b: "xor r8d, r8d",
    0x2ad976e: "test rax, rax", 0x2ad9779: "call qword ptr [rcx]",
    0x1505b27: "mov edi, 1", 0x1505b2c: "xor esi, esi",
    0x1696be0: "movzx eax, sil", 0x1696be4: "shl eax, 3",
    0x1696bee: "mov rsi, qword ptr [rax + rcx]",
    0x1696bf9: "mov rdx, qword ptr [rax + rcx]",
    0x2a0e6a9: "mov rdi, qword ptr [r12 + 0x30]",
    0x5d34a93: "call qword ptr [rax + 0x10]",
    0x5d3449e: "call qword ptr [rax + 0xe0]",
    0x5d34741: "mov r9, qword ptr [rdi + 0x230]", 0x5d347b4: "call r9",
}
for pc in (0x2ad90dc, 0x2ad9d82, 0x2ada402):
    ABI.update({pc - 7: "mov edx, 0xa", pc - 2: "xor ecx, ecx"})


def require(ok, message):
    if not ok:
        raise ValueError(message)


def text(ins):
    return f"{ins.mnemonic} {ins.op_str}".rstrip()


def rip(ins):
    refs = [op.mem for op in ins.operands if op.type == X86_OP_MEM
            and op.mem.base == X86_REG_RIP and not op.mem.index]
    require(len(refs) == 1, hex(ins.address))
    return ins.address + ins.size + refs[0].disp


def edge(ins, operation, va):
    require(ins.mnemonic == operation and len(ins.operands) == 1
            and ins.operands[0].type == X86_OP_IMM and ins.operands[0].imm == va,
            f"{ins.address:x} {text(ins)} expected {operation} {va:x}")


def extent(read, start, end, row):
    va = int(row["fde_va"], 16)
    n, back, delta, count = unpack("<IIiI", read(va, 16))
    require(row["section"] == ".text" and int(row["end_va"], 16) == end and n >= 12
            and va + 4 - back == int(row["cie_va"], 16)
            and va + 8 + delta == start and count == end - start, f"FDE {start:x}")
    return va


def effects(code, read):
    """Interpret just the straight-line stores of PrepareForBulkLoad."""
    registers = {}
    stores = {}
    visited = []
    pc = 0x60b2170
    while pc < EXTENTS[0x60b2170]:
        i = code[pc]
        visited.append(pc)
        pc += i.size
        if i.mnemonic == "endbr64" or text(i) == "mov rax, rdi":
            continue
        if i.mnemonic == "ret":
            require(pc == EXTENTS[0x60b2170], "early return")
            break
        dest, source = i.operands
        if i.mnemonic == "pxor":
            require(source.reg == dest.reg, "unexpected XOR")
            value = bytes(dest.size)
        else:
            require(i.mnemonic in ("mov", "movabs", "movups"), text(i))
            if source.type == X86_OP_IMM:
                value = source.imm.to_bytes(dest.size, "little")
            elif source.type == X86_OP_MEM:
                value = read(rip(i), source.size)
            else:
                require(source.type == X86_OP_REG and source.reg in registers, text(i))
                value = registers[source.reg]
        require(dest.size == len(value), text(i))
        if dest.type == X86_OP_REG:
            registers[dest.reg] = value
        else:
            require(dest.type == X86_OP_MEM and dest.mem.base == X86_REG_RDI
                    and not dest.mem.index and not dest.mem.segment, text(i))
            for offset, byte in enumerate(value, dest.mem.disp):
                require(offset not in stores, "overlapping stores")
                stores[offset] = byte
    require(text(code[visited[-1]]) == "ret", "missing return")
    return stores, visited


def from_native(raw):
    # The names and offsets here come from the C++ headers, not a guessed
    # order of the stores. Three different L0 limits have the same value.
    version, *rows = raw.splitlines()
    require(version == "rocksdb 8.1.1 sizeof(Options)=1424", version)
    fields = {}
    observed = {}
    for row in rows:
        off, width, number, name = row.split()
        require(name not in fields, name)
        value = int(number).to_bytes(int(width), "little")
        fields[name] = (int(off, 16), value)
        for addr, byte in enumerate(value, int(off, 16)):
            require(addr not in observed and addr < 1424, "invalid field")
            observed[addr] = byte
    require(len(fields) == 14 and fields["create_if_missing"] == (0, b"\1"), "option count")
    return observed, fields


def receiver(code, read, relative, expected):
    for pc, (slot, address) in SLOTS.items():
        i = code[pc]
        require(i.mnemonic == "call" and rip(i) == slot and relative[slot] == address,
                f"bad slot at {pc:x}")
    for pc, address in DIRECT.items():
        edge(code[pc], "call", address)
    for pc, (op, address) in BRANCH.items():
        edge(code[pc], op, address)
    for pc, address in DATA.items():
        require(rip(code[pc]) == address, f"bad reference at {pc:x}")
    for pc, sample in ABI.items():
        require(text(code[pc]) == sample, f"{pc:x} {text(code[pc])} expected {sample}")
    for address, literal in LITERALS.items():
        require(read(address, len(literal)) == literal, f"literal {address:x}")
    lengths = unpack("<3Q", read(0x47b450, 24))
    require(lengths == (8, 3, 8), "shard lengths")
    names = [read(relative[0x6408c50 + 8*i], length) for i, length in enumerate(lengths)]
    require(names == [b"Exchange", b"Rpc", b"EvmState"], "shard labels")
    stores, visited = effects(code, read)
    require(0 not in stores, "bulk load changed create_if_missing")
    # The earlier validated ESI=1, test sil,sil / setne [rdi] supplies byte 0.
    stores[0] = 1
    require(stores == expected, "option offsets, widths or values differ")
    return visited


def reject(name, action):
    try:
        action()
    except ValueError:
        return
    raise ValueError(f"accepted mutation {name}")


def audit(stream):
    digest = sha256(stream.read()).hexdigest()
    require(digest == SHA, digest)
    elf = ELFFile(stream)
    require(elf["e_machine"] == "EM_X86_64" and elf.little_endian, "architecture")
    print("node115", digest, "capstone", cs.__version__, "pyelftools", elftools.__version__)
    loads = [s for s in elf.iter_segments() if s["p_type"] == "PT_LOAD"]

    def read(address, n):
        for segment in loads:
            offset = address - segment["p_vaddr"]
            if 0 <= offset and offset + n <= segment["p_filesz"]:
                stream.seek(segment["p_offset"] + offset)
                data = stream.read(n)
                require(len(data) == n, "short read")
                return data
        raise ValueError(f"unbacked VA {address:x}")

    def flip(address):
        def altered(a, n):
            value = bytearray(read(a, n))
            if a <= address < a + n:
                value[address - a] ^= 1
            return bytes(value)
        return altered

    dyn = elf.get_section_by_name(".rela.dyn").data()
    relative = {a: dest for a, tag, dest in iter_unpack("<QQq", dyn) if tag == 8}
    decoder = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    decoder.detail = True
    with Path("work/index/node-115-fde.tsv").open() as f:
        rows = {int(row["start_va"], 16): row for row in csv.DictReader(f, delimiter="\t")
                if int(row["start_va"], 16) in EXTENTS}
    code = {}
    for start, end in sorted(EXTENTS.items()):
        va = extent(read, start, end, rows[start])
        body = read(start, end - start)
        instructions = list(decoder.disasm(body, start))
        require(sum(i.size for i in instructions) == len(body), f"decode {start:x}")
        code.update({i.address: i for i in instructions})
        print(f"FDE {va:x} extent {start:x}..{end:x} instructions={len(instructions)}",
              sha256(body).hexdigest())
        reject("FDE length", lambda: extent(flip(va + 12), start, end, rows[start]))

    layout = (PACKET / "layout.log").read_bytes()
    observed, fields = from_native(layout.decode())
    bulk = receiver(code, read, relative, observed)
    checks = set(SLOTS) | set(DIRECT) | set(BRANCH) | set(ABI) | set(DATA) | set(bulk)
    for pc in sorted(checks):
        ins = code[pc]
        print(f"{pc:08x} {bytes(ins.bytes).hex():<22} {text(ins)}")
    for addr, dest in sorted(set(SLOTS.values()) | {
            (s, relative[s]) for s in (0x6408c50, 0x6408c58, 0x6408c60)}):
        print(f"{addr:08x} R_X86_64_RELATIVE {dest:08x}")
        changed = relative | {addr: dest + 1}
        reject("addend", lambda: receiver(code, read, changed, observed))

    for addr in (0x459960, 0x4591d8, 0x47b450, *LITERALS):
        length = 24 if addr == 0x47b450 else len(LITERALS.get(addr, bytes(8)))
        print(f"{addr:08x} data {read(addr, length).hex()}")
        reject("data", lambda: receiver(code, flip(addr), relative, observed))
    for pc in sorted(set(DIRECT) | set(SLOTS) | set(BRANCH) | set(DATA)):
        i = code[pc]
        displacement = i.disp_offset if pc in SLOTS or pc in DATA else i.imm_offset
        require(displacement > 0, hex(pc))
        raw = flip(pc + displacement)(pc, i.size)
        changed = next(decoder.disasm(raw, pc))
        reject("operand", lambda: receiver(code | {pc: changed}, read, relative, observed))

    print("layout.log", sha256(layout).hexdigest())
    for name, (addr, data) in fields.items():
        print(f"Options+{addr:04x} {data.hex()} {name}")
        reject("field", lambda: receiver(code, read, relative,
                                         observed | {addr: observed[addr] ^ 1}))
    for name in ("create_if_missing", "num_levels", "max_compaction_bytes"):
        addr, value = fields[name]
        reject("missing field", lambda: receiver(code, read, relative,
                                                 {k: v for k, v in observed.items()
                                                  if k not in range(addr, addr + len(value))}))
    print("PASS", len(EXTENTS), "FDEs,", len(SLOTS), "indirect calls,",
          len(DIRECT), "direct calls,", len(BRANCH), "branches,",
          len(fields), "option fields,", len(observed), "written bytes")
    print("PASS shifted FDE sizes, displacements, relative addends, data changes,"
          " per-field corruption and omitted fields")


if __name__ == "__main__":
    with NODE.open("rb") as node:
        audit(node)
