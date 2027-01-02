"""Static whole-function rejection tests. Run from the repository root."""
import hashlib
import io
import struct
import subprocess
import sys
from pathlib import Path

import capstone
import elftools
from elftools.elf.elffile import ELFFile

sys.path.insert(0, "tools")
from fde_extents import fde_extents

sys.path.insert(0, "research/work-items/RE-008-node115-l1map-entry-layouts")
import verify as layouts


def sha(data):
    return hashlib.sha256(data).hexdigest()


def extract(root):
    funcs = []
    for path in root.glob("probe.probe*.o"):
        obj = ELFFile(io.BytesIO(path.read_bytes()))
        syms = obj.get_section_by_name(".symtab")
        for s in syms.iter_symbols():
            if s["st_info"]["type"] != "STT_FUNC" or not s["st_size"]:
                continue
            if "5L1Map" not in s.name or "6insert" not in s.name:
                continue
            sec = obj.get_section(s["st_shndx"])
            if not (s["st_value"] == 0 and sec.data_size == s["st_size"]):
                raise AssertionError()
            relas = []
            for r in obj.get_section_by_name(".rela" + sec.name).iter_relocations():
                off, kind = r["r_offset"], r["r_info_type"]
                if not (kind in (2, 4, 9) and r["r_addend"] == -4):
                    raise AssertionError()
                if not (sec.data()[off:off+4] == bytes(4)):
                    raise AssertionError()
                relas.append((off, kind, syms.get_symbol(r["r_info_sym"]).name))
            lsda = obj.get_section_by_name(".gcc_except_table." + s.name)
            if not (not obj.get_section_by_name(".rela" + lsda.name)):
                raise AssertionError()
            funcs.append((s.name, sec.data(), relas, lsda.data()))
    result, = funcs
    return result


def decode(buf, va):
    insns = list(cs.disasm(buf, va))
    if not (sum(i.size for i in insns) == len(buf)):
        raise AssertionError()
    return insns


def operands(insns, va):
    for i in insns:
        if i.mnemonic == "call" and i.bytes[0] == 0xe8:
            if not (i.imm_size == 4):
                raise AssertionError()
            yield i.address - va + i.imm_offset, i.operands[0].imm
        elif any(x.type == capstone.CS_OP_MEM and x.mem.base == capstone.x86.X86_REG_RIP
                 for x in i.operands):
            if not (i.disp_size == 4):
                raise AssertionError()
            yield i.address - va + i.disp_offset, i.address + i.size + i.disp


def inspect(mode, va, length, calls, size):
    f = frames[va]
    if not (f["section"] == ".text" and f["end"] == va + length):
        raise AssertionError()
    target = read(va, length)
    print(mode, "FDE", hex(f["fde"]), hex(va), hex(f["end"]), sha(target))
    if not (sorted(layouts.rel32_callers(image, va)) == calls):
        raise AssertionError()
    for pc in calls:
        parent, = [a for a, frame in frames.items() if a <= pc < frame["end"]]
        site = decode(read(parent, pc+5-parent), parent)[-1]
        if not (site.address == pc and site.mnemonic == "call" and site.operands[0].imm == va):
            raise AssertionError()
        print("caller", hex(parent), hex(pc), site.bytes.hex())
    sources = [{str(p.relative_to(r)): sha(p.read_bytes()) for p in (r/mode).rglob("*.rs")}
               for r in roots]
    if not (sources[0] == sources[1]):
        raise AssertionError()
    print("input", sorted(sources[0].items()))
    result = extract(roots[0]/mode)
    if not (result == extract(roots[1]/mode)):
        raise AssertionError()
    name, code, relas, lsda = result
    if not (len(code) == size):
        raise AssertionError()
    print("two builds", name, size, sha(code))
    print("LSDA", hex(f["lsda"]), read(f["lsda"], len(lsda)).hex(), "object", lsda.hex())
    target_ops = list(operands(decode(target, va), va))
    if not ([i for i, _ in operands(decode(code, va), va)] == [i for i, _, _ in relas]):
        raise AssertionError()
    if not ([v for _, v in (target_ops[-5:-1] if mode == "record" else target_ops[-4:])] == [0x5ee15f, 0x642faf0, 0x64df770, 0x63f0a50]):
        raise AssertionError()
    for (off, dest), (source, kind, symbol) in zip(target_ops, relas, strict=True):
        print("target", hex(off), hex(dest), "object", hex(source), kind, symbol)
    print("strict equality", code == target)
    if not (code != target):
        raise AssertionError()
    if size == length:
        # A shifted call operand defeats relocation qualification even at equal size.
        shifts = [(hex(a), hex(b)) for (a, _), (b, _, _) in zip(target_ops, relas) if a != b]
        if not (shifts == [("0x340", "0x346")]):
            raise AssertionError()
        print("raw equal", sum(a == b for a, b in zip(target, code)), "/", size, "shift", shifts)
    if not ((lsda == read(f["lsda"], len(lsda))) == (mode == "unit")):
        raise AssertionError()
    if mode == "split":
        compare_split(target, code, va)
    if mode == "record":
        if not (target[0x4cd:0x4d1].hex() == "c6400c02"):
            raise AssertionError()
        if not (target[0x2e8:0x2ec].hex() == "486bc038"):
            raise AssertionError()
        print("record stride", target[0x2e8:0x2ec].hex(), "niche", target[0x4cd:0x4d1].hex())


def compare_split(target, code, va):
    # Diagnostic only. Compare every instruction and every local branch edge.
    # Keep the extra move and register differences visible, never edit either body.
    def listing(buf):
        insns = decode(buf, va)
        return {i.address-va: i for i in insns}

    original = listing(target)
    compiled = listing(code)
    copy = original[0x37d]
    if not (copy.mnemonic == "mov" and copy.op_str == "rax, rbx"):
        raise AssertionError()
    print("target-only", hex(0x37d), copy.bytes.hex(), copy.mnemonic, copy.op_str)

    def mapped(off):
        return off if off < 0x380 else off - 3

    pairs = [(off, mapped(off)) for off in original if off != 0x37d]
    if not (list(compiled) == [b for _, b in pairs]):
        raise AssertionError()
    branch_count = 0
    registers = []
    for a, b in pairs:
        x, y = original[a], compiled[b]
        if not (x.mnemonic == y.mnemonic and x.size == y.size):
            raise AssertionError()
        if x.group(capstone.CS_GRP_JUMP):
            end = x.operands[0].imm - va
            if not (end in original and end != 0x37d):
                raise AssertionError()
            if not (mapped(end) == y.operands[0].imm - va):
                raise AssertionError()
            branch_count += 1
        elif x.mnemonic == "call" and x.bytes[0] == 0xe8:
            if not (y.bytes[0] == 0xe8):
                raise AssertionError()
        elif x.disp_size and any(o.type == capstone.CS_OP_MEM and o.mem.base == capstone.x86.X86_REG_RIP
                                for o in x.operands):
            if not (x.bytes[:x.disp_offset] == y.bytes[:y.disp_offset]):
                raise AssertionError()
        elif x.bytes != y.bytes:
            print("registers", hex(a), x.bytes.hex(), x.mnemonic, x.op_str,
                  hex(b), y.bytes.hex(), y.mnemonic, y.op_str)
            registers.append(a)
    if not (registers == [0x34f, 0x357, 0x35f, 0x380]):
        raise AssertionError()
    print(len(pairs), "instruction pairs,", branch_count, "local branch destinations checked")

    # The two checks both reject index >= len. Test condition and branch target
    # corruption independently. The short branch displacement is signed.
    def bounds(buf, off, mnemonic, dest):
        row = list(cs.disasm(bytes(buf), off, count=1))
        return (len(buf) == 2 and len(row) == 1 and row[0].mnemonic == mnemonic
                and row[0].operands[0].imm == dest)

    for off, cond, dst in [(0x363, "jb", 0x386), (0x384, "jae", 0x3ac)]:
        raw = target[off:off+2]
        if not (bounds(raw, off, cond, dst)):
            raise AssertionError()
        if not (not bounds(raw[:-1], off, cond, dst)):
            raise AssertionError()
        if not (not bounds(raw+b"\0", off, cond, dst)):
            raise AssertionError()
        for bit in range(16):
            bad = bytearray(raw)
            bad[bit//8] ^= 1 << (bit % 8)
            if not (not bounds(bad, off, cond, dst)):
                raise AssertionError()
        print("branch", hex(off), raw.hex(), cond, hex(dst), "short, long, 16 flips rejected")


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Assertions required")
    roots = [Path(s).resolve() for s in sys.argv[1:]]
    if not (len(roots) == len(set(roots)) == 2):
        raise AssertionError()
    image = Path("artifacts/node/115/hl-node").read_bytes()
    if not (sha(image) == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"):
        raise AssertionError()
    elf = ELFFile(io.BytesIO(image))

    def read(va, size):
        off, = elf.address_offsets(va, size)
        return image[off:off+size]

    print("RE-001 #3906 Linux x86-64 #115", sha(image))
    print(sys.version.split()[0], capstone.__version__, elftools.__version__)
    print(subprocess.check_output(["rustc", "+1.95.0", "-Vv"], text=True).strip())
    frames = {f["start"]: f for f in fde_extents(image)[1]}
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    cs.detail = True
    imp, _ = layouts.imports(image)
    if not (read(0x5ee15f, 20) == b"Out of bounds access"):
        raise AssertionError()
    if not (read(0x642faf0, 24) == struct.pack("<QQII", 0, 24, 64, 17)):
        raise AssertionError()
    if not (layouts.RELATIVE[0x642faf0] == 0x4402cd):
        raise AssertionError()
    if not (read(0x4402cd, 24) == b"base/src/l1_map/entry.rs"):
        raise AssertionError()
    if not (layouts.RELATIVE[0x64df770] == 0x1680bd0):
        raise AssertionError()
    print("imports", imp["0x64dfb50"], imp["0x63f0a50"])
    inspect("unit", 0x2dc4330, 996, [0x28b1505], 996)
    inspect("split", 0x2dc4330, 996, [0x28b1505], 993)
    inspect("record", 0x2dbf9f0, 1342, [0x2b9116f, 0x2c14944], 1339)
