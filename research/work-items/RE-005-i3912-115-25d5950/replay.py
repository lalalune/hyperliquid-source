"""Static comparison. Run from the repository root."""
import hashlib
import struct
import subprocess
import tempfile
from pathlib import Path

import capstone
import elftools
from elftools.elf.elffile import ELFFile

here = Path(__file__).resolve().parent
dec = Path("research/work-items/RE-010-node115-vote-global-check-number/dec/src/lib.rs")
node = Path("artifacts/node/115/hl-node")
base = 0x25d5950
digest = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
cs.detail = True


def require(ok):
    if not ok:
        raise ValueError("evidence mismatch")


def sha(data):
    return hashlib.sha256(data).hexdigest()


def decode(data, va):
    ins = list(cs.disasm(data, va))
    require(sum(i.size for i in ins) == len(data))
    return ins


def dest(i):
    if i.operands[0].type == capstone.CS_OP_IMM:
        return i.operands[0].imm
    require(i.reg_name(i.operands[0].mem.base) == "rip")
    return i.address + i.size + i.disp


def show(ins):
    for i in ins:
        print(f"{i.address:x} {i.bytes.hex():20} {i.mnemonic} {i.op_str}".rstrip())


def original():
    with node.open("rb") as f:
        h = hashlib.sha256()
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
        require(h.hexdigest() == digest)
        elf = ELFFile(f)

        def read(va, size):
            off, = elf.address_offsets(va, size)
            f.seek(off)
            return f.read(size)

        hdr = elf.get_section_by_name(".eh_frame_hdr")["sh_addr"]
        require(read(hdr, 4).hex() == "011b033b")
        start, ptr = struct.unpack("<ii", read(hdr + 12 + 23666 * 8, 8))
        fde = hdr + ptr
        length, back, delta, size = struct.unpack("<IIiI", read(fde, 16))
        cie = fde + 4 - back
        require(read(cie + 8, 17).hex() == "017a504c5200017810079b11244b051b1b")
        require(length == 56 and hdr + start == fde + 8 + delta == base and size == 599)
        data = read(base, size)
        print("RE-005-i3912-115-25d5950 node115", digest)
        print("FDE", hex(fde), hex(base), size, sha(data))
        got = {0x64df4a0: 0x635de30, 0x64e4e60: 0x43099f0,
               0x64e4e68: 0x5c44b40, 0x64e6ae8: 0x421e630}
        rel = elf.get_section_by_name(".rela.dyn")
        found = {a: b for a, k, b in struct.iter_unpack("<QQq", rel.data())
                 if k == 8 and a in got}
        require(found == got)
        for a, b in got.items():
            print("RELATIVE", hex(a), hex(b))
        plt = elf.get_section_by_name(".rela.plt")
        slot = dest(decode(read(0x63f0a50, 6), 0x63f0a50)[0])
        r, = [r for r in plt.iter_relocations() if r["r_offset"] == slot]
        require(r["r_info_type"] == 7 and
                elf.get_section(plt["sh_link"]).get_symbol(r["r_info_sym"]).name == "_Unwind_Resume")
        table = 0x5fc024
        show(decode(read(0x28cd7b1, 0x2e), 0x28cd7b1))
        for word, entry, call, end in [
            (116, 0x28cdac1, 0x28cdb18, 0x28cdb92),
            (116, 0x28d1057, 0x28d107b, 0x28d110b),
            (117, 0x28d0c49, 0x28d0c71, 0x28d0ce8),
            (118, 0x28cf1d2, 0x28cf1fa, 0x28cf275),
        ]:
            arm = table + struct.unpack("<i", read(table + 4 * (word - 20), 4))[0]
            require(arm == (0x28cdac1 if word == 116 else entry))
            ins = decode(read(entry, end - entry), entry)
            require([(i.address, dest(i)) for i in ins if i.mnemonic == "call"] ==
                    [(call, base), ({0x28cdb18: 0x28cdb67, 0x28d107b: 0x28d10cd,
                                     0x28d0c71: 0x28d0cbc, 0x28cf1fa: 0x28cf249}[call], 0x64e6ae8)])
            print("word", word, "arm", hex(arm))
            show(ins)
        show(decode(data, base))
        return data


def build(tmp, units):
    flags = ["rustc", "+1.95.0", "--target", "x86_64-unknown-linux-gnu",
             "-Copt-level=3", "-Coverflow-checks=y"]
    if units == 1:
        require(sha(dec.read_bytes()) == "b024e9580e3df5abc7bd3e9c373d9b82f134d28e84843adbc79ab334f8c9ad68")
        subprocess.run(flags + ["--crate-name", "dec", "--crate-type=rlib",
                                str(dec.resolve())], cwd=tmp, check=True)
    subprocess.run(flags + ["--emit=obj", "--crate-name", "c", f"-Ccodegen-units={units}",
                            "--extern", "dec=libdec.rlib", str(here / "candidate.rs")],
                   cwd=tmp, check=True)
    results = []
    for obj in sorted(tmp.glob("c.o" if units == 1 else "*.rcgu.o")):
        with obj.open("rb") as f:
            e = ELFFile(f)
            section = e.get_section_by_name(".text.check")
            if section is None:
                continue
            syms = e.get_section_by_name(".symtab")
            sym, = syms.get_symbol_by_name("check")
            body = section.data()
            require(sym["st_info"]["type"] == "STT_FUNC" and sym["st_size"] == len(body)
                    and sym["st_value"] == 0 and sym["st_shndx"] == e.get_section_index(".text.check"))
            print("CGUs", units, "check", len(body), sha(body))
            rels = []
            for r in e.get_section_by_name(".rela.text.check").iter_relocations():
                s = syms.get_symbol(r["r_info_sym"])
                name = s.name or e.get_section(s["st_shndx"]).name
                row = (r["r_offset"], r["r_info_type"], r["r_addend"], name)
                print("reloc", *row)
                rels.append(row)
            show(decode(body, 0))
            results.append((body, rels))
    result, = results
    return result


def compare(raw, obj, rels):
    t, c = decode(raw, base), decode(obj, 0)
    require(len(t) == len(c) == 114)
    expected = [0x64df4a0, 0x64e4e60, 0x64e4e68, 0x42320d0, 0x42320d0, 0x64df4a0, 0x63f0a50]
    names = ["sdallocx", "parse_decimal", "to_f64", "drop_in_place$LT$dec..Error",
             "drop_in_place$LT$dec..Error", "sdallocx", "_Unwind_Resume"]
    calls = [i for i in c if i.mnemonic == "call"]
    require(len(calls) == len(rels) == 7)
    require([dest(i) for i in t if i.mnemonic == "call"] == expected)
    for i, (off, kind, add, symbol), name, address in zip(calls, rels, names, expected):
        require(off == i.address + i.size - 4 and obj[off:off+4] == bytes(4))
        require(name in symbol and add == -4 and kind == (9 if address >= 0x64df4a0 else 4))
    # Account for the hoisted pointer load and its two uses before comparing
    # branches by destination instruction. Retain the original push/pop order.
    def logical(ins, target):
        skip = 6 if target else 18
        ptr, owner = ("r14", "r15") if target else ("r15", "r14")
        require(ins[skip].mnemonic == "mov" and ins[skip].op_str ==
                f"{ptr}, qword ptr [{'rsi' if target else owner} + 8]")
        def index(j):
            return j - int(j > skip)
        labels = {i.address: index(j) for j, i in enumerate(ins)}
        out = []
        for j, i in enumerate(ins):
            if j == skip:
                continue
            arg = i.op_str
            if i.mnemonic.startswith("j"):
                arg = labels[dest(i)]
            elif i.mnemonic == "call":
                arg = i.size
            elif i.mnemonic not in ("push", "pop"):
                arg = arg.replace(ptr, "DATA").replace(owner, "OWNER")
                if not target and j == 14:
                    require(arg == "rdi, qword ptr [OWNER + 8]")
                    arg = "rdi, DATA"
            out.append((i.mnemonic, arg))
        return out
    require(logical(t, True) == logical(c, False))


if __name__ == "__main__":
    print("capstone", capstone.__version__, "pyelftools", elftools.__version__)
    print(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip())
    raw = original()
    with tempfile.TemporaryDirectory() as tmp:
        old, _ = build(Path(tmp), 1)
        obj, rels = build(Path(tmp), 16)
    require((len(old), len(obj)) == (176, 600))
    compare(raw, obj, rels)
    print("Extent mismatch 599 vs 600. 113 logical instructions agree after pointer-load accounting.")
    for label, off in [("length", 0x19), ("sign branch", 0xaf), ("parser displacement", 0x4e)]:
        changed = bytearray(obj)
        changed[off] ^= 1
        try:
            compare(raw, bytes(changed), rels)
        except ValueError:
            print("rejected", label, hex(off))
        else:
            raise ValueError(label)
