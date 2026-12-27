# SPDX-License-Identifier: MIT
"""Static RE-005 #3912 check. Run from the repository root."""
import hashlib
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

import capstone as cs
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
DEC = Path("research/work-items/RE-010-node115-vote-global-check-number/dec/src/lib.rs")
VA = 0x46C83B0
MD = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
MD.detail = True


def check(ok, why):
    if not ok:
        raise ValueError(why)


def decode(data, start):
    rows = list(MD.disasm(data, start))
    check(sum(i.size for i in rows) == len(data), "short decode")
    return rows


def report(data, start):
    print("body", len(data), hashlib.sha256(data).hexdigest())
    for i in decode(data, start):
        print(f"{i.address:08x} {i.bytes.hex():24} {i.mnemonic} {i.op_str}".rstrip())


def dest(i):
    if i.operands[0].type == cs.CS_OP_IMM:
        return i.operands[0].imm
    check(i.operands[0].mem.base == cs.x86.X86_REG_RIP, "not RIP relative")
    return i.address + i.size + i.disp


def target():
    with open("artifacts/node/115/hl-node", "rb") as f:
        digest = hashlib.file_digest(f, "sha256").hexdigest()
        check(digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301", "node")
        print("RE-005 #3912 node 115", digest)
        e = ELFFile(f)

        def read(a, n):
            off, = e.address_offsets(a, n)
            f.seek(off)
            return f.read(n)

        h = e.get_section_by_name(".eh_frame_hdr")["sh_addr"]
        check(read(h, 4).hex() == "011b033b", "hdr")
        start, ptr = struct.unpack("<ii", read(h + 12 + 87690 * 8, 8))
        a = h + ptr
        length, back, delta, size = struct.unpack("<IIiI", read(a, 16))
        check(read(a + 4 - back + 8, 17).hex() == "017a504c5200017810079b11244b051b1b", "cie")
        check(h + start == a + 8 + delta == VA and (length, size) == (80, 701), "fde")
        print("FDE", hex(a), hex(VA), hex(VA + size))
        raw = read(VA, size)
        slots = {0x64e6b40: VA, 0x64e4e60: 0x43099f0, 0x64e4e68: 0x5c44b40, 0x64df4a0: 0x635de30}
        rel = e.get_section_by_name(".rela.dyn").data()
        check(sorted((x, y) for x, k, y in struct.iter_unpack("<QQq", rel)
                     if k == 8 and x in slots) == sorted(slots.items()), "slots")
        for x, y in slots.items():
            print("RELATIVE", hex(x), hex(y))
        for lo, hi in [(0x28cd7a0, 0x28d8ac4), (0x538cd30, 0x5397b4d), (0x5397b50, 0x53a296d)]:
            rows = decode(read(lo, hi-lo), lo)
            hits = [j for j, i in enumerate(rows) if i.mnemonic == "call" and
                    i.bytes[:2] == b"\xff\x15" and dest(i) == 0x64e6b40]
            check(len(hits) == 3, "caller")
            for j in hits:
                seq = rows[j:j+4]
                check(any(i.mnemonic == "cmp" and i.op_str == "eax, 0x1a2" for i in seq), "result")
                print(hex(lo), hex(seq[0].address), *(i.bytes.hex() for i in seq))
        calls = [dest(i) for i in decode(raw, VA) if i.mnemonic == "call"]
        check(calls == [0x64e4e60, 0x64e4e68, 0x42320d0, 0x64df4a0, 0x64df4a0, 0x63f0a50], "calls")
        plt = e.get_section_by_name(".rela.plt")
        jump, = decode(read(calls[-1], 6), calls[-1])
        r, = [r for r in plt.iter_relocations() if r["r_offset"] == dest(jump)]
        check(jump.mnemonic == "jmp" and r["r_info_type"] == 7 and
              e.get_section(plt["sh_link"]).get_symbol(r["r_info_sym"]).name == "_Unwind_Resume", "plt")
        ref, = decode(read(0x46c84d4, 8), 0x46c84d4)
        check(ref.address + ref.size + ref.disp == 0x4592b0 and
              read(0x4592b0, 8) == struct.pack("<d", 1.), "limit")
        print("PLT", hex(dest(jump)), "_Unwind_Resume; limit 0x4592b0 = 1.0")
        report(raw, VA)
        return raw


def build(shared):
    source = DEC.read_bytes()
    check(hashlib.sha256(source).hexdigest() ==
          "b024e9580e3df5abc7bd3e9c373d9b82f134d28e84843adbc79ab334f8c9ad68", "decimal probe")
    # Extend only the observed tags in the existing ABI probe.
    source = source.replace(b"Negative = 0x154,", b"Interval(u64) = 0x154, Range = 0x155,")
    rust = [os.environ["RUSTC"]] if "RUSTC" in os.environ else ["rustc", "+1.95.0"]
    version = subprocess.check_output(rust + ["-V"], text=True).strip()
    check(version.startswith("rustc 1.95.0 (59807616e "), "rustc")
    print(version)
    flags = ["--target", "x86_64-unknown-linux-gnu", "-Copt-level=3", "-Coverflow-checks=y",
             "-Ccodegen-units=1"]
    with tempfile.TemporaryDirectory() as temp:
        d = Path(temp)
        (d / "dec.rs").write_bytes(source)
        (d / "candidate.rs").write_bytes((HERE / "candidate.rs").read_bytes())
        for args in [["--crate-type=rlib", "dec.rs"],
                     ["--emit=obj", "--extern", "dec=libdec.rlib", "candidate.rs"] +
                     (["--cfg", "shared_drop"] if shared else [])]:
            print("rustc", *flags, *args)
            subprocess.run(rust + flags + args, cwd=d, check=True)
        with (d / "candidate.o").open("rb") as f:
            e = ELFFile(f)
            body = e.get_section_by_name(".text.check").data()
            syms = e.get_section_by_name(".symtab")
            fn, = syms.get_symbol_by_name("check")
            check(fn["st_size"] == len(body) and fn["st_value"] == 0 and
                  fn["st_shndx"] == e.get_section_index(".text.check") and
                  fn["st_info"]["type"] == "STT_FUNC", "symbol")
            rels = []
            for r in e.get_section_by_name(".rela.text.check").iter_relocations():
                sym = syms.get_symbol(r["r_info_sym"])
                name = sym.name or e.get_section(sym["st_shndx"]).name
                off = r["r_offset"]
                check(r["r_addend"] == -4 and body[off:off+4] == bytes(4), "addend")
                if name.startswith(".LCPI"):
                    k = sym["st_value"]
                    check(e.get_section(sym["st_shndx"]).data()[k:k+8] == struct.pack("<d", 1.), "constant")
                rels.append((off, r["r_info_type"], name))
                print("relocation", hex(off), r["r_info_type"], -4, name)
            report(body, 0)
            return body, rels

def compare(raw, body, rels, shared):
    expected = [(0xcd, 9, "parse_decimal"), (0x104, 9, "to_f64"),
                (0x125, 4, "drop_in_place$LT$dec..Error$GT$"), (0x141, 2, ".LCPI"),
                (0x268, 9, "rust_dealloc"), (0x2ba, 9, "rust_dealloc"),
                (0x2c2, 4, "_Unwind_Resume")] if shared else [
                (0xd0, 9, "parse_decimal"), (0x113, 9, "to_f64"), (0x136, 2, ".LCPI"),
                (0x24a, 9, "rust_dealloc"), (0x28e, 9, "rust_dealloc"), (0x296, 4, "_Unwind_Resume")]
    check(len(rels) == len(expected) and all(
        (a, k) == (b, t) and token in name
        for (a, k, name), (b, t, token) in zip(rels, expected)), "bindings")
    check(len(body) == (710 if shared else 666), "extent")
    start = rels[0][0] - 2
    check(body[start:start+2] == b"\xff\x15", "parser call")
    # Fixed target span from parser call to end of upper-bound branch.
    # Each build excludes only its own object relocations. No instruction resync.
    mask = {off + j - start for off, _, _ in rels for j in range(4)}
    diff = [j for j in range(128) if j not in mask and body[start+j] != raw[0xb2+j]]
    count = sum(j not in mask for j in range(128))
    common = set(range(128)) - {k+j for k in (2, 57, 90, 118, 69, 104) for j in range(4)}
    check(mask.intersection(range(128)) <= (set(range(128)) - common), "common mask")
    same = sum(body[start+j] == raw[0xb2+j] for j in common)
    if shared:
        check(body[0x18d:0x1f0] == raw[0x1a6:0x209], "error copy")
        check(body[0x146] == 0x83, "upper bound")
        check(all(any(lo <= j < lo + 4 for lo in (18, 80, 110, 124)) for j in diff), "parser")
        branches = [i for i in decode(body[start:start+128], start) if i.group(cs.CS_GRP_JUMP)]
        check([(i.mnemonic, dest(i)) for i in branches] ==
              [("jne", 0x18d), ("jne", 0x281), ("ja", 0x28a), ("jae", 0x28a)], "edges")
        check(body[0x281:0x285].hex() == "66b8af00" and body[0x28a:0x28f].hex() == "66c7035501", "tags")
        print("error staging 99/99 raw; interval and length boundary pairs")
        obj = {i.address: i for i in decode(body, 0)}
        node = {i.address-VA: i for i in decode(raw, VA)}
        for t, j, c, b, limit in [(0x3f, 0x4c, 0x40, 0x4d, (2**64-1)//20),
                                   (0x9b, 0x9f, 0xaf, 0xb8, 101)]:
            check(node[j].mnemonic == "jae" and obj[b].mnemonic == "jbe", "predicate")
            x, y = node[t].operands[1].imm, obj[c].operands[1].imm
            check(x == y+1 == limit, "threshold")
            for v in (limit-1, limit):
                check((v >= x) == (not v <= y), "boundary")
                print(v, "reject", v >= x)
    print("same positions", same, "/", len(common))
    print("parser +128 bytes", count-len(diff), "/", count, "nonrelocation equal; different offsets", diff)


if __name__ == "__main__":
    check(sys.argv[1:] in (["baseline"], ["new"]), "use baseline or new")
    shared = sys.argv[1] == "new"
    raw = target()
    body, rels = build(shared)
    compare(raw, body, rels, shared)
    if shared:
        for reason, offset in [("upper bound", 0x146), ("error copy", 0x191), ("bindings", None)]:
            damaged, fields = bytearray(body), rels.copy()
            if offset is None:
                fields[2] = (*fields[2][:2], fields[1][2])
            else:
                damaged[offset] ^= 1
            try:
                compare(raw, damaged, fields, True)
            except ValueError as e:
                check(str(e) == reason, "unexpected rejection")
                print("rejected", reason)
            else:
                raise ValueError("accepted " + reason)
