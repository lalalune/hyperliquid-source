"""Static #115 copies 4/5. ELF extraction adapted from RE-006-i3915-mid-builders (MIT)."""
import hashlib
import io
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

import capstone
import elftools
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = Path.cwd()
sys.path.insert(0, str(ROOT / "tools"))
import fde_extents

NODE = "artifacts/node/115/hl-node"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
SRC = ROOT / "src/node115-mid-market-order-builder"


def require(ok, msg):
    if not ok:
        raise ValueError(msg)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def unwind(elf, index):
    sec = elf.get_section_by_name(".eh_frame")
    rel = elf.get_section_by_name(".rela.eh_frame")
    syms = elf.get_section(rel["sh_link"])
    pc, = [r["r_offset"] for r in rel.iter_relocations() if r["r_info_type"] == 2
           and r["r_addend"] == 0 and syms.get_symbol(r["r_info_sym"])["st_shndx"] == index
           and syms.get_symbol(r["r_info_sym"])["st_value"] == 0]
    data = sec.data()
    at = pc - 8
    frame = data[at:at+84]
    size, distance, initial, length = struct.unpack_from("<IIII", frame)
    require((size, initial, length) == (80, 0, 1011) and frame[82:] == bytes(2), "compiler frame")
    c = at+4-distance
    labels = {r["r_offset"]: syms.get_symbol(r["r_info_sym"]) for r in rel.iter_relocations()
              if r["r_info_type"] == 2 and r["r_addend"] == 0}
    require(labels[c+19].name == "DW.ref.rust_eh_personality", "personality")
    ls = elf.get_section(labels[pc+9]["st_shndx"])
    require(ls.name == ".gcc_except_table.build_order", "LSDA section")
    return data[c:c+32], frame, ls.data()



def build(flags):
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        tmp = Path(tmp)
        base = ["rustc", "+1.95.0", "--edition", "2024", *flags, os.path.relpath(SRC / "proof/mid.rs", tmp)]
        subprocess.run(base + ["--test", "-o", "tests"], cwd=tmp, check=True)
        tests = subprocess.check_output([str(tmp/"tests"), "--test-threads=1"], cwd=tmp, text=True)
        require("6 passed" in tests, "host tests")
        print(flags, [t for t in tests.splitlines() if t.startswith("test ") and t.endswith(" ... ok")])
        subprocess.run(base + ["--crate-type", "rlib", "-Ccodegen-units=256", "-Copt-level=3",
                               "-Coverflow-checks=yes", "-Crelocation-model=pie", "-Csave-temps",
                               "-Cllvm-args=-inline-threshold=250"], cwd=tmp, check=True)
        found, pools = {}, {}
        for path in tmp.glob("*.rcgu.o"):
            elf = ELFFile(io.BytesIO(path.read_bytes()))
            table = elf.get_section_by_name(".symtab")
            for sym in table.iter_symbols():
                index = sym["st_shndx"]
                if sym["st_info"]["type"] != "STT_FUNC" or not isinstance(index, int):
                    continue
                sec = elf.get_section(index)
                if sym.name != "build_order":
                    found[sym.name] = found[sec.name] = (sym["st_size"], sha(sec.data()))
                    continue
                rel = elf.get_section_by_name(".rela.text.build_order")
                require(sec.name == ".text.build_order" and rel["sh_info"] == index and
                        sym["st_value"] == 0 and sym["st_size"] == sec.data_size, "STT_FUNC")
                raw = sec.data()
                frames = unwind(elf, index)
                rows = []
                for r in rel.iter_relocations():
                    ref = table.get_symbol(r["r_info_sym"])
                    label = ref.name or elf.get_section(ref["st_shndx"]).name
                    off = r["r_offset"]
                    rows.append((off, r["r_info_type"], r["r_addend"], label))
                    if r["r_info_type"] == 2:
                        block = elf.get_section(ref["st_shndx"]).data()[ref["st_value"]:]
                        width = {0xed:16, 0xf5:16, 0x3ae:43, 0x3b5:32, 0x3bc:24}.get(off, 8)
                        require(len(block) >= width, "constant length")
                        pools[off] = block[:width]
        helpers = {r[3]:found[r[3]] for r in rows if r[1] == 4 and r[3] != "_Unwind_Resume"}
        return raw, rows, frames, pools, helpers

def run():
    data = (ROOT / NODE).read_bytes()
    require(sha(data) == SHA, "digest")
    print(HERE.name, SHA, sys.version.split()[0], capstone.__version__, elftools.__version__)
    print(subprocess.check_output(["rustc", "+1.95.0", "-vV"], text=True).strip())
    elf = ELFFile(io.BytesIO(data))
    fdes = {r["start"]: r for r in fde_extents.eh_frame_records(data)[1]}
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)

    def read(a, n, section=".text"):
        s = elf.get_section_by_name(section)
        i = a-s["sh_addr"]
        require(0 <= i and i+n <= s["sh_size"], "section")
        pos = s["sh_offset"]+i
        return data[pos:pos+n]

    def body(a):
        return read(a, fdes[a]["end"]-a)

    def edge(parent, site):
        instructions = {a: (n, m, arg) for a, n, m, arg in cs.disasm_lite(body(parent), parent)}
        n, m, arg = instructions[site]
        require(n == 5 and m == "call", "direct edge")
        return int(arg, 16)

    dyn = elf.get_section_by_name(".rela.dyn")
    relatives = {r["r_offset"]: r["r_addend"] for r in dyn.iter_relocations() if r["r_info_type"] == 8}
    slots = {0x64e1890:0x63efe40, 0x64df6a0:0x1680c30, 0x64df4c0:0x1680cab,
             0x64efa28:0x5cad7b0, 0x648b990:0x434c18, 0x648c5f8:0x44e0810, 0x648c610:0x46ef6d0}
    require(all(relatives[k] == v for k, v in slots.items()), "dynamic relative addends")
    for k in (0x64e1890, 0x64df6a0, 0x64df4c0):
        read(k, 8, ".got")
    require(read(0x434c18, 37, ".rodata") == b"l1/src/dex_registry/clearinghouses.rs" and
            struct.unpack("<QII", read(0x648b998, 16, ".data.rel.ro")) == (37,11,29), "panic location")
    plt = elf.get_section_by_name(".rela.plt")
    stub = read(0x63f0a50, 6, ".plt")
    address = 0x63f0a56+struct.unpack("<i",stub[2:])[0]
    jump, = [r for r in plt.iter_relocations() if r["r_offset"] == address]
    require(stub[:2] == bytes.fromhex("ff25") and jump["r_info_type"] == 7 and
            elf.get_section(plt["sh_link"]).get_symbol(jump["r_info_sym"]).name == "_Unwind_Resume", "PLT")

    def external(parent, site):
        dest = edge(parent, site)
        print(f"peer {parent:#x} {site:#x} call {dest:#x} FDE={len(body(dest))}")
        return dest

    for start in (0x58f4c70, 0x58f5060, 0x58f5450, 0x58f5840, 0x23e3b40, 0x23e3f40):
        steps = iter(cs.disasm(body(start), start))
        flow = []
        for op in ("mov rbp, rdx", "mov qword ptr [rsp + 0x20], rbp",
                   "mov r11, qword ptr [rsp + 0x20]", "movups xmm0, xmmword ptr [r11]",
                   "movups xmmword ptr [rsp + 0xf8], xmm0", "mov ecx, dword ptr [r11 + 0x10]",
                   "mov dword ptr [rsp + 0x108], ecx", "lea rdx, [rsp + 0x30]"):
            found = next(i for i in steps if i.mnemonic+" "+i.op_str == op)
            flow.append(hex(found.address))
        print("user copy sites", hex(start), *flow)

    pair = external(0x23fdb60, 0x23fdb90)
    tick = external(0x23ea310, 0x23ea5fa)
    insert = external(0x23ea310, 0x23ea90b)
    require((pair, tick, insert) == (0x22f6370, 0x2891f50, 0x23ebea0), "peer family")
    require(insert == edge(0x23e0ef0, 0x23e27a2), "second insert peer")
    for path in ("proof/mid.rs", "src/lib.rs", "builder_cases.tsv"):
        print(path, sha((SRC/path).read_bytes()))

    for a, caller, site, peer, flags in [
        (0x23e3b40, 0x2c3f5e0, 0x2c40f74, 0x58f4c70, []),
        (0x23e3f40, 0x2bf8d70, 0x2bf92e2, 0x58f5450, ["--cfg", "wide"]),
    ]:
        require(edge(caller, site) == a, "caller")
        print(f"{caller:#x} {site:#x} call {a:#x} end={fdes[a]['end']:#x} peer={peer:#x}")
        obj = build(flags)
        require(obj == build(flags), "repeatability")
        raw, rows, (cie, frame, lsda), pools, helpers = obj
        ref = body(a)
        require(len(ref) == len(raw) == 1011 and len(rows) == 21, "size")
        print("build_order", raw.hex())
        print("target", sha(ref), "raw", sha(raw))
        # Use the disjoint registered builder for shared placement, and other
        # callers for the three different monomorphs. No target field as input.
        common = body(peer)
        kinds = {0x7b: "drop_in_place", 0x8f: "4pair17h", 0x1ab: "4tick17h",
                 0x383: "6insert17h", 0x3dc: "drop_in_place", 0x3e4: "_Unwind_Resume"}
        got = {0x129: "round", 0x3ca: "unwrap_failed", 0x3ea: "panic_in_cleanup"}
        literals = {0xed, 0xf5, 0x110, 0x11a, 0x139, 0x147, 0x155, 0x169, 0x18a, 0x3a9, 0x3b0, 0x3b7}
        expected = sorted(set(kinds) | set(got) | literals)
        fields = {}
        for old, (off, typ, add, sym) in zip(expected, rows, strict=True):
            require(off == old + 5*(old > 0x200) and add == -4 and raw[off:off+4] == bytes(4), "RELA")
            dest = {0x8f: pair, 0x1ab: tick, 0x383: insert}.get(
                old, peer + old + 4 + struct.unpack_from("<i", common, old)[0])
            if old in kinds:
                require(typ == 4 and kinds[old] in sym and edge(a, a+off-1) == dest, "direct")
                if sym in helpers:
                    print("helper", sym, *helpers[sym], len(body(dest)), sha(body(dest)))
                else:
                    require(dest == 0x63f0a50, "resume")
            elif old in got:
                require(typ == 9 and got[old] in sym and dest in slots and
                        raw[off-2:off] == bytes.fromhex("ff15"), "GOT")
            else:
                require(typ == 2 and raw[off-1] & 0xc7 == 5, "PC32")
                block = pools[off]
                if old == 0x3b0:
                    require(dest == 0x648c5f8 and block[8:24] == read(dest+8,16,".data.rel.ro")
                            == struct.pack("<QQ",112,16), "vtable")
                elif old == 0x3b7:
                    require(dest == 0x648b990 and len(block) == 24, "Location")
                else:
                    require(block == read(dest, len(block), ".rodata"), "constant")
            fields[off] = dest + add - (a + off)
            print(f"RELA {off:#x} {typ} {add} {sym} -> {dest:#x}")
        outside = [i for i in range(len(raw)) if not any(o <= i < o+4 for o in fields)]
        require(len(outside) == 927, "field widths")

        def compare(candidate, operands):
            require(len(candidate) == len(raw), "extent")
            require(all(candidate[i] == raw[i] for i in outside), "code")
            require(all(struct.unpack_from("<i", candidate, o)[0] == operands[o] for o in fields), "disp")

        compare(ref, fields)
        fixed = set(outside)
        matches = [b for b, f in fdes.items() if f["end"]-b == len(raw)
                   and all(body_bytes == raw[i] for i, body_bytes in enumerate(body(b)) if i in fixed)]
        require(matches == [a], "unique")
        for off, reason in [(0x1fa, "code"), (0x388, "disp")]:
            bad = bytearray(ref)
            bad[off] ^= 1
            try:
                compare(bad, fields)
            except ValueError as err:
                require(str(err) == reason, "control reason")
            else:
                raise ValueError("accepted corruption")
        ins = list(cs.disasm(ref, a))
        starts = {i.address for i in ins}
        require(sum(i.size for i in ins) == len(ref), "decode")
        for i in ins:
            if i.mnemonic.startswith("j"):
                require(int(i.op_str, 16) in starts, "branch")
            if 0x1f5 <= i.address-a < 0x20f or 0x343 <= i.address-a < 0x362:
                print(hex(i.address), i.mnemonic, i.op_str)
        f = fdes[a]
        target_frame = read(f["fde"], 84, ".eh_frame")
        target_cie = read(f["cie"], 32, ".eh_frame")
        require(struct.unpack_from("<I", target_frame, 4)[0] == f["fde"]+4-f["cie"]
                and struct.unpack_from("<i", target_frame, 8)[0] == a-f["fde"]-8
                and struct.unpack_from("<i", target_frame, 17)[0] == f["lsda"]-f["fde"]-17, "FDE links")
        require(frame[:4]+frame[12:17]+frame[21:] == target_frame[:4]+target_frame[12:17]+target_frame[21:]
                and cie[:19]+cie[23:] == target_cie[:19]+target_cie[23:]
                and struct.unpack_from("<i", target_cie, 19)[0]+f["cie"]+19 == 0x64efa28
                and lsda == read(f["lsda"], len(lsda), ".gcc_except_table"), "unwind")
        print("unwind links", hex(f["cie"]), hex(f["fde"]), hex(f["lsda"]))
        print("CIE/FDE/LSDA", cie.hex(), frame.hex(), lsda.hex())
        print("raw differences", sum(x != y for x,y in zip(raw,ref)), "fixed 927/927 unique",
              "RELA 21/21 controls rejected +0x1fa +0x388")

if __name__ == "__main__":
    run()
