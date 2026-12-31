"""Rebuild the four #115 midpoint order constructors. Static ELF comparison only."""
import argparse
import hashlib
import io
import json
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile

import capstone
import elftools
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = Path.cwd()
PACKET = "research/work-items/" + HERE.name
PREFIX = "node115-i3915-mid-builders-"
PACKETS = ROOT / "research/work-items"
sys.path.insert(0, str(ROOT / "tools"))
import fde_extents

NODE = "artifacts/node/115/hl-node"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
FIXTURES = PACKETS / "RE-014-mid-market-order-builder-115/builder_cases.tsv"
CASES = {
    0x58f4c70: (0x55988f0, 0x559a3c0),
    0x58f5060: (0x5594f60, 0x5596a5c),
    0x58f5450: (0x54dc210, 0x54dc5de),
    0x58f5840: (0x54db9a0, 0x54dbd6e),
}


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
    require((size, initial, length) == (80, 0, 1006) and frame[82:] == bytes(2), "compiler frame")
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
        shutil.copyfile(HERE / "mid.rs", tmp / "mid.rs")
        cases = FIXTURES.read_bytes()
        require(sha(cases) == "5110b96a86623344220e0f30a3f7a9bf603ac7bff211ee3df5f87c8333b0d557", "RE-014 cases")
        (tmp/"builder_cases.tsv").write_bytes(cases)
        base = ["rustc", "+1.95.0", "--edition", "2024", *flags, "mid.rs"]
        subprocess.run(base + ["--test", "-o", "tests"], cwd=tmp, check=True)
        tests = subprocess.check_output([str(tmp/"tests"), "--test-threads=1"], cwd=tmp, text=True)
        require("3 passed" in tests, "host tests")
        print(flags, [t for t in tests.splitlines() if t.startswith("test tests::")])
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
                        width = {0xed:16, 0xf5:16, 0x3a9:43, 0x3b0:32, 0x3b7:24}.get(off, 8)
                        require(len(block) >= width, "constant length")
                        pools[off] = block[:width]
        helpers = {r[3]:found[r[3]] for r in rows if r[1] == 4 and r[3] != "_Unwind_Resume"}
        return raw, rows, frames, pools, helpers


def placements(second, wide):
    return [(0x7b, 4, "drop_in_place", 0x44e0810), (0x8f, 4, "4pair17h", 0x50eaf10),
            (0xed, 2, ".LCPI", 0x451210), (0xf5, 2, ".LCPI", 0x450170),
            (0x110, 2, ".LCPI", 0x4592c8 if wide else 0x4592c0),
            (0x11a, 2, ".LCPI", 0x459bf0 if wide else 0x459790),
            (0x129, 9, "round", 0x64e1890), (0x139, 2, ".LCPI", 0x459010),
            (0x147, 2, ".LCPI", 0x459090), (0x155, 2, ".LCPI", 0x459090),
            (0x169, 2, ".LCPI", 0x459360), (0x18a, 2, ".LCPI", 0x458d58),
            (0x1ab, 4, "4tick17h", 0x5a01110), (0x383, 4, "6insert17h", 0x5909b30 if second else 0x5901dd0),
            (0x3a9, 2, ".rodata.", 0x7d3212), (0x3b0, 2, ".data.rel.ro.", 0x648c5f8),
            (0x3b7, 2, ".data.rel.ro.", 0x648b990), (0x3ca, 9, "unwrap_failed", 0x64df6a0),
            (0x3dc, 4, "drop_in_place", 0x44e0810), (0x3e4, 4, "_Unwind_Resume", 0x63f0a50),
            (0x3ea, 9, "panic_in_cleanup", 0x64df4c0)]


def place(raw, rows, start, spec):
    require(len(raw) == 1006 and len(rows) == len(spec), "extent or RELA count")
    linked = bytearray(raw)
    for (i, kind, add, label), (off, typ, fragment, dest) in zip(rows, spec, strict=True):
        require((i, kind, add) == (off, typ, -4) and raw[i:i+4] == bytes(4) and fragment in label, "operand")
        if typ == 9:
            require(raw[i-2:i] == bytes.fromhex("ff15"), "GOT")
        elif typ == 4:
            require(raw[i-1] == 232, "direct")
        else:
            require(typ == 2 and raw[i-1] & 0xc7 == 5, "RIP-relative")
        struct.pack_into("<i", linked, i, dest+add-start-i)
    return bytes(linked)


def run():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--register", action="store_true")
    args = parser.parse_args()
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
    report = dict(target=dict(path=NODE, sha256=SHA), windows=[], comparisons=[], relative_slots=slots)
    report["insert_word_copies"] = {}
    for dest in (0x5901dd0, 0x5909b30):
        insns = {i-dest: (n, op, args) for i,n,op,args in cs.disasm_lite(body(dest), dest)}
        require(insns[0x52][1:] == ("mov", "dword ptr [rsp + 0x68], ecx") and
                insns[0x56][1:] == ("mov", "dword ptr [rsp + 0x180], r8d"), "insert arguments")
        copies = {0x52: read(dest+0x52, 12).hex()}
        for offset, stack in ((0xe71, 0xac8), (0x215a, 0x3d8), (0x2606, 0x888)):
            cursor = offset
            for arg in ("eax, dword ptr [rsp + 0x68]", f"dword ptr [rsp + {stack:#x}], eax",
                        "eax, dword ptr [rsp + 0x180]", f"dword ptr [rsp + {stack+4:#x}], eax"):
                n, op, operand = insns[cursor]
                require((op, operand) == ("mov", arg), "adjacent words")
                cursor += n
            copies[offset] = read(dest+offset, cursor-offset).hex()
        report["insert_word_copies"][dest] = copies
    bodies = unplaced = b""
    for index, (a, (caller, site)) in enumerate(CASES.items()):
        second, wide = bool(index & 1), bool(index & 2)
        flags = (["--cfg", "second"] if second else []) + (["--cfg", "wide"] if wide else [])
        obj = build(flags)
        require(obj == build(flags), "two stable builds")
        raw, rows, (cie, frame, lsda), pools, helpers = obj
        spec = placements(second, wide)
        f = fdes[a]
        ref = body(a)
        require(len(ref) == len(raw) and edge(caller, site) == a, "extent and incoming call")
        outside = [i for i in range(len(raw)) if not any(o <= i < o+4 for o, *_ in rows)]
        matches = []
        for start, fd in fdes.items():
            if fd["end"]-start == len(raw):
                candidate = body(start)
                if all(raw[i] == candidate[i] for i in outside):
                    matches.append(start)
        require(matches == [a] and len(outside) == 922, f"twins {matches}")
        result = place(raw, rows, a, spec)
        require(result == ref, "full placement")
        gaps = []
        for (off, typ, _, dest), (_, _, _, symbol) in zip(spec, rows, strict=True):
            if typ == 4:
                require(edge(a, a+off-1) == dest, "call target")
                if symbol in helpers:
                    n, digest = helpers[symbol]
                    target = body(dest)
                    gaps.append(dict(symbol=symbol, start=dest, target_bytes=len(target), target_sha256=sha(target),
                                     local_bytes=n, local_sha256=digest))
            if typ == 2:
                value = pools[off]
                if off == 0x3b7:
                    require(len(value) == 24, "Location shape")
                elif off == 0x3b0:
                    require(value[8:24] == read(dest+8, 16, ".data.rel.ro") == struct.pack("<QQ",112,16), "vtable layout")
                else:
                    require(value == read(dest, len(value), ".rodata"), "literal")
        linked = bytearray(frame)
        struct.pack_into("<Ii", linked, 4, f["fde"]+4-f["cie"], a-f["fde"]-8)
        struct.pack_into("<i", linked, 17, f["lsda"]-f["fde"]-17)
        placed_cie = bytearray(cie)
        struct.pack_into("<i", placed_cie, 19, 0x64efa28-f["cie"]-19)
        require(placed_cie == read(f["cie"], 32, ".eh_frame") and
                linked == read(f["fde"], 84, ".eh_frame") and
                lsda == read(f["lsda"], len(lsda), ".gcc_except_table"), "unwind")
        for i in range(len(ref)):
            bad = bytearray(ref)
            bad[i] ^= 1
            require(result != bad, "single byte mutation")
        for i, (_, _, _, dest) in enumerate(spec):
            wrong = spec.copy()
            wrong[i] = (*spec[i][:3], dest+8)
            require(place(raw, rows, a, wrong) != ref, "wrong destination")
        for b, r in [(raw[:-1], rows), (raw, rows[:-1]), (raw, [(0x7b, 2, -4, rows[0][3]), *rows[1:]]),
                     (raw, [(0x7b, 4, 0, rows[0][3]), *rows[1:]])]:
            try:
                place(b, r, a, spec)
            except ValueError:
                continue
            raise ValueError("accepted damaged input")
        diff = [(i, x, y) for i, (x, y) in enumerate(zip(raw, ref)) if x != y]
        require(len(diff) == 75+second, "raw differences")
        print(hex(a), hex(f["end"]), "raw", len(raw)-len(diff), "placed 1006 controls 1031",
              "FDE", hex(f["fde"]), "CIE", hex(f["cie"]), "LSDA", hex(f["lsda"]), sha(ref))
        report["comparisons"].append(dict(flags=flags, frame=f, placed_fde=linked.hex(),
            placed_cie=placed_cie.hex(), cie=cie.hex(), fde=frame.hex(), lsda=lsda.hex(),
            unplaced=sha(raw), fields=rows, differences=diff, placements=spec, matches=matches,
            pools={k:v.hex() for k,v in pools.items()}, caller=[caller,site,read(site-6,24).hex()],
            unresolved=gaps))
        report["windows"].append(dict(id=PREFIX+f"{a:x}", target="node115", component="orderbook",
            label=f"Midpoint order builder (0x{a:x})", start=a, end=f["end"],
            target_body_sha256=sha(ref), source_kind="first-party clean-room rebuild",
            boundary_basis="Complete #115 .text FDE and Rust 1.95.0 STT_FUNC, 21 PC-relative RELAs placed against #115 calls, pools, metadata and GOT",
            source=dict(path=PACKET+"/bodies.bin", encoding="binary", offset=len(bodies),
                        body_sha256=sha(result)), evidence=PACKET+"/README.md", relocations=None))
        bodies += result
        unplaced += raw
    files = {"windows.json": (json.dumps(report, indent=2, sort_keys=True)+"\n").encode(),
             "bodies.bin": bodies, "unplaced.bin": unplaced}
    for name, value in files.items():
        if args.write:
            (HERE/name).write_bytes(value)
        require((HERE/name).read_bytes() == value, name)
    if args.register:
        require(HERE == ROOT/PACKET, "packet location")
        sys.path.insert(0, str(PACKETS / "RE-006-node115-orderbook-fde-rebuild"))
        import register
        register.PACKET, register.PREFIX = PACKET, PREFIX
        register.PINNED = (*files, "README.md", "mid.rs", "verify.py")
        register.main()


if __name__ == "__main__":
    run()
