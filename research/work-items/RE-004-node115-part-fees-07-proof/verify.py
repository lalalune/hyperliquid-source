"""Offline RE-004 #3913 proof. Run from the repository root."""
from hashlib import sha256
from pathlib import Path
from struct import unpack_from
from subprocess import check_output
from tempfile import TemporaryDirectory
import json

import capstone
import elftools
from elftools.elf.elffile import ELFFile

DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
CRATE = Path("src/node115-fee-schedule-compose")
PEER = Path(__file__).resolve().parent.parent / "RE-002-node115-wave20-mono-link"
MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def decode(body, va):
    ins = list(MD.disasm(body, va))
    require(sum(i.size for i in ins) == len(body), "incomplete decode")
    return {i.address: (i.mnemonic, i.op_str) for i in ins}


def direct(code, pc, op):
    mnemonic, dest = code[pc]
    require(mnemonic == op, hex(pc))
    return int(dest, 16)


def run(*cmd):
    return check_output(cmd, text=True).strip()


def compile_rows(tmp):
    cmd = ["rustc", "+1.95.0", "--edition=2021", "--crate-type=lib",
           "--crate-name=fee_extra_rows", "--emit=obj",
           "-Copt-level=3", "-Coverflow-checks=on", "-Ccodegen-units=16"]
    print(" ".join(cmd), "--out-dir <temp>", CRATE / "src/extra.rs")
    run(*cmd, "--out-dir", tmp, CRATE / "src/extra.rs")
    found = {}
    for obj in sorted(Path(tmp).glob("*.o")):
        with obj.open("rb") as stream:
            elf = ELFFile(stream)
            symbols = elf.get_section_by_name(".symtab")
            for sym in symbols.iter_symbols():
                name = sym.name
                if sym["st_info"]["type"] != "STT_FUNC" or "4next17" not in name:
                    continue
                if "ExtraRows" not in name and "btree..map..Iter$" not in name:
                    continue
                sec = elf.get_section(sym["st_shndx"])
                require(sym["st_size"] == sec.data_size and not sym["st_value"], name)
                rel = elf.get_section_by_name(".rela" + sec.name)
                fields = [(r["r_offset"], r["r_info_type"], r["r_addend"],
                           symbols.get_symbol(r["r_info_sym"]).name)
                          for r in rel.iter_relocations()]
                found[name] = obj, sec.data(), fields
    (wrapper,) = [s for s in found if "ExtraRows" in s]
    obj, raw, fields = found[wrapper]
    print("wrapper", wrapper, raw.hex(), fields)
    [(offset, kind, addend, helper)] = fields
    require((offset, kind, addend) == (5, 4, -4) and "btree..map..Iter$" in helper,
            "expected R_X86_64_PLT32 to BTree iterator")
    other, local, relocs = found[helper]
    require(other != obj, "expected external CGU")
    print("local tree", len(local), local.hex(), relocs)
    return obj, wrapper, helper, raw


def unwind(obj, wrapper, stream, eh, row):
    with obj.open("rb") as f:
        elf = ELFFile(f)
        raw = elf.get_section_by_name(".eh_frame").data()
        rel, = elf.get_section_by_name(".rela.eh_frame").iter_relocations()
        sym = elf.get_section_by_name(".symtab").get_symbol(rel["r_info_sym"])
        section = elf.get_section(sym["st_shndx"]).name
        require((rel["r_offset"], rel["r_info_type"], rel["r_addend"], section)
                == (32, 2, 0, ".text." + wrapper), "unwind PC32")
    fde, cie = (int(x, 16) for x in row[4:6])
    stream.seek(eh["sh_offset"] + cie - eh["sh_addr"])
    same(raw[:24], stream.read(24))
    stream.seek(eh["sh_offset"] + fde - eh["sh_addr"])
    target = stream.read(20)
    print("object unwind", raw.hex(), "PC32 +32 addend 0 to wrapper section")
    print("target CIE", raw[:24].hex(), "FDE", target.hex())
    require(len(raw) == 48 and unpack_from("<IIiI", raw, 24) == (20, 28, 0, 70)
            and raw[40:] == bytes(8) and unpack_from("<I", target)[0] == 16
            and target[12:] == raw[36:44], "CFI or extent")
    print("CIE identical, FDE pointers resolved separately, 4 extra object NOPs")


def link(tmp, obj, wrapper, helper, start, peer):
    out = Path(tmp) / "linked"
    run("ld", "--gc-sections", "-e", wrapper, "-Ttext", hex(start),
        "--defsym", helper + "=" + hex(peer), obj, "-o", out)
    with out.open("rb") as stream:
        elf = ELFFile(stream)
        text = elf.get_section_by_name(".text")
        require(text["sh_addr"] == start and elf.header.e_entry == start, "placement")
        return text.data()


def same(a, b):
    require(a == b, "unequal body")


def reject(name, a, b):
    try:
        same(a, b)
    except ValueError:
        print("rejected", name, "differences", differences(a, b))
        return
    raise ValueError("accepted " + name)


def differences(a, b):
    out = [i for i, (x, y) in enumerate(zip(a, b)) if x != y]
    return out + list(range(min(len(a), len(b)), max(len(a), len(b))))


def verify(stream, tmp):
    require(sha256(stream.read()).hexdigest() == DIGEST, "target digest")
    print("node115", DIGEST)
    elf = ELFFile(stream)
    text = elf.get_section_by_name(".text")
    eh = elf.get_section_by_name(".eh_frame")
    index = {}
    for line in Path("work/index/node-115-fde.tsv").read_text().splitlines()[1:]:
        cols = line.split()
        index[int(cols[0], 16)] = cols

    def body(start):
        row = index[start]
        va = int(row[4], 16)
        stream.seek(eh["sh_offset"] + va - eh["sh_addr"])
        size, cie, delta, length = unpack_from("<IIiI", stream.read(16))
        require(size >= 12 and va + 4 - cie == int(row[5], 16)
                and va + 8 + delta == start and length == int(row[2])
                and start + length == int(row[1], 16) and row[3] == ".text",
                "FDE mismatch")
        print("FDE", hex(va), hex(start), length)
        stream.seek(text["sh_offset"] + start - text["sh_addr"])
        return stream.read(length)

    caller = decode(body(0x36a1c20), 0x36a1c20)
    scanner = direct(caller, 0x36a2651, "call")
    start = direct(caller, 0x36a2ab6, "call")
    scan = decode(body(scanner), scanner)
    peer = direct(scan, 0x3d3bac3, "call")
    require(direct(scan, 0x3d3babe, "je") == 0x3d3bae0
            and direct(scan, 0x3d3bace, "jne") == 0x3d3bb1e
            and direct(scan, 0x3d3bb34, "jne") == 0x3d3bac0
            and scan[0x3d3baba] == ("cmp", "rax, 2")
            and scan[0x3d3bb07] == ("lea", "rcx, [rax + 0x20]")
            and scan[0x3d3bb0e] == ("lea", "rdx, [rax + 0x18]")
            and scan[0x3d3bb1e] == ("mov", "rcx, qword ptr [rdx]")
            and scan[0x3d3bac8] == ("test", "rax, rax")
            and scan[0x3d3baeb] == ("jne", "0x3d3bb07")
            and scan[0x3d3bb30] == ("cmp", "rax, 2")
            and caller[0x36a2abb] == ("test", "rax, rax")
            and direct(caller, 0x36a2abe, "je") == 0x36a2d59
            and caller[0x36a2aca] == ("addsd", "xmm0, qword ptr [rdx]")
            and direct(caller, 0x36a2ad4, "jmp") == 0x36a2ab3, "consumer CFG")
    for code, pcs in [(caller, [0x36a2651, 0x36a2ab6, 0x36a2abb, 0x36a2abe, 0x36a2aca, 0x36a2ad4]),
                      (scan, [0x3d3baba, 0x3d3babe, 0x3d3bac3, 0x3d3bac8, 0x3d3bace, 0x3d3baeb,
                              0x3d3bb07, 0x3d3bb0e, 0x3d3bb1e, 0x3d3bb30, 0x3d3bb34])]:
        for pc in pcs:
            print(hex(pc), *code[pc])

    prior = json.loads((PEER / "linked-comparison.json").read_bytes())
    blob = (PEER / "linked-code.bin").read_bytes()
    require(prior["target_sha256"] == DIGEST and
            sha256(blob).hexdigest() == prior["linked_sha256"], "peer provenance")

    def witness(addr):
        row, = [r for r in prior["records"] if r["id"].endswith("-" + format(addr, "x"))]
        data = blob[row["offset"]:row["offset"] + row["length"]]
        require("btree..map..Iter$" in row["source_symbol"] and
                "4next17" in row["source_symbol"] and row["candidates"] == 1,
                "peer family")
        same(body(addr), data)
        print(row["id"], row["source_symbol"], sha256(data).hexdigest())
        return row["source_symbol"]

    wrong = 0x37c4430
    require(witness(peer) == witness(wrong) and wrong != peer, "same layout control")
    obj, wrapper, helper, raw = compile_rows(tmp)
    linked = link(tmp, obj, wrapper, helper, start, peer)
    alternative = link(tmp, obj, wrapper, helper, start, wrong)
    native = body(start)
    unwind(obj, wrapper, stream, eh, index[start])
    print("unlinked differences", differences(raw, native))
    print("linked", linked.hex(), "native", native.hex())
    same(linked, native)
    code = decode(native, start)
    require(direct(code, start + 3, "jne") == peer, "tail destination")
    for pc, ins in code.items():
        print(hex(pc), " ".join(ins).rstrip())
    reject("other registered tree", alternative, native)
    require(code[start + 58] == ("lea", "rdx, [rax + 0x18]"), "success value")
    corrupt = bytearray(native)
    corrupt[0x3d] ^= 8
    require(decode(bytes(corrupt), start)[start + 58] == ("lea", "rdx, [rax + 0x10]"),
            "bad control")
    reject("row value +16", linked, corrupt)
    print("PASS", len(native), "raw equal, no masks")


if __name__ == "__main__":
    print(run("rustc", "+1.95.0", "-V"), run("ld", "-v"),
          "capstone", capstone.__version__, "pyelftools", elftools.__version__)
    with open("artifacts/node/115/hl-node", "rb") as stream, TemporaryDirectory(dir="work") as tmp:
        verify(stream, tmp)
