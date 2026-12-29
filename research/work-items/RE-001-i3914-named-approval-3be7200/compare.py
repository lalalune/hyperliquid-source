"""RE-001 #3914. Keep the compiler fields and the complete timestamp copy separate."""
import argparse
from collections import Counter
import json
from pathlib import Path
import re
import struct
import subprocess
import sys

import capstone

HERE = Path(__file__).resolve().parent
BASE = HERE.parent / "RE-010-node115-agent-named-approve-partial"
sys.path.insert(0, str(BASE))
import verify as old

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
START = 0x3BE7200
SIZE = 1942
COPY = slice(0x5D3, 0x5E2)
KINDS = {2: "PC32", 4: "PLT32", 9: "GOTPCREL"}
require = old.require


def extract(path):
    from elftools.elf.elffile import ELFFile

    matches = []
    for obj in (path / "release/deps").glob("agent_named_probe-*.agent_named_probe.*rcgu.o"):
        with obj.open("rb") as f:
            elf = ELFFile(f)
            syms = elf.get_section_by_name(".symtab")
            for sym in syms.iter_symbols():
                if old.SYMBOL not in sym.name or not sym["st_size"]:
                    continue
                idx = sym["st_shndx"]
                text = elf.get_section(idx).data()
                require(len(text) == sym["st_size"] == SIZE and sym["st_value"] == 0,
                        "compiler section")
                fields = []
                for rel in elf.iter_sections():
                    if rel["sh_type"] != "SHT_RELA" or rel["sh_info"] != idx:
                        continue
                    for r in rel.iter_relocations():
                        callee = syms.get_symbol(r["r_info_sym"])
                        name = callee.name or elf.get_section(callee["st_shndx"]).name
                        name = re.sub(r"\.llvm\.\d+$", "", name)
                        fields.append([r["r_offset"], KINDS[r["r_info_type"]], r["r_addend"], name])
                matches.append((text, sorted(fields)))
    result, = matches
    return result


def decoded(text):
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    decoder.detail = True
    insns = list(decoder.disasm(text, START))
    require(sum(i.size for i in insns) == len(text) == SIZE, "extent")
    return insns


def reference_fields(text):
    fields = {}
    for ins in decoded(text):
        pos = ins.address - START
        if ins.mnemonic == "call" and ins.bytes[0] == 0xE8:
            kind, offset = "PLT32", pos + 1
        elif "[rip " in ins.op_str:
            kind = "GOTPCREL" if ins.mnemonic == "call" else "PC32"
            # Capstone 5.0.7 reports size 2 for 66 0f 6e 05 disp32.
            # Check the four bytes at the reported offset against the decoded address.
            require(ins.disp == struct.unpack_from("<i", text, pos + ins.disp_offset)[0], "RIP displacement")
            offset = pos + ins.disp_offset
        else:
            continue
        require(offset + 4 == pos + ins.size, "trailing field")
        disp, = struct.unpack_from("<i", text, offset)
        fields[offset] = (kind, START + offset + 4 + disp)
    return fields


def copy_steps(text):
    # Check both halves as register transfers. Do not assume the copies commute.
    ops = [i for i in decoded(text) if COPY.start <= i.address-START < COPY.stop]
    require(len(ops) == 4 and sum(i.size for i in ops) == 15, "copy extent")
    steps = []
    for read, write in zip(ops[::2], ops[1::2]):
        r, src = read.operands
        dst, w = write.operands
        require(read.mnemonic == write.mnemonic == "mov" and
                r.type == w.type == capstone.CS_OP_REG and r.reg == w.reg and
                src.type == dst.type == capstone.CS_OP_MEM and
                read.reg_name(src.mem.base) == "rax" and write.reg_name(dst.mem.base) == "rsp" and
                not src.mem.index and not dst.mem.index and src.size == dst.size and
                dst.mem.disp == 0x44 + src.mem.disp, "timestamp transfer")
        steps.append([src.mem.disp, src.size])
    require(sorted(steps) == [[0, 8], [8, 4]], "timestamp spans")
    return steps


def outside(body, fields):
    b = bytearray(body)
    for offset in fields:
        b[offset:offset+4] = bytes(4)
    return bytes(b)


def report(node, code, relocs):
    target = reference_fields(node)
    require(len(target) == len(relocs) == 40, "relocation count")
    require([(p, k) for p, k, _, _ in relocs] == [(p, k) for p, (k, _) in target.items()],
            "relocation sites")
    require(outside(code, target) == code, "unlinked fields")
    wanted = outside(node, target)
    differences = [pos for pos, (x, y) in enumerate(zip(wanted, code)) if x != y]
    require(len(differences) == 10 and all(COPY.start <= n < COPY.stop for n in differences),
            "unexpected compiler residue")
    require(copy_steps(node) == [[0, 8], [8, 4]] and copy_steps(code) == [[8, 4], [0, 8]],
            "timestamp sequence")
    raw = sum(x == y for x, y in zip(node, code))
    return dict(sha256=SHA, start=START, end=START+SIZE, status="partial",
                node_digest=old.digest(node), object_digest=old.digest(code),
                raw_equal=raw, outside_equal=SIZE-4*len(target)-len(differences),
                outside_total=SIZE-4*len(target), differing_offsets=differences,
                target_copy=node[COPY].hex(), compiled_copy=code[COPY].hex(),
                relocations=relocs, destinations={hex(p): hex(d) for p, (_, d) in target.items()})


def linked(path, code, relocs, native):
    elf = path / "release" / old.BIN
    data = elf.read_bytes()
    secs = old.sections(data)
    syms = old.symbols(data, secs)
    va, = [a for a, (sym, n) in syms.items() if old.SYMBOL in sym and n == SIZE]
    body = old.read(data, secs, va, SIZE)
    fields = [p for p, *_ in relocs]
    require(outside(body, fields) == code, "link changed non-relocation bytes")
    insns, _, calls, _ = old.stream(body, va, data, secs, syms)
    target, _, tcalls, _ = native
    require(len(target) == len(insns) == 397, "instruction count")
    residue = [i for i, (a, b) in enumerate(zip(target, insns)) if a != b]
    require(residue == [308, 309, 310, 311], "instruction comparison")
    require(len(calls) == 26 and old.one_to_one(tcalls, calls) == 18, "calls")
    behavior = subprocess.check_output([str(elf.resolve())], text=True).strip()
    require(behavior.startswith("behavior ok"), "probe checks")
    print(path.name, behavior, "instructions 393/397 calls 26 pairs 18")
    return body


def main():
    args = argparse.ArgumentParser()
    args.add_argument("--builds", type=Path)
    args.add_argument("--write", action="store_true")
    options = args.parse_args()
    require(old.SHA == SHA and old.START == START, "target identity")
    node, fde, native, _ = old.target()
    require(fde["end"] == START + SIZE, "FDE")
    print("node #115", SHA, hex(START), hex(START + SIZE))
    blob, record = HERE / "unlinked.bin", HERE / "records.json"
    if options.builds:
        a, b = (options.builds / name for name in ("first", "second"))
        code, relocs = extract(a)
        require((code, relocs) == extract(b), "object drift")
        require(linked(a, code, relocs, native) == linked(b, code, relocs, native), "link drift")
    else:
        require(not options.write, "--write needs both builds")
        code, relocs = blob.read_bytes(), json.loads(record.read_text(encoding="utf-8"))["relocations"]
    result = report(node, code, relocs)
    rows = json.dumps(result, indent=2) + "\n"
    if options.write:
        blob.write_bytes(code)
        record.write_text(rows, encoding="utf-8")
    require(record.read_text(encoding="utf-8") == rows and blob.read_bytes() == code, "record drift")
    print("raw", result["raw_equal"], "/", SIZE, "outside", result["outside_equal"],
          "/", result["outside_total"], dict(Counter(r[1] for r in relocs)))
    print("differing offsets", *map(hex, result["differing_offsets"]))
    print("timestamp at +0x5d3", result["target_copy"], result["compiled_copy"])


if __name__ == "__main__":
    main()
