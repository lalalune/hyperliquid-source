# SPDX-License-Identifier: MIT
"""Predict swapped_margin relocations from disjoint #115 peers. No image writes."""
import hashlib
import io
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

import capstone as cs
from capstone.x86 import X86_REG_RIP, X86_OP_IMM, X86_OP_MEM
from elftools.elf.elffile import ELFFile

sys.path.insert(0, str(Path("tools").resolve()))
from fde_extents import eh_frame_records

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
BASE = 0x4483920
CRATE = "src/node115-risk-side-margin-swap"
BUILD = "cargo +1.95.0 rustc -j2 -q --release --locked --offline -p side_margin_l1 -- --emit=obj"


def check(ok, why):
    if not ok:
        raise ValueError(why)


def cfg(code, start):
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    md.detail = True
    ins = {i.address: i for i in md.disasm(code, start)}
    check(sum(i.size for i in ins.values()) == len(code), "decode")
    pending, seen = [start], set()
    while pending:
        pc = pending.pop()
        if pc in seen:
            continue
        seen.add(pc)
        i = ins[pc]
        if i.group(cs.CS_GRP_JUMP):
            check(i.operands[0].type == X86_OP_IMM, "indirect branch")
            pending.append(i.operands[0].imm)
        if i.mnemonic not in ("jmp", "ret", "ud2") and pc+i.size < start+len(code):
            pending.append(pc+i.size)
    check(seen == set(ins), "unreachable instruction")
    print(f"CFG {start:x} bytes={len(code)} reachable={len(seen)}")
    return ins


def ref(ins, site, mnemonic):
    i = ins[site]
    check(i.mnemonic == mnemonic, "peer opcode")
    op = i.operands[-1]
    if op.type == X86_OP_IMM:
        return op.imm
    check(op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP, "peer RIP")
    return site + i.size + op.mem.disp


def obj_location(obj, section):
    reloc, = obj.get_section_by_name(".rela"+section.name).iter_relocations()
    check((reloc["r_offset"], reloc["r_info_type"]) == (0, 1), "Location pointer")
    sym = obj.get_section_by_name(".symtab").get_symbol(reloc["r_info_sym"])
    data = obj.get_section(sym["st_shndx"]).data()
    pos = sym["st_value"] + reloc["r_addend"]
    ptr, length, line, col = struct.unpack("<QQII", section.data())
    check(ptr == 0 and pos+length <= len(data), "file slice")
    name = data[pos:pos+length].decode()
    if name.endswith("/indexmap-2.10.0/src/map.rs"):
        name = "indexmap/src/map.rs"
    return name, line, col


def compare(raw, target, predictions):
    differences = {n for n, (a, b) in enumerate(zip(raw, target)) if a != b}
    fields = set()
    for off, value in predictions.items():
        check(raw[off:off+4] == bytes(4), "nonzero RELA input")
        check(struct.unpack_from("<i", target, off)[0] == value, f"prediction +{off:x}")
        fields.update(range(off, off+4))
    check(len(fields) == 48 and len(raw) == len(target) == 650, "extent")
    check(not differences-fields, "non-field mismatch")
    return len(differences)


def main():
    image = Path("artifacts/node/115/hl-node").read_bytes()
    check(hashlib.sha256(image).hexdigest() == SHA, "digest")
    print("node115", SHA, "capstone", cs.__version__)
    elf = ELFFile(io.BytesIO(image))
    sections = list(elf.iter_sections())

    def read(addr, size):
        s, = [s for s in sections if s["sh_addr"] and s["sh_addr"] <= addr
              and addr+size <= s["sh_addr"]+s["sh_size"] and s["sh_type"] != "SHT_NOBITS"]
        offset = addr-s["sh_addr"]+s["sh_offset"]
        return image[offset:offset+size]

    dyn = {a: v for a, k, v in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data()) if k == 8}
    fdes = {r["start"]: r["end"] for r in eh_frame_records(image)[1]}
    caller = cfg(read(0x447fe90, fdes[0x447fe90]-0x447fe90), 0x447fe90)
    side = cfg(read(0x4483860, fdes[0x4483860]-0x4483860), 0x4483860)
    lev = cfg(read(0x44831a0, fdes[0x44831a0]-0x44831a0), 0x44831a0)
    start = dyn[ref(caller, 0x4480c14, "call")]
    check(start == BASE and fdes[start] == start+650, "caller binding")
    # Independent of the twelve subject fields.
    direct = {key: ref(side, site, "call") for key, site in
              [("3get17", 0x4483871), ("4hash17", 0x44838b3), ("12get_index_of17", 0x44838c4)]}
    check([direct["4hash17"], direct["12get_index_of17"]] ==
          [ref(lev, a, "call") for a in (0x4483205, 0x4483215)], "position peer")
    got = {"8reserved17": ref(caller, 0x447ff23, "call"),
           "14quantity_alert17": ref(lev, 0x44833ee, "call"),
           "18panic_bounds_check": ref(side, 0x4483917, "call")}
    check(ref(lev, 0x4483465, "call") == got["14quantity_alert17"], "shared report")
    check(list(direct.values()) == [0x47171f0, 0x47172c0, 0x3ed2d10] and
          [dyn[s] for s in got.values()] == [0x421a520, 0x4524e40, 0x1680cbf], "helper identity")
    locs = {}
    for pc in [ref(lev, 0x44833e5, "lea"), ref(lev, 0x4483449, "lea"), ref(side, 0x448390d, "lea")]:
        _, length, line, col = struct.unpack("<QQII", read(pc, 24))
        path = read(dyn[pc], length).decode().removeprefix("/home/ubuntu/hl/code_Mainnet/z_vendor/")
        locs[path, line, col] = pc
        print(f"peer Location {pc:x} file={dyn[pc]:x} {path}:{line}:{col}")
    print(subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip())
    print(BUILD)
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        subprocess.run(BUILD.split(), cwd=CRATE, check=True,
                       env=dict(os.environ, CARGO_TARGET_DIR=str(Path(tmp).resolve())))
        path, = Path(tmp).glob("release/deps/side_margin_l1*.o")
        path_bytes = path.read_bytes()
        obj = ELFFile(io.BytesIO(path_bytes))
    sec, = [s for s in obj.iter_sections() if s.name.startswith(".text.") and "14swapped_margin17" in s.name]
    raw = sec.data()
    print(sec.name, raw.hex())
    ins = cfg(raw, start)
    fields = {i.address-start+(i.imm_offset if i.imm_size else i.disp_offset): i
              for i in ins.values() if i.mnemonic in ("call", "lea")}
    predictions = {}
    used = set()
    location_sections = {}
    for r in obj.get_section_by_name(".rela"+sec.name).iter_relocations():
        off, kind, add = (r[k] for k in ("r_offset", "r_info_type", "r_addend"))
        sym = obj.get_section_by_name(".symtab").get_symbol(r["r_info_sym"])
        i = fields[off]
        check(add == -4 and i.address+i.size == start+off+4, "field alignment")
        if kind == 2:
            check(i.mnemonic == "lea", "data operand")
            key = obj_location(obj, obj.get_section(sym["st_shndx"]))
            location_sections[key] = obj.get_section(sym["st_shndx"])
            dest = locs[key]
            label = str(key)
        else:
            check(i.mnemonic == "call" and kind in (4, 9), "call operand")
            table = direct if kind == 4 else got
            label = sym.name
            if kind == 4:
                helper = obj.get_section(sym["st_shndx"])
                label = helper.name
            key, = [k for k in table if k in label]
            dest = table[key]
            entry = dest if kind == 4 else dyn[dest]
            if key not in used:
                print(f"helper {key} {entry:x} FDE={fdes[entry]-entry}",
                      f"local_section={helper.data_size}" if kind == 4 else "external")
        used.add(key)
        value = dest + add - (start+off)
        predictions[off] = value
        print(f"+{off:03x} type={kind} A={add} S={dest:x} predicted={struct.pack('<i',value).hex()} {label}")
    check(used == set(direct)|set(got)|set(locs) and len(predictions) == 12, "binding set")
    target = read(start, 650)
    count = compare(raw, target, predictions)
    check(count == 42, "baseline")
    print(f"raw_diff={count} nonfield_equal=602/602 predicted_fields=12/12 residual=0")
    # Corrupt only the line in each actual Rust Location record. Caller bytes
    # and the original relocation table stay intact.
    for key, section in location_sections.items():
        damaged = bytearray(path_bytes)
        damaged[section["sh_offset"]+16] ^= 1
        other = ELFFile(io.BytesIO(damaged))
        bad_key = obj_location(other, other.get_section_by_name(section.name))
        check(bad_key not in locs and bad_key[1] == key[1] ^ 1, "accepted damaged Location")
    print("rejected 3/3 corrupt object Location lines with unchanged caller text")
    for n in [*predictions, 0]:
        damaged = bytearray(target)
        damaged[n] ^= 1
        try:
            compare(raw, damaged, predictions)
        except ValueError as e:
            check(str(e) == (f"prediction +{n:x}" if n else "non-field mismatch"), "control reason")
        else:
            raise ValueError("accepted damaged input")
    print("rejected 12/12 individual displacement corruptions and 1/1 opcode corruption")


if __name__ == "__main__":
    main()
