"""Static #115 MPSC close comparison. Report unequal extents without byte credit."""
import hashlib
import io
from pathlib import Path
import struct
import sys

import capstone as cs
from elftools.elf.elffile import ELFFile

sys.path.insert(0, "tools")
from fde_extents import eh_frame_records

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
# Element width, Tx::drop, callers with two separately released Arc fields.
CASES = [(40, 0x2cdaf10, (0x2a96ba0, 0x2c84b50, 0x2ac62f0, 0x2ca8d30)),
         (8, 0x2cdb3b0, (0x2ab96c0, 0x2c9d1f0)),
         (32, 0x2cdb850, (0x2dddc40, 0x2a93f30, 0x2c82ab0))]
SLOTS = {0x64df480: 0x6355830, 0x64df490: 0x141e251,
         0x644ee98: 0x43165f, 0x64df520: 0x1681da0}
FIELDS = (0x9b, 0x22d, 0x234, 0x23a)
MD = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
MD.detail = True


def sha(data):
    return hashlib.sha256(data).hexdigest()


def require(test, desc):
    if not test:
        raise ValueError(desc)


def relocs(o, section):
    table = o.get_section_by_name(".rela" + section)
    syms = o.get_section(table["sh_link"])
    for r in table.iter_relocations():
        yield r["r_offset"], r["r_info_type"], r["r_addend"], syms.get_symbol(r["r_info_sym"])


def check_location(objects, name):
    (o, sym), = [(o, s) for o in objects
                 for s in o.get_section_by_name(".symtab").get_symbol_by_name(name) or []
                 if isinstance(s["st_shndx"], int)]
    section = o.get_section(sym["st_shndx"])
    _, size, line, col = struct.unpack("<QQII", section.data())
    (pos, kind, add, path), = relocs(o, section.name)
    begin = path["st_value"] + add
    filename = o.get_section(path["st_shndx"]).data()[begin:begin+size]
    require((pos, kind, line, col) == (0, 1, 361, 36)
            and filename.endswith(b"/src/sync/mpsc/block.rs"), "object panic Location")
    return size


def extract(folder):
    objects = [ELFFile(io.BytesIO(p.read_bytes())) for p in sorted(folder.glob("channels.channels.*.rcgu.o"))]
    found = {}
    for o in objects:
        frame = o.get_section_by_name(".eh_frame").data()
        entries = {sym["st_shndx"]: offset-8 for offset, kind, add, sym in relocs(o, ".eh_frame")
                   if kind == 2 and add == 0}
        for s in o.get_section_by_name(".symtab").iter_symbols():
            if "chan..Tx" not in s.name or "drop..Drop" not in s.name or not s["st_size"]:
                continue
            index = s["st_shndx"]
            section = o.get_section(index)
            body = section.data()
            if section.name != ".text."+s.name:
                continue
            require(s["st_info"]["type"] == "STT_FUNC"
                    and s["st_value"] == 0 and len(body) == s["st_size"] == 574, "object bounds")
            payload = struct.unpack_from("<I", body, 58)[0]
            if payload not in [32*w for w, *_ in CASES]:
                continue
            rs = list(relocs(o, section.name))
            require([(a, k, v) for a, k, v, _ in rs] ==
                    list(zip(FIELDS, (9, 9, 2, 9), [-4]*4)), "relocation shapes")
            names = [r[3].name for r in rs]
            require(names[0] == "_rjem_malloc" and names[1].endswith("handle_alloc_error")
                    and names[3].endswith("panic_const_add_overflow"), "callee names")
            path_size = check_location(objects, names[2])
            fde = frame[entries[index]:entries[index]+104]
            require(struct.unpack_from("<I", fde)[0] == 100 and
                    struct.unpack_from("<I", fde, 12)[0] == len(body), "object FDE")
            require(payload not in found, "ambiguous element stride")
            found[payload] = body, s.name, names, fde[16:], path_size
    return found


def instructions(body):
    seq = list(MD.disasm(body, 0))
    require(sum(i.size for i in seq) == len(body), "partial decode")
    return seq


def compare(source, target, payload, va):
    require((len(source), len(target)) == (574, 581), "extents")
    rows = instructions(target)
    # The target computes the address in each predecessor. Check all three definitions.
    defs = [i for i in rows if i.mnemonic == "lea" and i.op_str.startswith("rax,")]
    require([i.address for i in defs] == [0x98, 0xb4, 0x1d3] and
            all(i.op_str == f"rax, [rcx + {payload:#x}]" for i in defs), "header addresses")
    left = [i for i in instructions(source) if i.mnemonic != "nop"]
    right = [i for i in rows if i.mnemonic != "nop" and i not in defs]
    require(len(left) == len(right), "instruction count")
    pairs = dict(zip([i.address for i in left], [i.address for i in right]))
    branches = 0
    fields = []
    for x, y in zip(left, right):
        require(x.mnemonic == y.mnemonic, "opcode")
        if x.group(cs.CS_GRP_JUMP) and x.operands[0].type == cs.x86.X86_OP_IMM:
            require(y.operands[0].imm == pairs[x.operands[0].imm], "branch edge")
            branches += 1
        elif x.disp_size and x.address+x.disp_offset in FIELDS:
            i = x.address+x.disp_offset
            j = y.address+y.disp_offset
            require(x.bytes[:x.disp_offset] == y.bytes[:y.disp_offset] and
                    va+j+4+y.disp == list(SLOTS)[FIELDS.index(i)], "RIP destination")
            fields.append((i, j))
        elif y.address == 0xdb:
            require(x.op_str == f"r13, qword ptr [rbx + {payload:#x}]" and
                    y.op_str == "r13, qword ptr [rax]", "header load")
        else:
            require(x.bytes == y.bytes, (x.address, y.address))
    require(len(fields) == 4, "missing RIP operands")
    return len(left), len(rows), branches, fields


def main(tmp):
    data = Path("artifacts/node/115/hl-node").read_bytes()
    require(sha(data) == SHA, "wrong node")
    print("RE-008 #115", SHA)
    elf = ELFFile(io.BytesIO(data))
    def read(a, n):
        p, = elf.address_offsets(a, n)
        return data[p:p+n]
    fdes = {r["start"]: r for r in eh_frame_records(data)[1]}
    require({a: v for a, t, v in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data())
             if t == 8 and a in SLOTS} == SLOTS, "relative relocations")
    require(struct.unpack("<QII", read(0x644ee98+8, 16)) == (66, 361, 36) and
            read(0x43165f, 66).endswith(b"/src/sync/mpsc/block.rs"), "target panic Location")
    objects = extract(tmp/"first")
    require(objects == extract(tmp/"second"), "second build")
    for width, va, callers in CASES:
        f = fdes[va]
        require(f["end"] == va+581 and f["lsda"] is None, "target bounds")
        for caller in callers:
            call = read(caller+7, 5)
            require(fdes[caller]["end"] in (caller+137, caller+158) and call[0] == 232
                    and caller+12+struct.unpack_from("<i", call, 1)[0] == va, "caller")
            print(hex(caller+7), call.hex(), "->", hex(va))
        source, name, names, cfi, path_size = objects[width*32]
        target = read(va, 581)
        print(hex(va), hex(f["fde"]), width, name)
        print("source", len(source), sha(source), "target", len(target), sha(target))
        print("relocations", names, "path bytes", path_size)
        print("comparison", compare(source, target, width*32, va))
        for label, code in (("object", source), ("node", target)):
            print(label, "instructions", len(instructions(code)))
            for i in instructions(code):
                if i.mnemonic in ("nop", "lea") or i.op_str.startswith("r13, qword"):
                    print(hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str or "-")
        real = read(f["fde"]+16, 88)
        require(real == cfi.replace(bytes.fromhex("038a01"), bytes.fromhex("039101")) and real != cfi, "CFI")
        print("CFI", cfi.hex(), real.hex())
        try:
            compare(objects[32*(8 if width != 8 else 40)][0], target, width*32, va)
        except ValueError:
            pass
        else:
            raise ValueError("wrong element width accepted")
        for bad in (target[:-1], target+b"\0",
                    *[target[:i]+bytes([target[i]^1])+target[i+1:] for i in
                      (0x3a, 0x9b, 0xa2, 0xb7, 0x1d6, 0x234, 0x23b, 0x241)]):
            try:
                compare(source, bad, width*32, va)
            except ValueError:
                continue
            raise ValueError("control accepted")
        print("rejected wrong element width, short/long extents and eight one-bit changes")
    print("3 extent mismatches, 0 registered")


if __name__ == "__main__":
    main(Path(sys.argv[1]))
