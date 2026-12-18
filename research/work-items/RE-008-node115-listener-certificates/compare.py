"""RE-008 #3926. Check nested certificate releases, including the unequal Header."""
from pathlib import Path
import io
import struct
import sys

import capstone as cs
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(HERE.parent / "RE-008-node115-server-links"))
from census import SHA, sha, check, frame_records, destination, byte_progress, fde_extents

HDR, TC, MAP, STEP, TREE, EXTRA = 0x2313280, 0x230ace0, 0x2303810, 0x2448aa0, 0x247e180, 0x2311670
FREE, ABORT, FAIL, RESUME = 0x64df4a0, 0x64df4c0, 0x64df830, 0x63f0a50
LOC = {0x642fba8: (600, 48), 0x642fc20: (198, 39)}
GOT = {FREE: 0x635de30, ABORT: 0x1680cab, FAIL: 0x1680c10}
SIZES = {HDR: 443, TC: 262, MAP: 39, STEP: 938, TREE: 849, EXTRA: 187}
SITES = {
    TREE: {0x33: FREE, 0x2b6: FREE, 0x311: FREE, 0x33c: FREE, 0x343: 0x642fba8, 0x349: FAIL},
    EXTRA: {0x34: FREE, 0xa7: STEP},
    TC: {0x2d: FREE, 0x97: STEP, 0xcc: TREE, 0xe5: FREE, 0xf4: MAP, 0xfc: RESUME, 0x102: ABORT},
    MAP: {0x13: TREE, 0x23: FREE},
    STEP: {0xe5: FREE, 0x12a: FREE, 0x1f3: FREE, 0x388: FREE, 0x38f: 0x642fba8,
           0x395: FAIL, 0x39e: 0x642fc20, 0x3a4: FAIL},
    HDR: {0x1e: FREE, 0x4f: TC, 0x8b: FREE, 0x147: STEP, 0x187: STEP,
          0x1a9: EXTRA, 0x1b1: RESUME, 0x1b7: ABORT},
}
STEMS = {FREE: "_rjem_sdallocx", ABORT: "panic_in_cleanup", FAIL: "unwrap_failed",
         RESUME: "_Unwind_Resume", **dict.fromkeys(LOC, ".data.rel.ro.")}
MODELS = {HDR: "drop_in_place$LT$messages..Header$GT$", TC: "drop_in_place$LT$messages..Tc$GT$",
          MAP: "drop_in_place$LT$messages..L1Map$LT$", TREE: "drop_in_place$LT$alloc..collections..btree..map..BTreeMap$LT$",
          STEP: "10dying_next17h", EXTRA: "option..Option$LT$messages..Qc$GT$$GT$17h"}
PATH = b"/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/alloc/src/collections/btree/navigate.rs"


def relocations(obj, section):
    rel = obj.get_section_by_name(".rela" + section.name)
    tab = obj.get_section(rel["sh_link"])
    for r in rel.iter_relocations():
        s = tab.get_symbol(r["r_info_sym"])
        yield r, s.name or obj.get_section(s["st_shndx"]).name


def location(obj, name, addr):
    sec = obj.get_section_by_name(name)
    (r, path), = relocations(obj, sec)
    check(r["r_offset"] == 0 and r["r_info_type"] == 1 and r["r_addend"] == 0, "file pointer")
    sym = obj.get_section_by_name(".symtab").get_symbol(r["r_info_sym"])
    offset = sym["st_value"] + r["r_addend"]
    raw = obj.get_section(sym["st_shndx"]).data()
    check(raw[offset:offset+len(PATH)] == PATH, (path, offset, raw[offset:offset+len(PATH)]))
    check(sec.data() == bytes(8) + struct.pack("<QII", len(PATH), *LOC[addr]), "object Location")
    return sec.data()[8:]


def frames(obj, name, a):
    if a not in (MAP, EXTRA):
        return frame_records(obj, name)
    # No LSDA for either of these drops. Read the zR CIE and FDE directly.
    sec = obj.get_section_by_name(".eh_frame")
    pc, = [r["r_offset"] for r, n in relocations(obj, sec)
           if n == ".text." + name and r["r_info_type"] == 2 and r["r_addend"] == 0]
    data = sec.data()
    def record(i):
        return data[i:i+4+struct.unpack_from("<I", data, i)[0]]
    return record(pc-4-struct.unpack_from("<I", data, pc-4)[0]), record(pc-8), b""


def extract(folder):
    cases = {}
    for mode, pattern in [("tree", "probe.probe.*.o"), ("control", "probe.probe.*.o"),
                          ("step", "channels.messages.*.o")]:
        for file in sorted((folder/mode).glob(pattern)):
            obj = ELFFile(io.BytesIO(file.read_bytes()))
            for s in obj.get_section_by_name(".symtab").iter_symbols():
                if not s["st_size"] or s["st_info"]["type"] != "STT_FUNC":
                    continue
                name = s.name
                for a, stem in MODELS.items():
                    if stem not in name or (mode == "control" and a != TC):
                        continue
                    if a in (TREE, MAP) and "messages..TimeoutSignature" not in name:
                        continue
                    if mode == "step":
                        if a != STEP:
                            continue
                        # Select by Qc caller linkage, independently of target bytes.
                        callers = [sec for sec in obj.iter_sections() if sec.name.startswith(".text.")
                                   and "drop_in_place$LT$messages..Qc$GT$17h" in sec.name]
                        if not any(n == ".text."+name for sec in callers for r, n in relocations(obj, sec)):
                            continue
                    sec = obj.get_section(s["st_shndx"])
                    check((mode, a) not in cases and sec.name == ".text."+name and not s["st_value"]
                          and sec["sh_size"] == s["st_size"], name)
                    rows = {}
                    for r, n in relocations(obj, sec):
                        i = r["r_offset"]
                        check(i not in rows and r["r_info_type"] in (2, 4, 9)
                              and r["r_addend"] == -4 and sec.data()[i:i+4] == bytes(4), n)
                        rows[i] = dict(offset=i, width=4, symbol=n, type=r["r_info_type"], addend=-4)
                        if (mode == "step" or a == TREE) and r["r_info_type"] == 2:
                            rows[i]["location"] = location(obj, n, SITES[a][i])
                    frame = frames(obj, name, a) if (mode != "control" and (mode, a) != ("tree", STEP)) else None
                    cases[mode, a] = (name, sec.data(), rows, frame)
    return cases


def verify_frame(a, parts, read, fde):
    cie, frame, lsda = parts
    tc = read(fde["cie"], len(cie))
    tf = read(fde["fde"], 4+int.from_bytes(read(fde["fde"], 4), "little"))
    k = 21 if lsda else 17
    check((tc == cie if not lsda else tc[:19]+tc[23:] == cie[:19]+cie[23:]), "CIE")
    check(bool(lsda) == bool(fde["lsda"]) and tf[12:17] == frame[12:17], "augmentation")
    same = tf[k:].rstrip(b"\0") == frame[k:].rstrip(b"\0")
    exception = not lsda or read(fde["lsda"], len(lsda)) == lsda
    print("FDE", hex(fde["fde"]), "CFI", same, frame[k:].hex(), tf[k:].hex(),
          "LSDA", exception, lsda.hex(), read(fde["lsda"], len(lsda)).hex() if lsda else "-")
    check(same == (a != HDR) and exception, "unwind difference")


def header(src, dst):
    # Both tests partition the unsigned word into {0}, {H}, {H+1}, and all others.
    check(src[0x5a:0x71].hex() == "4c39f00f84300100004889c148f7d970620f8322010000", "rebuilt predicates")
    check(dst[0x5a:0x74].hex() == "4889c148f7d9706e4c39f00f84280100004885c00f841f010000", "target predicates")
    check(src[0x131:0x140] == b"\x66"*3 + dst[0x134:0x140], "alignment")
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    md.detail = True
    def decode(raw):
        ins = {x.address: x for x in md.disasm(raw, 0)}
        check(sum(x.size for x in ins.values()) == len(raw), "incomplete decode")
        return ins
    left, right = decode(src), decode(dst)
    # The checked instructions above are cmp/je, mov/neg/jo, jae on
    # the object and mov/neg/jo, cmp/je, test/je on the node.
    # NEG overflows only on H and clears CF only on zero.
    h = 1 << 63
    def edge(code, i):
        return code[i].operands[0].imm
    for word in [0, 1, h-1, h, h+1, h+2, 2*h-1]:
        obj = (edge(left, 0x5d) if word == h+1 else edge(left, 0x69) if word == h
               else edge(left, 0x6b) if word == 0 else 0x71)
        node = (edge(right, 0x60) if word == h else edge(right, 0x65) if word == h+1
                else edge(right, 0x6e) if word == 0 else 0x74)
        check(node == (0x193 if word in (0, h+1) else 0xd0 if word == h else 0x74)
              and node == (obj if obj == 0x193 else obj+3), "predicate edge")
        print("branch", hex(word), hex(obj), hex(node))
    def mapped(i):
        return i+3 if 0x71 <= i <= 0x131 else i
    seen = set()
    for i, x in left.items():
        if 0x5a <= i < 0x71 or i == 0x131:
            continue
        y = right[mapped(i)]
        seen.add(y.address)
        if x.group(cs.CS_GRP_JUMP) and x.operands[0].type == cs.x86.X86_OP_IMM:
            check(x.mnemonic == y.mnemonic and mapped(x.operands[0].imm) == y.operands[0].imm, i)
        elif i == 0x89:
            check(x.mnemonic == y.mnemonic == "jmp" and src[i:i+2] == dst[i+3:i+5] == b"\xff\x25", i)
        else:
            check(x.bytes == y.bytes, i)
    check(set(right)-seen == {i for i in right if 0x5a <= i < 0x74 or i == 0x134}, "extra instructions")
    print("Header predicate object", src[0x5a:0x71].hex(), "node", dst[0x5a:0x74].hex(),
          "other instruction pairs", len(seen), "diagnostic only")


def main(folder):
    data = (ROOT/"artifacts/node/115/hl-node").read_bytes()
    check(sha(data) == SHA, "target")
    print("RE-008 #3926 Linux x86-64 node #115", SHA, "Capstone", cs.__version__)
    elf = ELFFile(io.BytesIO(data))
    def read(a, n):
        i, = elf.address_offsets(a, n)
        return data[i:i+n]
    index = {r["start"]: r for r in fde_extents.eh_frame_records(data)[1]}
    text = elf.get_section_by_name(".text")
    for a, n in SIZES.items():
        check(text["sh_addr"] <= a < index[a]["end"] == a+n <= text["sh_addr"]+text["sh_size"], "extent")
    got = {a: d for a, t, d in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data())
           if t == 8 and a in GOT.keys() | LOC.keys()}
    check(got == GOT | dict.fromkeys(LOC, 0x43a956) and read(0x43a956, len(PATH)) == PATH, "RELATIVE")
    print("RELATIVE", {hex(a):hex(d) for a,d in sorted(got.items())})
    stub = read(RESUME, 6)
    plt = elf.get_section_by_name(".rela.plt")
    rel, = [r for r in plt.iter_relocations() if r["r_offset"] == destination(stub, RESUME, 2)]
    check(stub[:2] == b"\xff\x25" and rel["r_info_type"] == 7
          and elf.get_section(plt["sh_link"]).get_symbol(rel["r_info_sym"]).name == STEMS[RESUME], "PLT")
    check(index[0x2c995f0]["end"] == 0x2c9985e and read(0x2c99653, 1) == b"\xe8"
          and destination(read(0x2c99653, 5), 0x2c99653, 1) == HDR, "delivery edge")
    cases = extract(folder/"first")
    check(cases == extract(folder/"second"), "two builds")
    for mode, a in [("control", TC), ("tree", STEP), ("tree", EXTRA), ("tree", TREE),
                    ("tree", HDR), ("tree", TC), ("tree", MAP), ("step", STEP)]:
        name, body, rows, frame = cases[mode, a]
        target = read(a, SIZES[a])
        print(mode, hex(a), hex(a+len(target)), name, len(body), sha(body), "node", len(target), sha(target))
        if len(target) != len(body):
            check((mode, a, len(body)) in [("control", TC, 213), ("tree", STEP, 922)], "extent control")
            continue
        stats = byte_progress.compare(body, target, rows.values())
        print("raw", stats["raw_equal_bytes"], "non-RELA differences", len(stats["non_relocation_difference_offsets"]))
        if a in (TREE, EXTRA):
            check(len(stats["non_relocation_difference_offsets"]) == (18 if a == TREE else 25), "helper drift")
            print(stats["non_relocation_difference_offsets"])
        check(rows.keys() == SITES[a].keys(), "sites")
        placed = bytearray(body)
        for i, addr in SITES[a].items():
            r = rows[i]
            tag = STEMS[addr] if addr in STEMS else ".text."+cases["tree", addr][0]
            j = i+3 if a == HDR and i == 0x8b else i
            check((tag in r["symbol"] if addr in STEMS else tag == r["symbol"])
                  and r["type"] == (9 if addr in GOT else 2 if addr in LOC else 4)
                  and destination(target, a, j) == addr, "binding")
            if addr in LOC:
                check(read(addr+8, 16) == r["location"], "panic site")
                print(PATH.decode(), LOC[addr])
            print(hex(i), hex(j), r["type"], r["symbol"], hex(addr))
            struct.pack_into("<i", placed, i, addr-a-i-4)
        verify_frame(a, frame, read, index[a])
        if a == TREE:
            md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
            obj = list(md.disasm(placed, 0))
            rebuilt = [x.bytes for x in obj]
            for offset in (0x43, 0x10e, 0x1f4):
                i, = [i for i, x in enumerate(obj) if x.address == offset]
                print("tree order", hex(offset), *(x.mnemonic+" "+x.op_str for x in obj[i:i+2]))
                rebuilt[i:i+2] = reversed(rebuilt[i:i+2])
            check(b"".join(rebuilt) == target and placed != target, "tree instruction pairs")
            continue
        if a == EXTRA:
            check(placed != target and placed[0x20:] == target[0x20:], "extra predicate")
            print("extra prefix", placed[:0x20].hex(), target[:0x20].hex())
            continue
        if a == HDR:
            check(len(stats["non_relocation_difference_offsets"]) == 212 and placed != target, "header drift")
            header(placed, target)
            continue
        def agrees(candidate):
            return len(candidate) == len(body) and byte_progress.compare(
                body, candidate, rows.values())["relocation_qualified"] and all(
                destination(candidate, a, i) == d for i,d in SITES[a].items())
        check(placed == target and agrees(target) and not agrees(target[:-1])
              and not agrees(target+b"\xcc"), "extent/placement")
        for i in range(len(target)):
            damaged = bytearray(target)
            damaged[i] ^= 1
            check(not agrees(damaged), i)
        print("placed", sha(placed), "mutations rejected", len(target))
    print("PASS two builds, 1239 bytes across three prior windows, no registration")


if __name__ == "__main__":
    main(Path(sys.argv[1]))
