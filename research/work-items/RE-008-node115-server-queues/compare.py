"""RE-008 #3926. Compare whole FDEs and test the two observed differences."""
import bisect
import io
import struct
import sys
from pathlib import Path

from capstone import Cs, CS_ARCH_X86, CS_MODE_64, CS_OP_IMM
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-008-node115-server-links"))
from census import ROOT, SHA, check, destination, fde_extents, frame_records, sha

# Queue label, element width, receiver, sender, ArcInner, server call sites
QUEUES = (
    ("external tx", 24, 0x2c82360, 0x2cac3f0, 0x2c8dca0, 0x2af1855, 0x2cbcf2a),
    ("override fraction", 8, 0x2ca3c80, 0x2ca3730, 0x2c8ae20, 0x2af2dd9, 0x2cbe469),
    ("execution state", 176, 0x2c89370, 0x2c87bf0, 0x2c90380, 0x2af0bee, 0x2cbc1f3),
    ("in msg", 64, 0x2c82c20, 0x2c823b0, 0x2c8e400, 0x2af17de, 0x2cbceb3),
    ("abci digest", 40, 0x2c8aa60, 0x2c8a600, 0x2c8f050, 0x2af13a7, 0x2cbca7c),
    ("out msg", 376, 0x2c83580, 0x2c82750, 0x2c8e830, 0x2af2d6e, 0x2cbe3fe),
    ("l1 hash", 40, 0x2c85f20, 0x2c84cb0, 0x2c8f050, 0x2af1338, 0x2cbca0d),
)
# Independent pop and payload-drop witnesses from the RE-002 niche packet.
DRAINS = {
    0x2c90380: (0x2cd9850, 199, 1, 0x26, 0x42, 0x48),
    0x2c8e400: (0x2cda410, 196, 4, 0x23, 0x42, 0x48),
    0x2c8e830: (0x2cd9d00, 199, 8, 0x28, 0x43, 0x49),
}
GOT = {0x64df480: 0x6355830, 0x64df590: 0x63577f0, 0x64df490: 0x141e251,
       0x64df4c0: 0x1680cab, 0x64df4a0: 0x635de30}
PANIC = ("panic_in_cleanup", 0x64df4c0)
UNWIND = ("_Unwind_Resume", 0x63f0a50)
cs = Cs(CS_ARCH_X86, CS_MODE_64)
cs.detail = True


def objects(path):
    result = {}
    for crate, pattern in (("meter", "4pair17h"), ("drain", "ArcInner$LT$tokio")):
        for file in sorted(path.glob(f"{crate}.{crate}.*.o")):
            obj = ELFFile(io.BytesIO(file.read_bytes()))
            for sym in obj.get_section_by_name(".symtab").iter_symbols():
                if not sym["st_size"] or pattern not in sym.name:
                    continue
                sec = obj.get_section(sym["st_shndx"])
                check(sec.name == ".text."+sym.name and sym["st_value"] == 0
                      and sec["sh_size"] == sym["st_size"], "partial object")
                table = obj.get_section_by_name(".rela"+sec.name)
                fields = {}
                for r in table.iter_relocations():
                    s = obj.get_section(table["sh_link"]).get_symbol(r["r_info_sym"])
                    name = s.name or obj.get_section(s["st_shndx"]).name
                    i = r["r_offset"]
                    check(i not in fields and r["r_addend"] == -4
                          and sec.data()[i:i+4] == bytes(4), "unexpected RELA")
                    fields[i] = (name, r["r_info_type"])
                check(sym.name not in result, "duplicate symbol")
                result[sym.name] = (sec.data(), fields, frame_records(obj, sym.name))
    check(len(result) == 10, "missing probe")
    return result


def read(a, n):
    start, = elf.address_offsets(a, n)
    return data[start:start+n]


def frames(a, src):
    cie, fde, lsda = src
    row = index[a]
    dest = read(row["fde"], struct.unpack("<I", read(row["fde"], 4))[0]+4)
    tc = read(row["cie"], len(cie))
    check(tc[:19]+tc[23:] == cie[:19]+cie[23:] and dest[12:17] == fde[12:17]
          and dest[21:].rstrip(b"\0") == fde[21:].rstrip(b"\0"), "CFI")
    print("fde", hex(row["fde"]), "CFI", dest[21:].hex(), "lsda", hex(row["lsda"]))
    if a in DRAINS:
        check(len(lsda) == 32 and read(row["lsda"], len(lsda)) == lsda, "drain LSDA")
        print("same LSDA", lsda.hex())
    else:
        target = read(row["lsda"], 52)
        check(lsda.hex() == "ff9b290122009e0300009e0310e40300b00310c20300c50317de0301e7030dfc0301f4030e00007f0000000000000000"
              and target.hex() == "ff9b2d0127008e0300008e0310e40300a00310c20300b003150000c50317de0301e7030dfc0301f4030e00007f00000000000000", "constructor LSDA")
        print("different LSDA", lsda.hex(), target.hex())


def place(a, obj, expected):
    b, rels, unwind = obj
    check(index[a]["end"] == a+len(b) and rels.keys() == expected.keys(), "extent/field set")
    t = read(a, len(b))
    print(hex(a), len(b), "source", sha(b), "target", sha(t))
    linked = bytearray(b)
    for off, (stem, endpoint) in expected.items():
        name, kind = rels[off]
        check(stem in name and kind == (9 if endpoint in GOT or endpoint == 0x64df508 else 4),
              (name, kind, stem))
        struct.pack_into("<i", linked, off, endpoint-a-off-4)
        check(destination(linked, a, off) == endpoint, "displacement")
        print(hex(off), kind, name, "->", hex(endpoint))
    frames(a, unwind)
    diff = [i for i, (x, y) in enumerate(zip(linked, t, strict=True)) if x != y]
    print("placed", sha(linked), "different offsets", *map(hex, diff))
    return bytes(linked), t


def drain(a, obj):
    parent, size, tag, imm, jump, payload = DRAINS[a]
    p = read(parent, index[parent]["end"]-parent)
    check(p[249] == p[279] == 0xe8 and len(obj[0]) == size, "witness")
    pop, drop = (destination(p, parent, k) for k in [250, 280])
    check(pop in index and drop in index, "callee")
    b, t = place(a, obj, {58: ("3pop17", pop), payload: ("4drop17", drop),
                          payload+16: ("_rjem_sdallocx", 0x64df4a0), size-10: UNWIND,
                          size-4: PANIC})
    # Compare the exit sets as intervals in unsigned order. Signed negative
    # values occupy [2^63, 2^64). A signed low tail starts at 2^63.
    def exit_set(body):
        compare, branch = list(cs.disasm(body[62:jump+2], 62))
        operand = "qword ptr [rsp + 8], r13" if tag == 8 else "qword ptr [rsp], r13"
        check(compare.mnemonic == "cmp" and compare.op_str == operand
              and branch.address == jump and branch.operands[0].imm == payload+6,
              "comparison or exit edge")
        limit = int.from_bytes(body[imm:imm+8], "little")
        check(body[imm-2:imm] == b"\x49\xbd" and limit > 1 << 63, "movabs r13")
        return {0x77: (limit+1, 1 << 64), 0x73: (limit, 1 << 64),
                0x7c: (1 << 63, limit), 0x7e: (1 << 63, limit+1)}[body[jump]]

    check([i for i in range(size) if b[i] != t[i]] == [imm, jump]
          and t[imm] == tag and exit_set(b) == exit_set(t), "different predicate")
    for i in (imm, jump):
        bad = bytearray(b)
        bad[i] = t[i]
        check(exit_set(bad) != exit_set(t), "unpaired edit")
    print("exit [lo,hi)", *map(hex, exit_set(t)), "both isolated changes rejected")


def callers():
    seen = {}
    for parent, site, loc, column in [(0x2af0660, 0x2af22b9, 0x64482c8, 5),
                                      (0x2cbbbe0, 0x2cbd98c, 0x644e4d0, 6)]:
        code = read(parent, index[parent]["end"]-parent)
        check(parent < site < parent+len(code)-6 and destination(read(site, 7), site, 3) == loc
              and relative[loc] == 0x432bae and read(0x432bae, 28) == b"node/src/consensus/server.rs"
              and struct.unpack("<QII", read(loc+8, 16)) == (28, 217, 45), "server location")
        ins = list(cs.disasm(code, parent))
        check(sum(x.size for x in ins) == len(code), "server decode")
        for j, x in enumerate(ins):
            if x.mnemonic != "call" or x.operands[0].type != CS_OP_IMM:
                continue
            if not 0x2cee240 <= x.operands[0].imm < 0x2cef0a2:
                continue
            i, row = next((i, r) for i, r in enumerate(QUEUES) if r[column] == x.address)
            check(x.operands[0].imm == 0x2cee240+i*0x210, "wrong constructor")
            args = ins[j-(4 if i == 3 else 3):j]
            lea, out, length = args[:3]
            name = lea.address+lea.size+lea.disp
            check(lea.bytes[:3] == b"\x48\x8d\x35" and out.op_str.startswith("rdi, [rsp")
                  and length.bytes[0] == 0xba and length.operands[1].imm == len(row[0])
                  and read(name, len(row[0])) == row[0].encode()
                  and (len(args) == 3 or args[3].op_str.startswith("qword ptr [rsp")), "name args")
            seen[x.address] = name
            print(hex(parent), hex(x.address), x.bytes.hex(), x.op_str, hex(name), row[0])
    check(len(seen) == len(set(seen.values())) == 14, "call count")


    # A byte scan alone admits embedded operands. Require a linear decode
    # from the containing FDE through the complete E8 instruction as well.
    expected = {(row[c], 0x2cee240+i*0x210) for i, row in enumerate(QUEUES) for c in (5, 6)}
    for parent, pc in [(0x2af45f0, 0x2af5417), (0x2cc1120, 0x2cc1890)]:
        args = read(pc-20, 20)
        name = destination(args, pc-20, 3)
        check(parent <= pc-20 and pc+5 <= index[parent]["end"]
              and args[:3] == bytes.fromhex("488d35") and args[7:11] == bytes.fromhex("488dbc24")
              and args[-5:] == bytes.fromhex("ba19000000")
              and read(name, 25) == b"nv stream execution state", "other label")
        expected.add((pc, 0x2cee660))
        print(hex(parent), hex(pc), hex(name), "nv stream execution state")
    expected.update((0x2cee240+0x210*i+0x1ef, r[4]) for i, r in enumerate(QUEUES) if r[4] in DRAINS)
    targets = {address for _, address in expected}
    starts = sorted(index)
    text = elf.get_section_by_name(".text")
    raw = text.data()
    seen = set()
    off = raw.find(b"\xe8")
    while 0 <= off <= len(raw)-5:
        pc = text["sh_addr"]+off
        address = destination(raw, text["sh_addr"], off+1)
        if address in targets:
            parent = starts[bisect.bisect_right(starts, pc)-1]
            if parent <= pc and pc+5 <= index[parent]["end"]:
                decoded = list(cs.disasm(read(parent, pc+5-parent), parent))
                if decoded and decoded[-1].address == pc:
                    seen.add((pc, address))
        off = raw.find(b"\xe8", off+1)
    check(seen == expected, "unexpected incoming calls")
    print("19 direct calls in .text bounded by linear FDE decode")


def constructor(i, obj):
    label, width, rx, tx, arc, *_ = QUEUES[i]
    a = 0x2cee240+i*0x210
    check(len(obj[0]) == 514 and all(v in index for v in (rx, tx, arc)), "queue helpers")
    malloc = ("_rjem_malloc", 0x64df480)
    failure = ("handle_alloc_error", 0x64df490)
    b, t = place(a, obj, {
        0x26: malloc, 0xec: ("_rjem_mallocx", 0x64df590), 0x10e: ("memcpy", 0x64df508),
        0x131: malloc, 0x19a: failure, 0x1aa: failure, 0x1bc: failure,
        0x1ce: ("UnboundedReceiver", rx), 0x1d8: ("UnboundedSender", tx),
        0x1e0: PANIC, 0x1f0: ("ArcInner", arc), 0x1f8: UNWIND, 0x1fe: PANIC})

    def hot(body, expected):
        fixed = bytearray(body[:0x18e])
        for off, dest in zip((0x2d, 0xf3, 0x117, 0x138, 0x155), expected, strict=True):
            x = next(cs.disasm(body[off:], off))
            check(x.mnemonic == ("jle" if off in (0x117, 0x155) else "je")
                  and x.operands[0].imm == dest, "cold path")
            p = off+x.imm_offset
            fixed[p:p+x.imm_size] = bytes(x.imm_size)
        return fixed

    check(hot(b, (398, 414, 448, 432, 448)) == hot(t, (434, 398, 432, 416, 432))
          and b[450:] == t[450:], "other code drift")
    check(b[448:450] == t[432:434] == b"\x0f\x0b" and
          b[430:432] == t[414:416] == b"\xeb\x10", "trap and jump")
    for body, offsets in [(b, (398, 414, 432)), (t, (434, 398, 416))]:
        for off, (align, size) in zip(offsets, [(8, 32*width+32), (128, 512), (8, 24)], strict=True):
            check(body[off:off+12] == struct.pack("<BIBI2s", 0xbf, align, 0xbe, size, b"\xff\x15")
                  and destination(body, a, off+12) == 0x64df490, "allocation failure")
    check(struct.unpack_from("<I", t, 32)[0] == 32*width+32 and
          t[0x166:0x16e] == bytes.fromhex("49c7462088130000"), "block size or metadata")
    for k in (0x2f, 0xf5, 0x119, 0x139, 0x156):
        bad = bytearray(t)
        bad[k] ^= 1
        try:
            hot(bytes(bad), (434, 398, 432, 416, 432))
        except ValueError:
            continue
        raise ValueError("accepted misdirected branch")
    print(label, width, "five branches and three error blocks verified, five mutations rejected")
    return b, t


def run(folder):
    first = objects(folder/"first")
    check(first == objects(folder/"second"), "second build")
    check({a: relative[a] for a in GOT} == GOT, "GOT")
    dyn = elf.get_section_by_name(".dynsym")
    check(dyn.get_symbol(7).name == "memcpy" and
          (0x64df508, (7 << 32) | 6, 0) in dynamic, "memcpy")
    plt = read(0x63f0a50, 6)
    jump = destination(plt, 0x63f0a50, 2)
    check(plt[:2] == b"\xff\x25" and any(r["r_offset"] == jump and r["r_info_type"] == 7
          and dyn.get_symbol(r["r_info_sym"]).name == "_Unwind_Resume"
          for r in elf.get_section_by_name(".rela.plt").iter_relocations()), "unwind PLT")
    callers()
    placed = []
    for i, stem in enumerate(("String", "LT$u64$", "PeerView", "Task", "Words", "Message", "$LP$")):
        obj, = [v for k, v in first.items() if "4pair17h" in k and stem in v[1][0x1ce][0]]
        placed.append(constructor(i, obj))
    # The two 40-byte element types share code shape and ArcInner but have
    # distinct endpoint releases. Reject a cross-binding even at equal size.
    for i, other in [(4, 6), (6, 4)]:
        a = 0x2cee240+i*0x210
        t = placed[i][1]
        check(all(destination(t, a, pos) != QUEUES[other][j]
                  for pos, j in [(0x1ce, 2), (0x1d8, 3)])
              and destination(t, a, 0x1f0) == QUEUES[other][4], "40-byte discriminator")
    print("both wrong 40-byte cleanup pairs rejected")
    for a, words in zip(DRAINS, (19, 5, 44), strict=True):
        obj, = [v for k, v in first.items() if "Packet$LT$%d_usize" % words in k]
        drain(a, obj)
    print("10 complete mismatches, 4192 bytes examined, zero byte credit")


if __name__ == "__main__":
    data = (ROOT/"artifacts/node/115/hl-node").read_bytes()
    check(sha(data) == SHA, "wrong binary")
    print("#115", SHA)
    elf = ELFFile(io.BytesIO(data))
    dynamic = list(struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data()))
    relative = {a: v for a, t, v in dynamic if t == 8}
    _, fdes = fde_extents.eh_frame_records(data)
    index = {f["start"]: f for f in fdes}
    run(Path(sys.argv[1]))
