"""RE-008 #3926. Compare the two nested RPC store counters, including unequal code."""
import contextlib
import io
from pathlib import Path
import struct
import sys

import capstone
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT/"research/work-items/RE-008-node115-listener-certificates"))
from compare import SHA, check, destination, fde_extents, frame_records, relocations, sha, verify_frame

ROW, PAIR, ESC, DEC = 0x50e3570, 0x5113a50, 0x50a3510, 0x50fc010
RES, FREE, COPY, PANIC = 0x5963a10, 0x64df4a0, 0x64df508, 0x64df730
MSG, DIGITS, RESUME = 0x91c251, 0x91b2fc, 0x63f0a50
STAMP, DISPLAY, TABLE, DROP = 0x4fcd860, 0x57a6f10, 0x649ffd0, 0x50f0580
METHODS = {0:0x50efea0, 24:0x50b5fc0, 32:0x50ed0f0, 40:0x50ed1c0}
GOALS = {
    ROW: [0x64df480, 0x4fcd860, FREE, ESC, PAIR, PAIR, FREE, 0x50f0580, FREE, 0x14c37f0]
         + 6*[RES] + [MSG, 0x64a1f00, PANIC] + 3*[RES] + [0x14cac50, 0x64df498, FREE, RESUME],
    PAIR: [ESC, DEC, COPY, MSG, 0x64a1ee8, PANIC] + 7*[RES],
    STAMP: [DISPLAY, TABLE, 0x43b857, 0x64df6f0, DROP, RES, 0x64e13c8, RES, 0x91b2b3,
            0x649ffb8, 0x64df770, DROP, RESUME, 0x64df4c0],
    DISPLAY: [0x64e1158, 0x64e1160],
    DROP: [FREE]*4 + [RESUME],
    0x50efea0: [DROP], 0x50b5fc0: [ESC], 0x50ed0f0: [ESC], 0x50ed1c0: [TABLE, 0x64df6f0],
    DEC: [DIGITS]*3 + [0x64a1a08, 0x64df848, 0x64a1a08, 0x64df520],
    ESC: [0x64e13d8, 0x64e13e0, COPY, 0x64e13e0, RES, RES, 0x64e13e0, RES, COPY, RES],
}
GOT = {
    0x64df6f0: (0x1680500, "fmt5write"), 0x64e13c8: (0x5c54780, "Error2io"),
    0x64df770: (0x1680bd0, "expect_failed"), 0x64df4c0: (0x1680cab, "panic_in_cleanup"),
    0x64e1158: (0x1628bc0, "NaiveDate"), 0x64e1160: (0x162a760, "NaiveTime"),
    0x64df480: (0x6355830, "_rjem_malloc"), FREE: (0x635de30, "_rjem_sdallocx"),
    0x64df498: (0x141e264, "handle_error"), PANIC: (0x1680e60, "panicking5panic"),
    0x64e13d8: (0x946dcc, "3ser6ESCAPE"), 0x64e13e0: (0x946ecc, "HEX_DIGITS"),
}
ROLES = {
    PAIR: "17serialize_element", DEC: "7decimal17", ESC: "format_escaped_str_contents",
    0x14c37f0: "5Liner4line", 0x4fcd860: "11collect_str", 0x50f0580: "io..error..Error",
    COPY: "memcpy", RESUME: "_Unwind_Resume", RES: "do_reserve_and_handle",
    0x14cac50: "do_reserve_and_handle",
}
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
raw = (ROOT/"artifacts/node/115/hl-node").read_bytes()
check(sha(raw) == SHA, "target digest")
print("RE-008 #3926 Linux x86-64 node #115", SHA)
elf = ELFFile(io.BytesIO(raw))
idx = {r["start"]:r for r in fde_extents.eh_frame_records(raw)[1]}
text = elf.get_section_by_name(".text")
dyn = {a:v for a, t, v in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data()) if t == 8}


def read(a, n):
    off, = elf.address_offsets(a, n)
    return raw[off:off+n]


def body(a):
    end = idx[a]["end"]
    check(text["sh_addr"] <= a < end <= text["sh_addr"]+text.data_size, a)
    return read(a, end-a)


def decode(b):
    ins = list(md.disasm(b, 0))
    check(sum(i.size for i in ins) == len(b), "incomplete decode")
    return ins


def functions(folder):
    path, = sorted(folder.glob("hl.node.*.o"))
    obj = ELFFile(io.BytesIO(path.read_bytes()))
    funcs = {}
    for sym in obj.get_section_by_name(".symtab").iter_symbols():
        if sym["st_info"]["type"] == "STT_FUNC" and sym["st_size"]:
            s = obj.get_section(sym["st_shndx"])
            if s.name in (".text."+sym.name, ".text.unlikely."+sym.name):
                check(not sym["st_value"] and s.data_size == sym["st_size"], sym.name)
                funcs[sym.name] = s
    return obj, funcs


def caller_evidence():
    for base, pc, dest in [(0x4faf9c0, 0x4fafc80, 0x4e3f320), (0x4e3f320, 0x4e3f4a0, ROW),
                           (ROW, 0x50e36e3, PAIR), (ROW, 0x50e36f4, PAIR)]:
        ins = {i.address+base:i for i in decode(body(base))}
        call = ins[pc]
        check(call.bytes[0] == 0xe8 and destination(call.bytes, pc, 1) == dest, pc)
        print("edge", hex(base), hex(pc), call.bytes.hex(), hex(dest))
    for pc, label in [(0x4fafc2a, b"Rpc store size stats"), (0x4fafc3f, b"tx_hash_to_tx"),
                      (0x4fafc59, b"block_hash_to_signed_block")]:
        ptr = destination(read(pc, 7), pc, 3)
        check(read(pc, 3) == b"\x48\x8d\x05" and read(ptr, len(label)) == label
              and read(pc+17, 4) == struct.pack("<I", len(label)), pc)
        print(hex(pc), hex(ptr), label)
    print("producer", read(0x4fafc2a, 91).hex())
    for a, va, role in [(".rela.dyn", COPY, "memcpy"),
                        (".rela.plt", destination(read(RESUME, 6), RESUME, 2), "_Unwind_Resume")]:
        sec = elf.get_section_by_name(a)
        ref, = [r for r in sec.iter_relocations() if r["r_offset"] == va]
        check(ref["r_info_type"] == (6 if va == COPY else 7) and
              elf.get_section(sec["sh_link"]).get_symbol(ref["r_info_sym"]).name == role, role)


GOT.update({0x64df848: (0x1681e40, "panic_const_sub_overflow"),
            0x64df520: (0x1681da0, "panic_const_add_overflow")})


def data_operand(obj, name, dest, names, ref):
    if dest == DISPLAY:
        check("Display" in name, name)
        names[dest] = name.removeprefix(".text.")
        return
    if dest == TABLE:
        sec = obj.get_section_by_name(name)
        check(sec.data() == read(dest, 48) == struct.pack("<6Q", 0, 24, 8, 0, 0, 0), "adapter layout")
        for (r, method), (off, va) in zip(relocations(obj, sec), METHODS.items(), strict=True):
            key = method.removeprefix(".text.")
            check((r["r_offset"], r["r_info_type"], r["r_addend"]) == (off, 1, 0)
                  and dyn[dest+off] == va and names.setdefault(va, key) == key, method)
            print("adapter", hex(dest+off), hex(va), method)
        return
    if dest in (0x43b857, 0x91b2b3):
        sym = obj.get_section_by_name(".symtab").get_symbol(ref["r_info_sym"])
        start = sym["st_value"]
        value = b"\xc0\0" if dest == 0x43b857 else b"there should be an error"
        check(obj.get_section(sym["st_shndx"]).data()[start:start+len(value)] ==
              read(dest, len(value)) == value, name)
        return
    sec = obj.get_section_by_name(name)
    b = sec.data()
    if dest in (DIGITS, MSG):
        value = (b"".join(b"%02d" % i for i in range(100)) if dest == DIGITS
                 else b"internal error: entered unreachable code")
        check(b[:len(value)] == read(dest, len(value)) == value, name)
        return
    (r, label), = relocations(obj, sec)
    check((r["r_offset"], r["r_info_type"]) == (0, 1), label)
    ptr, length, line, col = struct.unpack("<QQII", b)
    code = obj.get_section_by_name(label).data()
    path = code[r["r_addend"]:][:length]
    suffix = b"/src/lib.rs" if dest == 0x64a1a08 else b"/src/ser.rs"
    other = read(dest, 24)
    check(ptr == 0 and b[16:] == other[16:] and path.endswith(suffix) and
          read(dyn[dest], int.from_bytes(other[8:16], "little")).endswith(suffix), name)
    print("location", hex(dest), suffix, line, col)


def correspondence(a, src, dst):
    # Index in the unmodified compiler disassembly for each target instruction.
    if a == ROW:
        slots = [*range(14), *range(15, 177), *range(180, 256), 177, 178, 179, *range(256, 270)]
        check((dst[9].bytes.hex(), src[9].bytes.hex(), src[14].bytes.hex()) ==
              ("48897c2438", "4889fb", "48895c2438"), "liner spill")
        check(src[13].op_str == "0x2be" and src[176].mnemonic == src[255].mnemonic == "jmp",
              "moved non-returning error block")
    else:
        slots = list(range(len(dst)))
        if a == PAIR:
            slots[10:12], slots[19:21] = [11, 10], [20, 19]
            check(dst[10].op_str == "0x40" and src[11].op_str == "0x43"
                  and dst[11].bytes == dst[20].bytes == bytes.fromhex("498b1f")
                  and dst[19].bytes == bytes.fromhex("c6470102"), "state/load")
    check(len(slots) == len(dst) and sorted(slots + ([14] if a == ROW else [])) == list(range(len(src))),
          "instruction counts")
    return slots


def landing(table, ins):
    check(table[:3] == b"\xff\xff\x01" and table[3] < 128, "LSDA header")
    data = io.BytesIO(table[4:4+table[3]])

    def uleb():
        result = shift = 0
        while True:
            v = data.read(1)[0]
            result |= (v & 127) << shift
            if v < 128:
                return result
            shift += 7

    targets = {i.address:j for j, i in enumerate(ins)}
    end = 0
    result = {j:None for j, i in enumerate(ins) if i.mnemonic == "call"}
    while data.tell() < table[3]:
        start, n, pad, action = (uleb() for _ in range(4))
        check(end <= start and not action and start+n <= ins[-1].address+ins[-1].size, "LSDA ranges")
        end = start+n
        for j in result:
            if start <= ins[j].address < end:
                result[j] = targets[pad] if pad else None
    return result


def frames(obj, name, a, src, dst, slots):
    if a == ROW:
        cie, fde, lsda = frame_records(obj, name)
        t = idx[a]
        other = read(t["lsda"], 4+read(t["lsda"]+3, 1)[0])
        s, d = landing(lsda, src), landing(other, dst)
        check(all(s[slots[j]] == (None if pad is None else slots[pad]) for j, pad in d.items()),
              "cleanup map")
        print("row CIE/FDE", cie.hex(), fde.hex(), read(t["cie"], 32).hex(),
              read(t["fde"], 4+int.from_bytes(read(t["fde"], 4), "little")).hex())
        print("LSDA", lsda.hex(), other.hex(), "target call and landing instruction indices", d)
    elif a in (STAMP, DROP):
        verify_frame(a, frame_records(obj, name), read, idx[a])
    elif a == PAIR:
        eh = obj.get_section_by_name(".eh_frame")
        pc, = [r["r_offset"] for r, n in relocations(obj, eh) if n == ".text."+name
               and r["r_info_type"] == 2 and r["r_addend"] == 0]
        data = eh.data()

        def record(p):
            return data[p:p+4+struct.unpack_from("<I", data, p)[0]]

        cie = record(pc-4-struct.unpack_from("<I", data, pc-4)[0])
        verify_frame(a, (cie, record(pc-8), b""), read, idx[a])


def audit(obj, funcs, names, a, override=None):
    name = names[a]
    sec = funcs[name]
    b, t = sec.data(), body(a) if override is None else override
    print("full FDE", idx[a], name, len(b), len(t), sha(b), sha(t))
    src, dst = decode(b), decode(t)
    slots = correspondence(a, src, dst)
    refs = ({r["r_offset"]:(r, n) for r, n in relocations(obj, sec)}
            if obj.get_section_by_name(".rela"+sec.name) is not None else {})
    goals = iter(GOALS[a])
    placed = bytearray(b)
    fields = set()
    for j, k in enumerate(slots):
        x, y = src[k], dst[j]
        if a == ROW and j == 9:
            continue
        if a == DEC and j in (69, 70):
            check(b[0x112:0x118].hex() == "4883f8157310" and t[0x112:0x118].hex() == "4883f8147710",
                  "unsigned decimal length bound")
            continue
        check(x.mnemonic == y.mnemonic, (a, j))
        tail = a == 0x50efea0 and y.mnemonic == "jne"
        if y.mnemonic.startswith("j") and "rip" not in y.op_str and not tail:
            ref = next(i for i, v in enumerate(dst) if v.address == int(y.op_str, 16))
            check(src[slots[ref]].address == int(x.op_str, 16), ("branch", j))
        elif tail or "rip" in y.op_str or (y.mnemonic == "call" and y.op_str.startswith("0x")):
            p = x.address+x.size-4
            q = y.address+y.size-4
            dest = next(goals)
            r, label = refs.pop(p)
            check(destination(t, a, q) == dest and x.bytes[:-4] == y.bytes[:-4] and
                  x.bytes[-4:] == bytes(4), (hex(a+q), label))
            typ = 9 if dest in GOT or dest == COPY else 4 if dest in ROLES else 2
            check((r["r_info_type"], r["r_addend"]) == (typ, -4), label)
            if dest in GOT:
                va, role = GOT[dest]
                check(dyn[dest] == va and role in label, label)
            elif dest in ROLES:
                check(ROLES[dest] in label, label)
                if dest in GOALS:
                    clean = label.removeprefix(".text.")
                    check(names.setdefault(dest, clean) == clean, label)
            else:
                data_operand(obj, label, dest, names, r)
            print("field", hex(p), hex(a+q), t[q:q+4].hex(), typ, hex(dest), label)
            fields.update(range(p, p+4))
            struct.pack_into("<i", placed, p, dest-a-p-4)
        else:
            check(x.bytes == y.bytes, (j, x.op_str, y.op_str))
    check(not refs and next(goals, None) is None, "relocation count")
    print("instructions", len(src), len(dst), "fields", len(fields)//4)
    frames(obj, name, a, src, dst, slots)
    if a in (ROW, PAIR, DEC):
        print("compiler", b.hex())
        print("target", t.hex())
    if a == ROW:
        check(len(b) == 1132 and len(t) == 1129, "row mismatch")
        print("extent mismatch, no aligned byte score")
    else:
        diff = [j for j in range(len(b)) if placed[j] != t[j]]
        check(len(b) == len(t) and not fields.intersection(diff), "placement")
        print("raw equal", sum(i == j for i, j in zip(b, t)), "placed differences", diff)
        check(len(diff) == {PAIR:11, DEC:2}.get(a, 0), "unexpected residual")
    return b


def run(folder):
    caller_evidence()
    obj, funcs = functions(folder/"first")
    again, second = functions(folder/"second")
    row, = [n for n, s in funcs.items() if "records3put" in n and s.data_size > 600]
    names = {ROW:row}
    for a in GOALS:
        b = audit(obj, funcs, names, a)
        name = names[a]
        check(b == second[name].data(), "second body")
        check(
              [(r.entry, n) for r, n in relocations(obj, funcs[name])] ==
              [(r.entry, n) for r, n in relocations(again, second[name])], "second build")
    for a, pc, old, new in [
        (ROW, 0x50e36bc, 0x20, 0x38),   # read the second pair twice
        (ROW, 0x50e36c4, 0x5b, 0x7b),   # open an object
        (ROW, 0x50e36e3, 0, 0),         # wrong helper
        (PAIR, 0x5113a6f, 0, 0),        # wrong first-element branch
        (PAIR, 0x5113a90, 2, 1),        # forget that a comma is now needed
        (DEC, 0x50fc122, 20, 19),
    ]:
        trial = bytearray(body(a))
        site = next(i for i in decode(trial) if i.address == pc-a)
        off = site.address+site.size-1
        if old:
            check(trial[off] == old, pc)
            trial[off] = new
        elif a == ROW:
            struct.pack_into("<i", trial, site.address+1, ESC-pc-5)
        else:
            trial[off] = 0x26  # skip state update and reload
        try:
            with contextlib.redirect_stdout(io.StringIO()):
                audit(obj, funcs, names.copy(), a, bytes(trial))
        except ValueError as err:
            print("rejected", hex(pc), site.bytes.hex(), trial[site.address:off+1].hex(), err)
        else:
            raise AssertionError(hex(pc))
    for a in (PAIR, ROW):
        for trial in (body(a)[:-1], body(a)+b"\xc3"):
            try:
                with contextlib.redirect_stdout(io.StringIO()):
                    audit(obj, funcs, names.copy(), a, trial)
            except ValueError:
                print("rejected extent", hex(a), len(trial))
            else:
                raise AssertionError("extent")
    flat, fs = functions(folder/"flat")
    f, = [s for n, s in fs.items() if "records3put" in n and s.data_size > 600]
    calls = [r["r_offset"] for r, label in relocations(flat, f) if "17serialize_element" in label]
    check(len(calls) == 2, "flat pair calls")
    print("flat", len(f.data()), sha(f.data()), "element calls", calls)
    check(f.data_size == 951, "flat alternative")
    print("PASS bounded instruction checks. Both new comparisons remain unmatched.")


if __name__ == "__main__":
    run(Path(sys.argv[1]))
