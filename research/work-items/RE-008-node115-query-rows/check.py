"""Static RE-008 replay. Follow both rows into their shared query and its field writers."""
import contextlib
import importlib.util
import io
from pathlib import Path
import struct
import sys

from elftools.elf.elffile import ELFFile

items = Path("research/work-items")
spec = importlib.util.spec_from_file_location("lat", items/"RE-008-node115-latency-row-types/check.py")
lat = importlib.util.module_from_spec(spec)
spec.loader.exec_module(lat)
r = lat.r
check, read, sha = r.check, r.read, r.sha

REQUEST, TIMEOUT, QUERY = 0x50e55f0, 0x50e7170, 0x4faed00
ROUND, HASH, DEC = 0x50783d0, 0x5073b20, 0x54282a0
ROWS = {REQUEST: (1249, 293, 32, 64), TIMEOUT: (1237, 291, 20, 56)}
LITERALS = {0x91997f: b"after_round", 0x455420: b"until_block_hash", lat.PREFIX: b"0x",
            r.MSG: b"internal error: entered unreachable code",
            0x9254ea: b"".join(b"%02d" % i for i in range(100))}
GOT = {**lat.GOT, 0x64e0b08: (0x5c54800, "Error6syntax"),
       0x64df848: (0x1681e40, "sub_overflow"), 0x64df520: (0x1681da0, "add_overflow")}
ROLES = {**lat.ROLES, QUERY: "diag..Query", ROUND: "15serialize_entry",
         HASH: "15serialize_entry", DEC: "7decimal17"}
ROW_EDGES = [0x64df480, r.STAMP, r.ESC, lat.HEX, r.ESC, QUERY, r.FREE, r.FREE,
             r.DROP, r.FREE, 0x14c37f0] + [r.RES]*10 + [0x14cac50, 0x64df498, r.FREE, r.RESUME]
PANIC = [r.MSG, 0x64a1ea0, r.PANIC]
GOALS = {REQUEST: ROW_EDGES, TIMEOUT: ROW_EDGES,
         QUERY: [0x91997f, ROUND, 0x455420, HASH, 0x64e0b08, r.RES, r.RES],
         HASH: [r.ESC, lat.KEY] + PANIC + [r.RES]*4,
         ROUND: [r.ESC, DEC, r.COPY] + PANIC + [r.RES]*5,
         lat.KEY: lat.ENDS[lat.KEY], r.ESC: r.GOALS[r.ESC],
         DEC: [0x9254ea]*3 + [0x64a7ff0, 0x64df848, 0x64a7ff0, 0x64df520]}


def evidence():
    for start, label, text, call, writer, edge, dest in [
        (0x5a77350, 0x5a77e55, b"Received rpc request", 0x5a77eb9, 0x4e3e650, 0x4e3e7e9, REQUEST),
        (0x59f73d0, 0x59f8add, b"Peer timed out", 0x59f8b0e, 0x4e40220, 0x4e403ad, TIMEOUT),
    ]:
        for base, pc, end in [(start, call, writer), (writer, edge, dest)]:
            code = {base+i.address: i for i in r.decode(r.body(base))}
            ins = code[pc]
            check(ins.bytes[0] == 0xe8 and r.destination(ins.bytes, pc, 1) == end, pc)
            print("call", hex(base), hex(pc), ins.bytes.hex(), hex(end))
            if base == start:
                op = code[label]
                ptr = r.destination(op.bytes, label, 3)
                check(op.mnemonic == "lea" and read(ptr, len(text)) == text, ptr)
                print("label", hex(label), hex(ptr), text)
    for name, va, kind, role in [
        (".rela.dyn", r.COPY, 6, "memcpy"),
        (".rela.plt", r.destination(read(r.RESUME, 6), r.RESUME, 2), 7, "_Unwind_Resume"),
    ]:
        sec = r.elf.get_section_by_name(name)
        ref, = [x for x in sec.iter_relocations() if x["r_offset"] == va]
        check(ref["r_info_type"] == kind and
              r.elf.get_section(sec["sh_link"]).get_symbol(ref["r_info_sym"]).name == role, role)
        print("import", hex(va), role)


def inventory(folder):
    funcs = lat.functions(folder)
    data = {}
    for obj in {obj for obj, _ in funcs.values()}:
        for sym in obj.get_section_by_name(".symtab").iter_symbols():
            if sym.name and isinstance(sym["st_shndx"], int) and sym["st_info"]["type"] == "STT_OBJECT":
                data[sym.name] = obj, obj.get_section(sym["st_shndx"]), sym["st_value"]
    names = {}
    for name, (obj, sec) in funcs.items():
        if "records3put" not in name or not any("diag..Query" in n for _, n in r.relocations(obj, sec)):
            continue
        width, = [i.op_str for i in r.decode(sec.data()) if i.mnemonic == "mov"
                  and i.op_str in ("ecx, 0x20", "ecx, 0x14")]
        a = {"ecx, 0x20": REQUEST, "ecx, 0x14": TIMEOUT}[width]
        check(a not in names, "duplicate row")
        names[a] = name
    check(names.keys() == ROWS.keys(), "row set")
    return funcs, data, names


def constant(obj, data, ref, name, dest):
    def resolve(obj, ref, name):
        sym = obj.get_section_by_name(".symtab").get_symbol(ref["r_info_sym"])
        if sym["st_shndx"] == "SHN_UNDEF":
            return data[name]
        return obj, obj.get_section(sym["st_shndx"]), sym["st_value"]

    obj, sec, start = resolve(obj, ref, name)
    value = sec.data()[start:]
    if dest in LITERALS:
        lit = LITERALS[dest]
        check(value[:len(lit)] == read(dest, len(lit)) == lit, name)
        print("literal", hex(dest), lit)
        return
    suffix = {0x64a1ea0: b"/src/ser.rs", 0x64a7ff0: b"/src/lib.rs"}[dest]
    (rel, key), = [(x, n) for x, n in r.relocations(obj, sec) if x["r_offset"] == start]
    check(rel["r_info_type"] == 1, "location reference")
    _, path, off = resolve(obj, rel, key)
    off += rel["r_addend"]
    ptr, size, line, col = struct.unpack_from("<QQII", value)
    _, length, tl, tc = struct.unpack("<QQII", read(dest, 24))
    check(ptr == 0 and (line, col) == (tl, tc) and path.data()[off:off+size].endswith(suffix)
          and read(r.dyn[dest], length).endswith(suffix), (dest, line, col, tl, tc))
    print("location", hex(dest), suffix, line, col)


def row_order(a, src, dst):
    size, count, width, offset = ROWS[a]
    check((len(src), len(dst)) == (count+4, count), "instruction count")
    for k in (47, 66):
        check(b"".join(i.bytes for i in src[k:k+2]).hex() == "4c8b2424498b742410", "reload")
    slots = [j + 2*(j >= 47) + 2*(j >= 64) for j in range(count)]
    # Both extra reads follow a length store. The first has two intervening
    # label loads. Neither R12 nor RSI changes along either straight-line path.
    for j in (44, 63):
        check(dst[j].bytes.hex() == "4989742410", "length store")
    check([i.bytes.hex() for i in dst[45:47]] == ["4d8b6f10", "498b6f18"], "label slice")
    ops = [(i.mnemonic, i.op_str) for i in dst]
    for pair in [("lea", "rdx, [r15 + 0x20]"), ("mov", f"ecx, {width:#x}"),
                 ("mov", f"esi, {2*width+2:#x}"), ("add", f"r15, {offset:#x}")]:
        check(ops.count(pair) == 1, pair)
    return slots


def compare_row(a, b, t, fields):
    size = ROWS[a][0]
    check((len(b), len(t)) == (size+18, size), "extent")
    src, dst = r.decode(b), r.decode(t)
    slots = row_order(a, src, dst)
    labels = {ins.address: j for j, ins in enumerate(dst)}
    branches = {}
    for j, k in enumerate(slots):
        x, y = src[k], dst[j]
        if y.mnemonic.startswith("j"):
            to = labels[int(y.op_str, 16)]
            check(x.mnemonic == y.mnemonic and x.size == y.size and
                  int(x.op_str, 16) == src[slots[to]].address and to not in (45, 46, 47, 64),
                  ("branch", j))
            branches[j] = to
        elif y.mnemonic == "call":
            check(x.bytes[-4:] == bytes(4) and x.bytes[:-4] == y.bytes[:-4] and fields[x.address+x.size-4] == y.address+y.size-4,
                  ("call", j))
        else:
            check(x.bytes == y.bytes, ("fixed", j))
    return src, dst, slots, branches


def same_extent(a, placed, t):
    check(len(placed) == len(t), "helper extent")
    if a == DEC:
        check(placed[274:280].hex() == "4883f8157310" and t[274:280].hex() == "4883f8147710",
              "decimal bound")
        check(placed[:274]+placed[280:] == t[:274]+t[280:], "decimal residual")
    elif a == ROUND:
        x, y = r.decode(placed), r.decode(t)
        check(len(x) == len(y) == 129, "field counts")
        check([v.bytes.hex() for v in x[47:49]] == ["488b3b", "498b1f"] and
              [v.bytes.hex() for v in y[47:49]] == ["4d8b37", "488b3b"], "word loads")
        for j, (i, k) in enumerate(zip(x, y)):
            if j in (47, 48):
                continue
            if 51 <= j <= 65 or 107 <= j <= 113:
                swapped = i.op_str.replace("rbx", "TMP").replace("r14", "rbx").replace("TMP", "r14")
                check((i.mnemonic, swapped, i.size) == (k.mnemonic, k.op_str, k.size), ("register", j))
            else:
                check(i.bytes == k.bytes, ("round", j))
    else:
        check(placed == t, ("placement", hex(a)))


def helper_unwind(obj, name, a):
    eh = obj.get_section_by_name(".eh_frame")
    pc, = [f["r_offset"] for f, label in r.relocations(obj, eh) if label == ".text."+name
           and f["r_info_type"] == 2 and f["r_addend"] == 0]
    data = eh.data()

    def record(off):
        return data[off:off+4+struct.unpack_from("<I", data, off)[0]]

    cie = record(pc-4-struct.unpack_from("<I", data, pc-4)[0])
    r.verify_frame(a, (cie, record(pc-8), b""), read, r.idx[a])


def row_unwind(a, cie, frame, fde):
    other = read(fde["cie"], len(cie))
    check(cie[:19]+cie[23:] == other[:19]+other[23:], "CIE outside personality")
    other = read(fde["fde"], 4+int.from_bytes(read(fde["fde"], 4), "little"))
    check(frame[16] == other[16] == 4 and int.from_bytes(frame[12:16], "little") == ROWS[a][0]+18
          and int.from_bytes(other[12:16], "little") == ROWS[a][0], "FDE extent")
    # DW_CFA_advance_loc2 spans the two reload pairs before the epilogue.
    delta = 0x246 if a == REQUEST else 0x23a
    tag = bytes([3]) + struct.pack("<H", delta)
    longer = bytes([3]) + struct.pack("<H", delta+18)
    check(other[21:].count(tag) == 1 and other[21:].replace(tag, longer) == frame[21:], "CFI")


def audit(folder, signed=False):
    fs, data, names = inventory(folder)
    results = {}
    for a, goals in GOALS.items():
        name = names[a]
        obj, sec = fs[name]
        b, t = sec.data(), r.body(a)
        print("FDE", r.idx[a], name.split(".llvm.")[0], len(b), len(t), sha(b), sha(t))
        print("object", b.hex())
        if signed and a == DEC:
            check(len(b) == 366 and len(t) == 322, "signed control")
            print("signed decimal", len(b), sha(b), b.hex())
            continue
        print("target", t.hex())
        placed, fields = bytearray(b), {}
        sites = [i.address+i.size-4 for i in r.decode(t) if i.mnemonic == "call" or "rip" in i.op_str]
        for q, dest, (ref, sym) in zip(sites, goals, r.relocations(obj, sec), strict=True):
            p = ref["r_offset"]
            typ = 9 if dest in GOT or dest == r.COPY else 4 if dest in ROLES else 2
            check((ref["r_info_type"], ref["r_addend"]) == (typ, -4) and
                  b[p:p+4] == bytes(4) and r.destination(t, a, q) == dest, ("operand", hex(a), p))
            if dest in GOT:
                value, role = GOT[dest]
                check(r.dyn[dest] == value and role in sym, sym)
            elif dest in ROLES:
                check(ROLES[dest] in sym, sym)
                key = sym.removeprefix(".text.")
                check(names.setdefault(dest, key) == key, ("multiple symbols", sym))
            else:
                constant(obj, data, ref, sym, dest)
            print("field", hex(p), hex(a+q), t[q:q+4].hex(), typ, hex(dest), sym.split(".llvm.")[0])
            fields[p] = q
            if a not in ROWS:
                check(p == q, p)
                struct.pack_into("<i", placed, p, dest-a-p-4)
        if a in ROWS:
            src, dst, slots, branches = compare_row(a, b, t, fields)
            print("unequal extents", len(src), len(dst), "branches", branches)
            cie, frame, lsda = r.frame_records(obj, name)
            fde = r.idx[a]
            row_unwind(a, cie, frame, fde)
            other = read(fde["lsda"], 4+read(fde["lsda"]+3, 1)[0])
            left, right = r.landing(lsda, src), r.landing(other, dst)
            check(len(left) == len(right) == 25 and
                  all(left[slots[j]] == (None if v is None else slots[v]) for j, v in right.items()),
                  "landing pads")
            print("CIE/FDE", cie.hex(), frame.hex(), read(fde["cie"], len(cie)).hex(),
                  read(fde["fde"], 4+int.from_bytes(read(fde["fde"], 4), "little")).hex())
            print("LSDA", lsda.hex(), other.hex(), right)
        else:
            same_extent(a, bytes(placed), t)
            # All six helpers have no local LSDA. Use the zR CIE reader.
            helper_unwind(obj, name, a)
            diff = [j for j in range(len(t)) if placed[j] != t[j]]
            print("raw", sum(x == y for x, y in zip(b, t)), "placed", len(t)-len(diff), "diff", diff)
            if a == ROUND:
                for j, (x, y) in enumerate(zip(r.decode(placed), r.decode(t))):
                    if x.bytes != y.bytes:
                        print("round", j, x.mnemonic, x.op_str, "target", y.mnemonic, y.op_str)
        results[a] = b, bytes(placed), fields
    return results


def controls(first):
    for a, (b, placed, fields) in first.items():
        t = r.body(a)
        if a in ROWS:
            def test(buf):
                compare_row(a, buf, t, fields)
            points = [0, 0x1d, 0x70, 0xc6, 0xca, 0x100, 0x117, len(b)-1, *fields]
        else:
            def test(buf):
                same_extent(a, buf, t)
            points = [0, *fields, len(b)-1]
            if a == DEC:
                points.extend([277, 278])
            if a == ROUND:
                points.extend([169, 171, 207])
        for which, bad in enumerate([placed[:-1], placed+b"\0", *[placed[:p]+bytes([placed[p]^1])+placed[p+1:]
                                                for p in points]]):
            try:
                test(bad)
            except (ValueError, KeyError):
                continue
            raise ValueError(("accepted mutation", hex(a), which))
        print("rejected short, long and flips", hex(a), points)


def run(root):
    evidence()
    for slot in sorted({v for goals in GOALS.values() for v in goals if v in GOT}):
        print("relative", hex(slot), hex(r.dyn[slot]))
    first = audit(root/"first")
    with contextlib.redirect_stdout(io.StringIO()) as log:
        second = audit(root/"second")
        signed = audit(root/"signed", True)
    check(first == second, "build repeat")
    check(signed == {k: v for k, v in first.items() if k != DEC}, "signed callers")
    print(next(line for line in log.getvalue().splitlines() if line.startswith("signed decimal")))
    controls(first)
    print("PASS two builds, seven identical unplaced callers/helpers in signed control. No credit.")


if __name__ == "__main__":
    run(Path(sys.argv[1]))
