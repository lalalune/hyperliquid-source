"""RE-008. Distinguish identical sequence code by following the value calls."""
import contextlib
import importlib.util
import io
from pathlib import Path
import struct
import sys

from elftools.elf.elffile import ELFFile

items = Path("research/work-items")
spec = importlib.util.spec_from_file_location("rpc", items/"RE-008-node115-rpc-store-counters/check.py")
r = importlib.util.module_from_spec(spec)
spec.loader.exec_module(r)
check, sha = r.check, r.sha

ROW, SEQ, KEY, VAL = 0x50e89d0, 0x5057fe0, 0x4e1c250, 0x56187a0
TREE, RES, HEX, ZMIJ, PREFIX = 0x51345d0, r.RES, 0x64e4d08, 0x64e13d0, 0x918564
ENDS = {
    ROW: [0x64df480, r.STAMP, SEQ, r.FREE, r.FREE, r.DROP, r.FREE, 0x14c37f0, RES, RES,
          0x14cac50, 0x64df498, r.FREE, r.RESUME],
    SEQ: [TREE, KEY, VAL]*2 + [RES]*4 + [TREE] + [RES]*6,
    KEY: [HEX, r.ESC, PREFIX, r.ESC, RES, RES, RES],
    VAL: [ZMIJ, r.COPY, RES, RES],
}
GOT = {**r.GOT, HEX: (0x2eabb50, "records3hex"), ZMIJ: (0x5d0e4c0, "write_to_zmij_buffer")}
ROLES = {**r.ROLES, TREE: "diag..Tree", KEY: "13serialize_raw", VAL: "diag..Ema", SEQ: "11collect_seq"}


def functions(folder):
    result = {}
    for path in sorted(folder.glob("hl.node.*.o")):
        obj = ELFFile(io.BytesIO(path.read_bytes()))
        for sym in obj.get_section_by_name(".symtab").iter_symbols():
            if sym["st_info"]["type"] == "STT_FUNC" and sym["st_size"]:
                sec = obj.get_section(sym["st_shndx"])
                if sec.name == ".text."+sym.name:
                    check(not sym["st_value"] and sec.data_size == sym["st_size"], sym.name)
                    result[sym.name] = obj, sec
    return result


def locate(fs):
    name, = [n for n, (obj, sec) in fs.items() if "records3put" in n
             and any("11collect_seq" in sym for _, sym in r.relocations(obj, sec))]
    return {ROW: name}


def placements(obj, sec, names, a, target):
    src = sec.data()
    check((len(src), len(target)) == {ROW: (819,803), SEQ: (1313,1313),
                                      KEY: (260,260), VAL: (230,230)}[a], "extent")
    ins = r.decode(target)
    sites = [i.address+i.size-4 for i in ins if i.mnemonic == "call" or "rip" in i.op_str]
    placed = bytearray(src)
    for q, dest, (ref, sym) in zip(sites, ENDS[a], r.relocations(obj, sec), strict=True):
        p = q + (16 if a == ROW and q >= 0x150 else 0)
        typ = 9 if dest in GOT or dest == r.COPY else 2 if dest == PREFIX else 4
        check((ref["r_offset"], ref["r_addend"], ref["r_info_type"]) == (p, -4, typ)
              and src[p:p+4] == bytes(4) and r.destination(target, a, q) == dest, ("field", p))
        if dest in GOT:
            va, role = GOT[dest]
            check(role in sym and r.dyn[dest] == va, sym)
        elif dest == PREFIX:
            check(obj.get_section_by_name(sym).data()[:2] == r.read(PREFIX, 2) == b"0x", sym)
        else:
            check(ROLES[dest] in sym, sym)
            if dest in ENDS or dest == TREE:
                key = sym.removeprefix(".text.")
                check(names.setdefault(dest, key) == key, key)
        struct.pack_into("<i", placed, p, dest-a-p-4)
        print("field", hex(p), hex(a+q), target[q:q+4].hex(), typ, hex(dest), sym.split(".llvm.")[0])
    return bytes(placed)


def compare(a, b, t):
    if a == ROW:
        # Index 35 through the iterator stores differ. Map all other
        # instructions, including branches spanning the changed block.
        x, y = r.decode(b), r.decode(t)
        check((len(x), len(y)) == (204,203), "row counts")
        for j in [*range(35), *range(88,203)]:
            i, k = x[j + (j >= 88)], y[j]
            if k.mnemonic == "call":
                check(i.bytes[:-4] == k.bytes[:-4], ("call", j))
                continue
            if k.mnemonic.startswith("j"):
                dest = int(k.op_str,16)
                check(i.mnemonic == k.mnemonic and int(i.op_str,16) == dest+16*(dest >= 0x150)
                      and not 0x9b <= dest < 0x150, ("branch", j))
            else:
                check(i.bytes == k.bytes, ("row", j))
        return
    if a == VAL:
        # Two independent read chains commute, before the finite test.
        check(b[11:23].hex() == "f30f7e0766480f7ec0488b1e", "value reads")
        check(t[11:23] == b[20:23]+b[11:20] and b[:11]+b[23:] == t[:11]+t[23:], "value order")
        return
    check(b == t, "placement")


def iterator(code, stop):
    """Static expression propagation on the acyclic, call-free constructor only."""
    ins = {i.address: i for i in r.decode(code) if 0x9b <= i.address < stop}
    seen, results = set(), {}
    inputs = {f"qword ptr [r15 + {offset:#x}]": name for offset, name in
              zip((16,24,32,40), "ABCD")}
    outputs = {f"qword ptr [rsp + {offset:#x}]": j for j, offset in enumerate(range(40,112,8))}
    aliases = {"eax":"rax", "edx":"rdx", "ecx":"rcx", "r8d":"r8"}
    todo = [(0x9b, {"rdi":"scratch"}, (), None)]
    while todo:
        pc, env, path, flags = todo.pop()
        if pc == stop:
            check(path not in results, path)
            results[path] = tuple(env.get(k) for k in outputs)
            continue
        i = ins[pc]
        seen.add(pc)
        nxt = pc+i.size
        op = i.mnemonic
        args = i.op_str.split(", ")
        a = aliases.get(args[0], args[0])

        def get(reg):
            return reg if reg.isdigit() else env[reg]

        if op.startswith("j"):
            dest = int(a, 16)
            check(pc < dest <= stop, i.op_str)
            if op == "jmp":
                nxt = dest
            else:
                predicate = {("jno", "neg A"): "ring", ("je", "test B"): "absent",
                             ("je", "test D"): "empty", ("ja", "D-room"): "split"}[op,flags]
                todo.append((dest, env.copy(), path+(predicate,), flags))
                path += ("!"+predicate,)
        elif op == "neg":
            flags = "neg "+get(a)
            env[a] = "-"+get(a)
        elif op == "setne":
            check(a in ("dl","al") and flags == "test B", i.op_str)
            if a == "al":
                check(env["rax"] == "0", "tag upper bits")
                env["rax"] = "tag"
            else:
                env[a] = "tag"
        else:
            b = args[1]
            if op == "mov":
                if a == "cl":
                    check(get("rcx") == "0" and b == "dl", "tag widening")
                    a = "rcx"
                env[a] = inputs[b] if b in inputs else get(b)
            elif op == "xor":
                check(args[0] == b, "zero")
                env[a], flags = "0", None
            elif op == "test":
                check(a == b, i.op_str)
                flags = "test "+get(a)
            elif op == "cmp":
                check((get(a),get(b)) == ("C","A"), i.op_str)
                flags = "compare head"
            elif op == "cmovae":
                check((get(a),get(b),flags) == ("0","A","compare head"), i.op_str)
                env[a] = "wrap"
            elif op == "sub":
                env[a] = {("C","wrap"):"head", ("A","head"):"room", ("D","room"):"D-room"}[get(a),get(b)]
                flags = env[a]
            elif op == "shl":
                check(b == "5", "stride")
                env[a], flags = "32*("+get(a)+")", None
            elif op == "add":
                env[a], flags = get(a)+"+"+get(b), None
            else:
                raise ValueError(i.mnemonic)
        todo.append((nxt, env, path, flags))
    check(seen == ins.keys(), "unreached iterator code")
    return results


def descriptors(source, target):
    left, right = iterator(source, 0x160), iterator(target, 0x150)
    check(left.keys() == right.keys() and len(left) == 5, "iterator branches")
    for path, x in sorted(left.items()):
        y = right[path]
        print("constructor", path, x, y)
        if path[0] == "ring":
            # Word 0 selects two spans. A dead suffix is copied by collect_seq.
            pair = {("empty",): ("0","0","0"),
                    ("!empty","split"): ("head","A","D-room"),
                    ("!empty","!split"): ("head","D+head","0")}[path[1:]]
            lo, hi, back = ("32*("+w+")+B" for w in pair)
            check(x[:5] == y[:5] == ("2",lo,hi,"B",back), path)
            check(x[5:] == (None,)*4 and y[5:] == ("0",hi,"B","room" if path[1] != "empty" else "scratch"),
                  "inactive ring words")
        else:
            count = "B" if "absent" in path else "D"
            check(x == y == ("tag","0","B","C","tag","0","B","C",count), path)


def frames(obj, name):
    cie, frame, table = r.frame_records(obj, name)
    rec = r.idx[ROW]
    other = r.read(rec["lsda"], 4+r.read(rec["lsda"]+3,1)[0])
    ins = r.decode(obj.get_section_by_name(".text."+name).data())
    src = r.landing(table, ins)
    dst = r.landing(other, r.decode(r.body(ROW)))

    def shift(j):
        return None if j is None else j+(j >= 88)

    check({shift(j):shift(pad) for j,pad in dst.items()} == src, "landing pads")
    print("row CIE/FDE", cie.hex(), frame.hex(), r.read(rec["cie"],len(cie)).hex(),
          r.read(rec["fde"],4+int.from_bytes(r.read(rec["fde"],4),"little")).hex())
    print("LSDA", table.hex(), other.hex(), dst)


def rebuild(folder, integer=False):
    fs = functions(folder)
    names = locate(fs)
    records = {}
    for a in ENDS:
        obj, sec = fs[names[a]]
        b, target = sec.data(), r.body(a)
        print("full FDE", hex(a), r.idx[a], names[a], len(b), sha(b), len(target), sha(target))
        print("compiler", b.hex())
        if integer and a == VAL:
            check(len(b) == 436, "u64 control")
            return records
        print("target", target.hex())
        placed = placements(obj, sec, names, a, target)
        compare(a, placed, target)
        if a == ROW:
            descriptors(placed, target)
            frames(obj, names[a])
        else:
            diffs = [i for i,(u,v) in enumerate(zip(placed,target,strict=True)) if u != v]
            print("raw equal", sum(x == y for x,y in zip(b,target)), "placed differences", diffs)
        records[a] = (b, [(ref.entry, label) for ref,label in r.relocations(obj,sec)])
    obj, sec = fs[names[TREE]]
    (rel, label), = r.relocations(obj,sec)
    check(sec.data() == bytes.fromhex("e900000000") and rel["r_addend"] == -4 and
          rel["r_info_type"] == 4 and "btree..map..Iter" in label, "tree adapter")
    print("tree adapter", names[TREE], sec.data().hex(), label, "not matched")
    return records


def controls(folder):
    fs = functions(folder)
    names = locate(fs)
    for a in ENDS:
        obj, sec = fs[names[a]]
        target = r.body(a)
        with contextlib.redirect_stdout(io.StringIO()):
            placed = placements(obj, sec, names, a, target)
        if a in (KEY,SEQ):
            for j in range(len(target)):
                wrong = bytearray(target)
                wrong[j] ^= 1
                check(placed != wrong, j)
            check(placed != target[:-1] and placed != target+b"\xc3", a)
            print("rejected every one-bit-at-byte mutation and +/-1 byte", hex(a), len(target))
    for pc in [0x50e8a75, 0x50e8ad4, 0x50e8ae9, 0x50e8b2a, 0x50e8b35,
               0x505819a, 0x50581cd, 0x5058310, 0x56187ce, 0x56187e7]:
        a, = [a for a in ENDS if a <= pc < r.idx[a]["end"]]
        obj, sec = fs[names[a]]
        t = bytearray(r.body(a))
        i, = [i for i in r.decode(t) if a+i.address == pc]
        t[i.address+i.size-1] ^= 1
        try:
            with contextlib.redirect_stdout(io.StringIO()):
                placed = placements(obj, sec, names.copy(), a, bytes(t))
                compare(a, placed, t)
                if a == ROW:
                    descriptors(placed,t)
        except (ValueError, KeyError) as err:
            print("rejected", hex(pc), i.bytes.hex(), str(err))
        else:
            raise AssertionError(hex(pc))


def run(root):
    edge, = [i for i in r.decode(r.body(0x4e3dfb0)) if i.address+0x4e3dfb0 == 0x4e3e121]
    check(edge.bytes[0] == 0xe8 and r.destination(edge.bytes,0x4e3e121,1) == ROW, "caller")
    print("writer", hex(0x4e3e121), edge.bytes.hex(), hex(ROW))
    for pc, expected in [
        (0x505801f, ("cmp", "qword ptr [rsp], 2")),
        (0x5058047, ("mov", "r15, qword ptr [rsp + 0x40]")),
        (0x50580b1, ("lea", "rax, [r15 + 0x20]")),
        (0x50580ba, ("lea", "r12, [r15 + 0x18]")),
        (0x505818a, ("mov", "esi, 0x2a")), (0x505818f, ("mov", "ecx, 0x14")),
        (0x50582c9, ("mov", "esi, 0x2a")), (0x50582ce, ("mov", "ecx, 0x14")),
    ]:
        op, = [i for i in r.decode(r.body(SEQ)) if i.address + SEQ == pc]
        check((op.mnemonic, op.op_str) == expected, hex(pc))
        print("shape", hex(pc), op.bytes.hex(), *expected)
    for dest in (HEX,ZMIJ,0x64df480,r.FREE,0x64df498):
        print("relative", hex(dest), hex(r.dyn[dest]))
    for secname,va,kind,label in [
        (".rela.dyn",r.COPY,6,"memcpy"),
        (".rela.plt",r.destination(r.read(r.RESUME,6),r.RESUME,2),7,"_Unwind_Resume"),
    ]:
        sec = r.elf.get_section_by_name(secname)
        rel, = [v for v in sec.iter_relocations() if v["r_offset"] == va]
        check(rel["r_info_type"] == kind and
              r.elf.get_section(sec["sh_link"]).get_symbol(rel["r_info_sym"]).name == label, label)
        print("import", hex(va), label)
    first = rebuild(root/"first")
    check(first == rebuild(root/"second"), "unstable build")
    control = rebuild(root/"integer", True)
    for a in control:
        check(control[a][0] == first[a][0], ("integer body",hex(a)))
        print("identical integer-control body", hex(a), len(control[a][0]))
    controls(root/"first")
    print("PASS. Two existing placements. Unequal row and reordered value loads. No new credit.")


if __name__ == "__main__":
    run(Path(sys.argv[1]))
