"""RE-008 #3926. Complete incoming stream JSON row, retaining the unequal extents."""
import contextlib
import importlib.util
import io
from pathlib import Path
import sys

PACKETS = Path(__file__).resolve().parents[1]


def load(name, file):
    path = PACKETS / ("RE-008-node115-" + name) / file
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


# Reuse the digest, FDE decoder, LSDA parser and exact helper comparisons.
rpc = load("rpc-store-counters", "check.py")
socket = load("stream-socket-element", "census.py")
socket.cert = sys.modules["compare"]
socket.md = rpc.md
check, read, sha = rpc.check, rpc.read, rpc.sha
ROW, HEX, ALLOC, FAIL = 0x50e5ae0, 0x64e4d08, 0x64df480, 0x64df498
LINE, GROW = 0x14c37f0, 0x14cac50
ENDS = [
    ALLOC, rpc.STAMP, rpc.FREE, rpc.ESC, HEX, rpc.ESC, socket.ENTRY,
    rpc.FREE, rpc.DROP, rpc.FREE, LINE,
] + [rpc.RES]*7 + [rpc.MSG, 0x64a1f00, rpc.PANIC, rpc.RES, rpc.RES,
                   GROW, FAIL, rpc.FREE, rpc.RESUME]
GOT = rpc.GOT.copy()
GOT[HEX] = (0x2eabb50, "records3hex")
ROLES = {**rpc.ROLES, socket.ENTRY: "17serialize_element"}


def evidence():
    for base, pc, dest in [(0x5a77350, 0x5a777dc, 0x4e3eed0), (0x4e3eed0, 0x4e3f05d, ROW)]:
        ins = {base+i.address: i for i in rpc.decode(rpc.body(base))}
        call = ins[pc]
        check(call.bytes[0] == 0xe8 and rpc.destination(call.bytes, pc, 1) == dest, pc)
        print("edge", hex(base), hex(pc), hex(dest), read(pc-13, 18).hex())
    ptr = rpc.destination(read(0x5a777ae, 7), 0x5a777ae, 3)
    check(read(ptr, 19) == b"Incoming tcp stream", "label")
    print("label", hex(ptr), read(ptr, 19))
    for slot, (dest, label) in {**GOT, **socket.SLOTS}.items():
        check(rpc.dyn[slot] == dest, slot)
        print("relative", hex(slot), hex(dest), label)
    for name, va, kind, role in [
        (".rela.dyn", rpc.COPY, 6, "memcpy"),
        (".rela.plt", rpc.destination(read(rpc.RESUME, 6), rpc.RESUME, 2), 7, "_Unwind_Resume"),
    ]:
        sec = rpc.elf.get_section_by_name(name)
        ref, = [r for r in sec.iter_relocations() if r["r_offset"] == va]
        check(ref["r_info_type"] == kind and
              rpc.elf.get_section(sec["sh_link"]).get_symbol(ref["r_info_sym"]).name == role, role)
        print("import", hex(va), role)


def row(folder):
    obj, funcs = rpc.functions(folder)
    # Select by the hex edge, not by expected body length.
    name, = [n for n, s in funcs.items() if "records3put" in n and
             any("records3hex" in label for _, label in rpc.relocations(obj, s))]
    return obj, funcs, name


def compare(obj, sec, target):
    b = sec.data()
    check((len(b), len(target)) == (1245, 1243), "extent")
    src, dst = rpc.decode(b), rpc.decode(target)
    # Pair target instructions with object instructions. The LEA moves to
    # the front of its block. The non-returning failure block moves earlier.
    order = [*range(78), 79, 80, 81, 82, 78, *range(83, 194),
             *range(197, 273), 194, 195, 196, *range(273, 292)]
    check(len(dst) == len(src) == len(order) == 292 and sorted(order) == list(range(292)), "counts")
    check((src[53].bytes.hex(), dst[53].bytes.hex(), dst[83].bytes.hex()) ==
          ("66c74424200001", "c644242000", "c644242102"), "compound stores")
    check([i.bytes.hex() for i in dst[78:83]] ==
          ["498b442408", "c604302c", "48ffc6", "4989742410", "498d5720"], "comma and key")
    check(src[193].mnemonic == dst[269].mnemonic == "jmp", "failure fallthrough")
    labels = {i.address: j for j, i in enumerate(dst)}
    fields = {r["r_offset"]: (r, sym) for r, sym in rpc.relocations(obj, sec)}
    ends = iter(ENDS)
    names = {}
    branches = {}
    for j, k in enumerate(order):
        x, y = src[k], dst[j]
        check(x.mnemonic == y.mnemonic, j)
        if y.mnemonic.startswith("j"):
            to = labels.get(int(y.op_str, 16))
            check(to is not None and to not in range(79, 83), "branch into reordered block")
            entry = 78 if to == 78 else order[to]
            check(int(x.op_str, 16) == src[entry].address and x.bytes[0] == y.bytes[0], ("branch", j))
            branches[j] = to
        elif y.mnemonic == "call" or "rip" in y.op_str:
            p, q = x.address+x.size-4, y.address+y.size-4
            dest = next(ends)
            ref, sym = fields.pop(p)
            typ = 9 if dest in GOT else 4 if dest in ROLES else 2
            check(x.bytes[:-4] == y.bytes[:-4] and x.bytes[-4:] == bytes(4)
                  and (ref["r_info_type"], ref["r_addend"]) == (typ, -4)
                  and rpc.destination(target, ROW, q) == dest, ("operand", j))
            if dest in GOT:
                check(GOT[dest][1] in sym, sym)
            elif dest in ROLES:
                key = sym.removeprefix(".text.")
                check(ROLES[dest] in sym and names.setdefault(dest, key) == key, sym)
            else:
                rpc.data_operand(obj, sym, dest, names, ref)
            print("field", hex(p), hex(ROW+q), target[q:q+4].hex(), typ, hex(dest), sym.split(".llvm.")[0])
        elif j != 53:
            check(x.bytes == y.bytes, ("fixed", j))
    check(not fields and next(ends, None) is None and len(ENDS) == 27, "relocations")
    check(branches[13] == 270 and branches[228] == 78, "cold paths")
    print("target branch indices", branches)
    # Follow all normal paths from the tag write to the Rest write.
    # There must be no intervening access to the stack compound. The
    # escape and reserve routines receive disjoint buffer/label arguments.
    seen, pending = set(), [54]
    while pending:
        j = pending.pop()
        if j in seen or j == 83:
            continue
        seen.add(j)
        i = dst[j]
        check("rsp" not in i.op_str or i.op_str in
              ("qword ptr [rsp + 0x28], r13", "r12, qword ptr [rsp]"), ("stack access", j))
        if i.mnemonic == "call":
            check(rpc.destination(target, ROW, i.address+i.size-4) in (rpc.RES, rpc.ESC), j)
        if j in branches:
            pending.append(branches[j])
        if i.mnemonic != "jmp":
            pending.append(j+1)
    check(set(range(54, 83)) <= seen, "state paths")
    print("intervening instruction indices", sorted(seen))
    print("body", len(b), sha(b), len(target), sha(target), "instructions", len(src), len(dst))
    return names, order, src, dst


def run(root):
    evidence()
    target = rpc.body(ROW)
    print("target FDE", rpc.idx[ROW], target.hex())
    trials = []
    for folder in (root/"first", root/"second"):
        obj, funcs, name = row(folder)
        sec = funcs[name]
        print("compiler", name, sec.data().hex())
        names, slots, src, dst = compare(obj, sec, target)
        cie, fde, lsda = rpc.frame_records(obj, name)
        bounds = rpc.idx[ROW]
        other = read(bounds["lsda"], 4+read(bounds["lsda"]+3, 1)[0])
        s, d = rpc.landing(lsda, src), rpc.landing(other, dst)
        check(all(s[slots[j]] == (None if pad is None else slots[pad]) for j, pad in d.items()),
              "cleanup map")
        tc = read(bounds["cie"], len(cie))
        tf = read(bounds["fde"], 4+int.from_bytes(read(bounds["fde"], 4), "little"))
        check(tc[:19]+tc[23:] == cie[:19]+cie[23:], "CIE")
        check(fde[21:].count(bytes.fromhex("03a602")) == 1 and
              fde[21:].replace(bytes.fromhex("03a602"), bytes.fromhex("03a402")) == tf[21:],
              "CFI advance by two")
        print("CIE/FDE", cie.hex(), fde.hex(), tc.hex(), tf.hex())
        print("LSDA", lsda.hex(), other.hex(), "target call and landing indices", d)
        entry, blob = socket.replay(folder/"socket", read, rpc.idx, rpc.dyn)
        check(entry["symbol"] == names[socket.ENTRY], "socket binding")
        helpers = [rpc.audit(obj, funcs, names, a) for a in
                   (rpc.STAMP, rpc.DISPLAY, rpc.DROP, *rpc.METHODS.values(), rpc.ESC)]
        trials.append((sec.data(), [(r.entry, n) for r, n in rpc.relocations(obj, sec)],
                       cie, fde, lsda, helpers, entry, blob))
    check(trials[0] == trials[1], "unstable build")
    print("two builds agree")
    for pc in (0x50e5bbd, 0x50e5c3c, 0x50e5c40, 0x50e5c68, 0x50e5c6d,
               0x50e5cdf, 0x50e5dcd, 0x50e5e99, 0x50e5f72):
        i, = [i for i in dst if ROW+i.address == pc]
        bad = bytearray(target)
        bad[i.address+i.size-1] ^= 1
        reject(obj, sec, bad, hex(pc))
    reject(obj, sec, target[:-1], "truncated")
    reject(obj, sec, target+b"\xc3", "extended")
    ctl, fs, n = row(root/"short")
    short = fs[n].data()
    site, = [r["r_offset"] for r, label in rpc.relocations(ctl, fs[n]) if "records3hex" in label]
    check(short[site-15:site] == bytes.fromhex("be40000000b91f0000004531c0ff15")
          and len(short) == 1238, "short key arguments")
    print("31-byte input", len(short), sha(short), hex(site), short[site-15:site].hex())
    reject(ctl, fs[n], target, "31-byte input")
    print("PASS bounded comparison. Unequal row extents. No identity credit.")


def reject(obj, sec, data, why):
    try:
        with contextlib.redirect_stdout(io.StringIO()):
            compare(obj, sec, data)
    except ValueError as exc:
        print("rejected", why, exc)
        return
    raise AssertionError(why)


if __name__ == "__main__":
    run(Path(sys.argv[1]))
