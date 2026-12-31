"""Static validation of the paired spot route and its map and drop dependencies."""
import io
import json
from hashlib import sha256
from pathlib import Path
import runpy
import struct
import sys

import capstone
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise SystemExit("assertions required")
HERE = Path(__file__).resolve().parent
h = runpy.run_path("research/work-items/RE-004-spot-product-115/verify.py")
u, d, objlib, compare = (h[k] for k in ("u", "d", "objlib", "compare"))
sys.path.insert(0, "research/work-items/RE-004-position-ratio-115")
from compare import c

ROUTE, HASH, TOKEN, OUTCOME, WRITE, DROP = 0x3D19AA0, 0x47172C0, 0x3ED2180, 0x3ED2280, 0x45927A0, 0x3CF60E0
BOUNDS, OVERFLOW, RESUME = 0x64DF620, 0x64DF520, 0x63F0A50
FREE, COPY = (9, "_rjem_sdallocx", 0x64DF4A0), (9, "memcpy", 0x64DF508)
PROBE = [(0xae, 2, "anon.", 0x647A958), (0xb4, 9, "add_overflow", OVERFLOW),
         (0xca, 2, "anon.", 0x647A970), (0xd0, 9, "add_overflow", OVERFLOW),
         (0xd7, 2, "anon.", 0x647A850), (0xe3, 9, "panic_bounds_check", BOUNDS),
         (0xea, 2, "anon.", 0x647A940), (0xf0, 9, "add_overflow", OVERFLOW)]
SPECS = {
    ROUTE: (1477, 1396, [
        (0x168, 4, "4hash17", HASH), (0x180, 4, "12get_index_of", TOKEN),
        (0x20e, 4, "4hash17", HASH), (0x223, 4, "12get_index_of", OUTCOME),
        (0x285, 9, "opposite", 0x64E4EE8), (0x351, 4, "7convert17", 0x46DECB0),
        (0x361, 4, "7combine17", 0x46E0FE0),
        (0x3af, *FREE), (0x3dd, *FREE), (0x401, *FREE), (0x42e, *FREE),
        (0x47b, *COPY), (0x4a1, *COPY), (0x4cf, *COPY),
        (0x530, 4, "7checked17", 0x449BBC0), (0x56e, *COPY),
        (0x584, 2, ".data.rel.ro.", 0x6476678), (0x58f, 9, "panic_bounds_check", BOUNDS),
        (0x598, 2, "anon.", 0x6493B30), (0x5a7, 9, "panic_bounds_check", BOUNDS),
        (0x5b9, 4, "drop_in_place", DROP), (0x5c1, 4, "_Unwind_Resume", RESUME)]),
    HASH: (371, 367, [(0x7c, 4, "DefaultHasher", WRITE)]),
    WRITE: (471, 471, []), TOKEN: (244, 212, PROBE), OUTCOME: (244, 212, PROBE),
    DROP: (185, 169, [(off, *FREE) for off in (0x27, 0x55, 0x79, 0xad)]),
}
LOC = {0x6476678: ("l1/src/spot_meta.rs", 590, 25), 0x6493B30: ("indexmap/src/map.rs", 762, 26),
       0x647A850: ("indexmap/src/map/core.rs", 59, 35),
       0x647A958: ("hashbrown-0.15.2/src/raw/mod.rs", 89, 9),
       0x647A970: ("hashbrown-0.15.2/src/raw/mod.rs", 1886, 29),
       0x647A940: ("hashbrown-0.15.2/src/raw/mod.rs", 88, 9)}


def extract(directory):
    functions = {}
    for path in sorted(directory.glob("route.*.o")):
        obj = objlib.Object(path.read_bytes())
        sections = {sym: obj.sections[i]["name"] for sym, i, _, _ in obj.functions}
        sizes = {v[0] for v in SPECS.values()} | {63, 315, 349}
        for sym, body, mask, cie, code, lsda in u.object_frames(obj, sizes):
            section = sections[sym]
            rels = []
            if ".rela" + section in obj.data:
                for off, kind, label, _, value, add in objlib.relocations(obj, section):
                    assert value == 0
                    rels.append(dict(offset=off, width=4, kind=kind, symbol=label, addend=add))
            assert sym not in functions
            functions[sym] = body, mask, cie, code, lsda, rels
    return functions


def context(f):
    h["context"](f)
    rel = f.image.relative()
    slots = {0x64E6428: ROUTE, 0x64E4EE8: 0x3C06980, BOUNDS: 0x1680CBF, OVERFLOW: 0x1681DA0}
    assert all(rel[p] == a and a in f.at for p, a in slots.items())
    elf = ELFFile(io.BytesIO(f.image.blob))
    assert f.read(RESUME, 6) == bytes.fromhex("ff2522d70f00")
    entry, = [r for r in elf.get_section_by_name(".rela.plt").iter_relocations() if r["r_offset"] == 0x64EE178]
    assert entry["r_info_type"] == 7
    assert elf.get_section_by_name(".dynsym").get_symbol(entry["r_info_sym"]).name == "_Unwind_Resume"
    locs = {}
    for p, (suffix, line, col) in LOC.items():
        n, l, k = struct.unpack("<QII", f.read(p+8, 16))
        assert f.read(rel[p], n).endswith(suffix.encode()) and (l, k) == (line, col)
        locs[hex(p)] = [rel[p], n, suffix, l, k]
    callers = []
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    for a, n, pc in [(0x58688C0, 525, 0x58689C3), (0x5B03BB0, 1393, 0x5B03F1D)]:
        assert f.get(a)["size"] == n and a <= pc < pc+6 <= a+n
        code = list(md.disasm_lite(f.read(a, pc+6-a), a))
        assert code[-1][:3] == (pc, 6, "call")
        raw = f.read(pc, 6)
        assert raw[:2] == b"\xff\x15" and pc+6+c.word(raw, 2) == 0x64E6428
        callers.append([hex(a), hex(pc), raw.hex()])
    observed = {}
    for a, checks in {
        0x58688c0: {
            0x5868978: "mov rcx, qword ptr [rsp + 0x28]",
            0x586897d: "mov rsi, qword ptr [rcx]",
            0x5868980: "mov rcx, qword ptr [rcx + 8]",
            0x586898c: "pshufd xmm0, xmm0, 0x4e"},
        0x5b03bb0: {
            0x5b03c45: "mov r12, qword ptr [rdi + 8]",
            0x5b03c4e: "mov rax, qword ptr [rdi + 0x10]",
            0x5b03c6f: "lea r13, [rax + 0x90]",
            0x5b03d49: "mov qword ptr [rsp + 0x40], r13",
            0x5b03d4e: "mov qword ptr [rsp + 0x10], r12",
            0x5b03da3: "mov r12, rsi",
            0x5b03f08: "lea rdi, [rsp + 0xc0]",
            0x5b03f10: "mov rsi, qword ptr [rsp + 0x40]",
            0x5b03f18: "mov rcx, qword ptr [rsp + 0x10]",
            0x5b03f23: "mov rbx, qword ptr [rsp + 0xc0]",
            0x5b03f2b: "cmp rbx, 2", 0x5b03f2f: "jae 0x5b0409e",
            0x5b03f92: "movdqu xmm0, xmmword ptr [rsp + 0x310]",
            0x5b03fa8: "pshufd xmm0, xmm0, 0x4e",
            0x5b03fad: "movdqa xmmword ptr [rsp + 0x30], xmm0",
            0x5b03fde: "call 0x5b13310",
            0x5b03fe3: "mov qword ptr [r12 + 8], rbx",
            0x5b04000: "movaps xmm0, xmmword ptr [rsp + 0x30]",
            0x5b04005: "movups xmmword ptr [r12 + 0x258], xmm0",
            0x5b0409c: "jmp 0x5b040a1", 0x5b0409e: "mov rsi, r12",
            0x5b040a1: "mov al, 1", 0x5b040a3: "mov rdi, qword ptr [rsp + 8]",
            0x5b040a8: "mov rdx, qword ptr [rdi + 0x18]",
            0x5b040ac: "mov rcx, qword ptr [rdi + 0x20]",
            0x5b040b3: "cmp qword ptr [rsi + 0x100], rdi",
            0x5b040ba: "jne 0x5b040c9",
            0x5b040bf: "mov qword ptr [rsi + 0x100], rdi",
            0x5b040c9: "cmp qword ptr [rsi + 0x228], rdi",
            0x5b040d0: "jne 0x5b03bde",
            0x5b040d9: "mov qword ptr [rsi + 0x228], rcx"},
    }.items():
        data = f.read(a, f.get(a)["size"])
        ins = {pc: (n, op+" "+args) for pc, n, op, args in md.disasm_lite(data, a)}
        assert sum(n for n, _ in ins.values()) == len(data)
        for pc, wanted in checks.items():
            n, actual = ins[pc]
            assert actual == wanted, (hex(pc), actual)
            observed[hex(pc)] = [actual, f.read(pc, n).hex()]
    print("GOT callers", callers)
    return dict(slots=slots, locations=locs, callers=callers, instructions=observed)


def check_operand(md, va, target, fields):
    code = list(md.disasm(target, va))
    assert sum(i.size for i in code) == len(target)
    ends = {i.address+i.size: i for i in code}
    for pos, kind, _, dest, _ in fields:
        ins = ends[va+pos+4]
        if kind == 4:
            assert ins.mnemonic == "call" and ins.imm_size == 4 and ins.operands[0].imm == dest
        else:
            exceptions = {(ROUTE, 0x4cf): "mov", (DROP, 0xad): "jmp"}
            assert ins.mnemonic == exceptions.get((va, pos), "lea" if kind == 2 else "call")
            assert ins.disp_offset == ins.size-4 and ins.address+ins.size+ins.disp == dest
            assert any(o.type == capstone.x86.X86_OP_MEM and o.mem.base == capstone.x86.X86_REG_RIP
                       for o in ins.operands)


def measure(directory):
    funcs = extract(directory / "first")
    assert funcs == extract(directory / "second")
    f = u.Frames(d.read_target(d.NODE.read_bytes()))
    assert sha256(f.image.blob).hexdigest() == d.SHA == c.DIGEST
    flow = context(f)
    wrong, wrong_mask, _, _, _, wrong_rels = extract(directory / "negative")["route"]
    target = f.read(ROUTE, SPECS[ROUTE][0])
    assert len(wrong) == len(target) and wrong_mask == funcs["route"][1]
    offsets = [i for i, (x, y) in enumerate(zip(wrong, target)) if x != y and not wrong_mask[i]]
    result = compare(wrong, target, wrong_rels)
    assert not result["relocation_qualified"] and offsets and all(0x4d <= i < 0x6f for i in offsets)
    print("Reordered reads rejected", len(wrong), "bytes, non-relocation differences", offsets)
    flow["negative"] = dict(source_sha256=c.sha(wrong), differences=offsets, comparison=result)
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    extents = c.fde_extents(f.image.blob)[1]
    names, records, gaps = {ROUTE: "route"}, [], []
    for va, (n, raw, spec) in SPECS.items():
        sym = names[va]
        body, mask, cie, code, lsda, rels = funcs[sym]
        native = f.get(va)
        assert len(body) == native["size"] == n and bool(lsda) == (va == ROUTE)
        assert u.compare(native, f.read, cie, code, lsda) == 0
        target = f.read(va, n)
        fields = [(*s, -4) for s in spec]
        placed = c.place(va, body, rels, fields, target)
        check_operand(md, va, target, fields)
        for r, (_, kind, _, dst, _) in zip(rels, fields, strict=True):
            if kind != 4 or dst == RESUME:
                continue
            name = r["symbol"].removeprefix(".text.")
            size = f.get(dst)["size"]
            if dst in SPECS:
                if dst in names:
                    assert dst == HASH and funcs[name] == funcs[names[dst]]
                names[dst] = name
            else:
                rebuilt = funcs[name][0]
                assert len(rebuilt) != size
                gaps.append(dict(start=dst, symbol=name, source_size=len(rebuilt), target_size=size,
                                 source_sha256=c.sha(rebuilt), target_sha256=c.sha(f.read(dst, size))))
                print("Helper extent mismatch", hex(dst), len(rebuilt), size)
        result = compare(body, target, rels)
        assert result["relocation_qualified"] and result["raw_equal_bytes"] == raw
        assert sum(mask) == 4 * len(fields)
        candidates = [r["start"] for r in extents if r["section"] == ".text" and r["end"]-r["start"] == n]
        matches = [pc for pc in candidates if u.same_text(body, mask, f.read(pc, n))]
        assert va in matches
        if va == ROUTE:
            assert matches == [ROUTE]
        for i in range(n + len(fields)):
            damaged, planned = bytearray(target), fields.copy()
            if i < n:
                damaged[i] ^= 1
            else:
                j = i-n
                off, k, role, dst, add = planned[j]
                planned[j] = (off, k, role, dst+1, add)
            try:
                c.place(va, body, rels, planned, damaged)
            except AssertionError:
                continue
            raise ValueError(f"mutation accepted {va:#x} {i}")
        print(hex(va), raw, "/", n, "raw,", n-sum(mask), "outside RELA,", len(fields),
              "placed, CFI exact, LSDA", lsda and lsda.hex())
        print(len(matches), "masked matches among", len(candidates), "text FDEs of this size,",
              n, "byte mutations and", len(fields), "shifts rejected")
        records.append(dict(start=va, end=va+n, fde=native["fde"], symbol=sym, target_hex=target.hex(),
                            source_hex=body.hex(), source_body_sha256=c.sha(body), target_body_sha256=c.sha(target),
                            placed_sha256=placed, relocations=rels, placements=fields, comparison=result,
                            cie=cie.hex(), source_cfi=code.hex(), target_cfi=native["code"].hex(),
                            lsda_va=native["lsda"], lsda=lsda and lsda.hex(), same_size=len(candidates),
                            matches=matches))
    records[0]["source_offset"] = 0
    return funcs["route"][0], dict(target_sha256=d.SHA, records=records, flow=flow, gaps=gaps)


if __name__ == "__main__":
    print("RE-004 #3908 node #115", d.SHA)
    blob, doc = measure(Path(sys.argv[1]))
    for name, data in (("bodies.bin", blob), ("census.json", (json.dumps(doc, indent=2, sort_keys=True)+"\n").encode())):
        if sys.argv[2:] == ["--write"]:
            (HERE / name).write_bytes(data)
        assert (HERE / name).read_bytes() == data
        print(name, sha256(data).hexdigest())
