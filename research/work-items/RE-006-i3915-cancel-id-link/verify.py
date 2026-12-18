"""Static RE-006 #3915 follow-up to the orderbook cancel-by-id match."""
import hashlib
import io
import json
import os
from pathlib import Path
import struct
import sys
import tempfile

import capstone
import elftools
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
SOURCE = ROOT / "research/work-items" / "RE-006-node115-orderbook-cancel-by-id-match"
sys.path[:0] = [str(SOURCE), str(ROOT / "tools")]
import census
import fde_extents

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
STARTS = (0x55f77c0, 0x55f8530)
CS = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
OP = {4: b"\xe8", 9: b"\xff\x15", 2: b"\x48\x8d\x15"}


def require(condition, why):
    if not condition:
        raise ValueError(why)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def get32(b, i):
    return struct.unpack_from("<I", b, i)[0]


def flip(b, i):
    return b[:i] + bytes([b[i] ^ 1]) + b[i+1:]


def reject(fn, *args):
    try:
        fn(*args)
    except ValueError:
        return
    raise AssertionError("negative control accepted")


def build():
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        census.build(tmp)
        found = {}
        for p in Path(tmp, "jem").glob("main.ob_jem.*.rcgu.o"):
            obj = ELFFile(io.BytesIO(p.read_bytes()))
            syms = obj.get_section_by_name(".symtab")
            for sym in syms.iter_symbols():
                a = census.target_of(sym.name)
                if a not in STARTS or sym["st_info"]["type"] != "STT_FUNC":
                    continue
                idx = sym["st_shndx"]
                section = obj.get_section(idx)
                require(a not in found and sym["st_value"] == 0 and
                        section.name == ".text."+sym.name and
                        section.data_size == sym["st_size"] == 1589, "function extent")
                rel = obj.get_section_by_name(".rela"+section.name)
                require(rel["sh_info"] == idx, "text relocations")
                rows = []
                for r in rel.iter_relocations():
                    s = syms.get_symbol(r["r_info_sym"])
                    name = s.name or obj.get_section(s["st_shndx"]).name
                    rows.append((r["r_offset"], r["r_info_type"], r["r_addend"], name))
                eh = obj.get_section_by_name(".eh_frame").data()
                rel = obj.get_section_by_name(".rela.eh_frame")
                links = {r["r_offset"]: syms.get_symbol(r["r_info_sym"])
                         for r in rel.iter_relocations()
                         if r["r_info_type"] == 2 and r["r_addend"] == 0}
                pc, = [i for i, s in links.items() if s["st_shndx"] == idx]
                f = pc-8
                c = pc-4-get32(eh, pc-4)
                ls = obj.get_section(links[pc+9]["st_shndx"])
                require(ls.name == ".gcc_except_table"+section.name[5:] and
                        obj.get_section_by_name(".rela"+ls.name) is None and
                        links[c+19].name == "DW.ref.rust_eh_personality" and
                        [links[i]["st_value"] for i in (c+19, pc, pc+9)] == [0]*3 and
                        [get32(eh, i) for i in (c, c+19, f, pc, pc+4, pc+9)] ==
                        [28, 0, 80, 0, 1589, 0] and ls.data_size == 52, "unwind links")
                found[a] = (section.data(), rows, eh[c:c+32], eh[f:f+84], ls.data())
        require(set(found) == set(STARTS), "specializations")
        return found


def place(a, raw, rows, witnesses):
    require(len(raw) == 1589 and len(rows) == len(witnesses) == 22, "extent/count")
    out = bytearray(raw)
    for (i, kind, addend, name), (role, expected, dest) in zip(rows, witnesses):
        require(kind == expected and addend == -4 and role in name and
                raw[i-len(OP[kind]):i+4] == OP[kind]+bytes(4), "field "+role)
        struct.pack_into("<i", out, i, dest+addend-(a+i))
    return bytes(out)


def frame(a, f, c, l, personality, cie, fde):
    header, record = bytearray(cie), bytearray(fde)
    struct.pack_into("<i", header, 19, personality-(c+19))
    struct.pack_into("<Ii", record, 4, f+4-c, a-(f+8))
    struct.pack_into("<i", record, 17, l-(f+17))
    return bytes(header), bytes(record)


def exception_edges(lsda, raw):
    require(lsda[:5] == bytes.fromhex("ff9b2d0128") and
            lsda[45:] == bytes.fromhex("7f000000000000"), "exception encoding")
    boundaries = {i for i, _, _, _ in CS.disasm_lite(raw, 0)} | {len(raw)}
    calls = {i: args for i, _, op, args in CS.disasm_lite(raw, 0) if op == "call"}
    fields = iter(lsda[5:45])

    def uleb():
        n = 0
        for shift in (0, 7):
            b = next(fields)
            n |= (b & 127) << shift
            if b < 128:
                return n
        raise ValueError("unexpected ULEB")

    edges = []
    for _ in range(7):
        i, n, pad, action = [uleb() for _ in range(4)]
        require({i, i+n, pad} <= boundaries, "call site boundaries")
        edges.append((i, i+n, pad, action, [j for j in calls if i <= j < i+n]))
    require(next(fields, None) is None and calls[0x495] == "qword ptr [rax + 0x38]" and
            [(pad, action, sites) for _, _, pad, action, sites in edges if pad] ==
            [(0x5eb, 0, [0x495]), (0x60b, 0, [0x53d, 0x56e]),
             (0x605, 1, [0x5fe]), (0x62f, 1, [0x622])], "cleanup routes")
    ins = {i: (op, arg) for i, _, op, arg in CS.disasm_lite(raw, 0)}
    require(ins[0x5ee] == ("cmp", "ebp, 0x1a2") and
            ins[0x60e] == ("cmp", "word ptr [rsp + 0xa0], 0x1a2") and
            ins[0x5f4] == ins[0x618] == ("je", "0x627") and
            ins[0x5f6] == ("lea", "rdi, [rsp + 0x110]") and
            ins[0x61a] == ("lea", "rdi, [rsp + 0xa0]"), "error drop")
    return edges


def main():
    os.sched_setaffinity(0, sorted(os.sched_getaffinity(0))[:4])
    data = (ROOT / census.TARGET).read_bytes()
    require(sha(data) == census.TARGET_SHA256 == SHA, "target")
    print(HERE.name, SHA, census.TOOLCHAIN, sys.version.split()[0],
          capstone.__version__, elftools.__version__)
    for name in ("lib_jem.rs", "census.py", "bodies.bin", "windows.json"):
        print(name, sha((SOURCE / name).read_bytes()))
    built = build()
    require(built == build(), "repeat build")
    print("two fresh builds identical")
    elf = ELFFile(io.BytesIO(data))
    records = {r["start"]: r for r in fde_extents.eh_frame_records(data)[1]}
    rel = {i: d for i, k, d in struct.iter_unpack(
        "<QQq", elf.get_section_by_name(".rela.dyn").data()) if k == 8}

    def read(name, a, n):
        s = elf.get_section_by_name(name)
        offset = a-s["sh_addr"]
        require(0 <= offset <= s.data_size-n, name)
        i = s["sh_offset"]+offset
        return data[i:i+n]

    def body(a):
        return read(".text", a, records[a]["end"]-a)

    def witness(caller, offset, kind=4):
        b = body(caller)
        code = OP[kind]
        n = len(code)+4
        ins = {i: size for i, size, _, _ in CS.disasm_lite(b, 0)}
        require(ins[offset] == n and b[offset:offset+len(code)] == code, "witness")
        dest = caller+offset+n+struct.unpack_from("<i", b, offset+len(code))[0]
        if kind == 4:
            require(dest in records or dest == 0x63f0a50, "direct destination")
        print(f"  {caller:#x}+{offset:#x} -> {dest:#x}")
        return dest

    # Resolve the DW.ref pointer outside the FDEs. Require the unique RELATIVE
    # slot for the separately placed std personality.
    personality, = [i for i, d in rel.items() if d == 0x5cad7b0]
    require(sha(body(0x5cad7b0)) ==
            "fc2600274388c9ee5a7c1aec72fae9aebbb6dffb18ee91059e8b3679ec92d677",
            "personality")
    print("personality", hex(personality), "-> 0x5cad7b0")
    for j, a in enumerate(STARTS):
        raw, rows, cie, fde, lsda = built[a]
        prior, = [w for w in json.loads((SOURCE / "windows.json").read_text())["windows"]
                  if w["start"] == a]
        offset = prior["source"]["offset"]
        require(prior["end"] == a+len(raw) and sha(raw) == prior["source"]["body_sha256"]
                and raw == (SOURCE / "bodies.bin").read_bytes()[offset:offset+len(raw)],
                "prior unplaced body")
        print(hex(a), "object", sha(raw), "CFI", cie.hex(), fde.hex(), "LSDA", lsda.hex())
        print("cleanup edges (decimal)", exception_edges(lsda, raw))
        outer = (0x5864a40, 0x5866670)[j]
        require(witness(outer, 0x137) == a, "caller")
        timing = (0x55f7e00, 0x55f7090)[j]
        index = (0x58f9270, 0x58f9900)[j]
        location = (0x55f8b70, 0x55f9290)[j]
        market = (0x55650b0, 0x5561980)[j]
        sample = witness(timing, 0x1f, 9)
        now = witness(timing, 0x36)
        resolve = witness((0x55bba20, 0x55bb950)[j], 0x23, 9)
        book = witness(timing, 0x3c1)
        user = witness(index, 0x4b)
        cloid = witness(index, 0x65)
        perp = witness(market, 0x2a0e)
        spot = witness(market, 0x2c8d)
        elapsed = witness(timing, 0x5ac)
        loc = witness(location, 0x648, 2)
        bounds = witness(location, 0x652, 9)
        drop = witness((0x55f5cc0, 0x55f5af0)[j], 0x8e)
        cleanup = witness(timing, 0x65f, 9)
        resume = witness(timing, 0x678)
        got = [rel[x] for x in [sample, resolve, bounds, cleanup]]
        require(got == [0x1562120, 0x46aac00, 0x1680cbf, 0x1680cab], "GOT bindings")
        require(read(".rodata", rel[loc], 15) == b"l1/src/books.rs" and
                struct.unpack("<QII", read(".data.rel.ro", loc+8, 16)) == (15, 14, 16),
                "bounds location")
        print("GOT referents", [hex(x) for x in got], "Location", hex(rel[loc]), "14:16")
        # The two guards are checked across layouts. Their assignment is
        # correlated and cannot be inferred from equal unlinked helper bodies.
        other = STARTS[1-j]
        gp, gs = witness(other, 0x3a0), witness(other, 0x430)
        require((gp, gs) == (0x58f7f40, 0x58f7a30) and len(body(gp)) == len(body(gs)) == 1282,
                "guards")
        ex = ("ex_l", "ex_m")[j]
        dests = [
            ("ob_one_in", 9, sample), ("Timespec3now", 4, now),
            ("ob_resolve", 9, resolve), ("Timespec3now", 4, now),
            (ex+"9perp_book", 4, book),
            ("8get_user", 4, user), ("9get_cloid", 4, cloid),
            ("8get_user", 4, user), ("9get_cloid", 4, cloid),
            (ex+"10guard_perp", 4, gp), (ex+"11cancel_perp", 4, perp),
            (ex+"10guard_spot", 4, gs), (ex+"11cancel_spot", 4, spot),
            ("Timespec3now", 4, now), ("12sub_timespec", 4, elapsed),
            (".data.rel.ro.", 2, loc), ("panic_bounds_check", 9, bounds),
            ("drop_in_place$LT$ob_jem..L1Err", 4, drop), ("panic_in_cleanup", 9, cleanup),
            ("drop_in_place$LT$ob_jem..L1Err", 4, drop), ("_Unwind_Resume", 4, resume),
            ("panic_in_cleanup", 9, cleanup)]
        placed = place(a, raw, rows, dests)
        ref = body(a)
        require(placed == ref and exception_edges(lsda, ref) == exception_edges(lsda, raw),
                "linked function")
        diff = [i for i in range(len(ref)) if raw[i] != ref[i]]
        print("unplaced differences", diff)
        for r, (role, _, to) in zip(rows, dests):
            print(f"  +{r[0]:#x} type={r[1]} A={r[2]} {role} -> {to:#x}")
        print("raw equal", len(raw)-len(diff), "placed", len(ref), sha(placed))
        # Infer both metadata starts from the following record, checking
        # adjacency independently against the target's decoded FDE.
        nxt = records[(0x55f7e00, 0x55f8b70)[j]]
        f, c, l = nxt["fde"]-len(fde), nxt["cie"], nxt["lsda"]-len(lsda)
        require((f, c, l) == tuple(records[a][k] for k in ("fde", "cie", "lsda")), "placement")
        linked = frame(a, f, c, l, personality, cie, fde)
        require(linked == (read(".eh_frame", c, 32), read(".eh_frame", f, 84)) and
                lsda == read(".gcc_except_table", l, 52), "unwind comparison")
        print("CIE", hex(c), linked[0].hex(), "FDE", hex(f), linked[1].hex(), "LSDA", hex(l))
        reject(place, a, raw[:-1], rows, dests)
        reject(place, a, raw, rows[:-1], dests)
        reject(place, a, raw, [(rows[0][0], 4, *rows[0][2:]), *rows[1:]], dests)
        reject(place, a, raw, [(rows[0][0], 9, 0, rows[0][3]), *rows[1:]], dests)
        for i, (role, kind, dst) in enumerate(dests):
            bad = dests.copy()
            bad[i] = (role, kind, dst+8)
            require(place(a, raw, rows, bad) != ref, "shift accepted")
        for i in (0, 0x497):
            require(place(a, flip(raw, i), rows, dests) != ref, "opcode accepted")
        reject(place, a, flip(raw, len(raw)-1), rows, dests)
        reject(exception_edges, flip(lsda, 12), raw)
        reject(exception_edges, lsda, flip(raw, 0x5f0))
        reject(exception_edges, lsda, flip(raw, 0x616))
        require(frame(a, f, c, l, personality+8, cie, fde) != linked, "CIE shift")
        require(frame(a, f, c, l+4, personality, cie, fde) != linked, "LSDA shift")
        require(frame(a, f, c, l, personality, cie, flip(fde, 21)) != linked, "CFI flip")
        print("35 controls rejected")
    print("2 existing windows 3178 placed bytes 44 fields 2 FDEs 2 LSDAs 1 CIE 70 controls")


if __name__ == "__main__":
    main()
