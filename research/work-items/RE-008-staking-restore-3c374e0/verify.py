"""RE-008 #3928. Restore, conditional initialization, removal and cleanup."""
import json
from pathlib import Path
import runpy
import struct
import sys

from capstone import Cs, CS_ARCH_X86, CS_MODE_64

HERE = Path(__file__).resolve().parent
OLD = Path("research/work-items/RE-008-staking-profile-signers-3dc9ec0")
shared = runpy.run_path(str(OLD/"compare.py"))
lib = shared["lib"]
check = lib.check
BASE = 0x3c374e0
DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
REMOVE = 0x39038f0
CELL, VT, LOC = 0x64f01c0, 0x63fe250, 0x63fe278
SHIMS = [0x1568980, 0x155fd80]
PLAN = [0x451d9a0, 0x3d6eee0, CELL+24, REMOVE, lib.FREE, 0x392ea10,
        CELL, CELL+24, VT, LOC, 0x64df9f0, lib.FREE, 0x392ea10, lib.RESUME, 0x64df4c0]
FIELDS = [241, 384, 404, 473, 506, 519, 561, 582, 589, 596, 610, 675, 688, 696, 702]
SLOTS = {0x64e4f08: BASE, CELL: 0x1568de0, VT+24: SHIMS[0], VT+32: SHIMS[1],
         0x64df9f0: 0x5c87d50, lib.FREE: 0x635de30, 0x64df4c0: 0x1680cab,
         0x64df830: 0x1680c10, 0x64dffd0: 0x5c9d1a0, 0x64df730: 0x1680e60,
         0x64efa28: 0x5cad7b0}


def disp(data, pos, base):
    return base + pos + 4 + struct.unpack_from("<i", data, pos)[0]


def compare_helper(node, frames, va, fn, dests, kinds, names):
    raw = fn[3].data()
    size = frames[va]["end"] - va
    target = node.read(va, size)
    rows = lib.fields(fn)
    for r, d, k, name in zip(rows, dests, kinds, names, strict=True):
        check(r["kind"] == k and name in r["symbol"], "helper edge")
        r["destination"] = hex(d)
    placed = lib.place(raw, va, size, rows, dests)
    check(placed == target, "full helper")
    for i in range(len(dests)):
        wrong = dests.copy()
        wrong[i] += 1
        check(lib.place(raw, va, size, rows, wrong) != target, "shifted helper field")
    return dict(frame=frames[va], source=raw.hex(), target=target.hex(), relocations=rows,
                equal=sum(a == b for a, b in zip(raw, target)), cfi=lib.cfi(node, frames[va], fn))


def data_ref(obj, tab, sec, off):
    rel, = [r for r in obj.get_section_by_name(".rela"+sec.name).iter_relocations()
            if r["r_offset"] == off]
    check(rel["r_info_type"] == 1 and rel["r_addend"] == 0, "absolute reference")
    sym = tab.get_symbol(rel["r_info_sym"])
    check(sym["st_value"] == 0, "section start")
    return obj.get_section(sym["st_shndx"])


def location_path(obj, tab, loc, length):
    # Multiple source paths can share one mergeable string section.
    r, = obj.get_section_by_name(".rela"+loc.name).iter_relocations()
    sym = tab.get_symbol(r["r_info_sym"])
    check(r["r_info_type"] == 1 and r["r_offset"] == 0, "Location pointer")
    start = sym["st_value"] + r["r_addend"]
    sec = obj.get_section(sym["st_shndx"])
    check(0 <= start <= sec.data_size-length, "Location string bounds")
    return sec.data()[start:start+length]


def literals(node, fn, tables, rows):
    """Compare the string and Location objects reached through PC32 fields."""
    obj, tab, _, sec = fn
    data = {}
    for r, row in zip(obj.get_section_by_name(".rela"+sec.name).iter_relocations(), rows, strict=True):
        if row["kind"] != 2:
            continue
        addr = int(row["destination"], 16)
        ref = tab.get_symbol(r["r_info_sym"])
        owner, syms = obj, tab
        if ref["st_shndx"] == "SHN_UNDEF":
            (owner, syms, ref), = [(o, t, s) for o, t in tables for s in t.get_symbol_by_name(ref.name) or []
                                   if s["st_shndx"] != "SHN_UNDEF"]
        loc = owner.get_section(ref["st_shndx"])
        blob = loc.data()
        check(ref["st_value"] == 0 and blob and blob == node.read(addr, len(blob)), "literal")
        if addr == 0x797dd4:
            data[hex(addr)] = blob.decode()
            continue
        check(len(blob) == 24, "Location length")
        n, line, column = struct.unpack_from("<QII", blob, 8)
        path = location_path(owner, syms, loc, n)
        check(n == len(path) and path == node.read(node.relative(addr), n), "Location path")
        data[hex(addr)] = [path.decode(), line, column]
    return data


def helpers(node, frames, fs, fn, refs, tables):
    obj, tab, _, _ = fn
    result = []
    for i, va in enumerate(SHIMS):
        sec = data_ref(obj, tab, refs[VT], 24+i*8)
        shim = lib.follow(fs, fn, dict(symbol=sec.name))
        check(shim[3].name == sec.name and ("vtable.shim", "call_once_force")[i] in sec.name,
              "vtable method")
        result.append(compare_helper(node, frames, va, shim,
            [0x63fe330, 0x64df830, 0x64dffd0], [2, 9, 9],
            ["data.rel.ro", "unwrap_failed", "panic_poisoned"]))
        result[-1]["literals"] = literals(node, shim, tables, result[-1]["relocations"])
    remove = lib.follow(fs, fn, refs[REMOVE])
    result.append(compare_helper(node, frames, REMOVE, remove,
        [lib.CMP, 0x35bac20, lib.FREE, 0x6468da0, 0x64df830, 0x797dd4, 0x64650f8, 0x64df730],
        [9, 4, 9, 2, 9, 2, 2, 9],
        ["memcmp", "remove_kv_tracking", "_rjem_sdallocx", "anon.", "unwrap_failed",
         "anon.", "anon.", "panicking5panic"]))
    result[-1]["literals"] = literals(node, remove, tables, result[-1]["relocations"])
    return result


def alignment(target, raw, rows):
    # Diagnostic only. Retain both full extents and every relocation, even in the gaps.
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    md.detail = True
    a, b = [list(md.disasm(data, 0)) for data in (target, raw)]
    check(sum(i.size for i in a) == 706 and sum(i.size for i in b) == 722, "decode")
    extra = next(i for i in b if i.address == 280)
    check(extra.bytes.hex() == "4088fa", "extra register copy")
    b.remove(extra)
    addresses = {x.address: y.address for x, y in zip(a, b, strict=True)}
    addresses[279] = 280  # the null-root path also executes mov dl,dil
    for x, y in zip(a, b, strict=True):
        p, q = x.address, y.address
        check(x.mnemonic == y.mnemonic, "operation")
        if p == 267:
            check(x.bytes.hex() == "0f95c2" and y.bytes.hex() == "400f95c7", "presence byte")
        elif x.mnemonic.startswith("j"):
            check(addresses[x.operands[0].imm] == y.operands[0].imm, "branch target")
        elif p+x.size-4 in FIELDS:
            j = FIELDS.index(p+x.size-4)
            check(rows[j]["offset"] == q+y.size-4 and x.bytes[:-4] == y.bytes[:-4] and
                  disp(target, FIELDS[j], BASE) == PLAN[j], "instruction field")
        elif p == 446:
            check(x.bytes.hex() == "6690" and y.bytes.hex() == "66666666662e0f1f840000000000", "loop alignment")
        else:
            check(x.bytes == y.bytes, f"instruction at {p}/{q}")
    return len(a)


def inspect(node, frames, up, src):
    fs, tables = lib.build(up, src)
    fn, = fs["restore"]
    raw, target, rows, refs, data, init, path = references(node, frames, fn)
    count = alignment(target, raw, rows)
    gaps = {}
    for addr in [0x451d9a0, 0x3d6eee0, 0x392ea10]:
        callee = lib.follow(fs, fn, refs[addr])
        gaps[hex(addr)] = [len(callee[3].data()), frames[addr]["end"]-addr]
    return dict(source=raw.hex(), target=target.hex(), instructions=count, fields=rows,
                raw_equal=sum(x == y for x, y in zip(raw, target)), data=data,
                initializer=init.data().hex(), path=path.decode(), sizes=gaps,
                helpers=helpers(node, frames, fs, fn, refs, tables),
                active_set=lib.compare(node, frames, PLAN[0], lib.follow(fs, fn, refs[PLAN[0]])),
                unwind=cleanup(node, frames[BASE], fn))


def references(node, frames, fn):
    obj, tab, sym, sec = fn
    raw = sec.data()
    target = node.read(BASE, frames[BASE]["end"]-BASE)
    rows, refs = [], {}
    tokens = ["BTreeSet", "SpecFromIterNested", "MODE", "6remove", "_rjem_sdallocx", "4drop",
              "MODE", "MODE", "data.rel.ro", "data.rel.ro", "Once4call", "_rjem_sdallocx",
              "4drop", "_Unwind_Resume", "panic_in_cleanup"]
    rels = obj.get_section_by_name(".rela"+sec.name).iter_relocations()
    for r, dst, token in zip(rels, PLAN, tokens, strict=True):
        s = tab.get_symbol(r["r_info_sym"])
        name = s.name or obj.get_section(s["st_shndx"]).name
        k, p, addend = r["r_info_type"], r["r_offset"], r["r_addend"]
        expected = 2 if dst in (CELL, CELL+24, VT, LOC) else 9 if dst in SLOTS else 4
        check(k == expected and token in name and addend == (20 if dst == CELL+24 else -4)
              and raw[p:p+4] == bytes(4), "restore relocation")
        row = dict(symbol=name, offset=p, kind=k, addend=addend, destination=hex(dst))
        if k == 2:
            base = dst-addend-4
            ref = obj.get_section(s["st_shndx"])
            check(refs.setdefault(base, ref).name == ref.name, "same cell")
        else:
            check(refs.setdefault(dst, row)["symbol"] == name, "same callee")
        rows.append(row)
    data = {}
    for addr, size in [(CELL, 32), (VT, 40), (LOC, 24)]:
        blob = refs[addr].data()
        check(len(blob) == size and node.read(addr, size) == blob, "unrelocated data")
        data[hex(addr)] = blob.hex()
    path = location_path(obj, tab, refs[LOC], 76)
    check(len(path) == 76 and path.endswith(b"once.rs") and
          path == node.read(node.relative(LOC), len(path)), "Once source path")
    init = data_ref(obj, tab, refs[CELL], 0)
    check(init.data() != node.read(SLOTS[CELL], len(init.data())), "different initializer")
    return raw, target, rows, refs, data, init, path


def source():
    base = (OLD/"probe.rs").read_text()
    left = base[:base.index("// Only the size")]
    layout = base[base.index("type Key"):base.index("#[unsafe(no_mangle)]")]
    rest = base[base.index("#[unsafe(no_mangle)]\npub fn other("):]
    return left + layout + (HERE/"restore.rs").read_text() + rest


def sites(table, shift):
    check(table[:5] == bytes.fromhex("ff9b2d0127") and len(table) == 52 and
          table[44:] == bytes.fromhex("7f00000000000000"), "LSDA header, action or padding")
    body = iter(table[5:44])

    def uleb():
        n = next(body)
        if n < 128:
            return n
        high = next(body)
        check(high < 128, "oversize ULEB")
        return n-128 + 128*high

    rows = [[uleb() for _ in range(4)] for _ in range(7)]
    check(next(body, None) is None, "extra call sites")
    early = shift // 4
    check(rows == [[0, 373+early, 0, 0], [373+early, 15, 647+shift, 0],
                   [466+shift, 11, 652+shift, 0], [477+shift, 102, 0, 0],
                   [579+shift, 35, 619+shift, 0], [679+shift, 13, 700+shift, 1],
                   [692+shift, 14, 0, 0]], "cleanup ranges")
    return rows


def cleanup(node, frame, fn):
    obj, tab, sym, _ = fn
    cie, fde, lsda = lib.tools["unwind"](obj, sym, tab)
    tc, tf = (lib.tools["record"](node.read(frame[k], 128), 0) for k in ("cie", "fde"))
    tt = node.read(frame["lsda"], 52)
    check(disp(tc, 19, frame["cie"]-4) == 0x64efa28 and
          cie == tc[:19] + bytes(4) + tc[23:], "personality")
    check(frame["fde"]+4-struct.unpack_from("<I", tf, 4)[0] == frame["cie"] and
          disp(tf, 8, frame["fde"]-4) == BASE and
          disp(tf, 17, frame["fde"]-4) == frame["lsda"], "FDE links")
    check(tf[12:17] == bytes.fromhex("c202000004") and fde[12:17] == bytes.fromhex("d202000004")
          and tf[55:58] == bytes.fromhex("030102") and fde[55:58] == bytes.fromhex("031102")
          and fde[21:56] == tf[21:56] and fde[58:] == tf[58:]+bytes(4), "CFI")
    return dict(frame=frame, cie=cie.hex(), target_cie=tc.hex(), fde=fde.hex(), target_fde=tf.hex(),
                lsda=lsda.hex(), target_lsda=tt.hex(), sites=sites(lsda, 16), target_sites=sites(tt, 0))


def flip(data, i):
    return data[:i]+bytes([data[i] ^ 1])+data[i+1:]


def rejects(func, *args):
    try:
        func(*args)
    except (ValueError, KeyError, StopIteration):
        return
    raise ValueError("accepted mutation")


def force_cases(up, src):
    # Use the system allocator for local execution. Both outcomes run in fresh processes.
    body = src[src.index("use std::collections::BTreeSet;"):]
    body = body.replace("LazyLock::new(String::new)", "LazyLock::new(initialize)")
    with lib.tempfile.TemporaryDirectory(dir="work") as tmp:
        (Path(tmp)/"cases.rs").write_text(up + body + (HERE/"cases.rs").read_text())
        for cfg in ([], ["--cfg", "poison"]):
            lib.subprocess.run(lib.RUST + cfg + ["cases.rs"], cwd=tmp, check=True)
            print(lib.subprocess.check_output(["./cases"], cwd=tmp, text=True).strip())


def inputs():
    node = lib.Node()
    check(lib.sha(node.data) == DIGEST, "artifact")
    frames = {f["start"]: f for f in lib.frames_of(node.data)[1]}
    for addr, dst in SLOTS.items():
        check(node.relative(addr) == dst and dst in frames, "relative slot")
    caller = node.read(0x3c1292b, 6)
    check(caller[:2] == b"\xff\x15" and disp(caller, 2, 0x3c1292b) == 0x64e4f08, "restore xref")
    check(node.read(lib.RESUME, 6) == b"\xff\x25"+struct.pack("<i", 0x64ee178-lib.RESUME-6), "PLT")
    elf = lib.ELFFile(lib.io.BytesIO(node.data))
    for table, addr, typ, name in [(".rela.dyn", lib.CMP, 6, "memcmp"),
                                   (".rela.plt", 0x64ee178, 7, "_Unwind_Resume")]:
        r, = [x for x in elf.get_section_by_name(table).iter_relocations() if x["r_offset"] == addr]
        check(r["r_info_type"] == typ and
              elf.get_section_by_name(".dynsym").get_symbol(r["r_info_sym"]).name == name, "import")
    return node, frames


def main():
    node, frames = inputs()
    up = (OLD/"bridge.rs").read_text()
    src = source()
    result = inspect(node, frames, up, src)
    check(result == inspect(node, frames, up, src), "two builds")
    raw, target = [bytes.fromhex(result[k]) for k in ("source", "target")]
    for p in FIELDS:
        rejects(alignment, flip(target, p), raw, result["fields"])
    for p in (267, 280, 400, 406, 450, 464, 493):
        rejects(alignment, target, flip(raw, p), result["fields"])
    for name, shift in [("lsda", 16), ("target_lsda", 0)]:
        table = bytes.fromhex(result["unwind"][name])
        for i in range(len(table)):
            rejects(sites, flip(table, i), shift)
    control = src.replace("unsafe { std::hint::assert_unchecked(stale.len() == count) };", "")
    fs, _ = lib.build(up, control)
    other, = fs["restore"]
    check(len(other[3].data()) == 742, "length reload control")
    result.update(digest=DIGEST, slots={hex(k): hex(v) for k,v in SLOTS.items()},
                  source_sha256=lib.sha(src.encode()), bridge_sha256=lib.sha(up.encode()),
                  flags=lib.DOWN, control=other[3].data().hex())
    text = json.dumps(result, indent=2, sort_keys=True)+"\n"
    out = HERE/"comparison.json"
    if sys.argv[1:] == ["--write"]:
        out.write_text(text)
    check(out.read_text() == text, "retained evidence")
    print(DIGEST)
    print("0x3c374e0 unmatched 722/706,", result["raw_equal"], "equal raw positions. Control 742.")
    print("0x451d9a0", result["active_set"]["raw_equal"], "raw, 425 placed via active set relocation.")
    print(result["instructions"], "target instructions, one extra copy, 15 relocation fields, seven LSDA ranges.")
    print("Source and target lengths", result["sizes"])
    for h in result["helpers"]:
        print(hex(h["frame"]["start"]), h["equal"], "raw,", len(h["target"])//2,
              "placed,", len(h["relocations"]), "fields, extra CFI nops", h["cfi"]["extra_nops"])
    print("Two identical comparisons. Rejected 15 target fields, 7 code mutations, 14 helper shifts and 104 LSDA flips.")
    print(shared["bounds"](up, src))
    force_cases(up, src)


if __name__ == "__main__":
    main()
