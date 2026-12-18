"""Follow the filtered map's collector, both clone paths and their cleanup edges."""
import io
import json
from pathlib import Path
import runpy
import struct
import subprocess
import sys
import tempfile
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86_const import X86_OP_MEM, X86_REG_RBX, X86_REG_RIP
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
base = runpy.run_path(str(HERE / "census.py"))
check, sha, fields, place, follow, build, cfi = (
    base[k] for k in ("check", "sha", "fields", "place", "follow", "build", "cfi"))
C, S, TREE = 0x3dd2890, 0x38de120, 0x37c8e10
ROW, VEC, GROW = 0x3d84150, 0x3d862a0, 0x43bd910
ALLOC, FREE, COPY, ERROR, RESUME = 0x64df480, 0x64df4a0, 0x64df508, 0x64df498, 0x63f0a50
SLOTS = {ALLOC: 0x6355830, FREE: 0x635de30, ERROR: 0x141e264}
PLANS = {
    C: [TREE, S, COPY, ALLOC, COPY, TREE, S, COPY, GROW, COPY, ERROR,
        ROW, VEC, RESUME, ROW, RESUME, VEC, RESUME],
    S: [ERROR, ALLOC, COPY, ERROR, ALLOC, COPY, ERROR, FREE, RESUME],
    ROW: [FREE, FREE],
    VEC: [FREE, FREE],
    GROW: [ERROR, 0x43bd550, ERROR],
}
NAMES = {TREE: "btree..map..Iter", S: "FnMut", COPY: "memcpy", ALLOC: "_rjem_malloc",
         GROW: "do_reserve_and_handle", ERROR: "handle_error", FREE: "_rjem_sdallocx",
         ROW: "drop_in_place$LT$$LP$", VEC: "drop_in_place$LT$alloc..vec..Vec",
         RESUME: "_Unwind_Resume", 0x43bd550: "finish_grow"}
THIN = base["THIN"]
INLINE = THIN + ["-Cllvm-args=-import-instr-limit=100"]


def source():
    text = (HERE/"probe.rs").read_text()
    return (text[:text.index("#[repr(C)]")] + (HERE/"layout.rs").read_text() +
            text[text.index("#[repr(C)]\npub struct Source"):])


def tests(src):
    src = "use std::collections::{BTreeMap,VecDeque};\n" + src[src.index("pub enum L1Map"):]
    with tempfile.TemporaryDirectory(dir="work") as d:
        (Path(d)/"test.rs").write_text(src + (HERE/"projection_bounds.rs").read_text())
        subprocess.run(["rustc", "+1.95.0", "--edition=2024", "--test", "-O",
                        "-Coverflow-checks=yes", "test.rs", "-o", "bounds"], cwd=d, check=True)
        result = subprocess.check_output(["./bounds"], text=True, cwd=d)
        check("3 passed; 0 failed" in result, "projection tests")


def instructions(code, start):
    cs = Cs(CS_ARCH_X86, CS_MODE_64)
    cs.detail = True
    rows = list(cs.disasm(code, start))
    check(sum(x.size for x in rows) == len(code), "instruction coverage")
    return rows


def selector(code, start):
    writes, calls = [], []
    stream = instructions(code, start)
    ops = [(i.mnemonic, i.op_str) for i in stream]
    check(ops.count(("movabs", "r8, 0x7ffffffffffffff8")) == 2, "limit")
    source = next(i.op_str.split(",")[0] for i in stream if i.address == start + 25)
    check(("mov", source + ", rcx") in ops and source in ("r14", "r15"), "source")
    check([(op, args) for op, args in ops if op in ("lea", "shr", "shl", "cmp")] == [
        ("cmp", "dword ptr [rcx], 2"), ("lea", "r13, [r12*8]"), ("shr", "rax, 0x3d"),
        ("cmp", "r13, r8"), ("lea", "r13, [r8 + 8]"),
        ("cmp", f"qword ptr [{source} + 0x60], r13"), ("shl", "rbp, 5"),
        ("shr", "rax, 0x3b"), ("cmp", "rbp, r8"), ("shl", "rsi, 3"),
    ], "size and overflow")
    loads = [i.op_str for i in stream if i.mnemonic == "mov"]
    check("r12, qword ptr [rcx + 0x48]" in loads and
          f"rbp, qword ptr [{source} + 0x40]" in loads and
          f"rsi, qword ptr [{source} + 0x68]" in loads and
          any(x.endswith(f", qword ptr [{source} + 0x70]") for x in loads), "vector fields")
    for ins in stream:
        if ins.mnemonic == "call":
            op = ins.operands[0]
            if op.type == X86_OP_MEM:
                check(op.mem.base == X86_REG_RIP, "indirect")
                calls.append(ins.address + ins.size + op.mem.disp)
            else:
                calls.append(op.imm)
        if ins.mnemonic.startswith("mov"):
            dst = ins.operands[0]
            if dst.type == X86_OP_MEM and dst.mem.base == X86_REG_RBX:
                writes.append((ins.address-start, dst.mem.disp, dst.size))
    check(calls == PLANS[S], "selector calls")
    stores = [(d, n) for _, d, n in writes]
    check(stores[0] == (8, 8) and code[0x51:0x59] == bytes.fromhex("48c7430802000000"),
          "reject tag")
    active = [i for d, n in stores[1:] for i in range(d, d+n)]
    check(sorted(active) == [*range(148), *range(152, 187), *range(192, 202)], "output spans")
    check(code[20:25] == bytes.fromhex("8339027538"), "u32 tag")
    return writes


def compare(node, frames, fn, start):
    frame = frames[start]
    raw = fn[3].data()
    size = frame["end"]-start
    check(len(raw) == size, "complete extent")
    target = node.read(start, size)
    refs = fields(fn)
    plan = PLANS[start]
    for r, dst in zip(refs, plan, strict=True):
        p = r["offset"]
        indirect = dst in SLOTS or dst == COPY
        check(r["kind"] == (9 if indirect else 4) and NAMES[dst] in r["symbol"], "binding")
        if indirect:
            check(raw[p-2:p] in (b"\xff\x15", b"\xff\x25") or
                  (start == VEC and p == 32 and raw[p-3:p] == b"\x4c\x8b\x2d"), "slot")
        else:
            check(raw[p-1] == 0xe8, "call")
        r["destination"] = hex(dst)
    linked = place(raw, start, size, refs, plan)
    diff = [i for i, (x, y) in enumerate(zip(linked, target, strict=True)) if x != y]
    if start == C:
        check(diff == [302, 332, 413, 553, 608, 611, 646, 651, 700, 712], "collector")
        check(all(target[i] ^ raw[i] in (1, 4) for i in diff), "REX")
        starts = {ins.address for ins in instructions(raw, 0)}
        check(all(i in starts and 0x48 <= raw[i] <= 0x4f for i in diff), "prefix")
    elif start != S:
        check(not diff, "helper")
    for j in range(len(plan)):
        shifted = plan.copy()
        shifted[j] += 1
        check(place(raw, start, size, refs, shifted) != linked, "edge sensitivity")
    extra = {}
    if start == S:
        extra["writes"] = selector(linked, start)
        extra["target_writes"] = selector(target, start)
        extra["object_unwind"] = [v.hex() for v in base["unwind"](fn[0], fn[2], fn[1])]
        extra["target_fde"] = base["record"](node.read(frame["fde"],128), 0).hex()
        extra["target_lsda"] = node.read(frame["lsda"], 24).hex()
    else:
        extra["unwind"] = cfi(node, frame, fn)
    return dict(frame=frame, raw=raw.hex(), target=target.hex(), symbol=fn[2].name,
                placed=linked.hex(), raw_equal=sum(x == y for x,y in zip(raw,target,strict=True)),
                differences=diff, relocations=refs, **extra)


def chain(funcs):
    root = base["root_fn"](funcs)
    collector = follow(funcs, root, fields(root)[0])
    check("SpecFromIter" in collector[2].name, "collector root")
    return collector, follow(funcs, collector, fields(collector)[1])


def measure(node, frames, src):
    root = base["root_fn"](build(src))
    first = base["compare"](node, frames, base["MAP"], root)
    check(bytes.fromhex(first["raw"]) == (HERE/"bodies.bin").read_bytes(), "constructor")
    fs = build(src, THIN)
    c, small = chain(fs)
    rows = {C: compare(node, frames, c, C)}
    for i, a in [(8, GROW), (11, ROW), (12, VEC)]:
        rows[a] = compare(node, frames, follow(fs,c,fields(c)[i]), a)
    tree = follow(fs, c, fields(c)[0])
    large, sel = chain(build(src, INLINE))
    rows[S] = compare(node, frames, sel, S)
    gaps = [base["gaps"](node, frames, a, fn) for a,fn in [(TREE,tree),(S,small),(C,large)]]
    return dict(bodies={hex(k):v for k,v in rows.items()}, gaps=gaps, root=first)


def peers(node, frames, row):
    raw, refs = bytes.fromhex(row["raw"]), row["relocations"]
    mask = {i for r in refs for i in range(r["offset"], r["offset"]+4)}
    found = {}
    for a, f in frames.items():
        if f["end"]-a != len(raw):
            continue
        target = node.read(a, len(raw))
        diff = [i for i,(x,y) in enumerate(zip(target,raw)) if x != y and i not in mask]
        if len(diff) <= 10:
            check(diff == row["differences"], "peer differences")
            found[hex(a)] = [hex(a+p+4+struct.unpack_from("<i",target,p)[0])
                             for p in [r["offset"] for r in refs]]
    check(set(found) == {"0x3db5f20","0x3dd2890","0x5b8c720","0x5ba4e70"}, "peers")
    check(found[hex(C)] == found["0x3db5f20"] == [hex(x) for x in PLANS[C]] and
          found["0x5b8c720"] == found["0x5ba4e70"] != found[hex(C)], "edge sets")
    return found


def main():
    node = base["Node"]()
    check(sha(node.data) == base["NODE"], "node 115")
    frames = {r["start"]:r for r in base["eh_frame_records"](node.data)[1]}
    check(frames[C]["end"] == 0x3dd2bf9 and frames[S]["end"] == 0x38de448, "FDE extents")
    for a, dest in SLOTS.items():
        check(node.relative(a) == dest, "slot")
    elf = ELFFile(io.BytesIO(node.data))
    copy, = [r for r in elf.get_section_by_name(".rela.dyn").iter_relocations() if r["r_offset"] == COPY]
    check(copy["r_info_type"] == 6 and
          elf.get_section_by_name(".dynsym").get_symbol(copy["r_info_sym"]).name == "memcpy", "copy")
    src = source()
    tests(src)
    result = measure(node, frames, src)
    check(result == measure(node, frames, src), "two builds")
    hit = result["bodies"][hex(C)]
    near = peers(node, frames, hit)
    native = node.read(S, 808)
    for offset in (22, 85, 77, 804, 56, 269, 276):
        altered = bytearray(native)
        altered[offset] ^= 1
        try:
            selector(bytes(altered), S)
        except ValueError:
            continue
        raise ValueError("selector corruption accepted")
    bad = build(src.replace("src.tag == 2", "src.tag == 3"), INLINE)
    _, alt = chain(bad)
    wrong = alt[3].data()
    check(wrong[20:23] == bytes.fromhex("833903") and
          wrong != bytes.fromhex(result["bodies"][hex(S)]["raw"]), "wrong tag control")
    doc = dict(target_sha256=base["NODE"], source_sha256=sha(src.encode()), flags=base["FLAGS"],
               thin=THIN, inline=INLINE, slots=SLOTS, peers=near, wrong_tag=wrong.hex(), **result)
    out = HERE/"projection.json"
    buf = (json.dumps(doc, indent=2)+"\n").encode()
    if sys.argv[1:] == ["--write"]:
        out.write_bytes(buf)
    check(out.read_bytes() == buf, "replay")
    print("Linux #115", base["NODE"])
    print("Two builds per profile, 3 Rust tests, wrong tag, field and selector controls passed.")
    for k,r in result["bodies"].items():
        print(k, len(r["raw"])//2, "raw equal", r["raw_equal"], "fields",len(r["relocations"]),
              "placed differences", len(r["differences"]))
    print("Near collectors", list(near), "differences", hit["differences"])
    for gap in result["gaps"]:
        print(hex(gap["frame"]["start"]), len(gap["raw"])//2, "vs", len(gap["target"])//2)


if __name__ == "__main__":
    main()
