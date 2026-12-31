"""RE-012 #3921. Connect the outcomeTemplates projection to both cleanups and the wire layout."""
import argparse
import io
import json
from pathlib import Path
import runpy
import struct

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
collect = runpy.run_path(str(HERE.parent / "RE-012-info-outcome-templates-115/census.py"))
prior, base, q = (collect[k] for k in ("prior", "base", "q"))
resolve, relocs, require, sha = (collect[k] for k in ("resolve", "relocs", "require", "sha"))
ALLOC, ERROR, FREE, COPY, RESUME = (base[k] for k in ("ALLOC", "ERROR", "FREE", "COPY", "RESUME"))
UNWRAP, PANIC = collect["UNWRAP"], collect["PANIC"]
OOM, ASSERT = prior["OOM"], prior["PANIC"]
COLLECT, NEXT, DROP, VEC, TREE, RING, CLONE = (
    collect[k] for k in ("COLLECT", "NEXT", "DROP", "VEC", "TREE", "RING", "CLONE"))
ROLE, DYING, RELEASE = 0x2EE80E0, 0x2F099C0, 0x2F0CEF0
ROW_DROP = ("ptr33drop_in_place", 4, DROP)
VEC_DROP = ("ptr56drop_in_place", 4, VEC)
POP = ("dying_next", 4, DYING)
DESTROY = ("4drop17", 4, RELEASE)
RECURSE = ("clone_subtree", 4, CLONE)
WINDOW_PREFIX = "node115-info-outcome-projection-"
ROOTS = {NEXT: "outcomeTemplates iterator step, clone id and convert stored role into flat response row"}


def data(va):
    return ("anon.", 2, va)


OVERFLOW = ("panic_const_add_overflow", 9, 0x64DF520)
PLAN = {
    0x2EDFDD0: (273, "VecDeque", [FREE] * 3),
    0x2ED54A0: (591, "4fold17", [ALLOC, COPY, ALLOC, COPY, data(0x6461240), OVERFLOW, ERROR, ERROR]),
    0x2ED56F0: (565, "8try_fold17", [ALLOC, COPY, ALLOC, COPY, data(0x6461670), OVERFLOW, ERROR]),
    **collect["PLAN"],
    RING: (905, "5clone17", [("ptr110drop_in_place", 4, 0x2EDFDD0) if r == collect["QUEUE"] else r
                             for r in collect["PLAN"][RING][2]]),
    COLLECT: (670, "SpecFromIter", [collect["STEP"], ERROR, ALLOC, COPY, COPY, collect["STEP"],
                                   collect["GROW"], ROW_DROP, PANIC, VEC_DROP, ROW_DROP, RESUME, PANIC]),
    NEXT: (1258, "4next17", [("btree..map..Iter", 4, TREE), *([ALLOC, COPY] * 6), RECURSE,
                             ("vec_deque..VecDeque", 4, RING), data(0x6461750), UNWRAP,
                             *([ERROR] * 6), RESUME, FREE, FREE, FREE, ("rows..Role", 4, ROLE), FREE, RESUME]),
    DROP: (644, "rows..Output", [FREE] * 7 + [POP, FREE, POP, FREE]),
    VEC: (194, "Vec$LT$rows..Output", [ROW_DROP, FREE, ROW_DROP, FREE, RESUME, PANIC]),
    ROLE: (107, "rows..Role", [FREE, FREE]),
    DYING: (938, "dying_next", [FREE] * 4 + [data(0x64616F0), UNWRAP, data(0x6461720), UNWRAP]),
    RELEASE: (196, "BTreeMap", [POP, FREE, POP]),
    CLONE: (1289, "clone_subtree", [
        RECURSE, ALLOC, ALLOC, COPY, RECURSE, ALLOC, ALLOC, ALLOC, COPY,
        data(0x6460C68), data(0x640A0A), data(0x4585C0), data(0x6460C80), ASSERT,
        data(0x4585C0), data(0x6460C50), ASSERT, OOM, ("data.rel.ro", 2, 0x6461738), UNWRAP,
        OOM, data(0x6460C98), UNWRAP, OOM, ERROR, ERROR, FREE, FREE, FREE, DESTROY,
        FREE, DESTROY, RESUME, PANIC]),
}


def trace(obj):
    funcs = {COLLECT: collect["collector"](obj)}
    for va in (COLLECT, NEXT, DROP, VEC, CLONE, RELEASE, RING, collect["GROW"][2]):
        _, elf, sec = funcs[va]
        for r, (_, _, dest) in zip(relocs(elf, sec.name), PLAN[va][2], strict=True):
            if dest in PLAN:
                pair = resolve(obj, r[2], elf)
                old = funcs.setdefault(dest, (r[2], *pair))
                require(old[0] == r[2] and old[1] is pair[0], "target split")
    require(funcs.keys() == PLAN.keys(), "missing compiled callee")
    return funcs


def constants(node, obj, funcs):
    elf = ELFFile(io.BytesIO(node.data))
    rel = {a: (k, v) for a, k, v in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data())}
    slots = {0x64DF520: 0x1681DA0, 0x6461240: 0x4354FC, 0x6461670: 0x4354FC,
             0x64DF490: 0x141E251, 0x64DF730: 0x1680E60, 0x64431F0: 0x29ECF10, 0x6443208: 0x297F710,
             **dict.fromkeys([0x6460C50, 0x6460C68, 0x6460C80, 0x6460C98], 0x4344F8),
             **dict.fromkeys([0x6461750, 0x6461738], 0x4449E9),
             **dict.fromkeys([0x64616F0, 0x6461720], 0x43A956)}
    require(all(rel[va] == (8, value) for va, value in slots.items()), "relative pointers")
    pool = collect["pool"](node, obj, funcs)
    for va in (NEXT, CLONE, DYING, 0x2ED54A0, 0x2ED56F0):
        _, e, sec = funcs[va]
        for (_, k, name, _, ref), (_, _, dest) in zip(relocs(e, sec.name), PLAN[va][2], strict=True):
            if k != 2:
                continue
            owner, target = (resolve(obj, name) if ref["st_shndx"] == "SHN_UNDEF"
                             else (e, e.get_section(ref["st_shndx"])))
            require(ref["st_value"] == 0, "data offset")
            raw = target.data()
            if dest not in slots:
                require(raw == node.read(dest, len(raw), ".rodata"), "message bytes")
                pool[hex(dest)] = raw.hex()
                continue
            require(raw == node.read(dest, 24, ".data.rel.ro"), "location bytes")
            (off, typ, text, add, sym), = relocs(owner, target.name)
            require((off, typ, add) == (0, 1, 0), "location pointer")
            path = (resolve(obj, text)[1] if sym["st_shndx"] == "SHN_UNDEF"
                    else owner.get_section(sym["st_shndx"]))
            size = struct.unpack("<QQII", raw)[1]
            source = path.data()[sym["st_value"]:][:size]
            require(source == node.read(slots[dest], size, ".rodata"), "source path")
            pool[hex(dest)] = [raw.hex(), source.decode()]
    return dict(relative=slots, pool=pool)


def wire(node):
    sites = {}
    cache = {}

    def ins(start, at):
        if start not in cache:
            cache[start] = {i.address: i for i in node.instructions(start)}
        i = cache[start][at]
        sites[hex(at)] = [hex(start), i.bytes.hex(), i.mnemonic, i.op_str]
        return i

    def reference(start, at):
        i = ins(start, at)
        require(i.mnemonic == "lea" and "[rip" in i.op_str, "literal reference")
        return at + i.size + i.disp

    def literal(start, at, text):
        dest = reference(start, at)
        require(node.read(dest, len(text), ".rodata") == text.encode(), "literal " + text)
        sites[hex(at)].extend([hex(dest), text])

    def branch(start, at, op, dest):
        i = ins(start, at)
        require((i.mnemonic, i.op_str) == (op, dest), "edge " + hex(at))

    def length(start, at, text):
        n = len(text)
        branch(start, at, "mov", f"edx, {hex(n) if n >= 10 else n}")

    timed = 0x2A588D0
    for offset in (0xF6, 0x20A):
        branch(timed, timed + offset, "mov", "rax, qword ptr [r14 + 0xb00]")
        branch(timed, timed + offset + 7, "mov", "rcx, qword ptr [rax + 0x1f8]")
    for offset in (0x2D6, 0x56D):
        branch(timed, timed + offset, "imul", "rdi, rdx, 0x98")
    for offset in (0x370, 0x724):
        branch(timed, timed + offset, "lock xadd", "qword ptr [rdi], rax")
    branch(timed, timed + 0x5FE, "mov", "r13, qword ptr [r14 + 0x118]")
    for offset, cleanup in [(0x7C3, 0x29E9110), (0x7DE, 0x29F2EE0),
                            (0x7F3, 0x29F2EE0), (0x805, 0x29E5840)]:
        branch(timed, timed + offset, "call", hex(cleanup))
        branch(cleanup, cleanup + 0x26, "lea", "r12, [rdi + 0x98]")
        branch(cleanup, cleanup + 0x30, "call", "0x230d310")

    dispatch = 0x29738E0
    require(reference(dispatch, 0x2976A0D) == 0x64431F0, "arm 52 outer table")
    branch(dispatch, 0x2976A1E, "jmp", "0x2973ecf")
    branch(dispatch, 0x2973ED4, "call", "qword ptr [rax + 0x18]")
    branch(dispatch, 0x2973EE2, "jno", "0x2974b6b")
    branch(dispatch, 0x2974B93, "mov", "r13d, 0x36")
    branch(dispatch, 0x2974B99, "jmp", "0x2975bed")
    branch(dispatch, 0x2975C0C, "mov", "qword ptr [r14], r13")
    selector = 0x2F00C30
    table = reference(selector, selector + 0x22)
    branch(selector, selector + 0x12, "sub", "rax, 2")
    offset = struct.unpack("<i", node.read(table + 52 * 4, 4, ".rodata"))[0]
    require(table == 0x642598 and table + offset == 0x2F01511, "response slot")
    for start, at, dest in [
        (selector, 0x2F0151B, 0x2EF49F0), (selector, 0x2F01523, 0x2F03A30),
        (0x2EF49F0, 0x2EF4A41, 0x2EB5000), (0x2EB5000, 0x2EB5041, 0x2EE2640),
        (0x2EB5000, 0x2EB5096, 0x2EE2640), (0x2F03A30, 0x2F03A60, DROP),
        (0x2EE2640, 0x2EE26B9, 0x2EBCBC0), (0x2EE2640, 0x2EE2727, 0x2EE4390),
        (0x2EBC750, 0x2EBC8B2, 0x2EB6A40), (0x2EB6A40, 0x2EB6E66, 0x2EE2CE0),
    ]:
        branch(start, at, "call", hex(dest))
    branch(0x2EBCBC0, 0x2EBCC7A, "jmp", "0x2ee21c0")
    branch(0x2EE4390, 0x2EE43A4, "jmp", "0x2ebc750")
    branch(0x2EB5000, 0x2EB504F, "imul", "r12, r12, 0x98")
    for at, text, displacement in [(0x2EE2677, "id", 0), (0x2EE26A8, "role", 104),
                                   (0x2EE26D6, "name", 24), (0x2EE2700, "description", 48)]:
        literal(0x2EE2640, at, text)
        length(0x2EE2640, at + 12, text)
        if displacement:
            branch(0x2EE2640, at - 4, "lea", f"rcx, [rbx + {displacement:#x}]")
    branch(0x2EE2640, 0x2EE271B, "add", "rbx, 0x48")
    literal(0x2EE4390, 0x2EE4398, "keywords")
    length(0x2EE4390, 0x2EE439F, "keywords")
    for at, text in [(0x2EE2211, "question"), (0x2EE227D, "standaloneOutcome"),
                     (0x2EE22F6, "sideNames"), (0x2EE2359, "questionOutcome"), (0x2EE23D6, "parent")]:
        literal(0x2EE21C0, at, text)
        length(0x2EE21C0, at + (10 if text in ("sideNames", "parent") else 7), text)

    hint = 0x2EE2CE0
    table = reference(hint, hint + 4)
    require(table == 0x642320, "keyword table")
    raw = node.read(table, 28, ".rodata")
    labels = ["dateTime", "date", "string", "shortString", "hlPerp", "uInt", "uDecimal"]
    for delta, text in zip(struct.unpack("<7i", raw), labels, strict=True):
        entry = table + delta
        branch(hint, entry, "mov", "rbx, qword ptr [rsi]")
        at = entry + 31
        literal(hint, at, text)
        if text == "dateTime":
            branch(hint, at + 7, "jmp", "0x2ee2e2f")
        length(hint, 0x2EE2E2F if text == "dateTime" else at + 7, text)
    return dict(frames=[node.frame(a) for a in cache], sites=sites, hint_offsets=raw.hex(),
                response_offset=offset)


def census(build):
    node = q["Image"](q["NODE"])
    obj = prior["objects"](build / "rows")
    funcs = trace(obj)
    helpers = {}
    for va, plan in PLAN.items():
        name, elf, sec = funcs[va]
        require(plan[1] in name, "wrong symbol")
        result = dict(base["compare"](node, elf, sec, va, plan), symbol=name)
        if va == NEXT:
            body, row = sec.data(), result
            require(row["unwind"]["cfi"] == row["unwind"]["target_cfi"], "iterator CFI")
        else:
            helpers[hex(va)] = result
    # The response's normal drop and the collector's exceptional drop have distinct VAs.
    name, elf, sec = funcs[VEC]
    twin = 0x2F03A30
    helpers[hex(twin)] = dict(base["compare"](node, elf, sec, twin, PLAN[VEC]), symbol=name)
    mask = {f["offset"] + j for f in row["fields"] for j in range(4)}
    require(len(mask) == 120, "field overlap")
    spans = [a for a, frames in node.frames.items() if len(frames) == 1 and frames[0]["end"] - a == len(body)]
    hits = [a for a in spans if all(j in mask or x == y for j, (x, y) in
                                    enumerate(zip(node.code(a), body, strict=True)))]
    print("equal outside fields", list(map(hex, hits)), "of", len(spans))
    require(hits == [NEXT], "nonunique iterator")
    for pos in range(len(body)):
        changed = bytearray(body)
        changed[pos] ^= 1
        require((base["place"](NEXT, changed, row["fields"]) == node.code(NEXT)) == (pos in mask),
                "mask leakage")
    row.update(start=NEXT, end=NEXT+len(body), label=ROOTS[NEXT], source_offset=0, examined=len(spans),
               matches=list(map(hex, hits)), source_body_sha256=row.pop("raw_sha256"),
               relocations=row.pop("fields"))

    control = prior["objects"](build / "shared_role")
    _, owner, outer = collect["collector"](control)
    edge = next(iter(relocs(owner, outer.name)))
    e, s = resolve(control, edge[2], owner)
    require(outer.data() == funcs[COLLECT][2].data() and "4next17" in edge[2] and len(s.data()) == 1226,
            "shared role control")
    print("shared role", len(s.data()), "vs", len(body), "collector unchanged")
    lock = HERE.parent / "RE-010-i3924-json-struct-variant-fields/harness"
    files = [lock / "Cargo.toml", lock / "Cargo.lock", HERE / "rows.rs", HERE / "build.sh",
             HERE.parent / "RE-012-info-margin-rows-115/top.rs", Path(collect["__file__"]),
             Path(prior["__file__"]), Path(base["__file__"])]
    doc = dict(target_sha256=q["SHA"], records=[row], route=collect["route"](node),
               constants=constants(node, obj, funcs), response=wire(node), helpers=helpers,
               shared_role=dict(symbol=edge[2], raw=s.data().hex(), fields=[r[:4] for r in relocs(e, s.name)]),
               sources={str(p.relative_to(ROOT)): sha(p.read_bytes()) for p in files})
    return (json.dumps(doc, indent=2, sort_keys=True) + "\n").encode(), body


def build_delta(records, bodies_sha, census_sha):
    path = HERE.relative_to(ROOT).as_posix()
    evidence, source = path + "/census.json", path + "/bodies.bin"
    windows = []
    for i, row in enumerate(records):
        va = row["start"]
        require(va == list(ROOTS)[i], "unexpected registration")
        windows.append(dict(id=WINDOW_PREFIX + format(va, "x"), component="info-api",
                            label=ROOTS[va], target="node115", start=va, end=row["end"],
                            target_body_sha256=row["target_sha256"], evidence=evidence,
                            source_kind="Rust outcomeTemplates role conversion and row projection",
                            boundary_basis="Full #115 FDE, outcomeTemplates collector calls, rustc 1.95.0 symbol, CFI and LSDA",
                            source=dict(path=source, encoding="binary", offset=row["source_offset"],
                                        body_sha256=row["source_body_sha256"]),
                            relocations=dict(path=evidence, pointer=["records", i, "relocations"]) if row["relocations"] else None))
    require(len(windows) == len(ROOTS), "missing registration")
    return dict(windows=windows, evidence_sha256={source: bodies_sha, evidence: census_sha})


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("build", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    report, bodies = census(args.build)
    for name, data in [("census.json", report), ("bodies.bin", bodies)]:
        if args.write:
            (HERE / name).write_bytes(data)
        require((HERE / name).read_bytes() == data, "replay drift " + name)
        print(name, sha(data))
