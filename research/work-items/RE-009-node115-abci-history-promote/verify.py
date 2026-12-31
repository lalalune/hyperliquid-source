"""RE-009 #3923. Static comparison of node #115 history ring promotion."""
import argparse
import json
from pathlib import Path
import runpy
import subprocess
from tempfile import TemporaryDirectory

HERE = Path(__file__).resolve().parent
base = runpy.run_path(str(HERE.parent / "RE-009-node115-abci-history-entry-cleanup/verify.py"))
r = base["r"]
require, sha = r.require, r.sha
VA = 0x23ADF90
TOKEN = "BTreeMap$LT$K$C$V$GT$$u20$as$u20$core..iter..traits..collect..FromIterator"
r.GOT[0x64E5618] = (0x36FEDA0, "14driftsort_main17h")
r.CODE = {
    0x237AAD0: (("SpecFromIter",), True),
    0x1CE5A90: (("9bulk_push17h",), True),
    0x26C7FF0: (("25insertion_sort_shift_left17h",), False),
    0x242C5E0: (("Vec$LT$$LP$u64$C$up..Entry$RP$$GT$$GT$17h",), False),
    0x22FBDA0: (("drop_in_place$LT$$LP$u64$C$up..Entry$RP$$GT$17h",), True),
}


def build(root, threshold=175, narrow=False):
    root.mkdir()
    code = (HERE / "up.rs").read_text()
    if narrow:
        code = code.replace("marker: Option<u64>", "marker: u64")
    (root / "up.rs").write_text(code)
    lib = root / "libup.rlib"
    subprocess.run([*r.BASE, "--crate-type=rlib", "--crate-name=up", "-o", lib, root / "up.rs"],
                   check=True)
    flags = [*r.THIN, "--extern", "up=" + str(lib)]
    if threshold is not None:
        flags.append(f"-Cllvm-args=-inline-threshold={threshold}")
    folder = root / "out"
    r.build(HERE / "convert.rs", folder, flags)
    return base["unit"](folder, TOKEN), folder


TREE, RING = 0x2373100, 0x237AAD0
r.GOT[0x64DF498] = (0x141E264, "7raw_vec12handle_error")
CALLS = {
    0x2823A70: "3vec9into_iter",
    0x1C5F0D0: "7HistoryNtNtNtCsgEmfK2I1SDS_4core3ops4drop4Drop4drop",
    0x2443690: "10dying_next",
    0x24398E0: "7HistoryNtNtNtCsgEmfK2I1SDS_4core3ops4drop4Drop4drop",
    0x231E050: "7reserve21do_reserve_and_handle",
    0x24817D0: "5btree3mapINtB5_8IntoIter",
    0x24344C0: "9DropGuard",
    0x22FFD20: "13drop_in_placeINtNtCslNYArtu3iFV_5alloc3vec3Vec",
    0x24FED70: "9vec_dequeINtB4_8VecDeque",
}
r.CODE.update({a: ((name,), True) for a, name in CALLS.items()})


COLLECT_FLAGS = ["-Clto=thin", "-Ccodegen-units=3", "--crate-name=p",
                          "-Csymbol-mangling-version=v0", "--target=x86_64-unknown-linux-gnu"]


def collection_build(folder, narrow=False, plain=False):
    src = HERE / "collect.rs"
    if narrow or plain:
        code = src.read_text().replace("../RE-009-node115-abci-round-outcome-map",
                                       str(base["BASE"])).replace("../../../src/", str(r.ROOT / "src") + "/")
        if narrow:
            code = code.replace("[u64; 7]", "[u64; 6]")
        if plain:
            code = code.replace("Option<u64>", "[u64; 2]")
        src = folder.with_suffix(".rs")
        src.write_text(code)
    r.build(src, folder, COLLECT_FLAGS)
    units = {}
    for unit in r.functions(folder, "12SpecFromIter"):
        sym = unit[1]
        if "3vec14spec_from_iter" in sym and "7History" in sym:
            key = RING if "9vec_deque" in sym else TREE
            require(key not in units and (key == RING or "5btree3map" in sym), sym)
            units[key] = unit
    require(set(units) == {TREE, RING}, "collection symbols")
    if not (narrow or plain):
        units[0x1C59EF0] = base["unit"](folder, "13drop_in_placeINtNtNtNtCslNYArtu3iFV_5alloc11collections5btree17dedup_sorted_iter15DedupSortedIter")
    return units


def collection_helpers(t, folder, rows):
    result = {}
    for item in rows:
        for link in item["links"]:
            a = int(link["effective_va"], 16)
            if a not in CALLS:
                continue
            symbol = link["source_symbol"]
            if hex(a) in result:
                require(result[hex(a)]["symbol"] == symbol.split(".llvm.")[0], "inconsistent callee")
                continue
            unit, = [u for u in r.functions(folder, symbol) if u[1] == symbol]
            dst, src = t.body(a), unit[2]
            data = dict(symbol=symbol.split(".llvm.")[0], source_length=len(src),
                        target_length=len(dst), source_sha256=sha(src), target_sha256=sha(dst))
            if len(src) == len(dst):
                fields = [f for f, _, _ in unit[3]]
                metrics = r.compare(src, dst, fields)
                data.update(relocations=fields, equal_non_relocation_bytes=metrics["equal_non_relocation_bytes"],
                            non_relocation_bytes=metrics["non_relocation_bytes"],
                            relocation_qualified=metrics["relocation_qualified"])
            print(hex(a), "helper source / target", len(src), len(dst),
                  "qualified", data.get("relocation_qualified", "unequal extents"))
            result[hex(a)] = data
    require(len(result) == len(CALLS), "collection calls")
    return result


def growth_path(root, t, units, measure):
    """Follow the actual RawVecInner calls in a build with shared layout handling."""
    reserve, grow = 0x231E050, 0x231DC90
    roles = r.CODE
    plain = runpy.run_path(str(HERE.parent / "RE-009-node115-abci-history-bulk/verify.py"))["plain_frame"]
    r.CODE = {**roles, reserve: (("7reserve21do_reserve_and_handle",), False),
              grow: (("11finish_grow",), False)}
    r.GOT.update({0x64DF580: (0x635A790, "rallocx"), 0x64DF588: (0x635A7A0, "realloc"),
                  0x64DF590: (0x63577F0, "mallocx")})
    src = root / "growth_probe.rs"
    text = (HERE / "collect.rs").read_text().replace("../../../src/", str(r.ROOT / "src") + "/")
    text = text.replace("../RE-009-node115-abci-round-outcome-map/probe/alloc.rs", str(HERE / "growth.rs"))
    text = text.replace("fn main() {", "#[repr(align(64))] struct Wide(u32);\nfn main() {")
    layouts = ("[u32; 257]", "()", "Wide")

    def build_variant(folder, omit=None):
        extra = "".join(f"    b(Vec::<{ty}>::reserve as fn(&mut _, _));\n"
                        for ty in layouts if ty != omit)
        src.write_text(text.replace("    b(record as", extra + "    b(record as"))
        r.build(src, folder, COLLECT_FLAGS)

    first, second = root / "growth", root / "growth_repeat"
    for folder in (first, second):
        build_variant(folder)
    result = {}
    token = "12SpecFromIter"
    for va, child in ((TREE, reserve), (reserve, grow), (grow, None)):
        def find(folder):
            selected, = [u for u in r.functions(folder, token)
                         if (u[1] == token if va != TREE else
                             all(x in u[1] for x in ("3vec14spec_from_iter", "7History", "5btree3map")))]
            return selected
        unit = find(first)
        require(unit[1:] == find(second)[1:], "growth build drift")
        if va == TREE:
            require(unit[2] == units[TREE][2], "collector changed")
        item = measure(va, unit)
        item.pop("source_offset")
        item["source_hex"] = unit[2].hex()
        item["symbol"] = unit[1].split(".llvm.")[0]
        item["unwind"] = (base["unwind"](t, TREE, *unit[:2], 96) if va == TREE else
                          plain(t, va, unit[0], "unlikely." + unit[1]))
        for edge in item["links"]:
            if edge["kind"] == 9 and va == grow:
                require(edge["source_symbol"] == r.GOT[int(edge["effective_va"], 16)][1], "allocator")
        if child is not None:
            token, = {e["source_symbol"] for e in item["links"] if int(e["effective_va"], 16) == child}
        for edge in item["links"]:
            edge["source_symbol"] = edge["source_symbol"].split(".llvm.")[0]
        result[hex(va)] = item
    controls = {}
    for label, omit, name, target in (("no_wide", "Wide", "11finish_grow", grow),
                                      ("no_zero", "()", "7reserve21do_reserve_and_handle", reserve),
                                      ("no_large", "[u32; 257]", "7reserve21do_reserve_and_handle", reserve)):
        folder = root / label
        build_variant(folder, omit)
        _, _, code, _ = base["unit"](folder, name)
        require(len(code) != len(t.body(target)), label)
        controls[label] = dict(start=target, length=len(code), sha256=sha(code))
        print(label, hex(target), "extent mismatch", len(code), len(t.body(target)))
    return dict(records=result, controls=controls)


def audit(root, write):
    t = r.Target()
    print("RE-009 #3923 node #115", sha(t.data))
    plt, glob = r.imports(t), r.globs(t)
    calls = {}
    for start, at, dest in ((0x2754C70, 0x2754DAF, 0x2DBE650), (0x2DBE650, 0x2DBE7AC, VA),
                            (0x2DBE650, 0x2DBE6FE, TREE), (0x2DD0070, 0x2DD0277, TREE),
                            (VA, 0x23ADFBC, RING), (0x1CE5A90, 0x1CE6365, 0x1C59EF0),
                            (0x1CE5A90, 0x1CE61A4, 0x2823A70), (0x1CE5A90, 0x1CE61BA, 0x1C5F0D0)):
        i = next(i for i in t.disassemble(start, t.body(start)) if i.address == at)
        require(i.mnemonic == "call" and i.operands[0].imm == dest, hex(at))
        calls[hex(at)] = [hex(start), i.bytes.hex(), hex(dest)]
    print("calls", calls)
    first, folder = build(root / "one")
    repeat, _ = build(root / "two")
    require(first[1:] == repeat[1:], "two builds")

    def measure(a, unit):
        obj, sym, code, fields = unit
        dst = t.body(a)
        rel = [x for x, _, _ in fields]
        require(len(code) == len(dst), hex(a))
        metrics = r.compare(code, dst, rel)
        require(metrics["relocation_qualified"], hex(a))
        links = r.bind(t, plt, glob, a, dst, obj, fields)
        print(hex(a), len(code), "raw", metrics["raw_equal_bytes"], "outside RELA",
              metrics["equal_non_relocation_bytes"], "/", metrics["non_relocation_bytes"],
              "offsets", [f["offset"] for f in rel])
        if fields:
            r.mutations(t, a, code, dst, rel)
            for field, link in zip(rel, links, strict=True):
                offset = field["offset"]
                corrupt = bytearray(dst)
                corrupt[offset] ^= 1
                require(r.compare(code, corrupt, rel)["relocation_qualified"], "mask")
                decoded = r.operands(t.disassemble(a, corrupt), a, a + len(dst))
                require(decoded[offset][1] != int(link["effective_va"], 16), "binding")
        return dict(start=a, end=a+len(code), symbol=sym, source_offset=0, source_length=len(code),
                    source_body_sha256=sha(code), target_body_sha256=sha(dst), relocations=rel,
                    comparison=metrics, links=links)

    row = measure(VA, first)
    require(len(row["relocations"]) == 12, "operand count")
    row["unwind"] = base["unwind"](t, VA, first[0], first[1], lsda_size=48)
    print("CFI and 48-byte LSDA agree")
    native = t.body(VA)
    for site, expected in ((0x23ADFC6, "4885f6"), (0x23ADFDE, "4883fe01"),
                           (0x23AE0CD, "4883fe15"), (0x23AE0D1, "7326")):
        pos = site - VA
        expected = bytes.fromhex(expected)
        require(native[pos:pos+len(expected)] == expected, hex(site))
        altered = bytearray(native)
        altered[pos+len(expected)-1] ^= 1
        require(not r.compare(first[2], altered, row["relocations"])["relocation_qualified"],
                "sort boundary")
    print("rejected changes to empty, singleton, 20/21 split and sort branch")
    helpers, gaps = {}, {}
    for link in row["links"]:
        va = int(link["effective_va"], 16)
        if va not in r.CODE:
            continue
        token = link["source_symbol"].removeprefix(".text.")
        units = [u for u in r.functions(folder, token) if u[1] == token]
        require(units and all(u[1:] == units[0][1:] for u in units), token)
        helper = units[0]
        key = hex(va)
        if r.CODE[va][1]:
            gaps[key] = dict(source_length=len(helper[2]), target_length=len(t.body(va)),
                             source_sha256=sha(helper[2]), target_sha256=sha(t.body(va)))
        elif key not in helpers:
            helpers[key] = measure(va, helper)
    require(len(helpers) == len(gaps) == 2, "helper count")
    print("open", [(k, v["source_length"], v["target_length"]) for k, v in gaps.items()])
    controls = {}
    for name, threshold, narrow in (("default", None, False), ("72-byte pair", 175, True)):
        wrong, _ = build(root / name, threshold, narrow)
        require(len(wrong[2]) != len(first[2]) or not r.compare(
            wrong[2], t.body(VA), [f for f, _, _ in wrong[3]])["relocation_qualified"], name)
        controls[name] = dict(length=len(wrong[2]), sha256=sha(wrong[2]))
        print("rejected", name, len(wrong[2]))
    folder = root / "collections"
    units, again = collection_build(folder), collection_build(root / "repeat")
    bodies, rows = bytearray(first[2]), []
    for va, size, count in ((TREE, 96, 23), (RING, 40, 14), (0x1C59EF0, 28, 5)):
        unit = units[va]
        require(unit[1:] == again[va][1:], "collection build drift")
        item = measure(va, unit)
        require(len(item["relocations"]) == count, "collection operands")
        item["source_offset"] = len(bodies)
        bodies.extend(unit[2])
        item["unwind"] = base["unwind"](t, va, *unit[:2], lsda_size=size)
        print(hex(va), "CFI and LSDA agree", size)
        rows.append(item)
    related = collection_helpers(t, folder, rows)
    for item in rows:
        for link in item["links"]:
            link["source_symbol"] = link["source_symbol"].split(".llvm.")[0]
        va = item["start"]
        if va == 0x1C59EF0:
            require([l["effective_va"] for l in item["links"][:3]] ==
                    ["0x2823a70", "0x1c5f0d0", "0x1c5f0d0"], "bulk cleanup")
            continue
        at = {TREE: 0x2373122, RING: 0x237AAEF}[va]
        native = bytearray(t.body(va))
        pos = at - va + 2
        require(int.from_bytes(native[pos:pos+8], "little") == (2**63-1)//80, "capacity check")
        native[pos] ^= 1
        require(not r.compare(units[va][2], native, item["relocations"])["relocation_qualified"],
                "capacity mutation")
    for label in ("narrow", "plain"):
        variants = collection_build(root / label, narrow=label == "narrow", plain=label == "plain")
        controls[label] = {}
        for va, (_, _, blob, fields) in variants.items():
            equal = len(blob) == len(t.body(va)) and r.compare(
                blob, t.body(va), [f for f, _, _ in fields])["relocation_qualified"]
            require(equal == (label == "plain" and va == RING), "layout control")
            controls[label][hex(va)] = dict(length=len(blob), sha256=sha(blob), qualified=equal)
            print(label, hex(va), len(blob), "qualified", equal)
    print("two builds agree, capacity, opcode and displacement controls passed")
    data = dict(target_sha256=sha(t.data), xrefs=calls, records=[row, *rows], helpers=helpers, collection_helpers=related,
                gaps=gaps, controls=controls, growth=growth_path(root, t, units, measure))
    for name, payload in (("bodies.bin", bodies), ("compiled.json", (json.dumps(data, indent=2, sort_keys=True)+"\n").encode())):
        if write:
            (HERE / name).write_bytes(payload)
        require((HERE / name).read_bytes() == payload, name)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    (r.ROOT / "work").mkdir(exist_ok=True)
    with TemporaryDirectory(dir=r.ROOT / "work") as directory:
        audit(Path(directory), parser.parse_args().write)
