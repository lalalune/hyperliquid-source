"""Static RE-012 comparison of subaccount row cleanup."""
import argparse
import io
import json
from pathlib import Path
import runpy
import struct

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
BASE = HERE.parent / "RE-012-info-query-cleanup-115"
Q = runpy.run_path(str(BASE / "census.py"))
Image, sha, require = Q["Image"], Q["sha"], Q["require"]
from byte_progress import compare

WINDOW_PREFIX = "node115-info-subaccount-cleanup-"

def read_objects(build):
    """Preserve section-symbol references as well as named externals."""
    result = {}
    for p in (build / "release/deps").glob("response_rows-*.response_rows.*.rcgu.o"):
        elf = ELFFile(io.BytesIO(p.read_bytes()))
        for s in elf.get_section_by_name(".symtab").iter_symbols():
            if s["st_info"]["type"] != "STT_FUNC" or not s["st_size"]:
                continue
            sec = elf.get_section(s["st_shndx"])
            if not sec.name.startswith(".text."):
                continue
            require(s["st_value"] == 0 and s["st_size"] == sec["sh_size"],
                    "clean build and complete symbol sections required")
            fields = []
            rel = elf.get_section_by_name(".rela" + sec.name)
            if rel:
                for r in rel.iter_relocations():
                    sym = elf.get_section(rel["sh_link"]).get_symbol(r["r_info_sym"])
                    name = sym.name or elf.get_section(sym["st_shndx"]).name.removeprefix(".text.")
                    fields.append(dict(offset=r["r_offset"], kind=r["r_info_type"], width=4,
                                       addend=r["r_addend"], symbol=name))
            if s.name in result:
                require("option..Option" in s.name and result[s.name] == (sec.data(), fields),
                        "unexpected duplicate symbol")
            result[s.name] = sec.data(), fields
    return result


def place(code, fields, va, destinations):
    out = bytearray(code)
    for f, dest in zip(fields, destinations, strict=True):
        off = f["offset"]
        require(code[off:off+4] == bytes(4) and f["addend"] == -4, "unexpected relocation")
        struct.pack_into("<i", out, off, dest + f["addend"] - (va + off))
    return bytes(out)


SPOT, SINGLE, MULTI, LOOP = 0x2314660, 0x230F360, 0x230F6B0, 0x2329000
OUTER, STATE, TREE, DEQUE = 0x2313690, 0x2E021A0, 0x2475070, 0x24FF480
MAP, SMALL_ITER, LARGE_ITER = 0x22FDCC0, 0x24465C0, 0x2446210
LABEL = {
    SINGLE: "subAccounts complete row cleanup",
    MULTI: "subAccounts2 grouped row cleanup",
    LOOP: "subAccounts initialized rows cleanup",
    SPOT: "subaccount shared spot state cleanup",
}


def census(build):
    node = Image(Q["NODE"])
    model = Image(build / "release/response_rows")
    syms = ELFFile(io.BytesIO(model.data)).get_section_by_name(".symtab")
    linked = {s.name: s["st_value"] for s in syms.iter_symbols()}
    objs = read_objects(build)

    def one(fragment):
        name, = [s for s in objs if fragment in s and ".llvm." not in s]
        return name

    def callee(va, marker):
        sym, = {r["symbol"] for r in objs[names[va]][1] if marker in r["symbol"]}
        return sym

    names = {
        SINGLE: one("drop_in_place$LT$response_rows..Row$LT$response_rows..State"),
        MULTI: one("drop_in_place$LT$response_rows..Row$LT$response_rows..Grouped"),
        OUTER: one("drop_in_place$LT$alloc..vec..Vec$LT$response_rows..Row"),
        SPOT: one("drop_in_place$LT$response_rows..Spot"),
        STATE: one("drop_in_place$LT$response_rows..State"),
    }
    names[LOOP] = callee(OUTER, "alloc..vec..Vec")
    names[TREE] = callee(MULTI, "BTreeMap")
    names[DEQUE] = callee(MULTI, "VecDeque")
    names[MAP] = callee(SPOT, "option..Option")
    names[SMALL_ITER] = callee(SPOT, "dying_next")
    names[LARGE_ITER] = callee(TREE, "dying_next")
    require(len(set(names.values())) == len(names), "ambiguous roles")
    destinations = {s.split(".llvm.")[0]: (4, v) for v, s in names.items()}
    destinations.update(_rjem_sdallocx=(9, 0x64DF4A0), _Unwind_Resume=(4, 0x63F0A50))
    callers = {
        OUTER: [0x234E4A0], STATE: [0x2CFA630],
        LOOP: [OUTER, 0x29E5FB0, 0x29E91E0, 0x29EB6C0],
        MULTI: [0x29E6120, 0x29E9310, 0x29EB7B0],
        SPOT: [LOOP, SINGLE, MULTI], SINGLE: [LOOP], TREE: [MULTI],
        DEQUE: [MULTI], MAP: [SPOT],
    }

    def refs(va):
        edges = {}
        for caller in callers[va]:
            sites = [hex(i.address) for i in node.instructions(caller)
                     if i.mnemonic in ("call", "jmp") and
                     i.operands[0].type == Q["capstone"].CS_OP_IMM and Q["direct"](i) == va]
            require(sites, f"missing {caller:#x} -> {va:#x}")
            edges[hex(caller)] = sites
        return edges

    records, helpers, blob = [], [], bytearray()
    for va in [SINGLE, MULTI, LOOP, SPOT, OUTER, STATE, TREE, DEQUE, MAP]:
        symbol = names[va]
        code, fields = objs[symbol]
        src = linked[symbol]
        require(len(code) == len(model.code(src)), "linked symbol extent")
        node.instructions(va)
        targets = []
        for field in fields:
            name = field["symbol"].split(".llvm.")[0]
            kind, target = (9, 0x64DF4C0) if "panic_in_cleanup" in name else destinations[name]
            require(field["kind"] == kind, "unexpected relocation kind")
            targets.append(target)
        actual = node.code(va)
        candidate = place(code, fields, va, targets)
        row = dict(frame=node.frame(va), symbol=symbol, xrefs=refs(va), compiler_hex=code.hex(),
                   target_sha256=sha(actual), linked_sha256=sha(candidate), fields=fields,
                   destinations=[hex(t) for t in targets], unplaced=compare(code, actual, fields))
        if va == MAP:
            require(len(code) == 187 and candidate != actual, "map control")
            row.update(target_hex=actual.hex(), placed_differences=[
                i for i, (x, y) in enumerate(zip(candidate, actual)) if x != y])
            negative = row
            continue
        require(candidate == actual, f"placed bytes {va:#x}")
        require(candidate != node.read(va+1, len(code), ".text"), "shift accepted")
        for i in range(len(fields)):
            wrong = targets.copy()
            wrong[i] += 1
            require(place(code, fields, va, wrong) != actual, "wrong destination accepted")
        for i in range(len(code)):
            changed = bytearray(candidate)
            changed[i] ^= 1
            require(changed != actual, "corruption accepted")
        cfi, other = node.cfi(va), model.cfi(src)
        require(cfi.rstrip(b"\0") == other.rstrip(b"\0"), f"CFI {va:#x}")
        sites, table = node.sites(va)
        require((sites, table) == model.sites(src), f"LSDA {va:#x}")
        row.update(cfi_hex=cfi.hex(), compiler_cfi=other.hex(), sites=sites, table_hex=table)
        if va in LABEL:
            row.update(label=LABEL[va], offset=len(blob))
            records.append(row)
            blob.extend(candidate)
        else:
            helpers.append(row)

    iterators = {}
    for va in [SMALL_ITER, LARGE_ITER]:
        raw, fields = objs[names[va]]
        iterators[hex(va)] = dict(symbol=names[va], compiler_size=len(raw), compiler_sha256=sha(raw),
                                  frame=node.frame(va), target_sha256=sha(node.code(va)))
        if va == SMALL_ITER:
            diff = compare(raw, node.code(va), fields)
            require(not diff["relocation_qualified"], "small iterator control")
            iterators[hex(va)].update(fields=fields, compiler_hex=raw.hex(), unplaced=diff)
        else:
            require(len(raw) != len(node.code(va)), "large iterator control")
    doc = dict(target_sha256=Q["SHA"], records=records, unregistered_helpers=helpers,
               map_negative=negative, unresolved_iterators=iterators, reader_sha256=sha((BASE/"census.py").read_bytes()),
               sources={s: sha((HERE/s).read_bytes()) for s in ("Cargo.lock", "Cargo.toml", "src/main.rs")})
    return json.dumps(doc, indent=2, sort_keys=True) + "\n", bytes(blob)


def build_delta(records, bodies_sha, census_sha):
    path = HERE.relative_to(Q["ROOT"]).as_posix()
    evidence, source = path + "/census.json", path + "/bodies.bin"
    windows = []
    for r in records:
        f = r["frame"]
        windows.append(dict(id=WINDOW_PREFIX + format(f["start"], "x"), component="info-api",
                            label=r["label"], target="node115", start=f["start"], end=f["end"],
                            target_body_sha256=r["target_sha256"], evidence=evidence,
                            source_kind="first-party clean-room rebuild",
                            boundary_basis="Complete #115 FDE, decoded cleanup calls, rustc 1.95.0 symbol and CFI",
                            source=dict(path=source, encoding="binary", offset=r["offset"],
                                        body_sha256=r["linked_sha256"])))
    return dict(windows=windows, evidence_sha256={source: bodies_sha, evidence: census_sha})


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("build", type=Path)
    ap.add_argument("--write", action="store_true")
    args = ap.parse_args()
    report, bodies = census(args.build)
    for name, content in [("census.json", report.encode()), ("bodies.bin", bodies)]:
        if args.write:
            (HERE / name).write_bytes(content)
        require((HERE / name).read_bytes() == content, "replay drift: " + name)
        print(name, sha(content))
    doc = json.loads(report)
    print("node115", Q["SHA"])
    for row in doc["records"] + doc["unregistered_helpers"]:
        print(hex(row["frame"]["start"]), row["unplaced"]["raw_equal_bytes"], "equal before placement,",
              row["unplaced"]["bytes"], "equal after,", len(row["fields"]), "fields")
    print("Map differences after placement:", len(doc["map_negative"]["placed_differences"]))
    print("4 windows,", len(bodies), "bytes. Four helper matches excluded.")
