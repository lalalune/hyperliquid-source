"""#3923. Check the concrete split specialization, its references and exception records."""
import argparse
import json
from pathlib import Path
import runpy
from tempfile import TemporaryDirectory

HERE = Path(__file__).resolve().parent
prior = runpy.run_path(str(HERE.parent / "RE-009-node115-abci-history-split-off/record.py"))
unwind = runpy.run_path(str(HERE.parent / "RE-009-node115-abci-history-entry-cleanup/verify.py"))["unwind"]
plain_frame = runpy.run_path(str(HERE.parent / "RE-009-node115-abci-history-bulk/verify.py"))["plain_frame"]
r, conv = prior["base"], prior["conv"]
require = r.require
VA = 0x2DD0B50


def build(root, path, units=6):
    r.build(path, root / "split", ["-Clto=thin", f"-Ccodegen-units={units}",
                                   "--target=x86_64-unknown-linux-gnu"])
    u, = [u for u in r.functions(root / "split", "L1Map$LT$u64") if "9split_off17h" in u[1]]
    # A promoted constant may have a definition in a sibling object.
    obj, name, body, fields = u
    return obj, name, body, [
        (f, ref, (ref, place[1]) if ref.startswith("anon.") and not place[0] else place)
        for f, ref, place in fields
    ]


def placements(start, body, code, fields, links, assigned):
    for (f, name, _), link in zip(fields, links, strict=True):
        offset = f["offset"]
        dest = int(link["effective_va"], 16)
        require(link["offset"] == offset and f["addend"] == -4 and f["width"] == 4, name)
        require(assigned.setdefault((f["kind"], name), dest) == dest, "inconsistent placement")
        require(code[offset:offset+4] == bytes(4), "object field")
        delta = dest + f["addend"] - (start + offset)
        actual = int.from_bytes(body[offset:offset+4], "little", signed=True)
        require(actual == delta, name)
        link["predicted_displacement"] = delta
    print(hex(start), len(fields), "consistent placements")


def follow(t, root, parent, links, addresses, assigned, second=None):
    """Resolve exact STT_FUNC names before dropping promotion suffixes for the record."""
    names = {}

    def remember(unit, edges):
        for (_, ref, _), edge in zip(unit[3], edges, strict=True):
            if edge["kind"] == 4:
                va = int(edge["effective_va"], 16)
                name = ref.removeprefix(".text.")
                require(names.setdefault(va, name) == name, hex(va))

    remember(parent, links)
    results = {}
    folder = root / "split"
    plt, glob = r.imports(t), r.globs(t)
    for va, table, padding in addresses:
        unit, = [u for u in r.functions(folder, names[va]) if u[1] == names[va]]
        obj, symbol, code, fields = unit
        if second:
            other, = [u for u in r.functions(second / "split", symbol) if u[1] == symbol]
            require(other[1:] == unit[1:], "combined helper drift")
        body = t.body(va)
        rel = [f for f, _, _ in fields]
        metric = r.compare(code, body, rel)
        require(metric["relocation_qualified"], hex(va))
        refs = conv.bind(t, plt, glob, folder, va, body, unit)
        remember(unit, refs)
        placements(va, body, code, fields, refs, assigned)
        frame = (unwind(t, va, obj, symbol, table, padding) if table else
                 plain_frame(t, va, obj, "unlikely." + symbol
                             if va in (0x231E050, 0x231DC90) else symbol))
        print(hex(va), len(code), "bytes", metric["raw_equal_bytes"], "raw",
              metric["equal_non_relocation_bytes"], "outside RELA,", len(rel),
              "placements, CFI and", table, "LSDA bytes")
        results[hex(va)] = dict(symbol=conv.stable(symbol), source=code.hex(),
                                target_sha256=r.sha(body), comparison=metric, links=refs,
                                relocations=rel, unwind=frame)
    return results


def mismatch(t, root, parent, links, va):
    refs = {ref for (_, ref, _), edge in zip(parent[3], links, strict=True)
            if int(edge["effective_va"], 16) == va}
    name, = refs
    (_, _, body, _), = [u for u in r.functions(root / "split", name) if u[1] == name]
    native = t.body(va)
    require(len(body) != len(native), "expected extent mismatch")
    print(hex(va), "extent mismatch", len(body), "vs", len(native))
    return dict(start=hex(va), source_length=len(body), source_sha256=r.sha(body),
                target_length=len(native), target_sha256=r.sha(native))


def tree_variant(t, root, code):
    path = root / "split.rs"
    src = (HERE / "split.rs").read_text().replace("../RE-009-node115-abci-history-split-off",
                                                  str(prior["HERE"]))
    path.write_text(src.replace("    b(prune", """    type Tree = BTreeMap<u64, [u8; 32]>;
    b(Tree::append as fn(&mut _, &mut _));
    b(prune"""))
    conv.OUT = root / "append"
    unit = build(conv.OUT, path)
    require(unit[1:] == build(root / "repeat", path)[1:] and unit[2] == code, "append build")
    links = conv.bind(t, r.imports(t), r.globs(t), conv.OUT / "split", VA, t.body(VA), unit)
    assigned = {}
    placements(VA, t.body(VA), code, unit[3], links, assigned)
    require(links[0]["callee_body_equal"] and not links[6]["callee_body_equal"], "append control")
    miss = mismatch(t, conv.OUT, unit, links, 0x2444FA0)
    print("append active: same parent bytes, split qualifies, dying_next differs")
    helpers = follow(t, conv.OUT, unit, links,
                     [(0x1CD0EE0, 20, 0), (0x1CCF470, 0, 0), (0x1CBE250, 0, 0)], assigned)
    return dict(links=links, helpers=helpers, mismatch=miss)


def combined(t, root, code):
    # Keep the split, append and both owned collection entry points live.
    src = (HERE / "split.rs").read_text().replace("../RE-009-node115-abci-history-split-off",
                                                  str(prior["HERE"]))
    growth = HERE.parent / "RE-009-node115-abci-history-promote/growth.rs"
    src = src.replace(str(prior["HERE"] / "probe/alloc.rs"), str(growth))
    src = src.replace("fn main() {", "#[repr(align(64))] struct Wide(u32);\nfn main() {")
    path = root / "split.rs"
    path.write_text(src.replace("    b(prune", """    type Row = (u64, [u8; 32]);
    type Tree = BTreeMap<u64, [u8; 32]>;
    b(Tree::append as fn(&mut _, &mut _));
    b(Tree::from_iter::<Vec<Row>> as fn(_) -> _);
    b(Tree::from_iter::<std::vec::IntoIter<Row>> as fn(_) -> _);
    b(Vec::<Wide>::reserve as fn(&mut _, _));
    b(prune"""))
    conv.OUT = root / "combined"
    unit = build(conv.OUT, path, 8)
    second = root / "repeat_combined"
    require(unit[1:] == build(second, path, 8)[1:] and unit[2] == code, "combined parent")
    print("eight units with append, both collection entry points and aligned reserve")
    conv.CODE[0x231DC90] = ("11finish_grow17h",)
    conv.GOT.update({0x64DF580: (0x635A790, "rallocx"), 0x64DF588: (0x635A7A0, "realloc"),
                     0x64DF590: (0x63577F0, "mallocx")})
    addresses = [(0x1CD02A0, 0, 0), (0x237BED0, 64, 0), (0x2444FA0, 20, 0),
                 (0x2E020B0, 0, 0), (0x1CD0EE0, 20, 0), (0x1CCF470, 0, 0), (0x1CBE250, 0, 0),
                 (0x231E050, 0, 0), (0x231DC90, 0, 0)]
    assigned = {}
    links = conv.bind(t, r.imports(t), r.globs(t), conv.OUT / "split", VA, t.body(VA), unit)
    placements(VA, t.body(VA), code, unit[3], links, assigned)
    frame = unwind(t, VA, unit[0], unit[1], 60, 0)
    helpers = follow(t, conv.OUT, unit, links, addresses, assigned, second)
    for edge in links:
        if edge["effective_va"] in helpers:
            # follow resolved the section-relative drop against its full STT_FUNC.
            edge["callee_body_equal"] = True
    count = 0
    for va, edges in [(VA, links)] + [(int(k, 16), v["links"]) for k, v in helpers.items()]:
        native = t.body(va)
        for edge in edges:
            pos = edge["offset"]
            damaged = bytearray(native)
            damaged[pos] ^= 1
            decoded = r.operands(t.disassemble(va, damaged), va, va + len(native))
            require(decoded[pos][1] != int(edge["effective_va"], 16), "combined destination")
            count += 1
    require(count == 107, "combined reference count")
    print(count, "placements,", len(assigned), "distinct references, rejected", count, "displacement mutations")
    return dict(links=links, helpers=helpers, unwind=frame, symbol=unit[1],
                relocations=[f for f, _, _ in unit[3]], generated_source_sha256=r.sha(
                    path.read_bytes().replace(str(growth).encode(),
                                              b"../RE-009-node115-abci-history-promote/growth.rs")))


def controls(root, t, native, code, links, rel):
    trials = {}
    for pc in (0x2DD0C0F, 0x2DD0D1C, 0x2DD0C5E):
        instruction = next(i for i in t.disassemble(VA, code) if i.address == pc)
        changed = bytearray(code)
        changed[pc - VA + instruction.size - 1] ^= 1
        require(not r.compare(bytes(changed), native, rel)["relocation_qualified"], hex(pc))
        print("rejected operand change", hex(pc))
    for link in links:
        pos = link["offset"]
        damaged = bytearray(native)
        damaged[pos] ^= 1
        decoded = r.operands(t.disassemble(VA, damaged), VA, VA + len(native))
        require(decoded[pos][1] != int(link["effective_va"], 16), "destination")
    print("rejected", len(links), "displacement mutations")
    probe = HERE / "split.rs"
    src = probe.read_text().replace("../RE-009-node115-abci-history-split-off",
                                    str(prior["HERE"]))
    for name, old, new in (("inclusive", "k < key", "k <= key"),
                           ("cutoff", "len() < 32", "len() < 31"),
                           ("width", "[u8; 32]", "[u8; 24]")):
        require(src.count(old) == (2 if name == "width" else 1), name)
        path = root / "split.rs"
        path.write_text(src.replace(old, new))
        _, _, body, fields = build(root / name, path)
        item = dict(length=len(body), sha256=r.sha(body))
        if len(body) == len(native):
            metric = r.compare(body, native, [f for f, _, _ in fields])
            item["differences"] = metric["non_relocation_difference_offsets"]
            require(not metric["relocation_qualified"], name)
        print("rejected", name, item["length"], item.get("differences", [])[:24])
        trials[name] = item
    for cgu in (4, 5, 16):
        _, _, candidate, fields = build(root / str(cgu), probe, cgu)
        metric = r.compare(candidate, native, [f for f, _, _ in fields]) if len(candidate) == len(native) else {}
        require((candidate == code and metric.get("relocation_qualified")) if cgu == 5
                else not metric.get("relocation_qualified"), "unit control")
        trials[str(cgu)] = dict(length=len(candidate), sha256=r.sha(candidate), comparison=metric)
        print(cgu, "units", len(candidate), "bytes, qualified", bool(metric.get("relocation_qualified")))
    return trials


def audit(root, write):
    t = r.Target()
    print("RE-009 #3923 node #115", r.sha(t.data))
    conv.OUT = root / "first"
    u = build(conv.OUT, HERE / "split.rs")
    obj, sym, code, fields = u
    require(u[1:] == build(root / "second", HERE / "split.rs")[1:], "build drift")
    body = t.body(VA)
    require(len(body) == len(code) == 1582 and len(fields) == 19, "extent")
    rel = [f for f, _, _ in fields]
    metric = r.compare(code, body, rel)
    require(metric["relocation_qualified"] and metric["non_relocation_bytes"] == 1506, "mismatch")
    print(hex(VA), "raw", metric["raw_equal_bytes"], "outside RELA",
          metric["equal_non_relocation_bytes"], "/", metric["non_relocation_bytes"], "PASS")
    conv.CODE.update({0x237BED0: (prior["VEC_FROM_ITER"],), 0x2E020B0: ("drop_in_place$LT$split..L1Map",)})
    conv.CODE.update({0x231E050: ("21do_reserve_and_handle17h",),
                      0x1CCF470: ("8do_merge17h",), 0x1CBE250: ("15bulk_steal_left17h",)})
    links = conv.bind(t, r.imports(t), r.globs(t), conv.OUT / "split", VA, body, u)
    drop, = [e for e in links if e["effective_va"] == "0x2e020b0"]
    name = drop["source_symbol"].removeprefix(".text.")
    drop["callee_body_equal"] = conv.callee_equal(t, conv.OUT / "split", 0x2E020B0, name)
    require(drop["callee_body_equal"], "local map drop")
    for edge in links:
        role = edge.get("constant") or edge.get("import") or edge.get("destination") or edge["source_symbol"]
        print(edge["instruction"], edge["effective_va"], role, edge.get("callee_body_equal", "external"))
    frame = unwind(t, VA, obj, sym, 60, 0)
    print("frame program agrees without padding adjustment, LSDA", frame["lsda"], "60 bytes equal")
    callers = {}
    for parent, at in ((0x2D23610, 0x2D24598), (0x2D25620, 0x2D26F21)):
        i = next(i for i in t.disassemble(parent, t.body(parent)) if i.address == at)
        require(i.mnemonic == "call" and i.operands[0].imm == VA, "caller")
        callers[hex(at)] = [hex(parent), i.bytes.hex()]
    print(callers)
    assigned = {}
    placements(VA, body, code, fields, links, assigned)
    helpers = follow(t, conv.OUT, u, links, [(0x1CD02A0, 0, 0), (0x237BED0, 64, 4),
                                            (0x2444FA0, 20, 0), (0x2E020B0, 0, 0)], assigned)
    miss = mismatch(t, conv.OUT, u, links, 0x1CD0EE0)
    tree = tree_variant(t, root, code)
    joint = combined(t, root, code)
    result = dict(controls=controls(root, t, body, code, links, rel),
                  target=r.sha(t.data), start=VA, end=VA+len(code), callers=callers,
                  source_sha256=r.sha(code), target_body_sha256=r.sha(body), symbol=sym,
                  relocations=rel, comparison=metric, links=links, unwind=frame, helpers=helpers, mismatch=miss, append=tree, combined=joint)
    blob = (json.dumps(result, indent=2, sort_keys=True)+"\n").encode()
    for name, data in (("compiled.json", blob), ("body.bin", code)):
        path = HERE / name
        if write:
            path.write_bytes(data)
        require(path.read_bytes() == data, name)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    with TemporaryDirectory(dir=r.ROOT / "work") as tmp:
        audit(Path(tmp), parser.parse_args().write)
