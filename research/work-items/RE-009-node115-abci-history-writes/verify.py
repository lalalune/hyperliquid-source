"""RE-009 #3923. Link both history writes to the producer and collection calls."""
import json
import runpy
import subprocess
import sys
from pathlib import Path
from tempfile import TemporaryDirectory

HERE = Path(__file__).resolve().parent
prior = runpy.run_path(str(HERE.parent / "RE-009-node115-abci-history-split-search/verify.py"))
r, conv = prior["r"], prior["conv"]
require = r.require
ROOT = 0x2D25620
# Per-map assignments. The two copies have different GOT slots for grow and sort.
FAMILIES = [
    (0x400, 0x235C070, 0x23B34D0, 0x24BC480, 0x64E57C0, 0x64E5D60),
    (0x3E0, 0x237BED0, 0x23A9160, 0x24BCD50, 0x64E5498, 0x64E5DA0),
]
conv.GOT.update({
    0x64DF570: (0x16817E0, "16slice_index_fail"),
    0x64E5498: (0x4F3AA80, "14driftsort_main17h"),
    0x64E57C0: (0x4F42BF0, "14driftsort_main17h"),
    0x64E5D60: (0x57FDEC0, "4grow17h"), 0x64E5DA0: (0x57FEFC0, "4grow17h"),
    0x64DF580: (0x635A790, "rallocx"), 0x64DF588: (0x635A7A0, "realloc"),
    0x64DF590: (0x63577F0, "mallocx"),
})
conv.CODE.update({
    0x1C80650: ("16insert_recursing17h",),
    0x2347BA0: ("SpecFromIter",), 0x1CD5B10: ("9bulk_push17h",),
    0x1CBE250: ("15bulk_steal_left17h",), 0x26D15A0: ("25insertion_sort_shift_left17h",),
    0x24DEE50: ("9wrap_copy17h",), 0x231E050: ("21do_reserve_and_handle17h",),
    0x231DC90: ("11finish_grow17h",),
})
conv.DIFFERS = {0x2347BA0: "shorter ring collection"}
TABLE = {0x1C80650: 60, 0x23A9160: 28, 0x23B34D0: 28, 0x235C070: 64, 0x237BED0: 64,
         0x2444FA0: 20, 0x1CD5B10: 52}


def build(root, count=5, jemalloc=False):
    root.mkdir()
    lib = root / "libup.rlib"
    subprocess.run([*r.BASE, "--crate-name=up", "--crate-type=rlib", "-o", lib,
                    HERE / "support.rs"], check=True)
    out = root / "split"
    source = HERE / "rows.rs"
    if jemalloc:
        # Retain the leaf capacity check. See RE-009-node115-abci-outcome-map-insert.
        alloc = (HERE.parent / "RE-009-node115-abci-history-promote/growth.rs").read_text()
        require(alloc.count("fn malloc(") == 1, "allocator declaration")
        (root / "alloc.rs").write_text(alloc.replace("fn malloc(", '#[link_name = "_rjem_malloc"] fn malloc('))
        text = source.read_text().replace("../RE-009-node115-abci-history-promote/growth.rs", "alloc.rs")
        source = root / "rows.rs"
        source.write_text(text.replace("../../../src/", str(r.ROOT / "src") + "/"))
    r.build(source, out, ["--extern", "up=" + str(lib), "-Clto=thin",
                                   f"-Ccodegen-units={count}", "--target=x86_64-unknown-linux-gnu"])
    units = {u[1]: u for u in r.functions(out, "")}
    parent, = (u for name, u in units.items() if "6update17h" in name)
    return out, parent, units


def compare(t, root, vacant=False):
    count = 9 if vacant else 5
    out, caller, units = build(root / "one", count, vacant)
    _, again, repeated = build(root / "two", count, vacant)
    require(caller[1:] == again[1:], "update drift")
    print("update probe", len(caller[2]), "vs enclosing FDE", len(t.body(ROOT)))
    conv.OUT = out.parent
    plt, glob = r.imports(t), r.globs(t)
    records, controls = {}, {}
    for offset, demote, promote, insert, sort, grow in FAMILIES:
        assigned = {}
        queue = []
        for token, va in [("SpecFromIter", demote), ("16binary_search_by", 0x24C7660),
                          ("FromIterator", promote), ("10insert_mut", insert)]:
            ref, = [s for _, s, _ in caller[3] if token in s]
            queue.append((va, ref))
        if vacant:
            ref, = [s for _, s, _ in caller[3] if "12insert_entry17h" in s]
            queue = [(0x26D9CB0 if offset == 0x400 else 0x26DE2A0, ref)]
        seen = {}
        while queue:
            va, name = queue.pop(0)
            name = name.removeprefix(".text.")
            if va in seen:
                require(seen[va] == name, "multiple source targets")
                continue
            seen[va] = name
            unit = units[name]
            obj, sym, code, fields = unit
            require(unit[1:] == repeated[name][1:], sym)
            native = t.body(va)
            if va == 0x2347BA0:
                require(len(code) != len(native), "ring extent control")
                controls[hex(va)] = dict(symbol=conv.stable(sym), source_length=len(code),
                                         target_length=len(native), source_sha256=r.sha(code),
                                         target_sha256=r.sha(native))
                print(hex(va), "extent mismatch", len(code), len(native))
                continue
            rel = [f for f, _, _ in fields]
            metric = r.compare(code, native, rel)
            require(metric["relocation_qualified"], hex(va))
            resolved = [(f, ref, (ref, val) if ref.startswith("anon.") and not idx else (idx, val))
                        for f, ref, (idx, val) in fields]
            links = conv.bind(t, plt, glob, out, va, native, (obj, sym, code, resolved))
            prior["placements"](va, native, code, fields, links, assigned)
            for (f, ref, _), link in zip(fields, links, strict=True):
                dest = int(link["effective_va"], 16)
                if dest in conv.CODE:
                    queue.append((dest, ref))
                pos = f["offset"]
                bad = bytearray(native)
                bad[pos] ^= 1
                decoded = r.operands(t.disassemble(va, bad), va, va + len(bad))
                require(decoded[pos][1] != dest, "masked mutation")
            if va in (promote, insert):
                slot = sort if va == promote else grow
                require(any(int(e["effective_va"], 16) == slot for e in links), "twin slot")
            bad = bytes([code[0] ^ 1]) + code[1:]
            require(not r.compare(bad, native, rel)["relocation_qualified"], "opcode")
            # LLVM aliases identical sort instances. Follow st_shndx for the frame.
            strings = obj.read(obj.links(obj.symtab)[0])
            section, = [obj.secs[idx]["name"] for off, _, _, idx, _, _ in obj.symbols
                        if strings[off:strings.index(0, off)].decode() == name]
            require(section.startswith(".text."), section)
            frame_name = section.removeprefix(".text.")
            frame = (prior["unwind"](t, va, obj, sym, TABLE[va], 4 if va == 0x2444FA0 else 0) if va in TABLE
                     else prior["plain_frame"](t, va, obj, frame_name))
            row = dict(symbol=conv.stable(sym), section=conv.stable(section), source=code.hex(), fde=t.fdes[va],
                       target_sha256=r.sha(native), links=links, relocations=rel,
                       comparison=metric, unwind=frame)
            require(records.setdefault(hex(va), row) == row, "shared callee")
        print(hex(offset), len(seen)-int(not vacant), "complete bodies")
    require(len(records) == (3 if vacant else 14), "unique body count")
    if vacant:
        _, parent, plain = build(root / "plain", count)
        ref, = [s for s in plain if "12insert_entry17h" in s]
        for va, token in [(0x26D9CB0, "12insert_entry17h"), (0x1C80650, "16insert_recursing17h")]:
            u = plain[ref]
            require(token in ref and len(u[2]) != len(t.body(va)), "plain malloc control")
            controls[hex(va)] = dict(symbol=conv.stable(ref), size=len(u[2]), sha256=r.sha(u[2]))
            print(hex(va), "malloc control", len(u[2]), "vs", len(t.body(va)))
            if va == 0x26D9CB0:
                ref, = [s for _, s, _ in u[3] if "16insert_recursing17h" in s]
    for a, row in records.items():
        m = row["comparison"]
        print(a, len(bytes.fromhex(row["source"])), m["raw_equal_bytes"],
              m["equal_non_relocation_bytes"], len(row["links"]), TABLE.get(int(a, 16), 0))
    return dict(bodies=records, controls=controls, probe=caller[2].hex(),
                probe_references=[(f, conv.stable(s)) for f, s, _ in caller[3]])


def ring(t, root):
    # Reuse the MIT row-layout experiment, substituting the same concrete
    # type and the occupied-or-vacant update in rows.rs.
    template = HERE.parent / "RE-002-node115-alloc-ring-row-units/probe.rs"
    text = template.read_text().replace("= KEY;", "= u64;").replace("= VAL;", "= [u8; 32];")
    old = "    if let Entry::Vacant(e) = m.entry(k) {\n        e.insert(v);\n    }"
    require(text.count(old) == 1, "record probe")
    text = text.replace(old, "    m.insert(k,v);")
    path = root / "ring.rs"
    path.write_text(text.replace("L1_MAP", str(r.ROOT / "src/node115-base/src/l1_map.rs")))
    va = 0x2347BA0
    native = t.body(va)

    def build_ring(out, count):
        r.build(path, out, ["--crate-name=p", "-Clto=thin", "-Csymbol-mangling-version=v0",
                            f"-Ccodegen-units={count}", "--target=x86_64-unknown-linux-gnu"])
        u, = [u for u in r.functions(out, "SpecFromIter") if "vec_deque9into_iter" in u[1]]
        return u

    folder = root / "ring"
    unit = build_ring(folder, 5)
    require(unit[1:] == build_ring(root / "repeat_ring", 5)[1:], "ring build")
    negative = build_ring(root / "two_units", 2)[2]
    require(len(negative) != len(native), "ring partition control")
    obj, name, code, fields = unit
    rel = [f for f, _, _ in fields]
    links = conv.bind(t, r.imports(t), r.globs(t), folder, va, native, unit)
    prior["placements"](va, native, code, fields, links, {})
    metric = r.compare(code, native, rel)
    require(metric["relocation_qualified"], "ring")
    for f, link in zip(rel, links, strict=True):
        bad = bytearray(native)
        bad[f["offset"]] ^= 1
        decoded = r.operands(t.disassemble(va, bad), va, va + len(bad))
        require(decoded[f["offset"]][1] != int(link["effective_va"], 16), "ring destination")
    require(not r.compare(bytes([code[0] ^ 1])+code[1:], native, rel)["relocation_qualified"],
            "ring opcode")
    frame = prior["unwind"](t, va, obj, name, 16)
    print("separate ring", len(code), metric["raw_equal_bytes"], metric["equal_non_relocation_bytes"],
          len(links), "16 LSDA, two-unit control", len(negative))
    return dict(symbol=name, source=code.hex(), links=links, relocations=rel, fde=t.fdes[va],
                target_sha256=r.sha(native), unwind=frame, comparison=metric,
                generated_sha256=r.sha(text.encode()), two_units_length=len(negative),
                two_units_sha256=r.sha(negative))


if __name__ == "__main__":
    target = r.Target()
    print("RE-009 #3923 #115", r.sha(target.data))
    from flow import check, recursive_copies
    body = target.body(ROOT)
    evidence = check(target, body)
    with TemporaryDirectory(dir=r.ROOT / "work") as tmp:
        result = compare(target, Path(tmp))
        tree = Path(tmp) / "tree"
        tree.mkdir()
        result["vacant"] = compare(target, tree, True)
        result["separate_ring"] = ring(target, Path(tmp))
    result["register_calls"] = recursive_copies(target, result["vacant"]["bodies"]["0x1c80650"])
    print("resolved copy calls", result["register_calls"])
    result.update(target=r.sha(target.data), caller_fde=target.fdes[ROOT],
                  caller_sha256=r.sha(body), evidence=evidence)
    for pc in (0x2D2563E, 0x2D258E6, 0x2D266B6, 0x2D25938, 0x2D2655B,
               0x2D25A34, 0x2D267DD, 0x2D25C25, 0x2D269B5, 0x2D25BDC,
               0x2D26974, 0x2D26391, 0x2D269BD):
        i = next(i for i in target.disassemble(ROOT, body) if i.address == pc)
        require(i.disp_size or i.imm_size, "mutation operand")
        pos = pc - ROOT + (i.disp_offset if i.disp_size else i.imm_offset)
        damaged = bytearray(body)
        damaged[pos] ^= 1
        try:
            check(target, bytes(damaged))
        except ValueError as error:
            print(hex(pc), "rejected operand change", error)
        else:
            raise ValueError("undetected change at " + hex(pc))
    data = (json.dumps(result, indent=2) + "\n").encode()
    path = HERE / "compiled.json"
    if sys.argv[1:] == ["--write"]:
        path.write_bytes(data)
    require(path.read_bytes() == data, "reproduction")
