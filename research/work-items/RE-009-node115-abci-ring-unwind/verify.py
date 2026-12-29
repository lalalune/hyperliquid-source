"""RE-009 #3923. Ring collection and eight #115 release frames."""
import argparse
import json
from pathlib import Path
import runpy
from tempfile import TemporaryDirectory

HERE = Path(__file__).resolve().parent
PROMOTE = Path("research/work-items/RE-009-node115-abci-history-promote").resolve()
v = runpy.run_path(str(PROMOTE / "verify.py"))
r, base = v["r"], v["base"]
require = r.require
RING, DEQUE, VECTOR, GUARD = 0x237AAD0, 0x24FED70, 0x22FFD20, 0x24B1570
DPAIR, VPAIR = 0x24AAAA0, 0x22FBDA0


def build(folder, count):
    # Retain the previous collection users while varying the drop boundary.
    text = (PROMOTE / "collect.rs").read_text(encoding="utf-8")
    text = text.replace("../RE-009-node115-abci-round-outcome-map", str(base["BASE"]))
    text = text.replace("../../../src/", str(r.ROOT / "src") + "/")
    text = text.replace("fn main() {", (HERE / "row.rs").read_text(encoding="utf-8") + """
fn main() {
    std::hint::black_box(extra as fn(_) -> _);
    std::hint::black_box(drain as fn(_) -> _);""")
    src = folder.parent / "ring.rs"
    src.write_text(text, encoding="utf-8")
    flags = [f"-Ccodegen-units={count}" if x.startswith("-Ccodegen-units=") else x
             for x in v["COLLECT_FLAGS"]]
    r.build(src, folder, flags)
    hit, = [u for u in r.functions(folder, "SpecFromIter") if "3Row" in u[1]]
    return hit


def check_placement(t, names, result, objects):
    """Predict each signed displacement from one placement per symbol or GOT slot."""
    direct = {name: va for va, name in names.items()}
    direct["_Unwind_Resume"] = 0x63F0A50
    got = {"sdallocx": 0x64DF4A0, "panic_in_cleanup": 0x64DF4C0, "unwrap_failed": 0x64DF830}
    locations = {"navigate.rs:600:48": 0x642FBA8, "navigate.rs:198:39": 0x642FC20}
    total = 0
    for va, fields in objects.items():
        row = result[hex(va)]
        predicted = []
        for (rel, name, _), link in zip(fields, row["links"], strict=True):
            pos = rel["offset"]
            require(pos == link["offset"] and rel["width"] == 4, "RELA bounds")
            if rel["kind"] == 4:
                dest = direct[name.removeprefix(".text.")]
            elif rel["kind"] == 9:
                dest, = [slot for suffix, slot in got.items() if name.endswith(suffix)]
            else:
                require(rel["kind"] == 2, "PC32")
                dest, = [x for suffix, x in locations.items() if link["constant"].endswith(suffix)]
            displacement = dest + rel["addend"] - (va + pos)
            raw = t.read(va + pos, 4)
            require(displacement.to_bytes(4, "little", signed=True) == raw, "placement")
            require((displacement + 1).to_bytes(4, "little", signed=True) != raw, "shifted placement")
            predicted.append(dict(offset=pos, address=hex(dest), displacement=displacement))
        row["placement"] = predicted
        total += len(fields)
    require(total == 46, "reference count")
    print("46/46 RELA displacements agree at proposed placements, one-byte shifts rejected")


def owned(root, t, plt, glob, earlier, with_ends):
    """Can compiler-generated pair copies explain both destinations at once?"""
    source = PROMOTE.parent / "RE-009-node115-abci-history-bulk/bulk.rs"
    text = source.read_text(encoding="utf-8").replace("Entry", "History").replace("History as View", "Entry as View")
    text = text.replace("../RE-009-node115-abci-round-outcome-map", str(base["BASE"]))
    text = text.replace("../../../src/", str(r.ROOT / "src") + "/")
    consumers = (HERE / "row.rs").read_text(encoding="utf-8").split("pub fn drain", 1)[1]
    text = text.replace("fn main() {", """
#[repr(C)]
pub struct Row(u64, Option<u64>, Rows, BTreeMap<Key, Payload>);
#[inline(never)]
pub fn drain""" + consumers + """
fn main() {
    std::hint::black_box(extra as fn(_) -> _);
    std::hint::black_box(drain as fn(_) -> _);""")
    if not with_ends:
        # The bulk experiment keeps both end operations and the standalone
        # History drop live. Here only the tuple and container drops are needed.
        text = "\n".join(line for line in text.splitlines()
                         if ">::pop_" not in line and "drop_in_place::<History>" not in line)
    root.mkdir()
    src = root / "owned.rs"
    src.write_text(text, encoding="utf-8")
    first, second = root / "left", root / "right"
    flags = [f if not f.startswith("-Ccodegen-units=") else "-Ccodegen-units=5"
             for f in v["COLLECT_FLAGS"]]
    for folder in (first, second):
        r.build(src, folder, flags)
    def collector(folder):
        hit, = [u for u in r.functions(folder, "SpecFromIter") if "3Row" in u[1]]
        return hit
    parent = collector(first)
    require(parent[1:] == collector(second)[1:] and len(parent[2]) == (709 if with_ends else 697), "owned collector control")
    print("owned collector extent mismatch", len(parent[2]), len(t.body(RING)))
    names = {}
    for target, tag in ((DEQUE, "9vec_dequeINtB4_8VecDeque"), (VECTOR, "3vec3Vec")):
        symbol, = {n.removeprefix(".text.") for _, n, _ in parent[3] if tag in n and "3Row" in n}
        names[target] = symbol
    r.CODE.update({
        DPAIR: (("13drop_in_place",), False), VPAIR: (("13drop_in_place",), False),
        0x246E590: (("8BTreeMapAhj14_Ayj2_",), True),
        0x246E3A0: (("8BTreeMapAhj14_u",), True),
        0x2447F90: (("10dying_next",), True),
    })
    result = {}
    tree = {0x246E590: 16, 0x246E3A0: 0, 0x2447F90: 20}
    sizes = {DEQUE: 48, VECTOR: 28, GUARD: 24, VPAIR: 32, DPAIR: 32}
    if not with_ends:
        sizes.update(tree)
        for a in tree:
            r.CODE[a] = (r.CODE[a][0], False)
    saved = r.CODE
    plain = runpy.run_path(str(source.parent / "verify.py"))["plain_frame"]
    r.CODE = saved
    objects = {}
    for a, size in sizes.items():
        def exact(folder):
            hit, = [u for u in r.functions(folder, names[a]) if u[1] == names[a]]
            return hit
        obj, name, code, fields = exact(first)
        objects[a] = fields
        require((name, code, fields) == exact(second)[1:], "owned drift")
        native = t.body(a)
        require(len(code) == len(native), hex(a))
        rel = [f for f, _, _ in fields]
        metric = r.compare(code, native, rel)
        require(metric["relocation_qualified"], hex(a))
        if a in earlier:
            require(earlier[a] == code.hex(), "parent changed")
        links = r.bind(t, plt, glob, a, native, obj, fields)
        r.mutations(t, a, code, native, rel)
        for edge in links:
            ref = edge["source_symbol"].removeprefix(".text.")
            dest = int(edge["effective_va"], 16)
            if dest in sizes:
                require(names.setdefault(dest, ref) == ref, "different copy")
            edge["source_symbol"] = ref.split(".llvm.")[0]
            pos = edge["offset"]
            wrong = bytearray(native)
            wrong[pos] ^= 1
            require(r.operands(t.disassemble(a, wrong), a, a+len(code))[pos][1] != dest, "field")
        frame = base["unwind"](t, a, obj, name, size) if size else plain(t, a, obj, name)
        print("owned", hex(a), len(code), "raw", metric["raw_equal_bytes"],
              "outside RELA", metric["equal_non_relocation_bytes"], "LSDA", size)
        row = dict(symbol=name.split(".llvm.")[0], promoted=".llvm." in name, source_hex=code.hex(),
                   comparison=metric, target_sha256=r.sha(native), unwind=frame, links=links, relocations=rel)
        if a in (DPAIR, VPAIR):
            other = VPAIR if a == DPAIR else DPAIR
            row["swapped"] = r.compare(code, t.body(other), rel)
            require(not row["swapped"]["relocation_qualified"], "pair exchange")
        result[hex(a)] = row
    require(names[DPAIR] != names[VPAIR] and names[DPAIR].split(".llvm.")[0] == names[VPAIR],
            "expected promoted and local copies")
    print("separate pair symbols, both swapped copies rejected")
    require(names.keys() == sizes.keys() and len(set(names.values())) == len(sizes), "distinct symbols")
    if not with_ends:
        for a in (DPAIR, VPAIR):
            refs = {int(e["effective_va"], 16) for e in result[hex(a)]["links"]}
            require(tree.keys() <= refs, "tree calls")
        check_placement(t, names, result, objects)
        print("both pair copies share three exact tree symbols, eight cleanup frames agree")
    return dict(collector_length=len(parent[2]), collector_sha256=r.sha(parent[2]), helpers=result)


def audit(root, write):
    t = r.Target()
    print("RE-009 #3923 node #115", r.sha(t.data))
    plt, glob = r.imports(t), r.globs(t)
    first, repeat = root / "one", root / "two"
    top = build(first, 4)
    require(top[1:] == build(repeat, 4)[1:], "collector drift")
    r.CODE = {
        DEQUE: (("9vec_dequeINtB4_8VecDeque",), False),
        VECTOR: (("3vec3Vec",), False),
        GUARD: (("7Dropper",), False),
        DPAIR: (("3RowNt",), True),
        VPAIR: (("3RowNt",), True),
    }
    names = {}
    records = []
    counts = {}
    for a, size, count in ((RING, 40, 14), (DEQUE, 48, 9), (VECTOR, 28, 6), (GUARD, 24, 4)):
        if a == RING:
            obj, sym, body, fields = top
        else:
            def select(folder):
                hit, = [u for u in r.functions(folder, names[a]) if u[1] == names[a]]
                return hit
            obj, sym, body, fields = select(first)
            require((sym, body, fields) == select(repeat)[1:], hex(a))
        native = t.body(a)
        rel = [f for f, _, _ in fields]
        require(len(body) == len(native) and len(rel) == count, hex(a))
        metrics = r.compare(body, native, rel)
        require(metrics["relocation_qualified"], hex(a))
        unwind = base["unwind"](t, a, obj, sym, size)
        links = r.bind(t, plt, glob, a, native, obj, fields)
        r.mutations(t, a, body, native, rel)
        for link in links:
            ref = link["source_symbol"].removeprefix(".text.")
            dest = int(link["effective_va"], 16)
            if dest in r.CODE:
                require(names.setdefault(dest, ref) == ref, "inconsistent symbol")
                counts[dest] = counts.get(dest, 0) + 1
            link["source_symbol"] = ref.split(".llvm.")[0]
            corrupt = bytearray(native)
            pos = link["offset"]
            corrupt[pos] ^= 1
            changed = r.operands(t.disassemble(a, corrupt), a, a + len(body))
            require(changed[pos][1] != dest, "displacement")
        print(hex(a), len(body), "raw", metrics["raw_equal_bytes"], "outside RELA",
              metrics["equal_non_relocation_bytes"], "fields", count, "LSDA", unwind["lsda"], size)
        records.append(dict(start=a, end=a+len(body), source_hex=body.hex(),
                            symbol=sym.split(".llvm.")[0], source_sha256=r.sha(body),
                            target_sha256=r.sha(native), relocations=rel, links=links,
                            unwind=unwind, comparison=metrics))
    require(counts == {DEQUE: 2, VECTOR: 1, GUARD: 1, DPAIR: 6, VPAIR: 2}, "call counts")
    require(names[DPAIR] == names[VPAIR], "shared placeholder")
    stub = base["unit"](first, names[DPAIR])
    require(len(stub[2]) == 6 and stub[3][0][1] == "release_row", "opaque boundary")
    pairs = json.loads((PROMOTE.parent / "RE-009-node115-abci-history-pair-cleanup/compiled.json").read_bytes())
    require(pairs["target_sha256"] == r.sha(t.data), "pair target")
    require({item["start"] for item in pairs["records"]} == {DPAIR, VPAIR}, "pair set")
    for item in pairs["records"]:
        a = item["start"]
        require(a in (DPAIR, VPAIR) and r.sha(t.body(a)) == item["target_body_sha256"], "pair")
        print(hex(a), counts[a], "calls to pair drop, first reference at",
              item["relocations"][0]["offset"], "stub excluded")
    # The earlier tuple probe has the same collector but advances into its value.
    folder = root / "tuple"
    earlier = v["collection_build"](folder)[RING]
    require(earlier[2] == top[2], "collector bytes")
    tuple_helpers = {}
    for a, pos in ((DEQUE, 902), (VECTOR, 1001)):
        ref, = [name.removeprefix(".text.") for f, name, _ in earlier[3] if f["offset"] == pos]
        old, = [u for u in r.functions(folder, ref) if u[1] == ref]
        code = old[2]
        instructions = list(t.disassemble(0, code))
        first_call = next(i for i in instructions if i.mnemonic == "call")
        adjust = ("add", "rdi, 8") if a == DEQUE else ("lea", "rdi, [rbx + 8]")
        step = [i for i in instructions if (i.mnemonic, i.op_str) == adjust
                and i.address < first_call.address]
        require(step, "missing value offset")
        native = list(t.disassemble(0, t.body(a)))
        require(not any((i.mnemonic, i.op_str) == adjust for i in native), "row offset")
        fields = [f for f, _, _ in old[3]]
        entry = dict(length=len(code), source_hex=code.hex(), value_adjustment=step[0].address,
                     first_call=first_call.address, relocations=fields)
        if a == VECTOR:
            require(len(code) == len(t.body(a)), "vector length")
            entry["comparison"] = r.compare(code, t.body(a), fields)
            require(not entry["comparison"]["relocation_qualified"], "tuple vector")
        else:
            require(len(code) == 294, "tuple deque")
        tuple_helpers[hex(a)] = entry
        print("tuple", hex(a), len(code), " ".join(adjust), "at", hex(step[0].address),
              "first call at", hex(first_call.address))
    controls = {"tuple": tuple_helpers}
    for count in (3, 5):
        other = build(root / str(count), count)
        require(len(other[2]) != len(top[2]), "collector control")
        controls[count] = dict(length=len(other[2]), sha256=r.sha(other[2]))
        print(count, "units, collector rejected", len(other[2]))
    print("two builds agree, opcode and all 33 destination mutations detected")
    original = {x["start"]: x["source_hex"] for x in records}
    partial = owned(root / "ends", t, plt, glob, original, True)
    original.update({int(k, 16): row["source_hex"] for k, row in partial["helpers"].items()})
    complete = owned(root / "release", t, plt, glob, original, False)
    doc = dict(target_sha256=r.sha(t.data), records=records, controls=controls,
               owned=partial, release=complete)
    p = HERE / "compiled.json"
    blob = (json.dumps(doc, indent=2) + "\n").encode()
    if write:
        p.write_bytes(blob)
    require(p.read_bytes() == blob, "saved comparison")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    with TemporaryDirectory(dir=r.ROOT / "work") as tmp:
        audit(Path(tmp), parser.parse_args().write)
