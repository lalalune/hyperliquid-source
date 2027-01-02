"""Static #115 ABCI singleton field and descriptor comparison."""
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
BASE = Path("research/work-items/RE-009-node115-abci-field-loops").resolve()
sys.path.insert(0, str(BASE))
import check_loops as loops
from check_loops import Target, sha, compare, refs, uw, a
from byte_progress import require as _require


def require(ok, why):
    # check_loops passes tuples as diagnostics. The shared helper now takes str only.
    _require(ok, str(why))


loops.require = require

ROOTS = json.loads((HERE / "layout.json").read_text())
TAGS = {v: i for i, v in enumerate(sorted({r[1] for rec in ROOTS.values()
                                          for r in rec["fields"]}), 1)}


def batch(key):
    n = len(ROOTS[key]["fields"])
    return sum(len(r["fields"]) == n and r["small"] == ROOTS[key]["small"]
               for k, r in ROOTS.items() if k < key)


def source(small, number, swap=False):
    # The local tag separates opaque Rust receiver types, including equal layouts.
    prefix = (BASE / "fixed.rs").read_text().split("#[cfg(small_payload)]")[0]
    lines = [prefix]
    for key, rec in ROOTS.items():
        if small != rec["small"] or batch(key) != number:
            continue
        name = "Root" + key[2:]
        lines.extend(["#[repr(C)]", f"pub struct {name} {{"])
        cursor = 0
        order = []
        for offset, desc, size, align, drop, visit, fresh in sorted(rec["fields"]):
            if not (offset == cursor and offset % align == size % align == 0):
                raise AssertionError()
            tag = TAGS[desc]
            item = f"[u{8*align}; {size//align}]"
            if int(drop, 16):
                item = f"Owned<{item}, {tag}>"
            lines.append(f"    at{offset}: Field<{item}, {tag}>,")
            cursor += size
        lines += ["}", "#[unsafe(no_mangle)]",
                  f"pub fn visit_{key}(s: &{name}, out: &mut Node) -> ResultCode {{"]
        order = [row[0] for row in rec["fields"]]
        if swap:
            order[0], order[1] = order[1], order[0]
        args = ", ".join(f"&[&s.at{offset}]" for offset in order)
        lines.extend([f"    group(out, [{args}])", "}"])
    return "\n".join(lines) + "\n"


def build(swap=False):
    src = a.GROUPS.read_text()
    groups = (src[:src.index("#[inline(never)]")] + (BASE / "group.rs").read_text()
              + src[src.index("#[cfg(not(test))]\nfn main()"):])
    result = {}
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        path = Path(tmp)
        (path / "groups.rs").write_text(groups)
        for small, number in sorted({(r["small"], batch(k)) for k, r in ROOTS.items()}):
            options = loops.TYPES[small]
            (path / "fixed.rs").write_text(source(small, number, swap))
            subprocess.run(["rustc", "+1.95.0", *loops.FLAGS, *options, "fixed.rs",
                            "--crate-type=lib", "--emit=obj", "-O"], cwd=tmp, check=True)
            elf = uw.Object((path / "fixed.o").read_bytes())
            for names, sec, pos, size in elf.functions():
                for name in names:
                    if not name.startswith("visit_0x"):
                        continue
                    va = int(name[6:], 16)
                    fields = [(k-pos, kind, sym, add) for k, (kind, sym, add) in
                              sorted(elf.relocations(sec).items()) if pos <= k < pos+size]
                    result[va] = elf.body(sec, pos, size)[0], fields, elf.frame(sec, pos), elf
    require(set(result) == {int(k, 16) for k in ROOTS}, "missing function")
    return result


def parent_links(t):
    parents = json.loads((HERE / "parents.json").read_text())
    if not (set(parents) == {v for r in ROOTS.values() for v in r["outer"]}):
        raise AssertionError()
    sites = []
    initializers = {}

    def anchor(parent, site, dest, op):
        code = t.body(parent)
        ins, bound = next((i, n) for i, n in refs(t, parent, code).values() if i.address == site)
        if not (bound == dest and ins.mnemonic == op):
            raise AssertionError()
        sites.append([hex(parent), sha(code), hex(site), ins.bytes.hex(), hex(dest)])

    def init(visitor, ctor):
        n = len(ROOTS[visitor]["fields"])
        initializers.setdefault("slots" + str(n), set()).add(ctor)

    for key, rec in ROOTS.items():
        va = int(key, 16)
        if not ({hex(k-24) for k, v in t.relative.items() if v == va} == set(rec["outer"])):
            raise AssertionError()
        for value in rec["outer"]:
            table = int(value, 16)
            drop, size, align, visitor, ctor, callers = parents[value]
            if not (visitor == key and callers):
                raise AssertionError()
            if not (t.read(table, 40) == struct.pack("<5Q", 0, size, align, 0, 0)):
                raise AssertionError()
            if not ([t.relative.get(table+k, 0) for k in (0, 24, 32)] == [int(drop, 16), va, int(ctor, 16)]):
                raise AssertionError()
            if not (not int(drop, 16) or int(drop, 16) in t.fdes):
                raise AssertionError()
            fields = rec["fields"]
            if not (max(f[3] for f in fields) == align):
                raise AssertionError()
            if not ((max(f[0]+f[2] for f in fields)+align-1)//align*align == size):
                raise AssertionError()
            for parent, site in callers:
                anchor(int(parent, 16), int(site, 16), table, "lea")
            init(visitor, int(ctor, 16))
    anchor(0x59689e0, 0x5968aec, 0x5206da0, "call")
    anchor(0x59689e0, 0x5968b08, 0x5206e20, "call")
    init("0x5206e20", 0x5206da0)
    for entry, call, root in [(0x269a1b0, 0x269a7f4, 0x2b7f5b0),
                              (0x4e34320, 0x4e34964, 0x54423c0),
                              (0x4e34ce0, 0x4e35324, 0x54423c0)]:
        anchor(entry, call, root, "call")
    for root, table in [(0x2b7f5b0, 0x644b2d0), (0x54423c0, 0x64a8160)]:
        anchor(root, root+12, table, "lea")
        if not (t.relative[table+24] == 0x3d2a000 and t.relative[table+32] == 0x3d29f50):
            raise AssertionError()
    anchor(0x3d2a000, 0x3d2a515, 0x3ddbda0, "call")
    initializers["slots16"] = {0x3d29f50}
    return sites, {k: sorted(v) for k, v in initializers.items()}


def constructors(t, image, ctors):
    # Reuse the independent empty slot model and check its two allocator calls.
    src = (BASE / "constructors.rs").read_text().split("#[unsafe(no_mangle)]")[0]
    for name in ctors:
        src += f"#[unsafe(no_mangle)] pub fn {name}(_: &()) -> Node {{ empty::<{name[5:]}>() }}\n"
    src += "fn main() { std::hint::black_box([" + ",".join(k+" as *const ()" for k in ctors) + "]); }"
    loops.CTORS = ctors
    return loops.constructors(t, image, src)


def verify(t, image, built, swapped, sites, ctors):
    if not (a.imports(t)[a.RESUME] == "_Unwind_Resume"):
        raise AssertionError()
    doc = dict(target_sha256=a.SHA, parents=sites, constructors=constructors(t, image, ctors),
               inputs={p.name: sha(p.read_bytes()) for p in [HERE/"layout.json", HERE/"parents.json",
                       a.GROUPS, BASE/"fixed.rs", BASE/"group.rs", BASE/"constructors.rs", BASE/"check_loops.py"]},
               records=[])
    bodies = bytearray()
    loops.TABLES = {}
    for rec in ROOTS.values():
        for offset, table, size, align, drop, visit, fresh in rec["fields"]:
            values = (TAGS[table], size, align, int(drop, 16), int(visit, 16), int(fresh, 16))
            if not (loops.TABLES.setdefault(int(table, 16), values) == values):
                raise AssertionError()
    for va, (code, fields, frame, elf) in sorted(built.items()):
        rec = ROOTS[hex(va)]
        native = t.body(va)
        rows = [dict(offset=k, width=4, kind=kind, addend=add) for k, kind, sym, add in fields]
        cmp = compare(code, native, rows)
        if not (cmp["relocation_qualified"] and len(code) == len(native)):
            raise AssertionError()
        edges = refs(t, va, native)
        dests = list(dict.fromkeys(int(f[1], 16) for f in rec["fields"]))
        if not rec["small"]:
            dests += [a.DROP, a.RESUME]
        if not (set(edges) == {r["offset"] for r in rows}):
            raise AssertionError()
        links = []
        placed = bytearray(code)
        for (k, kind, sym, add), dest in zip(fields, dests, strict=True):
            ins, endpoint = edges[k]
            if not (endpoint == dest and add == -4 and not any(code[k:k+4])):
                raise AssertionError()
            name = elf.symbol(sym)
            link = dict(site=hex(ins.address), symbol=name, destination=hex(dest))
            if dest in loops.TABLES:
                if not (kind == 2 and ins.mnemonic == "lea"):
                    raise AssertionError()
                link["descriptor"] = loops.table(t, elf, sym, dest)
            else:
                if not (kind == 4 and ins.mnemonic == "call"):
                    raise AssertionError()
                if not ("drop_in_place$LT$core..option..Option$LT$fixed..model..Node" in name
                        if dest == a.DROP else name == "_Unwind_Resume"):
                    raise AssertionError()
            links.append(link)
            struct.pack_into("<i", placed, k, dest-va-k+add)
            bad = bytearray(native)
            bad[k] ^= 1
            if not (compare(code, bad, rows)["relocation_qualified"] and refs(t, va, bad)[k][1] != dest):
                raise AssertionError()
        if not (placed == native):
            raise AssertionError()
        if not (not compare(bytes([native[0]^1])+native[1:], code, rows)["relocation_qualified"]):
            raise AssertionError()
        other = swapped[va][0]
        if not (len(other) != len(native) or not compare(other, native, rows)["relocation_qualified"]):
            raise AssertionError()
        target = image.frame(va)
        gaps = uw.differences(frame, target)
        n = uw.program_end(frame["cfa"])
        if not (set(gaps) <= {"personality", "cfa"} and frame["lsda"] == target["lsda"]):
            raise AssertionError()
        if not (n == uw.program_end(target["cfa"]) and frame["cfa"][:n] == target["cfa"][:n]):
            raise AssertionError()
        if not (not any(target["cfa"][n:]) and not any(frame["cfa"][n:])):
            raise AssertionError()
        if not ("range" in uw.differences(dict(frame, range=len(code)-1), target)):
            raise AssertionError()
        if "personality" in gaps:
            if not (target["personality"] == "0x5cad7b0" and frame["personality"] == "rust_eh_personality"):
                raise AssertionError()
        peers = [v for v, f in t.fdes.items() if f["end"]-v == len(code)]
        matches = [v for v in peers if compare(code, t.body(v), rows)["relocation_qualified"]]
        bound = [v for v in matches if {k: d for k, (i, d) in refs(t, v, t.body(v)).items()}
                 == {k: d for k, (i, d) in edges.items()}]
        if not (bound == [va]):
            raise AssertionError()
        calls = [(hex(i.address), i.op_str) for i in t.disassemble(va, native)
                 if i.mnemonic == "call" and "[rbx" in i.op_str]
        if not ([s for _, s in calls] == ["qword ptr [rbx + 0x18]", "qword ptr [rbx + 0x20]"]):
            raise AssertionError()
        print(hex(va), len(rec["fields"]), len(code), cmp["raw_equal_bytes"], cmp["non_relocation_bytes"],
              len(fields), len(peers), list(map(hex, sorted(matches))), gaps)
        doc["records"].append(dict(start=va, end=va+len(code), fde=hex(t.fdes[va]["fde"]),
            source_offset=len(bodies), source_body_sha256=sha(code), target_body_sha256=sha(native),
            relocations=rows, bindings=links, comparison=cmp, indirect=calls, unwind=target,
            model_unwind=frame, peers=len(peers), matches=list(map(hex, sorted(matches))),
            swapped_size=len(other), swapped_sha256=sha(other)))
        bodies.extend(code)
    print("bytes", len(bodies), "tables", len(loops.TABLES), "slots", sum(len(r["fields"]) for r in ROOTS.values()))
    return bytes(bodies), json.dumps(doc, default=bytes.hex, indent=2).encode()+b"\n"


if __name__ == "__main__":
    require(__debug__, "assertions required")
    t = Target()
    if not (sha(t.data) == a.SHA):
        raise AssertionError()
    print("node #115", a.SHA, loops.FLAGS, loops.TYPES, a.FLAGS)
    image = uw.Image(t.data)
    sites, ctors = parent_links(t)
    result = verify(t, image, build(), build(True), sites, ctors)
    for name, data in zip(("bodies.bin", "census.json"), result):
        dest = HERE / name
        if sys.argv[1:] == ["--write"]:
            dest.write_bytes(data)
        if not (dest.read_bytes() == data):
            raise AssertionError(name)
        print(name, sha(data))
