"""RE-009 #3923. B-tree bulk insertion for the #115 history collector."""
import argparse
import json
from pathlib import Path
import runpy
import struct
from tempfile import TemporaryDirectory

HERE = Path(__file__).resolve().parent
base = runpy.run_path(str(HERE.parent / "RE-009-node115-abci-history-entry-cleanup/verify.py"))
r = base["r"]
require, sha = r.require, r.sha
VA = 0x1CE5A90
ENTRY = "drop_in_place$LT$bulk..Entry$GT$"
r.CODE = {
    0x246E590: (("BTreeMap",), False),
    0x246E3A0: (("BTreeMap",), False),
    0x2447F90: (("10dying_next",), False),
    0x2823A70: (("vec..into_iter..IntoIter",), False),
    0x1C5F0D0: ((ENTRY,), False),
    0x2782C30: ((ENTRY,), False),
    0x1CBB680: (("15bulk_steal_left",), False),
    0x1C59EF0: (("DedupSortedIter",), False),
}


def build(folder, units=4, omit_ends=False, append=True):
    src = HERE / "bulk.rs"
    if omit_ends or not append:
        code = src.read_text().replace("../RE-009-node115-abci-round-outcome-map",
                                       str(base["BASE"])).replace("../../../src/", str(r.ROOT / "src") + "/")
        src = folder.parent / "bulk.rs"
        src.write_text("\n".join(line for line in code.splitlines() if ">::append" not in line and (not omit_ends or ">::pop_" not in line)))
    r.build(src, folder, ["-Clto=thin", f"-Ccodegen-units={units}"])
    if append:
        caller = base["unit"](folder, "BTreeMap$LT$K$C$V$GT$$u20$as$u20$core..iter..traits..collect..FromIterator")
        token, = [name.removeprefix(".text.") for _, name, _ in caller[3] if "9bulk_push17h" in name]
        return base["unit"](folder, token)
    return base["unit"](folder, "9bulk_push17h")


def plain_frame(t, a, obj, name):
    """Check the two non-personality frames, including padding."""
    eh = obj.read(obj.section(".eh_frame"))
    pc, = [pos for pos, info, add in struct.iter_unpack(
        "<QQq", obj.read(obj.section(".rela.eh_frame")))
        if info & 0xffffffff == 2 and add == 0 and
        obj.secs[obj.symbols[info >> 32][3]]["name"] == ".text." + name]
    f = pc - 8
    c = f + 4 - struct.unpack_from("<I", eh, f + 4)[0]
    row = t.fdes[a]
    cie, fde = row["cie"], row["fde"]
    require(row["lsda"] is None and eh[c+9:c+12] == b"zR\0", "augmentation")
    require(fde + 4 - int.from_bytes(t.read(fde+4, 4), "little") == cie, "CIE pointer")
    require(fde + 8 + struct.unpack("<i", t.read(fde+8, 4))[0] == a, "start")
    result = {}
    for tag, offset, va in (("cie", c, cie), ("fde", f, fde)):
        size = struct.unpack_from("<I", eh, offset)[0] + 4
        src, dst = eh[offset:offset+size], t.read(va, size)
        require(src[:4] == dst[:4] and (src[12:] == dst[12:] if tag == "fde" else src == dst), tag)
        result[tag] = dict(va=hex(va), source=src.hex(), target=dst.hex())
    return result


def audit(root, write):
    t = r.Target()
    print("RE-009 #3923 node #115", sha(t.data))
    plt, glob = r.imports(t), r.globs(t)
    calls = {}
    for start, at, dest in ((0x2754C70, 0x2754DAF, 0x2DBE650), (0x2DBE650, 0x2DBE7AC, 0x23ADF90),
                            (0x23ADF90, 0x23AE075, VA)):
        i = next(x for x in t.disassemble(start, t.body(start)) if x.address == at)
        require(i.mnemonic == "call" and i.operands[0].imm == dest, hex(at))
        calls[hex(at)] = [hex(start), i.bytes.hex(), hex(dest)]
    print(calls)
    first, second = root / "one", root / "two"
    units = {VA: build(first)}
    require(units[VA][1:] == build(second)[1:], "bulk build drift")
    names = {}
    records = []
    helpers = {}
    for a in [VA, *r.CODE]:
        if a != VA:
            key = names.get(a)
            require(key, hex(a))
            def helper(folder):
                result, = [u for u in r.functions(folder, key) if u[1] == key]
                return result
            units[a] = helper(first)
            require(units[a][1:] == helper(second)[1:], "helper drift")
        obj, symbol, code, fields = units[a]
        body = t.body(a)
        require(len(code) == len(body), hex(a))
        rel = [field for field, _, _ in fields]
        metrics = r.compare(code, body, rel)
        require(metrics["relocation_qualified"], hex(a))
        links = r.bind(t, plt, glob, a, body, obj, fields)
        r.mutations(t, a, code, body, rel)
        for link in links:
            dest = int(link["effective_va"], 16)
            ref = link["source_symbol"].removeprefix(".text.")
            if dest in r.CODE:
                require(names.setdefault(dest, ref) == ref, "inconsistent specialization")
            link["source_symbol"] = link["source_symbol"].split(".llvm.")[0]
            wrong = bytearray(body)
            pos = link["offset"]
            wrong[pos] ^= 1
            decoded = r.operands(t.disassemble(a, wrong), a, a + len(body))
            require(decoded[pos][1] != dest, "changed operand")
        item = dict(start=a, end=a+len(body), symbol=symbol.split(".llvm.")[0],
                    source_length=len(code), source_body_sha256=sha(code), target_body_sha256=sha(body),
                    relocations=rel, links=links, comparison=metrics)
        print(hex(a), len(body), "raw", metrics["raw_equal_bytes"], "outside RELA",
              metrics["equal_non_relocation_bytes"], "/", metrics["non_relocation_bytes"], "fields", len(rel))
        if a == VA:
            require(len(rel) == 31 and len(names) == 7, "bulk references")
            item["source_offset"] = 0
            item["unwind"] = base["unwind"](t, a, obj, symbol, lsda_size=96)
            print("CFI and 96-byte LSDA agree", item["unwind"]["lsda"])
            for site in (0x1CE5BF9, 0x1CE5C24, 0x1CE5E27):
                changed = bytearray(body)
                changed[site - VA + 3] ^= 1
                require(not r.compare(code, changed, rel)["relocation_qualified"], hex(site))
            records.append(item)
        else:
            sizes = {0x246E590: 16, 0x2447F90: 20, 0x2823A70: 28, 0x1C5F0D0: 32,
                     0x2782C30: 32, 0x1C59EF0: 28}
            item["unwind"] = (base["unwind"](t, a, obj, symbol, sizes[a]) if a in sizes
                              else plain_frame(t, a, obj, symbol))
            helpers[hex(a)] = item
    print("all eight helper frame programs and six helper LSDAs agree")
    require(names.keys() == r.CODE.keys(), "unvisited target")
    require(names[0x246E590] != names[0x246E3A0], "two tree drops")
    require(units[0x1C5F0D0][2] == units[0x2782C30][2], "entry drop copies")
    controls = {}
    for label, count, omit in (("four", 4, False), ("no_ends", 4, True)):
        _, _, blob, fields = build(root / label, count, omit, False)
        require(len(blob) != len(t.body(VA)), label)
        controls[label] = dict(length=len(blob), fields=len(fields), sha256=sha(blob))
        print("rejected", label, len(blob), len(fields))
    # Without append, five units recover the parent but change a callee of IntoIter.
    folder = root / "five"
    _, _, blob, fields = build(folder, 5, False, False)
    require(blob == units[VA][2], "five-unit parent")
    def follow(start, target, fields):
        decoded = r.operands(t.disassemble(start, t.body(start)), start, start + len(t.body(start)))
        symbol, = {ref.removeprefix(".text.") for field, ref, _ in fields
                   if decoded[field["offset"]][1] == target}
        unit, = [u for u in r.functions(folder, symbol) if u[1] == symbol]
        return unit
    it = follow(VA, 0x2823A70, fields)
    require(it[2] == units[0x2823A70][2], "five-unit iterator")
    drop = follow(0x2823A70, 0x2782C30, it[3])
    offsets = [f["offset"] for f, _, _ in drop[3]]
    require(offsets[0] == 40 and drop[2] != units[0x2782C30][2], "five-unit drop")
    controls["five"] = dict(parent=sha(blob), iterator=sha(it[2]), entry=sha(drop[2]), offsets=offsets)
    print("five units without append: same parent and vector iterator, wrong entry drop", offsets)
    print("two builds agree, rejected opcode, count and destination changes")
    doc = dict(target_sha256=sha(t.data), calls=calls, records=records, helpers=helpers, controls=controls)
    for name, payload in (("bodies.bin", units[VA][2]), ("compiled.json", (json.dumps(doc, indent=2, sort_keys=True)+"\n").encode())):
        if write:
            (HERE / name).write_bytes(payload)
        require((HERE / name).read_bytes() == payload, name)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    (r.ROOT / "work").mkdir(exist_ok=True)
    with TemporaryDirectory(dir=r.ROOT / "work") as tmp:
        audit(Path(tmp), parser.parse_args().write)
