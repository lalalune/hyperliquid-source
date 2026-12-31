"""RE-009 #3923. Rebuild #115 cleanup of a row containing two compact maps."""
import argparse
import json
from pathlib import Path
import runpy
from tempfile import TemporaryDirectory

HERE = Path(__file__).resolve().parent
base = runpy.run_path(str(HERE.parent / "RE-009-node115-abci-history-entry-cleanup/verify.py"))
r = base["r"]
require = r.require
VA = 0x22FC4B0
TOKEN = "drop_in_place$LT$pair..Pair$GT$"
r.CODE = {
    0x2478910: (("BTreeMap",), True),
    0x2448AA0: (("10dying_next",), True),
    0x22FDF30: (("drop_in_place$LT$pair..l1_map..L1Map",), False),
}


def build(src, out, units=5):
    r.build(src, out, ["-Clto=thin", f"-Ccodegen-units={units}"])
    return base["unit"](out, TOKEN)


def closure(tmp, src, t, plt, glob, reference):
    """Keep both vote iterator types visible and follow exact object symbols."""
    roles = r.CODE
    plain = runpy.run_path(str(HERE.parent / "RE-009-node115-abci-history-bulk/verify.py"))["plain_frame"]
    variant = tmp / "pair.rs"
    text = src.read_text().replace("../RE-009-node115-abci-round-outcome-map", str(base["BASE"]))
    text = text.replace("../../../src/", str(r.ROOT / "src") + "/")
    marker = "    b(drop::<Pair>"
    variant.write_text(text.replace(marker, "    b(IntoIter::<[u8; 32], Block>::next as fn(&mut _) -> _);\n" + marker))
    first, second = tmp / "joint", tmp / "repeat"
    for folder in (first, second):
        r.build(variant, folder, ["-Clto=thin", "-Coverflow-checks=no", "-Ccodegen-units=2"])
    result = {}
    names = {VA: base["unit"](first, TOKEN)[1]}
    sizes = {VA: (32, 4), 0x2478910: (16, 4), 0x2448AA0: (20, 0)}
    r.CODE = {k: (tokens, False) for k, (tokens, _) in roles.items()}
    for va in (VA, *r.CODE):
        name = names[va]
        def exact(folder):
            u, = [u for u in r.functions(folder, name) if u[1] == name]
            return u
        obj, _, code, fields = exact(first)
        require((code, fields) == exact(second)[2:], "joint build drift")
        body = t.body(va)
        rel = [f for f, _, _ in fields]
        require(len(code) == len(body), hex(va))
        if va == VA:
            require(code == reference, "same parent")
        metrics = r.compare(code, body, rel)
        require(metrics["relocation_qualified"], hex(va))
        r.mutations(t, va, code, body, rel)
        links = r.bind(t, plt, glob, va, body, obj, fields)
        for edge in links:
            target = int(edge["effective_va"], 16)
            ref = edge["source_symbol"].removeprefix(".text.")
            if target in r.CODE:
                require(names.setdefault(target, ref) == ref, "inconsistent iterator")
            edge["source_symbol"] = ref.split(".llvm.")[0]
            altered = bytearray(body)
            offset = edge["offset"]
            altered[offset] ^= 1
            decoded = r.operands(t.disassemble(va, altered), va, va + len(code))
            require(decoded[offset][1] != target, "changed field")
        frame = (base["unwind"](t, va, obj, name, *sizes[va]) if va in sizes
                 else plain(t, va, obj, name))
        result[hex(va)] = dict(symbol=name.split(".llvm.")[0], source=code.hex(),
                               source_sha256=r.sha(code), target_sha256=r.sha(body),
                               comparison=metrics, relocations=rel, links=links, unwind=frame)
        print("joint", hex(va), len(code), "raw", metrics["raw_equal_bytes"],
              "outside RELA", metrics["equal_non_relocation_bytes"], "fields", len(rel),
              "frame checked, LSDA", frame.get("lsda"))
    return result


def audit(tmp, write):
    t = r.Target()
    print("RE-009 #3923 node #115", r.sha(t.data))
    xrefs = {}
    for caller, count in ((0x2DFA610, 4), (0x2DDEC90, 2), (0x2DE2BA0, 2)):
        ins = list(t.disassemble(caller, t.body(caller)))
        calls = {hex(i.address): i.bytes.hex() for i in ins
                 if i.mnemonic == "call" and i.operands[0].imm == VA}
        require(len(calls) == count, hex(caller))
        xrefs[hex(caller)] = calls
    print(xrefs)
    first = tmp / "first"
    src = HERE / "pair.rs"
    obj, name, code, fields = build(src, first)
    require((name, code, fields) == build(src, tmp / "second")[1:], "two builds")
    native = t.body(VA)
    rel = [f for f, _, _ in fields]
    require(len(code) == len(native) == 248 and len(rel) == 7, "extent")
    metrics = r.compare(code, native, rel)
    require(metrics["relocation_qualified"], "pair")
    unwind = base["unwind"](t, VA, obj, name, 32)
    print(hex(VA), len(code), "raw", metrics["raw_equal_bytes"], "outside RELA",
          metrics["equal_non_relocation_bytes"], "CFI and 32-byte LSDA agree", unwind["lsda"])
    plt, glob = r.imports(t), r.globs(t)
    links = r.bind(t, plt, glob, VA, native, obj, fields)
    r.mutations(t, VA, code, native, rel)
    helpers = {}
    for link in links:
        dst = int(link["effective_va"], 16)
        pos = link["offset"]
        changed = bytearray(native)
        changed[pos] ^= 1
        actual = r.operands(t.disassemble(VA, changed), VA, VA+len(code))
        require(actual[pos][1] != dst, "destination")
        symbol = link["source_symbol"].removeprefix(".text.")
        link["source_symbol"] = symbol.split(".llvm.")[0]
        if dst not in r.CODE:
            continue
        child, = [u for u in r.functions(first, symbol) if u[1] == symbol]
        target = t.body(dst)
        body = child[2]
        slots = [f for f, _, _ in child[3]]
        require(len(body) == len(target), hex(dst))
        result = r.compare(body, target, slots)
        require(result["relocation_qualified"] == (dst == 0x22FDF30), hex(dst))
        row = dict(source=r.sha(body), target=r.sha(target), relocations=slots, comparison=result)
        if dst == 0x22FDF30:
            row["links"] = r.bind(t, plt, glob, dst, target, child[0], child[3])
            for edge in row["links"]:
                edge["source_symbol"] = edge["source_symbol"].removeprefix(".text.").split(".llvm.")[0]
        helpers[hex(dst)] = row
        print(hex(dst), len(body), "outside RELA", result["equal_non_relocation_bytes"],
              "/", result["non_relocation_bytes"])
    require(len(helpers) == 3, "callee count")
    controls = {}
    for label, old, new in (("no_prefix", "Pair(u64,", "Pair((),"),
                            ("smaller_rows", "[u64; 9]", "[u64; 8]"),
                            ("no_suffix", "[u64; 4]", "()")):
        text = src.read_text().split("const _:")[0].replace(old, new)
        alt = tmp / "pair.rs"
        alt.write_text(text.replace("../RE-009-node115-abci-round-outcome-map", str(base["BASE"]))
                       .replace("../../../src/", str(r.ROOT / "src") + "/"))
        _, _, other, refs = build(alt, tmp / label)
        same = len(other) == len(native) and r.compare(
            other, native, [f for f, _, _ in refs])["relocation_qualified"]
        require(same == (label == "no_suffix"), label)
        controls[label] = dict(length=len(other), sha256=r.sha(other), qualified=same)
        print(label, len(other), "qualified", same)
    print("two builds agree, opcode and seven destination changes detected")
    row = dict(start=VA, end=VA+len(native), source_offset=0, source_length=len(code),
               symbol=name, source_body_sha256=r.sha(code), target_body_sha256=r.sha(native),
               relocations=rel, links=links, comparison=metrics, unwind=unwind)
    doc = dict(target_sha256=r.sha(t.data), records=[row], xrefs=xrefs, helpers=helpers, controls=controls,
               joint=closure(tmp, src, t, plt, glob, code))
    for filename, data in (("bodies.bin", code), ("compiled.json", (json.dumps(doc, indent=2, sort_keys=True)+"\n").encode())):
        file = HERE / filename
        if write:
            file.write_bytes(data)
        require(file.read_bytes() == data, filename)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    with TemporaryDirectory(dir=r.ROOT / "work") as tmp:
        audit(Path(tmp), args.write)
