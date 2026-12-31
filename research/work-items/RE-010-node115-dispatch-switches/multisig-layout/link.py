"""RE-010: resolve three Rust sections and two relative dispatch tables."""
import importlib.util
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent


def load(name):
    path = HERE.parents[1] / ("RE-010-node115-" + name) / "verify.py"
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


k = load("key-selector-body")
c = load("classifier-body")
r = load("reduction-classifier")
d = k.d
require = d.require


def build():
    _, keys, offsets, fields = k.compile_sources(k.key.inputs())
    bindings = {name: int(row["parameter"], 0)
                for name, row in zip(d.variants(), k.key.prior(), strict=True)
                if row["kind"] == "fwd8"}
    bindings.update({name: va for va, name in k.key.DEST.values()})
    bindings["table"] = k.TABLE
    require(len(fields) == 30 and set(bindings) == {f["method"] for f in fields}, "key methods")
    for f in fields:
        f["dest"] = bindings[f["method"]]
        require(f["kind"] == (2 if f["method"] == "table" else 4), "selector relocation")

    symbol, classifier, refs, entries = c.build(c.FLAGS)
    require(refs[0] == (24, 2, -4, ".rodata." + symbol) and
            refs[1][:3] == (86, 9, -4) and "batch_reduction_flag" in refs[1][3], "classifier")
    edges = [dict(offset=pos, kind=kind, addend=a, symbol=name, dest=dest)
             for (pos, kind, a, name), dest in zip(refs, [c.TABLE, r.o.SLOT], strict=True)]
    _, batch, drop = r.rebuild()
    field, = drop
    require(field["kind"] == 4 and "drop_in_place$LT$red..Fault$GT$" in field["symbol"], "drop")
    field["dest"] = r.o.DROP
    return [(k.BASE, keys, fields), (c.START, classifier, edges), (c.BATCH, batch, drop)], [
        (k.TABLE, [k.BASE + x for x in offsets]), (c.TABLE, entries)]


def relocate(base, body, fields):
    out = bytearray(body)
    for f in fields:
        pos = f["offset"]
        require(0 <= pos <= len(body)-4 and out[pos:pos+4] == bytes(4) and
                f["addend"] == -4, "operand")
        struct.pack_into("<i", out, pos, f["dest"] + f["addend"] - (base + pos))
    return bytes(out)


def main():
    print("node115", d.SHA, k.FLAGS, c.RUST, c.FLAGS, r.FLAGS)
    code, tables = build()
    require((code, tables) == build(), "rebuild")
    output = {}
    records = []
    for base, body, fields in code:
        data = relocate(base, body, fields)
        output[base] = data
        records.append(dict(start=base, length=len(body), object_sha256=d.digest(body),
                            linked_sha256=d.digest(data), relocations=fields))
    for addr, entries in tables:
        output[addr] = struct.pack("<92i", *(x - addr for x in entries))

    image = d.read_target(d.NODE.read_bytes())
    start, end = image.exact_fde(r.INNER)
    off = image.offset(start)
    wrapper = d.decode(image.blob[off:off+end-start], start)
    for site, expected in [(0x2c127af, 0x64e7a78), (0x2c12954, k.BASE)]:
        require(d.dest(wrapper[site]) == expected, "MultiSig edge")
        print(hex(site), wrapper[site].bytes.hex(), "->", hex(expected))
    slots = [(s, t, a, i) for s, t, a, i in image.relocations() if s in c.SLOTS]
    require(sorted(slots) == sorted((s, 8, a, 0) for s, a in c.SLOTS.items()), "slot")
    print("RELATIVE", slots)
    for base, body, fields in code:
        require(image.exact_fde(base) == (base, base+len(body)), "extent")
        for f in fields:
            if f["kind"] == 4:
                image.exact_fde(f["dest"])
        print(hex(base), "before", sum(x == y for x, y in zip(body, output[base])), "/", len(body))
    for addr, data in output.items():
        off = image.offset(addr)
        raw = image.blob[off:off+len(data)]
        require(raw == data, "raw mismatch " + hex(addr))
        for i in range(len(data)):
            changed = bytearray(data)
            changed[i] ^= 1
            require(changed != raw, "corrupt byte")
        print(hex(addr), "file", hex(off), "equal and negatives", len(data), d.digest(data))
    for base, body, fields in code:
        for f in fields:
            bad = [dict(g, dest=g["dest"]+8) if g is f else g for g in fields]
            require(relocate(base, body, bad) != output[base], "wrong destination")
    print("33 wrong bindings rejected")
    files = {f"{addr:x}.hex": data.hex() for addr, data in output.items()}
    files["records.json"] = json.dumps(records, indent=2, sort_keys=True)
    for name, data in files.items():
        path = HERE / name
        if sys.argv[1:] == ["--write"]:
            path.write_text(data + "\n")
        require(path.read_text() == data + "\n", name)


if __name__ == "__main__":
    main()
