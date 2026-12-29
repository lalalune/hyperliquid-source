"""RE-009 #3923, node #115. Rebuild the rmp-serde writer reached from field i."""
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ITEMS = Path("research/work-items").resolve()
sys.path[:0] = [str(ITEMS / "RE-009-node115-abci-action-envelope"), "tools"]
from measure import Target, compare, imports, refs, require, sha, stable_symbols, uw

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
VA, PARENT = 0x52f01e0, 0x5674ef0
FREE = 0x64df4a0
CALLS = [
    (0x5322a70, "SerializeTuple17serialize_elementyE"),
    (0x57ceba0, "15write_array_len"),
    (0x57d00b0, "10write_uint"),
    (FREE, "_rjem_sdallocx"),
    (0x57d0b20, "Marker5to_u8"),
    (0x5324f50, "SerializeTuple3end"),
    (FREE, "_rjem_sdallocx"),
    (0x5963650, "11finish_grow"),
    (0x5963650, "11finish_grow"),
    (0x5963a10, "21do_reserve_and_handle"),
    (0x5963a10, "21do_reserve_and_handle"),
    (FREE, "_rjem_sdallocx"),
    (0x63f0a50, "_Unwind_Resume"),
]


def build(variant):
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        folder = Path(tmp)
        for name in ("model.rs", "main.rs", "cases.rs"):
            src = (HERE / name).read_text(encoding="utf-8")
            if variant == "signed" and name == "model.rs":
                require(src.count("(u64, bool)") == 1, "optional field")
                src = src.replace("(u64, bool)", "(i64, bool)")
            (folder / name).write_text(src, encoding="utf-8")
        units = "4" if variant == "four" else "6"
        subprocess.run(["bash", HERE / "build.sh", *sys.argv[1:3], variant, units],
                       cwd=folder, check=True)
        objects = [uw.Object(p.read_bytes()) for p in sorted(folder.glob("out.*.rcgu.o"))]
        emitted = {name: (obj, sec, off, n) for obj in objects
                   for names, sec, off, n in obj.functions() for name in names}

        def take(name, main=False):
            obj, sec, off, n = emitted[name]
            require(off == 0 and len(obj.section(sec)) == n, name)
            fields, symbols = [], []
            for k, (kind, sym, add) in sorted(obj.relocations(sec).items()):
                fields.append(dict(offset=k, width=4, kind=kind, addend=add))
                symbols.append(obj.symbol(sym))
            return dict(name=name, code=obj.section(sec), relocations=fields,
                        symbols=symbols, frame=obj.frame(sec, off) if main else None)

        token = "serialize_someTxbE" if variant == "signed" else "serialize_someTybE"
        key, = [n for n in emitted if token in n and "14FallibleWriter" in n]
        outer = take(key, True)
        return outer, {s: take(s) for s in outer["symbols"] if s in emitted}


def parent(t):
    body = t.body(PARENT)
    edges = refs(t, PARENT, body)
    require(len(body) == 316 and {k:v for k, (_,v) in edges.items()} == {
        0x17:0x929283, 0x2d:0x57cf860, 0x8c:VA, 0xda:0x5963650, 0x12f:0x5963a10
    }, "field i adapter")
    require(t.read(0x929283, 1) == b"i" and t.read(0x5674f0e, 5).hex() == "ba01000000",
            "one byte field name")
    ops = {i.address: f"{i.mnemonic} {i.op_str}" for i in t.disassemble(PARENT, body)}
    expected = {0x5674f30:"cmp byte ptr [rdx + 8], 2", 0x5674f34:"jne 0x5674f6d",
                0x5674f5c:"mov byte ptr [rax + rsi], 0xc0", 0x5674f7b:"jmp 0x52f01e0"}
    require(all(ops[a] == s for a,s in expected.items()), "Option niche and nil")
    print("field i", hex(PARENT), "niche 2, nil 0xc0, present tail jump 0x5674f7b")
    return dict(start=PARENT, sha256=sha(body), anchors={hex(k):v for k,v in expected.items()},
                key="i", key_va=0x929283, write_str=0x57cf860)


def compare_outer(t, outer, helpers):
    source, fields = outer["code"], outer["relocations"]
    target = t.body(VA)
    cmp = compare(source, target, fields)
    require(len(target) == 889 and cmp["relocation_qualified"], "outer")
    native = uw.Image(t.data).frame(VA)
    frame = outer["frame"]
    require(uw.differences(frame, native) == ["personality"] and
            frame["personality"] == "rust_eh_personality" and
            native["personality"] == "0x5cad7b0" and len(native["sites"]) == 5, "CFI/LSDA")
    require("range" in uw.differences(dict(frame, range=888), native), "short frame")
    edges = refs(t, VA, target)
    require(set(edges) == {r["offset"] for r in fields}, "external edge coverage")
    require(t.relative[FREE] == 0x635de30 and imports(t)[0x63f0a50] == "_Unwind_Resume",
            "allocator and PLT")
    links, used, placed = [], set(), bytearray(source)
    children = {}
    for field, name, (dest, token) in zip(fields, outer["symbols"], CALLS, strict=True):
        k = field["offset"]
        op, found = edges[k]
        require(op.mnemonic == "call" and found == dest and token in name, name)
        require(field["kind"] == (9 if dest == FREE else 4) and field["addend"] == -4 and
                source[k:k+4] == bytes(4), "relocation shape")
        if dest not in (FREE, 0x63f0a50) and dest not in children:
            sub = helpers[name]
            body = t.body(dest)
            info = dict(source_size=len(sub["code"]), target_size=len(body),
                        source_sha256=sha(sub["code"]), target_sha256=sha(body))
            if len(body) == len(sub["code"]):
                info["comparison"] = compare(sub["code"], body, sub["relocations"])
                require(info["comparison"]["relocation_qualified"], name)
            children[dest] = info
        links.append(dict(pc=hex(op.address), symbol=name, destination=hex(dest)))
        struct.pack_into("<i", placed, k, dest-4-VA-k)
        used.update(range(k,k+4))
        bad = bytearray(target)
        bad[k] ^= 1
        require(compare(source, bad, fields)["relocation_qualified"] and
                refs(t, VA, bad)[k][1] != dest, "redirect")
    require(placed == target and len(used) == 52, "placement")
    for k in set(range(len(target))) - used:
        bad = bytearray(target)
        bad[k] ^= 1
        require(not compare(source, bad, fields)["relocation_qualified"], "opcode mutation")
    peers = [a for a,f in t.fdes.items() if f["end"]-a == len(target)]
    hits = [a for a in peers if compare(source, t.body(a), fields)["relocation_qualified"]]
    require(VA in hits, "peer census")
    print(hex(VA), "raw", cmp["raw_equal_bytes"], "fixed", cmp["non_relocation_bytes"],
          "placed", len(placed), "fields", len(fields), "equal-size peers", len(peers),
          "hits", list(map(hex,hits)))
    print("CFI and LSDA agree, native personality 0x5cad7b0, sites", len(native["sites"]))
    print("helper lengths (source, native)", [(hex(a),i["source_size"],i["target_size"])
                                             for a,i in children.items()])
    return dict(start=VA, end=VA+len(target), source_offset=0, symbol=outer["name"],
                target_body_sha256=sha(target), source_body_sha256=sha(source),
                comparison=cmp, relocations=fields, bindings=links, unwind=native,
                object_frame=frame, helpers={hex(v):h for v,h in children.items()},
                peers=len(peers), hits=hits)


def main():
    t = Target()
    require(sha(t.data) == SHA, "target")
    print("node #115", SHA)
    context = parent(t)
    model = build("test")
    row = compare_outer(t, *model)
    require(model == build("repeat"), "build drift")
    data = model[0]["code"]
    controls = []
    for variant in ("four", "signed"):
        alt, _ = build(variant)
        code = alt["code"]
        cmp = compare(code, t.body(VA), alt["relocations"]) if len(code) == 889 else None
        if cmp and cmp["relocation_qualified"]:
            require(variant == "signed" and "serialize_elementxE" in alt["symbols"][0],
                    "signed binding")
        controls.append(dict(variant=variant, symbol=alt["name"], offset=len(data),
                             length=len(code), sha256=sha(code), comparison=cmp,
                             relocations=alt["relocations"], symbols=alt["symbols"]))
        print(variant, len(code), sha(code), "equal outside fields",
              bool(cmp and cmp["relocation_qualified"]))
        data += code
    doc = dict(target_sha256=SHA, records=[row], parent=context, controls=controls, locks={
        n:sha((ITEMS/n/"harness/Cargo.lock").read_bytes()) for n in
        ("RE-001-node115-state-json-readers", "RE-010-node115-l1-shared-hash-byte-matches")})
    for name, content in [("bodies.bin", data),
                          ("census.json", json.dumps(doc, indent=2, default=bytes.hex).encode()+b"\n")]:
        p = HERE/name
        if "--write" in sys.argv:
            p.write_bytes(content)
        require(p.read_bytes() == content if name.endswith(".bin") else
                stable_symbols(p.read_bytes()) == stable_symbols(content), name)
        print(name, sha(p.read_bytes()))
    print("PASS two builds, three Rust tests, 837 fixed-byte mutations, 13 redirects")


if __name__ == "__main__":
    main()
