"""Compare complete sections in the same build as the tree observations."""
import json
import re
import struct


def measure(p, here, variant):
    o, src = p["o"], p["src"]
    obj = o.root/(variant+".o")
    o.run(*p["args"], "--emit=obj", "-o", obj)
    sections = o.run("objdump", "-h", obj).splitlines()
    reloc = o.run("objdump", "-r", obj)
    records = []
    for name, ref in (("admission_row", "admission-row/admit.json"),
                      ("resolve_owned_asset", "resume-pair/resolver.json"),
                      ("hip3_check_308", "resume-dispatch/body.json")):
        prev = json.loads((here.parent/ref).read_text())
        va = int(prev["address"], 16)
        target, _ = o.body(va)
        row, = [l.split() for l in sections if ".text." in l and name in l]
        label, size, off = row[1], int(row[2], 16), int(row[5], 16)
        raw = obj.read_bytes()[off:off+size]
        filename = variant+"-"+name+".hex"
        (o.root/filename).write_text(raw.hex()+"\n")
        block = reloc.split("RELOCATION RECORDS FOR ["+label+"]:")[1].split("\n\n")[0]
        deps = [l.split() for l in block.splitlines()[2:]]
        rec = dict(address=hex(va), label=label, compiler_hex=filename,
                   source_sha256=o.sha(src.read_bytes()), target_sha256=o.sha(o.data),
                   target_size=len(target), target_body_sha256=o.sha(target), size=size,
                   raw_sha256=o.sha(raw), raw_equal=raw == target, dependencies=deps,
                   component="dex-registry", dependency=False, placed_equal=None)
        records.append(rec)
        print(variant, name, size, len(target), o.sha(raw))
        if variant == "direct":
            assert size != len(target)
            continue
        assert len(raw) == len(target) and raw != target
        placed = bytearray(raw)
        destinations = []
        for i, (pos, kind, expr) in enumerate(deps):
            pos = int(pos, 16)
            old = prev["dependencies"][i]
            if "placement" in prev:
                offset, sym, dest = prev["placement"][i]
                assert sym in expr
            else:
                offset, _, symbol, addr = old
                assert expr.split(".Lanon")[0] == symbol.split(".Lanon")[0]
                dest = int(addr, 16)
            assert pos == offset and kind == old[1] and raw[pos:pos+4] == bytes(4)
            add = int(re.search(r"([+-]0x[0-9a-f]+)$", expr)[1], 16)
            destinations.append([pos, kind, expr, hex(dest)])
            struct.pack_into("<i", placed, pos, dest+add-va-pos)
        assert placed == target and len(deps) == len(prev["dependencies"])
        for pos, *_ in destinations:
            placed[pos] ^= 1
            assert placed != target
            placed[pos] ^= 1
        rec.update(placed_equal=True, placed_sha256=o.sha(placed), placement=destinations,
                   raw_matching=sum(a == b for a,b in zip(raw,target)))
        print("raw", rec["raw_matching"], "placed", len(target), "corruptions", len(deps))
    (o.root/(variant+".json")).write_text(json.dumps(records, indent=2)+"\n")
