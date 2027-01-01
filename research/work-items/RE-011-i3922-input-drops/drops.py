"""RE-011 #3922. Check the cleanup edges of the four-field eth_call visitor. MIT."""
import argparse
import json
from pathlib import Path
import struct
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, "research/work-items/RE-011-i3922-eth-call-visitor")
from check import (MACRO, byte_progress, digest, direct, extract, load, macro,
                   measure, name, readers, registry, require, unwind)

PARAMS, RESULT, VISITOR = 0x1db10c0, 0x1db23a0, 0x1f82690
BOXES = [0x1d96d90, 0x2ddb520, 0x29e20e0, 0x2a98b50]
ITER, FREE, RESUME = 0x2444fa0, 0x635de30, 0x63f0a50
CALL, EST, REQUEST = 0x2aad690, 0x2aad8f0, 0x2ac0c20
ROOTS = [PARAMS, *BOXES, CALL, EST]
PARAM_EDGES = {18: 0x1db55b0, 167: 0x29ef890, 236: FREE, 391: ITER,
               429: FREE, 454: 0x2a03780, 471: BOXES[0], 479: RESUME,
               485: 0x1680cab, 504: FREE, 512: RESUME}
BOX_EDGES = {151: ITER, 184: FREE, 203: FREE, 211: RESUME}
EDGES = {PARAMS: PARAM_EDGES, **{a: BOX_EDGES for a in BOXES},
         CALL: {**PARAM_EDGES, 18: REQUEST, 471: BOXES[3]},
         EST: {15: REQUEST, 127: 0x29ef890, 237: FREE, 280: 0x2a03780,
               288: RESUME, 294: 0x1680cab}}
CALLS = [(0x2ac5c70, EST, 1), (0x2ac5c70, REQUEST, 1),
         (0x2d087e0, 0x1d74100, 1), (0x1d74100, VISITOR, 1),
         (0x1d74100, PARAMS, 2), (VISITOR, PARAMS, 1), (VISITOR, RESULT, 4),
         (VISITOR, BOXES[0], 1), (PARAMS, BOXES[0], 1), (0x1d6bfb0, BOXES[0], 1),
         (0x2d087e0, BOXES[1], 2), (0x2a2a0e0, BOXES[2], 3),
         (0x2a098b0, BOXES[2], 1), (0x29ea680, BOXES[2], 1), (0x29eba30, BOXES[2], 1),
         (0x2aad690, BOXES[3], 1), (0x2a93550, 0x2aad690, 2)]
BIN, DOC = HERE / "drops.bin", HERE / "records.json"


def destination(image, a, code, field):
    off = field["offset"]
    at = a + off + 4 + struct.unpack_from("<i", code, off)[0]
    if field["kind"] == 9:
        return at, image.relative.get(at)
    return None, at


def compare(d, image, target, elf):
    require((d / "Cargo.lock").read_bytes() == (MACRO / "Cargo.lock").read_bytes(), "lock")
    require((d / "Cargo.toml").read_bytes() == (MACRO / "Cargo.toml").read_bytes(), "manifest")
    module = (MACRO / "src/lib.rs").read_text().replace(
        "{ Server(n).into_rpc() }", "{ keep_inputs(); black_box(pop_hash as fn(&mut "
        "std::collections::btree_map::IntoIter<u64,B256>)->Option<(u64,B256)>); Server(n).into_rpc() }")
    require((d / "src/lib.rs").read_text() == module + (HERE / "inputs.rs").read_text(), "probe")
    deps = d / "target/release/deps"
    objects = [unwind.Object(p.read_bytes()) for p in sorted(deps.glob(
        "evm_rpc_api-*evm_rpc_api*.rcgu.o.rcgu.o")) if "no-opt" not in p.name]
    functions = [(obj, *f) for obj in objects for f in obj.functions()]
    params, = [f for f in functions if f[-1] == 516 and any(
        "ParamsObject" in s and "BlockOverrides" in s for s in f[1])]
    obj, _, sec, pos, _ = params
    kind, index, addend = obj.relocations(sec)[pos + 471]
    text, _, section, value, _ = obj.syms[index]
    symbol = obj.text(text)
    box, = [f for f in functions if (f[0] is obj and f[2:4] == (section, value)
                                    if section else symbol in f[1])]
    require((kind, addend, box[-1]) == (4, -4, 215) and
            "BlockOverrides" in name(box[1][0]), "unwind child")
    models = {PARAMS: params, **{a: box for a in BOXES}}
    misses = {}
    for a, length in [(CALL, 516), (EST, 298)]:
        f, = [f for f in functions if f[-1] == length and
              any("TransactionRequest" in s for s in f[1]) and
              "drop_in_place::<(alloy_rpc_types_eth" in name(f[1][0])]
        models[a] = f
        o, _, s, p, _ = f
        _, idx, _ = o.relocations(s)[p + min(EDGES[a])]
        _, _, child, offset, _ = o.syms[idx]
        g, = [g for g in functions if g[0] is o and g[2:4] == (child, offset)]
        require(g[-1] == 513 and "TransactionRequest" in name(g[1][0])
                and image.fdes[REQUEST] - REQUEST == 474, "preserve local mismatch")
        misses[hex(a)] = dict(symbol=name(g[1][0]), size=g[-1],
                               sha256=digest(o.body(child, offset, g[-1])[0]))
    for a, f in models.items():
        if a == EST:
            continue
        o, _, s, p, _ = f
        _, idx, _ = o.relocations(s)[p + (151 if a in BOXES else 391)]
        symbol = o.text(o.syms[idx][0])
        g, = [g for g in functions if symbol in g[1]]
        require("dying_next" in name(symbol) and g[-1] == 942 and
                image.fdes[ITER]-ITER == 938, "iterator mismatch")
        misses["iterator"] = dict(symbol=name(symbol), size=g[-1],
                                  sha256=digest(g[0].body(*g[2:])[0]),
                                  target_sha256=digest(target.body(ITER, 938)))
    result, = [f for f in functions if f[-1] == 101 and any(
        "ParamsObject" in s and "BlockOverrides" in s for s in f[1])]
    support, _, code = measure(result, RESULT, image, target)
    require(code[69] == 0xe9 and RESULT+74+struct.unpack_from("<i", code, 70)[0] == PARAMS,
            "Result tail jump")
    addresses = [*ROOTS, RESULT, VISITOR, REQUEST]
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        extract.main(str(deps / "evm_rpc_api-*.rcgu.o"), tmp, addresses)
        nodes, blob = load(tmp)
        graph = {p.name: digest(p.read_bytes()) for p in sorted(Path(tmp).glob("objects.*"))}
    links = {r["start"]: r for r in macro.rows(elf, nodes, blob, addresses)}
    require(set(links) == set(addresses), "incomplete graph")
    for a, offsets in [(RESULT, {70: PARAMS}), (VISITOR, {3389: PARAMS, 6085: BOXES[0],
                       5855: RESULT, 5876: RESULT, 5972: RESULT, 5993: RESULT})]:
        edges = links[a]["relocations"]
        require({r["offset"]: r["target"] for r in edges if r["offset"] in offsets
                 and r["result"] == "equal"} == offsets, "caller graph")
    rows, binary = [], bytearray()
    for a in ROOTS:
        row, body, code = measure(models[a], a, image, target)
        row["source_offset"] = 516 if a in BOXES else len(binary)
        if a not in BOXES[1:]:
            binary.extend(body)
        linked = links[a]
        start = linked["source_offset"]
        require(blob[start:start+len(body)] == body and len(row["sites"]) ==
                (2 if a in BOXES else 4 if a == EST else 5), "body or LSDA")
        expected = EDGES[a]
        require([r["offset"] for r in row["relocations"]] == list(expected), "field list")
        for r, edge in zip(row["relocations"], linked["relocations"], strict=True):
            require(all(r[k] == edge[k] for k in r), "relocation drift")
            off = r["offset"]
            slot, dest = destination(image, a, code, r)
            require(dest == edge["target"] == expected[off], "binding")
            status = "open" if dest in (FREE, RESUME) else "differs" if dest in (ITER, REQUEST) else "equal"
            require(edge["result"] == status and slot ==
                    {FREE: 0x64df4a0, 0x1680cab: 0x64df4c0}.get(dest), "reference")
            r.update(edge, got_slot=slot)
            wrong = bytearray(code)
            struct.pack_into("<i", wrong, off, (0x64df4c0 if dest == FREE else 0x64df4a0)
                             - a - off - 4)
            require(byte_progress.compare(body, wrong, row["relocations"])["relocation_qualified"]
                    and destination(image, a, wrong, r)[1] != dest, "redirect")
        require(not byte_progress.compare(body, code, row["relocations"][1:])["relocation_qualified"],
                "omitted field")
        rows.append(row)
    require(len(binary) == 1545, "unique bodies")
    other = target.body(0x2aad690, image.fdes[0x2aad690]-0x2aad690)
    diffs = byte_progress.compare(bytes(binary[:516]), other, rows[0]["relocations"])
    require(diffs["non_relocation_difference_offsets"] ==
            [25, 26, 41, 42, 57, 58, 212, 213, 243, 439, 440, 449, 450, 466], "adjacent layout")
    request, = [f for f in functions if any("15deserialize_map" in s and
                       "TransactionRequest" in s for s in f[1]) and f[-1] > 10000]
    obj, _, sec, pos, size = request
    req, _ = obj.body(sec, pos, size)
    a = 0x1e26230
    require(size == 11359 and image.fdes[a]-a == 11373, "map negative")
    return dict(target_sha256=readers.SHA, records=rows, graph=graph,
                calls=[dict(caller=s, target=t, sites=direct(image, s, t, n)) for s, t, n in CALLS],
                alternate=dict(start=0x2aad690, sha256=digest(other), **diffs),
                result_drop=support, misses=misses, request_drop=links[REQUEST],
                request=dict(start=a, end=image.fdes[a], compiled_length=size,
                             compiled_sha256=digest(req), target_sha256=digest(target.body(a, 11373)),
                             sites=direct(image, VISITOR, a, 2))), bytes(binary)


def register(rows):
    source, proof = [str(p.relative_to(Path.cwd())) for p in (BIN, DOC)]
    windows = []
    existing = registry.load()["windows"]
    for i, row in enumerate(rows):
        a = row["start"]
        ident = f"node115-i3922-input-drop-{a:x}"
        for w in existing:
            if w["target"] == "node115" and w["start"] < row["end"] and a < w["end"]:
                require(w["id"] == ident and w["source"]["body_sha256"] == row["source_body_sha256"],
                        f"overlap {w['id']}")
        label = {PARAMS: "eth_call ParamsObject", CALL: "TransactionRequest and two overrides",
                 EST: "TransactionRequest and state override"}.get(a, "Option<Box<BlockOverrides>>")
        window = dict(id=ident, component="evm-rpc", target="node115", start=a, end=row["end"],
                      label=f"{label} drop ({a:#x})", target_body_sha256=row["target_body_sha256"],
                      source=dict(path=source, encoding="binary", offset=row["source_offset"],
                                  body_sha256=row["source_body_sha256"]),
                      source_kind="Rust ThinLTO drop glue, unplaced compiler object",
                      boundary_basis="Whole #115 FDE, CFA, LSDA and direct callers in drops.py",
                      evidence=proof, relocations=dict(path=proof, pointer=["records", i, "relocations"]))
        if a != PARAMS:
            window["dependency"] = "vendored-crates"
        windows.append(window)
    registry.upsert_windows(windows, shard="research/byte-windows/fp-evm-rpc.json",
                            evidence={p: digest(Path(p).read_bytes()) for p in (source, proof)})


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("first", type=Path)
    parser.add_argument("second", type=Path)
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--register", action="store_true")
    args = parser.parse_args()
    require(args.first.resolve() != args.second.resolve(), "distinct builds")
    image, target, elf = readers.Image(), unwind.load_target(), macro.Target()
    proof, body = compare(args.first, image, target, elf)
    require((proof, body) == compare(args.second, image, target, elf), "build drift")
    data = (json.dumps(proof, indent=2, sort_keys=True)+"\n").encode()
    if args.write:
        DOC.write_bytes(data)
        BIN.write_bytes(body)
    require(DOC.read_bytes() == data and BIN.read_bytes() == body, "packet drift")
    print("RE-011 #3922 node #115", readers.SHA)
    for call in proof["calls"]:
        print(hex(call["caller"]), "->", hex(call["target"]), *map(hex, call["sites"]))
    print("start end size raw non-reloc fields LSDA-rows source-sha256")
    for r in proof["records"]:
        print(hex(r["start"]), hex(r["end"]), r["bytes"], r["raw_equal_bytes"],
              r["equal_non_relocation_bytes"], len(r["relocations"]), len(r["sites"]),
              r["source_body_sha256"])
    print("different layout at 0x2aad690", proof["alternate"]["non_relocation_difference_offsets"])
    print("two builds equal, rejected opcode, short frame, omitted field and redirected references")
    print("unmatched map", proof["request"])
    if args.register:
        register(proof["records"])
