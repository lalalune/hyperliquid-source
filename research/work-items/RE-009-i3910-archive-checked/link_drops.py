"""Disambiguate the archive admission cleanup pair with the admission FDE held out."""
import argparse
from bisect import bisect_right
from pathlib import Path
import json
import re
import struct

from verify import (
    END, HERE, ROOT, START, TARGET, ELFFile, Node, canonical, destinations,
    dump, extract, i32, label, one, operand, place, rels, require, sha, witnesses,
)


def bindings(path):
    """Check the relocatable object, including both calls inside the drop wrapper."""
    emitted = extract(path)
    saved = json.loads((HERE / "object.json").read_bytes())
    del saved["variants"]
    require(canonical(emitted) == canonical(saved), "rebuild differs from original object")
    body = {r["symbol"] for r in emitted["relocations"] if "BlockBody" in r["symbol"]}
    drop = one(r["symbol"] for r in emitted["relocations"] if "checked..SealedBlock" in r["symbol"])
    with path.open("rb") as stream:
        elf = ELFFile(stream)
        wrapper = elf.get_section_by_name(drop)
        require(wrapper.data().hex() == emitted["helpers"]["drop_block"]["body"], "wrapper")
        references = [(off, kind, add, label(elf, sym)) for off, kind, add, sym in rels(elf, wrapper)]
    require(len(references) == 4 and len(body) == 1, "wrapper operands")
    require(references[:2] == [(off, 4, -4, one(body)) for off in (44, 62)],
            "both wrapper paths must drop the same body as the caller")
    return json.loads(canonical(references))


def incoming(node, family):
    """Scan only outside the held-out .text extent and check real instruction boundaries."""
    base, data = node.parts[".text"]
    xrefs = {pc: [] for pc in family}
    starts = sorted(node.index)
    for site, (kind, address) in node.dynamic.items():
        if kind == 8 and address in xrefs:
            xrefs[address].append(["relative", site])
    # E8 / E9 rel32, or a RIP-relative LEA. Check for prefixes and reject
    # hits in immediates by disassembling the enclosing FDE.
    for match in re.finditer(rb"[\xe8\xe9]|\x8d[\x05\x0d\x15\x1d\x25\x2d\x35\x3d]", data):
        offset = match.end()
        if offset + 4 > len(data):
            continue
        dest = base + offset + 4 + i32(data, offset)
        if dest not in xrefs:
            continue
        pc = base + match.start()
        start = starts[bisect_right(starts, pc) - 1]
        if not start <= pc < start + i32(node.fde(start)[1], 12):
            continue
        for ins in node.instructions(start):
            if not (ins.address <= pc and ins.address + ins.size == base + offset + 4):
                continue
            if ins.mnemonic in ("call", "jmp", "lea") and operand(ins) == dest:
                if ins.mnemonic == "lea" and "rip" not in ins.op_str:
                    continue
                xrefs[dest].append([ins.mnemonic, ins.address, start])
    return xrefs


def predict(node, obj, fill):
    # No registry entry for the two destinations is used in their selection.
    base, text = node.parts[".text"]
    node.parts[".text"] = base, text[:START-base] + bytes([fill]) * (END-START) + text[END-base:]
    try:
        family = node.helper_hits(obj["helpers"]["drop_block"])
        require(len(family) == 20, "candidate population")
        refs = incoming(node, family)
        direct = {a for a in refs if any(r[0] in ("call", "jmp") for r in refs[a])}
        require(len(direct) == 18, "direct callers")
        def unused(sites):
            return sorted(a for a in family if not sites[a])

        block = one(unused(refs))
        indirect = one(a for a in family if a not in direct and refs[a])
        require(refs[indirect] == [["relative", 0x648EB98]], "second candidate's pointer")
        # Remove the dynamic record and independently add a user of the
        # predicted wrapper. Neither control admits a unique assignment.
        require(unused(refs | {indirect: []}) == sorted([block, indirect]),
                "ambiguous control")
        require(not unused(refs | {block: refs[indirect]}), "extra user control")
        edges = {ins.address - block: ins for ins in node.instructions(block)}
        require(edges[43].mnemonic == "jmp" and edges[61].mnemonic == "call", "drop paths")
        body = one({operand(edges[43]), operand(edges[61])})
        require(body in node.index and i32(node.fde(body)[1], 12) == 429, "body extent")
        return dict(block=block, body=body, xrefs={hex(a): sites for a, sites in refs.items()})
    finally:
        node.parts[".text"] = base, text


def main():
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument("--object", type=Path)
    parser.add_argument("--record", action="store_true")
    args = parser.parse_args()
    require(not args.record or args.object is not None, "record needs a real Rust .o file")
    obj = json.loads((HERE / "object.json").read_bytes())
    rec = HERE / "drop-bindings.json"
    references = bindings(args.object) if args.object else json.loads(rec.read_bytes())["wrapper_rela"]
    body = one({r["symbol"] for r in obj["relocations"] if "BlockBody" in r["symbol"]})
    expected = json.loads(canonical([[off, 4, -4, body] for off in (44, 62)]))
    require(references[:2] == expected and len(references) == 4, "wrapper relocation identity")
    with (ROOT / "artifacts/node/115/hl-node").open("rb") as stream:
        node = Node(stream)
    chosen = predict(node, obj, 0xCC)
    require(chosen == predict(node, obj, 0), "unstable blind prediction")
    a, _ = witnesses(node)
    require((a["drop_block"], a["drop_body"]) == (chosen["block"], chosen["body"]),
            "independent registry cross-check")
    a.update(drop_block=chosen["block"], drop_body=chosen["body"])
    rows = destinations(node, obj["relocations"], a)
    source = bytes.fromhex(obj["body"])
    linked = place(source, rows)
    # Reveal the actual instructions only for the final comparison.
    target = node.read(".text", START, END - START)
    require(len(linked) == 828 and linked == target, "held-out bytes")
    for pc in chosen["xrefs"]:
        if int(pc, 16) != chosen["block"]:
            changed = [dict(r, base=int(pc, 16)) if r["role"] == "drop_block" else r for r in rows]
            require(place(source, changed) != target, "wrong drop survived")
    result = dict(target_sha256=TARGET, start=START, end=END, source_offset=0,
                  source_body_sha256=sha(linked), target_body_sha256=sha(target),
                  raw_source_sha256=sha(source), wrapper_rela=references, prediction=chosen,
                  assumption="every candidate has a retained use discoverable in the scanned references",
                  controls=dict(fill=[0, 204], wrong_block=19, pointer_omitted=2, extra_user=0))
    for path, output in ((rec, dump(result)), (HERE / "linked.hex", linked.hex()+"\n")):
        if args.record:
            path.write_text(output)
        require(path.read_text() == output, "drift in " + path.name)
        print(path.name, sha(path.read_bytes()))
    print(f"20 wrappers, 18 have outside calls, 1 more in RELATIVE, predicted {chosen['block']:#x}",
          f"-> {chosen['body']:#x}, 828/828 bytes, 19 rejected alternatives")


if __name__ == "__main__":
    main()
