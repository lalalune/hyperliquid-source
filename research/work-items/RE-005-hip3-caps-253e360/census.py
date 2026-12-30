"""RE-005 #3912. Compare the pretty setOpenInterestCaps collector offline."""
import argparse
import json
from pathlib import Path
import runpy
import struct

from capstone import Cs, CS_ARCH_X86, CS_MODE_64, CS_GRP_JUMP, CS_GRP_CALL
from capstone.x86_const import X86_OP_IMM

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
base = runpy.run_path(str(HERE.parent / "RE-005-user-abstraction-240dc20/census.py"))
Image, SHA, digest, pc, compare, objects = (
    base[k] for k in ("Image", "SHA", "digest", "pc", "compare", "objects")
)
CAPS = 0x253e360
NEW = {CAPS: "Hip3DeployAction setOpenInterestCaps pretty JSON collect_seq"}
CALLS = {0x238c050: "Tree$", 0x231e050: "do_reserve_and_handle",
         0x26093b0: "SerializeTuple$GT$17serialize_element", 0x25fba40: "for$u20$u64$GT$5write"}
SLOTS = {0x64df508: ("memcpy", None), 0x64df730: ("panicking5panic", 0x1680e60),
         0x64df520: ("panic_const_add_overflow", 0x1681da0),
         0x64df848: ("panic_const_sub_overflow", 0x1681e40)}
LINES = {0x6433be0: (510, 42), 0x6433900: (1989, 9), 0x64338d0: (1979, 9)}


def callers(node):
    out = []
    for outer, site, variant, call, dest in (
        (0x28c34d0, 0x28c3d18, 0x261d540, 0x261d751, CAPS),
        (0x28c25c0, 0x28c2e08, 0x261eef0, 0x261f0c0, 0x2540be0),
    ):
        code = node.body(outer)
        k = site - outer
        block = code[k-45:k+5]
        assert len(block) == 50 and block[:8].hex() == "4883c3084883ec08"
        assert block[8:11].hex() == "488d05" and block[15:18].hex() == "4c8d05"
        assert block[22:45].hex() == "ba1000000041b9130000004889f74889c6b90700000053"
        for off, text in [(11, b"Hip3DeployAction"), (18, b"setOpenInterestCaps")]:
            assert node.read(pc(block, site-45, off), len(text)) == text
        assert code[k] == 0xe8 and pc(code, outer, k+1) == variant
        v = node.body(variant)
        j = call - variant
        assert v[j] == 0xe8 and pc(v, variant, j+1) == dest
        out.append(dict(outer=outer, site=site, block=block.hex(), variant=variant,
                        call=call, edge=v[j:j+5].hex(), destination=dest, size=len(node.body(dest))))
    return out


def operands(code, va):
    decoder = Cs(CS_ARCH_X86, CS_MODE_64)
    decoder.detail = True
    ins = {i.address: i for i in decoder.disasm(code, va)}
    assert sum(i.size for i in ins.values()) == len(code)
    fields = {}
    for addr, i in ins.items():
        if "rip" in i.op_str:
            assert i.disp_size == 4 and i.mnemonic in ("call", "lea")
            fields[addr-va+i.disp_offset] = 9 if i.mnemonic == "call" else 2
        elif i.group(CS_GRP_CALL) or i.group(CS_GRP_JUMP):
            assert i.operands[0].type == X86_OP_IMM
            if i.group(CS_GRP_CALL):
                assert i.imm_size == 4 and i.operands[0].imm not in ins
                fields[addr-va+i.imm_offset] = 4
            else:
                assert i.operands[0].imm in ins
    return fields


def memcpy(im, slot):
    rel = im.elf.get_section_by_name(".rela.dyn")
    tab = im.elf.get_section(rel["sh_link"])
    entry, = [r for r in rel.iter_relocations() if r["r_offset"] == slot]
    assert entry["r_info_type"] == 6 and tab.get_symbol(entry["r_info_sym"]).name == "memcpy"


def bindings(node, rows, local=None):
    target = node.body(CAPS)
    if local:
        im, start, syms = local
        code = im.body(start)
        assert operands(code, start) == operands(target, CAPS)
    out = []
    for row in rows:
        k, kind, name = row["offset"], row["kind"], row["symbol"]
        assert (row["width"], row["addend"]) == (4, -4)
        dst = pc(target, CAPS, k)
        item = dict(offset=k, destination=dst)
        if local:
            link = pc(code, start, k)
            item["linked"] = link
        if kind == 4:
            assert CALLS[dst] in name
            if local:
                assert syms[name] == link
            item.update(length=len(node.body(dst)), sha256=digest(node.body(dst)))
        elif kind == 9:
            suffix, fn = SLOTS[dst]
            assert name.endswith(suffix)
            if fn is None:
                memcpy(node, dst)
                if local:
                    memcpy(im, link)
            else:
                assert node.relative[dst] == fn
                if local:
                    assert im.relative[link] == syms[name]
                item["pointee"] = fn
        elif dst == 0x5f2167:
            assert kind == 2 and node.read(dst, 40).decode() == row["const"] == "internal error: entered unreachable code"
            if local:
                assert im.read(link, 40) == node.read(dst, 40)
        else:
            assert kind == 2
            def location(image, addr, suffix):
                _, n, line, col = struct.unpack("<QQII", image.read(addr, 24))
                assert (line, col) == LINES[dst]
                assert image.read(image.relative[addr], n).endswith(suffix)
            location(node, dst, b"/serde_json/src/ser.rs")
            if local:
                location(im, link, b"/serde_json-1.0.154/src/ser.rs")
            item["location"] = list(LINES[dst])
        out.append(item)
    return out


def rebuild(node, folder):
    target = node.body(CAPS)
    writer = folder / "both"
    im = Image(writer / "pair")
    syms = {s.name: s["st_value"] for s in im.elf.get_section_by_name(".symtab").iter_symbols()
            if s["st_size"]}
    funcs = {s: (b, r) for s, b, r in objects(writer)}
    def candidates(items):
        return {s: (b, r) for s, b, r in items if "collect_seq" in s and len(b) == len(target)}
    pair = candidates((s, b, r) for s, (b, r) in funcs.items())
    bare = candidates(objects(folder / "bare"))
    assert len(pair) == 2 and len(bare) == 1
    other, = bare
    assert bare[other][0] == pair[other][0]
    name, = set(pair) - set(bare)
    bad, fields = bare[other]
    negative = compare(bad, target, fields)
    assert not negative["relocation_qualified"]
    body, rows = pair[name]
    for row in rows:
        if isinstance(row["const"], bytes):
            row["const"] = row["const"].decode()
    start = syms[name]
    symbol, = im.elf.get_section_by_name(".symtab").get_symbol_by_name(name)
    assert symbol["st_info"]["type"] == "STT_FUNC" and symbol["st_size"] == len(body)
    assert im.unwind(start) == node.unwind(CAPS)
    assert compare(im.body(start), target, rows)["relocation_qualified"]
    linked = bindings(node, rows, (im, start, syms))
    helpers = {}
    for edge, row in zip(linked, rows, strict=True):
        va = edge.get("pointee", edge["destination"])
        if va not in node.frames or va in helpers:
            continue
        sym = row["symbol"]
        raw, rels = funcs[sym]
        ref = node.body(va)
        result = dict(symbol=sym, local=syms[sym], local_size=len(raw), target_size=len(ref),
                      source_sha256=digest(raw), target_sha256=digest(ref))
        if va == 0x238c050:
            assert len(raw) == 5 and raw[0] == 0xe9
            step = pc(im.body(syms[sym]), syms[sym], 1)
            assert "btree" in rels[0]["symbol"] and step == syms[rels[0]["symbol"]]
            result.update(tail=step, step_size=len(im.body(step)))
        else:
            result["comparison"] = compare(raw, ref, rels)
            assert result["comparison"]["relocation_qualified"]
        helpers[va] = result
    assert set(helpers) == set(CALLS) | {v for _, v in SLOTS.values() if v}
    record = dict(start=CAPS, end=CAPS+len(body), symbol=name, local=start, source_offset=0,
                  source_body_sha256=digest(body), target_body_sha256=digest(target),
                  frame=node.frames[CAPS], unwind=node.unwind(CAPS), relocations=rows,
                  comparison=compare(body, target, rows), bindings=bindings(node, rows),
                  linked=linked, helpers={hex(k): v for k, v in helpers.items()})
    return body, dict(target_sha256=SHA, records=[record], callers=callers(node),
                      control=dict(symbol=other, raw=bad.hex(), relocations=fields, comparison=negative))


def check_tree(node):
    packet = HERE.parent / "RE-002-node115-wave20-mono-link"
    doc = json.loads((packet / "linked-comparison.json").read_bytes())
    blob = (packet / "linked-code.bin").read_bytes()
    assert doc["target_sha256"] == SHA and doc["linked_sha256"] == digest(blob)
    rec, = [r for r in doc["records"] if r["id"] == "node115-w20-sysroot-mono-238c050"]
    assert "btree..map..Iter" in rec["source_symbol"] and "4next" in rec["source_symbol"]
    ref = node.body(0x238c050)
    assert rec["length"] == len(ref) == 552 and rec["sha256"] == digest(ref)
    assert blob[rec["offset"]:rec["offset"]+len(ref)] == ref


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--builds", nargs=2, type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    node = Image(ROOT / "artifacts/node/115/hl-node", SHA)
    binary, report = HERE / "bodies.bin", HERE / "census.json"
    if args.builds:
        assert args.builds[0].resolve() != args.builds[1].resolve()
        a, b = (rebuild(node, path) for path in args.builds)
        assert a == b
        raw, doc = a
        encoded = json.dumps(doc, indent=2, sort_keys=True, default=bytes.decode) + "\n"
        if args.write:
            binary.write_bytes(raw)
            report.write_text(encoded, encoding="utf-8")
        assert report.read_text(encoding="utf-8") == encoded and binary.read_bytes() == raw
    else:
        assert not args.write
    check_tree(node)
    raw, doc = binary.read_bytes(), json.loads(report.read_bytes())
    r, = doc["records"]
    target = node.body(CAPS)
    assert doc["target_sha256"] == SHA and doc["callers"] == callers(node)
    assert r["start"] == CAPS and r["end"] == CAPS+2043 and len(raw) == len(target) == 2043
    assert r["frame"] == node.frames[CAPS] and r["unwind"] == node.unwind(CAPS)
    assert r["target_body_sha256"] == digest(target) and r["source_body_sha256"] == digest(raw)
    rows = r["relocations"]
    assert operands(target, CAPS) == {x["offset"]: x["kind"] for x in rows}
    assert bindings(node, rows) == r["bindings"]
    result = compare(raw, target, rows)
    assert result == r["comparison"] and result["relocation_qualified"]
    neg = doc["control"]
    assert compare(bytes.fromhex(neg["raw"]), target, neg["relocations"]) == neg["comparison"]
    assert not neg["comparison"]["relocation_qualified"]
    mask = {j: k for x in rows for k in [x["offset"]] for j in range(k, k+4)}
    for j in range(len(raw)):
        flipped = bytearray(target)
        flipped[j] ^= 1
        if j in mask:
            assert pc(flipped, CAPS, mask[j]) != pc(target, CAPS, mask[j])
        else:
            assert not compare(raw, flipped, rows)["relocation_qualified"]
    for bad in (raw[:-1], raw+b"\0"):
        try:
            compare(bad, target, rows)
        except ValueError:
            continue
        raise AssertionError("extent")
    print(SHA, "RE-005 #3912")
    print(hex(CAPS), "raw", result["raw_equal_bytes"], "/", len(target), "fixed",
          result["non_relocation_bytes"], "fields", len(rows), "CFI equal, no LSDA")
    print("separate Wave 20 BTree iterator at 0x238c050 agrees after placement 552/552")
    print("bare control fixed differences", len(neg["comparison"]["non_relocation_difference_offsets"]))
    print("2043 bit flips, truncation and extension rejected")


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("assertions required")
    main()
