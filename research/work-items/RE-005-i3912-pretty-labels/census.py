"""RE-005 #3912. Pretty JSON label fields, static ELF comparison only."""
import argparse
import importlib.util
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
spec = importlib.util.spec_from_file_location(
    "arms", ROOT / "research/work-items/RE-005-i3912-tagged-order-arms/census.py")
arms = importlib.util.module_from_spec(spec)
spec.loader.exec_module(arms)
Image, SHA, digest, pc, compare = arms.Image, arms.SHA, arms.digest, arms.pc, arms.compare

TARGETS = {
    0x46cb560: ("SetDisplayName", 0x36b0cb3),
    0x46d3550: ("CreateSubAccount", 0x36b0830),
}
LENGTHS = {n: 735 for n, _ in TARGETS.values()}
CONTROL = {n: 731 for n, _ in TARGETS.values()}


def layout(name):
    words = {20: name + "Action", 104: "name" if name == "CreateSubAccount" else "displayName",
             514: "internal error: entered unreachable code"}
    calls = {41: ("serialize_struct", 0x471ba50), 117: ("serialize_key", 0x4713ba0),
             222: ("format_escaped_str_contents", 0x46708b0), 505: ("syntax", 0x5c54800),
             532: ("panic", 0x1680e60), 731: ("panic_const_sub_overflow", 0x1681e40)}
    for pos in (429, 556, 598, 637, 673, 709):
        calls[pos] = ("do_reserve_and_handle", 0x43bd910)
    return words, calls


def caller(node, va):
    name, site = TARGETS[va]
    start = site - 95
    assert 0x36aef70 <= start < site + 5 <= node.frames[0x36aef70]["end"]
    block = node.read(start, 100)
    assert block[:4] == bytes.fromhex("4883c708") and block[95] == 0xe8 and pc(block, start, 96) == va
    refs = {}
    for k, word in zip((7, 27, 48, 69), ("Action", name, "type", name[0].lower() + name[1:])):
        assert block[k-3:k] == bytes.fromhex("488d05")
        dst = pc(block, start, k)
        assert node.read(dst, len(word)) == word.encode()
        end = k + (17 if k == 7 else 18)
        assert int.from_bytes(block[end-4:end], "little") == len(word)
        refs[word] = hex(dst)
    return dict(site=hex(site), literals=refs, block_hex=block.hex())


def bindings(image, start, rows, name, target):
    body = image.body(start)
    words, calls = layout(name)
    assert [r["offset"] for r in rows] == sorted([*words, *calls, 349, 521, 725])
    refs = []
    for r in rows:
        k = r["offset"]
        assert r["width"] == 4 and r["addend"] == -4
        dst = pc(body, start, k)
        ref = dict(offset=k, target=hex(dst))
        if k in words:
            word = words[k]
            assert r["kind"] == 2 and image.read(dst, len(word)) == word.encode()
            ref.update(literal=word)
        elif k in (521, 725):
            assert r["kind"] == 2 and (not target or dst == {521: 0x6493ad0, 725: 0x6493848}[k])
            length = int.from_bytes(image.read(dst+8, 8), "little")
            path = image.read(image.relative[dst], length)
            line, col = (664, 42) if k == 521 else (2032, 9)
            if not target:
                line += 8
            assert path.endswith(b"/src/ser.rs") and image.read(dst+16, 8) == arms.struct.pack("<II", line, col)
            ref.update(path_length=length, path_digest=digest(path), line=line, column=col)
        elif k == 349:
            assert r["kind"] == 9 and r["symbol"] == "memcpy" and body[346:349] == bytes.fromhex("488b2d")
            assert not target or dst == 0x64df508
            table = image.elf.get_section_by_name(".rela.dyn")
            rel, = [rel for rel in table.iter_relocations() if rel["r_offset"] == dst]
            assert rel["r_info_type"] == 6 and rel["r_addend"] == 0
            assert image.elf.get_section(table["sh_link"]).get_symbol(rel["r_info_sym"]).name == "memcpy"
            assert body[392:394] == bytes.fromhex("ffd5")
            ref.update(external="memcpy", kind="GLOB_DAT", indirect_call_offset=392)
        else:
            helper, expected = calls[k]
            if k in (505, 532, 731):
                assert r["kind"] == 9 and body[k-2:k] == bytes.fromhex("ff15")
                assert not target or dst == {505: 0x64e0b08, 532: 0x64df730, 731: 0x64df848}[k]
                dst = image.relative[dst]
                ref.update(got_target=hex(dst))
            else:
                assert r["kind"] == 4 and body[k-1] == 0xe8
            assert helper in r["symbol"] and (not target or dst == expected)
            ref.update(helper=helper, length=len(image.body(dst)), sha256=digest(image.body(dst)),
                       fde=hex(image.frames[dst]["fde"]), lsda=image.frames[dst]["lsda"])
        refs.append(ref)
    return refs


def rebuild(node, folder):
    blob, records = bytearray(), []
    negative = Image(folder / "macro/tagged_arm_rmp")
    for va, (name, _) in TARGETS.items():
        im, start, symbol, raw, rows = arms.candidate(folder / "question", name)
        target = node.body(va)
        assert len(raw) == len(target) == LENGTHS[name]
        metrics = compare(raw, target, rows)
        assert metrics["relocation_qualified"] and compare(im.body(start), target, rows)["relocation_qualified"]
        assert im.unwind(start) == node.unwind(va)
        refs = bindings(node, va, rows, name, True)
        linked = bindings(im, start, rows, name, False)
        # Compare GOT destinations as functions, keeping slot VAs in the bindings.
        helpers = arms.helper_checks(folder, "question", node, [
            dict(r, target=r.get("got_target", r["target"]), compiled_length=src.get("length"))
            for r, src in zip(refs, linked, strict=True)], rows)
        for ref, src, row in zip(refs, linked, rows):
            if "helper" not in ref:
                continue
            h = helpers[row["symbol"].removeprefix(".text.")]
            dst = int(ref.get("got_target", ref["target"]), 16)
            addr = int(src.get("got_target", src["target"]), 16)
            if "relocations" in h:
                h["linked_diffs"] = compare(im.body(addr), node.body(dst), h["relocations"])["non_relocation_difference_offsets"]
            if node.frames[dst]["lsda"] is None and im.frames[addr]["lsda"] is None:
                h["unwind"] = node.unwind(dst)
                h["compiled_unwind"] = im.unwind(addr)
        sym, = [s for s in negative.elf.get_section_by_name(".symtab").iter_symbols()
                if name + "Action$GT$9serialize" in s.name and s["st_size"]]
        control = negative.body(sym["st_value"])
        assert len(control) == sym["st_size"] == CONTROL[name]
        # The empty indentation path skips the store in the macro build.
        assert raw[439:443] == target[439:443] == bytes.fromhex("4c897310")
        assert control[439:442] == target[443:446]
        assert target[339:341] == bytes.fromhex("7462") and control[339:341] == bytes.fromhex("7462")
        records.append(dict(start=va, end=va+len(raw), name=name, symbol=symbol, source_offset=len(blob),
                            target_body_sha256=digest(target), source_body_sha256=digest(raw),
                            caller=caller(node, va), target_fde=hex(node.frames[va]["fde"]),
                            unwind=node.unwind(va), bindings=refs, compiled_bindings=linked,
                            helpers=helpers, comparison=metrics, relocations=rows,
                            control=dict(indent="macro", empty_path=control[439:448].hex(), length=len(control), sha256=digest(control))))
        blob.extend(raw)
    return bytes(blob), dict(target_sha256=SHA, records=records)


def verify(node, blob, doc):
    assert doc["target_sha256"] == SHA and len(blob) == sum(LENGTHS.values())
    assert [r["start"] for r in doc["records"]] == list(TARGETS)
    prior = ROOT / "research/work-items/RE-005-i3912-alt-serializers-layouts/bodies.bin"
    control = prior.read_bytes()[5191:5191+735]
    assert digest(control) == "34fd6d2d0c756c7e2956c1ab766db4e67225f148e9684a45bbd5bd841b154ed8"
    assert blob[:735] == control and blob[735:] != control
    offset = 0
    for r in doc["records"]:
        va = r["start"]
        target, rows = node.body(va), r["relocations"]
        assert r["end"] == va + len(target) == va + LENGTHS[r["name"]] and r["source_offset"] == offset
        raw = blob[offset:offset+len(target)]
        offset += len(target)
        assert digest(raw) == r["source_body_sha256"] and digest(target) == r["target_body_sha256"]
        assert node.unwind(va) == r["unwind"] and r["target_fde"] == hex(node.frames[va]["fde"])
        assert caller(node, va) == r["caller"] and r["name"] == TARGETS[va][0]
        assert bindings(node, va, rows, r["name"], True) == r["bindings"]
        assert {int(h["target"], 16) for h in r["helpers"].values()} == {dst for _, dst in layout(r["name"])[1].values()}
        for h in r["helpers"].values():
            dst = int(h["target"], 16)
            assert h["target_sha256"] == digest(node.body(dst))
            if h["target_length"] == h["compiled_length"]:
                assert not h["non_reloc_diffs"] and not h["linked_diffs"]
                if dst != 0x5c54800:
                    assert h["unwind"] == h["compiled_unwind"]
            else:
                assert dst in (0x471ba50, 0x4713ba0, 0x46708b0)
            if "unwind" in h:
                assert node.unwind(dst) == h["unwind"]
        m = compare(raw, target, rows)
        assert m == r["comparison"] and m["relocation_qualified"]
        mask = {x["offset"] + j for x in rows for j in range(4)}
        for j in range(len(raw)):
            damaged = bytearray(target)
            damaged[j] ^= 1
            assert compare(raw, damaged, rows)["relocation_qualified"] == (j in mask)
            if j in mask:
                k, = [x["offset"] for x in rows if x["offset"] <= j < x["offset"] + 4]
                assert pc(damaged, va, k) != pc(target, va, k)
        try:
            compare(raw[:-1], target, rows)
        except ValueError:
            pass
        else:
            raise AssertionError("short extent accepted")
        print(hex(va), r["name"], m["raw_equal_bytes"], "/", len(raw), "raw,",
              m["equal_non_relocation_bytes"], "/", len(raw)-len(mask),
              "outside relocations, CFI equal. One bit flipped per byte. Truncation rejected.")
        print("Macro control:", r["control"])
        assert r["control"]["length"] == CONTROL[r["name"]]
        assert r["control"]["indent"] == "macro"
        for dst, src in zip(r["bindings"], r["compiled_bindings"]):
            if "length" in dst:
                print(dst["target"], dst.get("helper", "GOT"), src["length"], dst["length"])


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--builds", type=Path, nargs=2)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    node = Image(ROOT / "artifacts/node/115/hl-node", SHA)
    print("RE-005 #3912", SHA)
    bodies, census = HERE / "bodies.bin", HERE / "census.json"
    if args.builds:
        a, b = args.builds
        blob, doc = rebuild(node, a)
        assert (blob, doc) == rebuild(node, b)
        print("Two builds identical", len(blob), digest(blob))
        if args.write:
            bodies.write_bytes(blob)
            census.write_text(json.dumps(doc, indent=1) + "\n", encoding="utf-8")
        assert (blob, doc) == (bodies.read_bytes(), json.loads(census.read_text(encoding="utf-8")))
    verify(node, bodies.read_bytes(), json.loads(census.read_text(encoding="utf-8")))
