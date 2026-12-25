"""Retain the two independent Once referents omitted by the old name normalizer."""
from capture import ELFFile, digest, fields, io, json, Path

assert __debug__
folder = Path("target/x86_64-unknown-linux-gnu/release/deps")
objects = []
for path in sorted(folder.glob("current_evm_snapshot-*.objs/*.o")):
    raw = path.read_bytes()
    if raw[:4] != b"\x7fELF" or b"20current_evm_snapshot7Current4save" not in raw:
        continue
    elf = ELFFile(io.BytesIO(raw))
    assert elf["e_type"] == "ET_REL" and elf["e_machine"] == "EM_X86_64"
    for sec in elf.iter_sections():
        if not sec.name.startswith(".text._ZN20current_evm_snapshot7Current4save") or sec["sh_size"] != 1073:
            continue
        symbols = elf.get_section_by_name(".symtab")
        b, rels = sec.data(), fields(elf, sec)
        assert len(rels) == 25 and all(b[i:i+4] == bytes(4) for i, *_ in rels)
        named = {}
        for r in elf.get_section_by_name(".rela"+sec.name).iter_relocations():
            off = r["r_offset"]
            if off not in (994, 1001):
                continue
            symbol = symbols.get_symbol(r["r_info_sym"])
            data = elf.get_section(symbol["st_shndx"])
            assert r["r_addend"] == -4 and symbol["st_value"] == 0
            named[str(off)] = dict(section=data.name, raw=data.data().hex(), refs=fields(elf, data))
            if off == 1001:
                ref, = elf.get_section_by_name(".rela"+data.name).iter_relocations()
                path_symbol = symbols.get_symbol(ref["r_info_sym"])
                literal = elf.get_section(path_symbol["st_shndx"])
                origin = path_symbol["st_value"] + ref["r_addend"]
                length = int.from_bytes(data.data()[8:16], "little")
                location = literal.data()[origin:origin + length].decode()
                assert location.startswith("/rustc/") and location.endswith("/library/std/src/sync/once.rs")
                named[str(off)]["file"] = location
        assert set(named) == {"994", "1001"} and named["994"]["section"] != named["1001"]["section"]
        objects.append(dict(section=sec.name, object=path.name, object_sha256=digest(raw),
                            compiler_sha256=digest(b), body=b.hex(), fields=rels, anchors=named))
record, = objects
print("ET_REL snapshot", record["compiler_sha256"], record["section"], len(record["fields"]))
for off, item in record["anchors"].items():
    print("field", off, item["section"], len(item["raw"])//2, "data references", len(item["refs"]))
out = Path("snapshot.json")
out.write_text(json.dumps({"0x38c2e00": record}, indent=2, sort_keys=True) + "\n")
saved = Path(__file__).resolve().parent/out
if saved.exists():
    old = json.loads(saved.read_bytes())["0x38c2e00"]
    assert old["body"] == record["body"]
    assert [r[:3] for r in old["fields"]] == [r[:3] for r in record["fields"]]
    for k in ("994", "1001"):
        assert old["anchors"][k]["raw"] == record["anchors"][k]["raw"]
        assert [r[:3] for r in old["anchors"][k]["refs"]] == [r[:3] for r in record["anchors"][k]["refs"]]
    assert old["anchors"]["1001"]["file"] == record["anchors"]["1001"]["file"]
    print("PASS snapshot code, fields and separate Once anchors")
