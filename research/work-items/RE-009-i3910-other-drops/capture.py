"""Select only locally compiled text, RELA fields and the concat panic Location."""
import json
from pathlib import Path
from elftools.elf.elffile import ELFFile


def relas(image, idx):
    table = image.get_section_by_name(".rela" + image.get_section(idx).name)
    if table is None:
        return
    assert table["sh_info"] == idx
    symtab = image.get_section(table["sh_link"])
    for r in table.iter_relocations():
        s = symtab.get_symbol(r["r_info_sym"])
        dest = s["st_shndx"]
        name = s.name or image.get_section(dest).name
        field = dict(offset=r["r_offset"], kind=r["r_info_type"], width=4,
                     addend=r["r_addend"], symbol=name)
        yield dest, field


def inspect(image, units, obj):
    for idx, section in enumerate(image.iter_sections()):
        name = section.name
        if not name.startswith(".text."):
            continue
        if units == 1:
            take = "map..Iter" in name and "4next" in name
        else:
            take = ("DebugSet7entries" in name or "shrink_to" in name
                    or "6concat" in name or "BTreeSet" in name and "3fmt" in name
                    or "42_$LT$$RF$T" in name and len(section.data()) in (47, 296))
        if not take:
            continue
        item = dict(section=name, cgu=units, object=obj,
                    text=section.data().hex(), fields=[])
        for target, field in relas(image, idx):
            item["fields"].append(field)
            if "6concat" in name and field["offset"] == 0x15c:
                loc = image.get_section(target).data()
                (path, pointer), = relas(image, target)
                assert pointer["kind"] == 1 and pointer["offset"] == 0
                item["location"] = dict(record=loc.hex(), path=image.get_section(path).data().decode())
        yield item


result = []
for units in [16, 1]:
    for obj in sorted(Path(str(units)).glob("app.app.*.o")):
        with obj.open("rb") as stream:
            result.extend(inspect(ELFFile(stream), units, obj.name))
assert len(result) == 15, [(x["section"], len(x["text"]) // 2) for x in result]
print(json.dumps(result, indent=2, sort_keys=True))
