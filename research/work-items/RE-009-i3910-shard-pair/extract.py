#!/usr/bin/env python3
"""Capture the Rust object independently. Takes no target ELF input."""
from pathlib import Path
from hashlib import sha256
import json
import struct
import sys

from elftools.elf.elffile import ELFFile

assert __debug__


def word(data, offset):
    return struct.unpack_from("<i", data, offset)[0]


def relocations(elf, name):
    table = elf.get_section_by_name(".rela"+name)
    symbols = elf.get_section(table["sh_link"])
    fields = []
    for rel in table.iter_relocations():
        s = symbols.get_symbol(rel["r_info_sym"])
        symbol = s.name or elf.get_section(s["st_shndx"]).name
        fields.append([rel["r_offset"], rel["r_info_type"], rel["r_addend"], symbol])
    return fields


def function(elf, token, length):
    s, = [s for s in elf.get_section_by_name(".symtab").iter_symbols()
          if token in s.name and s["st_info"]["type"] == "STT_FUNC" and s["st_shndx"] != "SHN_UNDEF"]
    sec = elf.get_section(s["st_shndx"])
    assert s["st_value"] == 0 and s["st_size"] == len(sec.data()) == length
    assert sec.name in (".text."+s.name, ".text.unlikely."+s.name)
    return sec


def extract(path):
    with path.open("rb") as f:
        elf = ELFFile(f)
        assert elf["e_type"] == "ET_REL" and elf["e_machine"] == "EM_X86_64"
        sec = function(elf, "7Pattern15is_contained_in", 2437)
        hook = function(elf, "13simd_contains", 241)
        assert not elf.get_section_by_name(".rela"+hook.name)
        fields = relocations(elf, sec.name)
        assert len(fields) == 25
        locations = {}
        previous = -4
        for off, kind, add, name in fields:
            assert previous+4 <= off <= 2433 and sec.data()[off:off+4] == bytes(4)
            assert kind in (2, 4, 9) and add == -4
            previous = off
            if kind == 4:
                assert name == hook.name
            if kind == 2:
                loc = elf.get_section_by_name(name).data()
                [p, t, a, literal], = relocations(elf, name)
                assert [p, t, a] == [0, 1, 0] and len(loc) == 24 and loc[:8] == bytes(8)
                text = elf.get_section_by_name(literal).data()
                assert text.endswith(b"/library/core/src/str/pattern.rs\0")
                assert len(text)-1 == struct.unpack_from("<Q", loc, 8)[0]
                locations[name] = dict(value=loc.hex(), file=text[:-1].decode(), symbol=literal)
        assert len(locations) == 5
        actual = [s.name for s in elf.iter_sections() if s.name in locations]
        assert actual == sorted(locations, key=lambda x: int(x.rsplit(".", 1)[1]))
        eh = elf.get_section_by_name(".eh_frame").data()
        refs = relocations(elf, ".eh_frame")
        pc, = [i for i, t, ad, name in refs if [t, ad, name] == [2, 0, sec.name]]
        at = pc-8
        fde = eh[at:at+4+word(eh, at)]
        ci = at+4-word(fde, 4)
        cie = eh[ci:ci+4+word(eh, ci)]
        assert len(fde) == 80 and fde[8:12] == bytes(4) and word(fde, 12) == 2437
        assert cie[9:12] == b"zR\0" and fde[16] == 0
        assert not elf.get_section_by_name(".gcc_except_table."+sec.name[6:])
        return dict(symbol=sec.name, body=sec.data().hex(), fields=fields,
                    helper=hook.name, helper_body=hook.data().hex(),
                    locations=locations, fde=fde.hex(), cie=cie.hex())


if __name__ == "__main__":
    out = Path(sys.argv[1])
    candidates = []
    for obj in sorted(out.glob("search.shard_search.*.rcgu.o")):
        with obj.open("rb") as stream:
            if any(s.name.endswith("7Pattern15is_contained_in") and s.name.startswith(".text.")
                   for s in ELFFile(stream).iter_sections()):
                candidates.append(obj)
    path, = candidates
    record = extract(path)
    encoded = (json.dumps(record, indent=2)+"\n").encode()
    (out / "compiler.json").write_bytes(encoded)
    print("object", path.name, sha256(path.read_bytes()).hexdigest())
    print("compiler.json", sha256(encoded).hexdigest())
    print("body", sha256(bytes.fromhex(record["body"])).hexdigest(), len(record["fields"]), "fields")
