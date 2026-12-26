"""Rebuild the first Visit descriptor of the eight-field ABCI parent. Data only."""
import hashlib
import io
import json
from pathlib import Path
import struct
import subprocess
import tempfile

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
PAIR = HERE.parent / "RE-009-node115-abci-two-maps"
GROUPS = HERE.parent / "RE-002-node115-elf-root-groups/groups.rs"
VA = 0x6430200
PARENT = 0x2456840
# Slot order from Both's drop glue and the Visit trait. Target roles from the
# two-map census and the independent exact-copy registration of drop glue.
ROLES = (
    (0, "drop_in_place", 0x242D670),
    (24, "5visit", 0x2330440),
    (32, "8children", 0x23303F0),
)


def require(ok, message):
    if not ok:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def extract(blob):
    obj = ELFFile(io.BytesIO(blob))
    sections = list(obj.iter_sections())
    symbols = list(obj.get_section_by_name(".symtab").iter_symbols())
    rel = {s["sh_info"]: s for s in sections if s["sh_type"] == "SHT_RELA"}
    entry, = [i for i, s in enumerate(sections) if s.name == ".text.as_visitor"]
    edge, = rel[entry].iter_relocations()
    require((edge["r_info_type"], edge["r_addend"]) == (2, -4), "descriptor reference")
    anchor = symbols[edge["r_info_sym"]]
    index = anchor["st_shndx"]
    table = sections[index]
    require(anchor["st_value"] == 0 and table.name.startswith(".data.rel.ro.") and
            table.data_size == 40 and table["sh_addralign"] == 8, "descriptor extent")
    names = []
    for r, (offset, role, _) in zip(rel[index].iter_relocations(), ROLES, strict=True):
        require((r["r_offset"], r["r_info_type"], r["r_addend"]) == (offset, 1, 0), "object relocation")
        symbol = symbols[r["r_info_sym"]]
        name = symbol.name or sections[symbol["st_shndx"]].name
        require("Both" in name and role in name, "object role")
        names.append(name)
    return table.data(), names


def rebuild():
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp)
        (path / "groups.rs").write_bytes(GROUPS.read_bytes())
        (path / "entry.rs").write_bytes((PAIR / "maps.rs").read_bytes() + (HERE / "descriptor.rs").read_bytes())
        subprocess.run(["rustc", "+1.95.0", "--crate-type", "lib", "--edition=2024", "--cfg",
                        "small_payload", "--emit=obj", "-O", "-Coverflow-checks=true",
                        "-Ccodegen-units=1", "entry.rs"], cwd=path, check=True)
        return extract((path / "entry.o").read_bytes())


def compare(model, target, refs, context):
    require(context[:3] == bytes.fromhex("488d0d") and len(context) == 7 and
            PARENT + 29 + struct.unpack_from("<i", context, 3)[0] == VA, "parent reference")
    require(refs == [(off, 8, addr) for off, _, addr in ROLES], "relative slot bindings")
    require(model == target and len(model) == 40, "descriptor bytes")


def target_inputs():
    data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    census = json.loads((PAIR / "census.json").read_bytes())
    require(sha(data) == census["target_sha256"], "target digest")
    elf = ELFFile(io.BytesIO(data))

    def read(section, va, size):
        s = elf.get_section_by_name(section)
        pos = va - s["sh_addr"]
        require(0 <= pos <= s["sh_size"] - size, "section extent")
        i = s["sh_offset"] + pos
        return data[i:i + size]

    parent = read(".text", PARENT, 419)
    require(sha(parent) == census["parent"]["sha256"], "eight-field parent")
    rel = elf.get_section_by_name(".rela.dyn")
    require(rel["sh_entsize"] == 24, "RELA size")
    refs = sorted((pos - VA, info, addend) for pos, info, addend in struct.iter_unpack("<QQq", rel.data())
                  if VA <= pos < VA + 40)
    return read(".data.rel.ro", VA, 40), refs, parent[22:29]


def record(model, names):
    target, refs, context = target_inputs()
    compare(model, target, refs, context)
    return dict(address=VA, parent=PARENT, lea=context.hex(), symbols=names,
                source_sha256=sha(model), target_sha256=sha(target),
                relocations=[dict(offset=o, width=8, kind=k, addend=a) for o, k, a in refs])


if __name__ == "__main__":
    result = rebuild()
    require(result == rebuild(), "builds disagree")
    raw, symbols = result
    require(raw == (HERE / "descriptor.bin").read_bytes(), "committed object bytes")
    require(record(raw, symbols) == json.loads((HERE / "descriptor.json").read_bytes()), "record")
    print("0x6430200: two builds, 40/40 raw bytes and three RELATIVE slots agree")
