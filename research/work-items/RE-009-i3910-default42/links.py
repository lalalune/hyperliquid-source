"""Distinguish the selected linked observations from ELF file identity."""
from hashlib import sha256
from pathlib import Path
import json
import sys

OLD = Path("research/work-items/RE-009-i3910-default34")
sys.path.insert(0, str(OLD))
from compiler import capture, require  # noqa: E402

HERE = Path(__file__).resolve().parent
EXPECTED = json.loads((OLD / "link.json").read_bytes())


def observed(folder):
    root = Path(folder) / "release"
    inputs = list((root / "deps").glob("revm_bytecode_default_probe-*.uses-*.uses.*-cgu.0.rcgu.o.rcgu.o"))
    require(len(inputs) == 1 and inputs[0].read_bytes() == (OLD / "compiler.bin").read_bytes(),
            "probe object changed")
    raw = (root / "revm_bytecode_default_probe").read_bytes()
    return raw, capture(raw)


def prove(saved):
    # JSON tuples from capture are lists on disk.
    fresh = json.loads(json.dumps(saved, sort_keys=True))
    require(fresh.keys() == EXPECTED.keys(), "observation keys")
    for key, value in EXPECTED.items():
        if key != "elf_sha256":
            require(fresh[key] == value, "changed observation " + key)
    require(len(fresh["functions"]) == 17, "linked method count")


def compare(a, b):
    from elftools.elf.elffile import ELFFile
    from io import BytesIO
    left, right = (ELFFile(BytesIO(x)) for x in (a, b))
    differences = []
    groups = []
    for x, y in zip(left.iter_sections(), right.iter_sections(), strict=True):
        require(x.name == y.name and x["sh_flags"] == y["sh_flags"], "ELF section")
        if x.data() != y.data():
            differences.append([x.name, len(x.data()), len(y.data())])
            require(x.name in (".symtab", ".strtab", ".note.gnu.build-id"), "section drift")
        elif x["sh_flags"] & 2:
            groups.append([x.name, sha256(x.data()).hexdigest()])
    aa, bb = (obj.get_section_by_name(".symtab") for obj in (left, right))
    names = []
    for x, y in zip(aa.iter_symbols(), bb.iter_symbols(), strict=True):
        require(all(x[k] == y[k] for k in ("st_value", "st_size", "st_info", "st_other", "st_shndx")),
                "symbol value, size, type, visibility or section")
        if x.name != y.name:
            names.append([x.name, y.name])
    return dict(elf=[sha256(x).hexdigest() for x in (a, b)], sections=differences,
                differing_symbol_names=names, matching_allocated_sections=groups)


if __name__ == "__main__":
    if len(sys.argv) == 1:
        evidence = json.loads((HERE / "relocated.json").read_bytes())
        out = json.loads((HERE / "sections.json").read_bytes())
        prove(evidence)
        require(out["elf"] == [EXPECTED["elf_sha256"], evidence["elf_sha256"]], "file identities")
        require(len(out["differing_symbol_names"]) == 9 and
                [d[0] for d in out["sections"]] == [".note.gnu.build-id", ".symtab", ".strtab"],
                "saved disagreement")
        print("PASS selected observations from two recorded builds including 17 functions")
    elif len(sys.argv) == 2:
        raw, evidence = observed(sys.argv[1])
        prove(evidence)
        print("PASS relocated records, linked probe", sha256(raw).hexdigest())
    else:
        require(len(sys.argv) == 3, "optional original and relocated build directories")
        first, a = observed(sys.argv[1])
        second, b = observed(sys.argv[2])
        prove(a)
        prove(b)
        print(json.dumps(compare(first, second), indent=2, sort_keys=True))
