"""Check the four contiguous #115 class predicates in a single Rust link."""
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

HERE = Path(__file__).resolve().parent
ROOT = Path.cwd()
sys.path.insert(0, str(ROOT / "research/work-items/RE-010-i3924-linked-special-addresses"))
import verify as prior
from verify import check, unwind


def run(tmp, node, relative, memcmp, ro, exact):
    hashes = {}
    for path in (prior.CHECKS / "keys.rs", prior.FIXED / "fixed_range.rs",
                 prior.FIXED / "lookup.rs", HERE / "range.rs", HERE / "joint.rs"):
        data = path.read_bytes()
        hashes[path.name] = prior.sha256(data).hexdigest()
        (tmp / path.name).write_bytes(data)

    def build(*args):
        subprocess.run([*prior.COMPILER, "-Ccodegen-units=1", "-Clto=off", *args],
                       cwd=tmp, check=True)

    build("--crate-name=keys", "--crate-type=rlib", "--emit=obj=known.o,link=libkeys.rlib", "keys.rs")
    build("--crate-name=classes", "--crate-type=bin", "--emit=obj",
          "--extern", "keys=libkeys.rlib", "joint.rs")
    subprocess.run([prior.LLD, "-flavor", "gnu", "-e", "0", "--gc-sections", "--emit-relocs",
                    "--no-relax", "--eh-frame-hdr", "-shared", "-Bsymbolic", "-T",
                    HERE / "scoped.ld", "known.o", "classes.o", "-o", "image"], cwd=tmp, check=True)
    image = unwind.Image((tmp / "image").read_bytes())
    elf = prior.ELFFile(prior.io.BytesIO(image.data))
    code = prior.text_targets(elf)
    start = relative[prior.external_call(node, 0x2c2093a)]
    check(start == code[0][0] == 0x4200710 and code[-1][0] == exact["va"], "entry bounds")
    tables, low, got, vectors = prior.locate(elf, ro, relative)
    check(tables + 120 == 0x7c75c0 and memcmp == 0x64dfb50, "node destinations")
    check(prior.dynamic(elf) == ({got: code[2][0]}, got+8), "joint GOT")
    refs = {}
    vector = elf.get_section_by_name(".vectors")
    vbase = vector["sh_addr"]
    check(elf.get_section_by_name(".tables")["sh_addr"] == tables and
          elf.get_section_by_name(".lows")["sh_addr"] == low, "table and literal bases")
    for p, kind, sym, name, add in sorted(prior.relocations(elf, ".text")):
        check(p not in refs, "duplicate field")
        actual = p + 4 + prior.disp(image.body(p, 4), 0)
        dest = sym + add + 4
        if kind == 9 and name == "memcmp":
            check((sym, add, actual) == (0, -4, got+8), "memcmp")
            label, predicted = "memcmp", memcmp
        elif kind == 9:
            check(prior.NAMES[2] in name and (add, sym, actual) == (-4, code[2][0], got), "key GOT")
            label, predicted = "address", got
        elif kind == 4:
            check(p == 0x42009be and actual == dest == code[3][0], "direct tail")
            label, predicted = "tail", dest
        else:
            check(kind == 2 and actual == dest, "PC32")
            if vbase <= dest < vbase+112:
                i = dest-vbase
                check(i % 16 == 0, "vector alignment")
                label, predicted = "vector", vectors[vector.data()[i:i+16].hex()]["selected"]
            elif low <= dest < low+440:
                label, predicted = "low", dest
            else:
                check(dest in (tables, tables+120), "switch table")
                label, predicted = "switch", dest
        check(p + 4 + prior.disp(node.body(p, 4), 0) == predicted, "target operand")
        refs[p] = kind, label, actual, predicted
    check(len(refs) == 47 and len({v[2] for v in refs.values() if v[1] == "vector"}) == 7
          and {v[2] for v in refs.values() if v[1] == "low"} == set(range(low, low+440, 20)),
          "constant references")
    check(len(list(elf.get_section_by_name(".rela.dyn").iter_relocations())) == 2, "dynamic set")
    cells = elf.get_section_by_name(".tables").data()
    base = ro["sh_addr"]
    data = ro.data()
    check(len(cells) == 144 and cells[120:].hex() == exact["cells"], "table extent")
    rejected = prior.reject_changes(data[tables-base:tables-base+144], cells)
    words = list(prior.relocations(elf, ".tables"))
    check(len(words) == 36, "cell count")
    for i, (pc, size) in enumerate(code[2:]):
        arms = set()
        boundaries = {op.address for op in prior.MD.disasm(image.body(pc, size), pc)}
        for j in (range(30) if not i else range(30, 36)):
            p, kind, sym, _, add = words[j]
            word = prior.disp(cells, j*4)
            dest = tables + 120*i + word
            check((p, kind, word) == (tables+4*j, 2, sym+add-p), "PC32 cell")
            check(dest in boundaries and dest not in arms, "arm")
            arms.add(dest)
    rows = []
    for i, (pc, size) in enumerate(code):
        native, linked = node.body(pc, size), image.body(pc, size)
        source, target = image.frame(pc), node.frame(pc)
        check(size == source["range"] == target["range"] == prior.SIZES[i], "FDE")
        cause = unwind.cause(source, target)
        check(cause == ("padding" if i == 2 else "equal"), "frame comparison")
        fields = [(p-pc, predicted-p-4) for p, (_, _, actual, predicted) in refs.items()
                  if pc <= p < pc+size and actual != predicted]
        check(len(fields) == [10, 0, 7, 2][i], "remaining fields")
        rejected += prior.reject_changes(native, linked, fields)
        raw = sum(x == y for x, y in zip(native, linked, strict=True))
        check(raw == [660, 126, 805, 243][i], "raw comparison")
        gap = code[i+1][0]-pc-size if i < 3 else 0
        check(gap == [14, 2, 7, 0][i], "alignment")
        if gap:
            rejected += prior.reject_changes(node.body(pc+size, gap), image.body(pc+size, gap))
        rows.append(dict(start=pc, raw=raw, outside=size-4*len(fields), linked=linked.hex(),
                         native=native.hex(), frame=cause, fdes=[source["fde"], target["fde"]],
                         cfa=[source["cfa"].hex(), target["cfa"].hex()]))
    return dict(target=prior.SHA, sources=hashes, functions=rows, fields=refs, cells=cells.hex(),
                words=words, mutations=rejected, vectors=vectors, low=low, got=got)


if __name__ == "__main__":
    node = unwind.load_target()
    check(prior.sha256(node.data).hexdigest() == prior.SHA, "target")
    elf = prior.ELFFile(prior.io.BytesIO(node.data))
    exact = json.loads((HERE / "census.json").read_text())["records"][0]
    args = node, *prior.dynamic(elf), elf.get_section_by_name(".rodata"), exact
    with TemporaryDirectory(dir="work") as a, TemporaryDirectory(dir="work") as b:
        result = run(Path(a), *args)
        check(result == run(Path(b), *args), "repeat")
    path = HERE / "joint.json"
    text = json.dumps(result, indent=2, sort_keys=True) + "\n"
    if sys.argv[1:] == ["--write"]:
        path.write_text(text)
    check(path.read_text() == text, "record drift")
    print("RE-010 #3924 node #115", prior.SHA)
    print("Joint link 1834/1890 raw, 1814/1814 outside 19 fields, 144 table bytes")
    print(result["mutations"], "mutations rejected per build")
