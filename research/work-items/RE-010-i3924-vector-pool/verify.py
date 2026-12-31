"""RE-010 #3924. Resolve the special-address vector pool with a section layout."""
import io
import json
import re
import subprocess
import sys
from collections import Counter
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ITEMS = Path.cwd() / "research/work-items"
RANGE = ITEMS / "RE-010-i3924-range-endpoints"
sys.path.insert(0, str(ITEMS / "RE-010-i3924-linked-special-addresses"))

import verify as linked
from verify import check, disp, relocations, reject_changes, unwind


def read(path):
    return ELFFile(io.BytesIO(path.read_bytes()))


def build(tmp):
    hashes = {}
    for source in (linked.CHECKS / "keys.rs", linked.FIXED / "lookup.rs",
                   linked.FIXED / "fixed_range.rs", RANGE / "range.rs",
                   RANGE / "joint.rs", HERE / "enumeration.rs"):
        data = source.read_bytes()
        hashes[source.name] = sha256(data).hexdigest()
        (tmp / source.name).write_bytes(data)
    compiler = linked.COMPILER + ["-Ccodegen-units=1", "-Clto=off"]
    subprocess.run(compiler + ["--crate-name=keys", "--crate-type=rlib",
                   "--emit=asm=keys.s,obj=keys.o,link=libkeys.rlib", "enumeration.rs"],
                   cwd=tmp, check=True)
    subprocess.run(compiler + ["--crate-name=classes", "--crate-type=bin", "--emit=obj",
                   "--extern", "keys=libkeys.rlib", "joint.rs"], cwd=tmp, check=True)

    # Only insert section directives before rustc's seven constant labels.
    assembly = (tmp / "keys.s").read_text()
    separated, count = re.subn(r"(?m)^\.LCPI0_(\d+):$",
        r'\t.section\t.vector.\1,"a",@progbits\n\t.p2align\t4\n\g<0>', assembly)
    check(count == 7, "unexpected constant pool")
    subprocess.run(["llvm-mc", "--relax-relocations=false", "-triple=x86_64-unknown-linux-gnu", "-filetype=obj",
                    "-o", "separate.o"], cwd=tmp, check=True, input=separated.encode())
    original, split = read(tmp / "keys.o"), read(tmp / "separate.o")
    pool = original.get_section_by_name(".rodata.cst16").data()
    chunks = [split.get_section_by_name(f".vector.{i}").data() for i in range(7)]
    check(all(len(c) == 16 for c in chunks) and b"".join(chunks) == pool, "pool changed")
    # All code, tables, unwind bytes and non-pool constants stay identical.
    # Reduce the symbol plus offset to the original pool index for the seven PC32s.
    def targets(elf, section):
        result = []
        rel = elf.get_section_by_name(".rela" + section)
        syms = elf.get_section(rel["sh_link"])
        for r in rel.iter_relocations():
            sym = syms.get_symbol(r["r_info_sym"])
            p, kind, add = r["r_offset"], r["r_info_type"], r["r_addend"]
            value = sym["st_value"]
            name = sym.name or elf.get_section(sym["st_shndx"]).name
            if name.startswith(".LCPI0_"):
                idx = int(name.split("_")[-1])
                check(value == idx*16, "input pool offset")
                name, value = f".vector.{idx}", 0
            result.append((p, kind, value, name, add))
        return result

    for section in original.iter_sections():
        name = section.name
        if name.startswith(".rela."):
            check(targets(original, name[5:]) == targets(split, name[5:]), name)
        elif name != ".rodata.cst16" and name.startswith((".text", ".rodata", ".eh_frame")):
            check(section.data() == split.get_section_by_name(name).data(), name)
            if name.startswith(".text.") and linked.NAMES[2] in name:
                hashes["unplaced"] = sha256(section.data()).hexdigest()
    prior = json.loads((linked.PRIOR / "records.json").read_text())["records"]
    expected, = [r["source_body_sha256"] for r in prior if r["name"] == "special_keys"]
    check(hashes["unplaced"] == expected, "registered unplaced enumerator")
    return hashes, chunks


def link(tmp, script, obj):
    (tmp / "layout.ld").write_text(script)
    subprocess.run([linked.LLD, "-flavor", "gnu", "-e", "0", "--gc-sections",
                    "--emit-relocs", "--no-relax", "--eh-frame-hdr", "-shared",
                    "-Bsymbolic", "-T", "layout.ld", obj, "classes.o", "-o", "image"],
                   cwd=tmp, check=True)
    return read(tmp / "image")


def run(tmp, node, relative, memcmp, ro):
    hashes, chunks = build(tmp)
    layout = (RANGE / "scoped.ld").read_text()
    start = relative[linked.external_call(node, 0x2c2093a)]
    probe = linked.link(tmp, ["keys.o", "classes.o"], start, 0x600000, 0x700000, 0x6500000)
    tables, low, got, vectors = linked.locate(probe, ro, relative)
    check((start, tables, low, got, memcmp) ==
          (0x4200710, 0x7c7548, 0x7c8803, 0x64e7140, 0x64dfb50), "anchors")
    for site in (0x28ce4cd, 0x538da56, 0x5398876):
        check(relative[linked.external_call(node, site)] == 0x42009d0, "selector xref")
    layout = layout.replace(hex(got), hex(memcmp - 8))
    compact = link(tmp, layout, "keys.o")
    positions = {vectors[c.hex()]["selected"]: i for i, c in enumerate(chunks)}
    sections = "\n".join(f" .vector.{i} {a:#x} : {{ *(.vector.{i}) }}"
                         for a, i in sorted(positions.items()))
    layout, n = re.subn(r"(?m)^ \.vectors .*", sections, layout)
    check(n == 1, "vector layout")
    elf = link(tmp, layout, "separate.o")
    image = unwind.Image(elf.stream.getvalue())
    code = linked.text_targets(elf)
    check(linked.text_targets(compact) == code == linked.text_targets(probe), "extent drift")
    check(linked.dynamic(elf) == ({memcmp-8: code[2][0]}, memcmp), "compact GOT")
    check(len(list(elf.get_section_by_name(".rela.dyn").iter_relocations())) == 2, "extra slots")
    # Compare both links using the full set of compiler/linker records.
    baseline = unwind.Image(compact.stream.getvalue())
    vec = compact.get_section_by_name(".vectors")
    refs = {}
    for p, kind, sym, name, add in relocations(compact, ".text"):
        dest = p + 4 + disp(baseline.body(p, 4), 0)
        predicted = dest
        if kind == 9:
            label = "memcmp" if name == "memcmp" else "enumerator GOT"
            check(dest == (memcmp if name == "memcmp" else memcmp-8), "GOTPCREL")
        else:
            check(dest == sym+add+4, "compact displacement")
            if kind == 4:
                check(p == 0x42009be and dest == code[3][0], "tail jump")
                label = "range tail"
            else:
                check(kind == 2, "PC32")
                if dest in (tables, tables+120):
                    label = "switch"
                elif low <= dest < low+440:
                    label = "low"
                else:
                    idx = dest-vec["sh_addr"]
                    check(0 <= idx < 112 and idx % 16 == 0, "vector alignment")
                    predicted = vectors[vec.data()[idx:idx+16].hex()]["selected"]
                    label = "vector"
        check(p not in refs, "duplicate")
        refs[p] = kind, label, dest, predicted
    check(len(refs) == 47, "compact count")
    for label, expected in [("vector", set(positions)), ("low", set(range(low,low+440,20))),
                            ("switch", {tables, tables+120})]:
        check({r[3] for r in refs.values() if r[1] == label} == expected, label)
    final = {}
    for p, kind, symbol, name, add in relocations(elf, ".text"):
        original, label, before, predicted = refs[p]
        if label == "enumerator GOT":
            check(linked.NAMES[2] in name and (symbol, add) == (code[2][0], -4), "reader")
            predicted = got
        if label == "memcmp":
            check((symbol, name, add) == (0, "memcmp", -4), "import")
        dest = p + 4 + disp(image.body(p, 4), 0)
        check(kind == original and p not in final, "relocation")
        check(dest == (predicted if label == "vector" else before), "layout delta")
        check(kind == 9 or dest == symbol+add+4, "PC-relative binding")
        check(p + 4 + disp(node.body(p, 4), 0) == predicted, "target operand")
        final[p] = [kind, label, before, dest, predicted]
    check(Counter(r[1] for r in final.values()) == Counter({
        "vector": 7, "low": 22, "switch": 3, "range tail": 1,
        "enumerator GOT": 2, "memcmp": 12}), "field counts")

    raw = ro.data()
    rejected = 0
    for a, i in positions.items():
        sec = elf.get_section_by_name(f".vector.{i}")
        check(sec["sh_addr"] == a and sec.data() == chunks[i], "split vector")
        off = a - ro["sh_addr"]
        rejected += reject_changes(raw[off:off+16], sec.data())
    for name, addr, size in ((".lows", low, 440), (".tables", tables, 144)):
        sec = elf.get_section_by_name(name)
        check(sec["sh_addr"] == addr and sec.data_size == size, "section placement")
        check(compact.get_section_by_name(name).data() == sec.data(), "data changed")
        off = addr - ro["sh_addr"]
        rejected += reject_changes(raw[off:off+size], sec.data())
    cells = elf.get_section_by_name(".tables").data()
    words = list(relocations(elf, ".tables"))
    check(len(words) == 36, "switches")
    for idx, (start, size) in enumerate(code[2:]):
        arms = set()
        valid = {x.address for x in linked.MD.disasm(image.body(start, size), start)}
        for i in (range(30) if idx == 0 else range(30, 36)):
            p, kind, sym, _, add = words[i]
            w = disp(cells, 4*i)
            check((p, kind, w) == (tables+4*i, 2, sym+add-p), "table PC32")
            arm = tables+120*idx+w
            check(arm in valid and arm not in arms, "arm boundary")
            arms.add(arm)
    records = []
    for i, (pc, size) in enumerate(code):
        native, result, control = (x.body(pc, size) for x in (node, image, baseline))
        f, g = image.frame(pc), node.frame(pc)
        check(f["range"] == g["range"] == size == linked.SIZES[i], "FDE range")
        check(unwind.cause(f, g) == "equal" and f == baseline.frame(pc), "frame")
        # The CIE reference and PC begin are relative to the individual fields.
        frames = []
        for x, y in [(node, g), (image, f)]:
            a = y["fde"]
            raw_fde = x._record_bytes(a)
            check(disp(raw_fde, 0)+4 == len(raw_fde) and a+4-disp(raw_fde, 4) == y["cie_va"]
                  and a+8+disp(raw_fde, 8) == pc and disp(raw_fde, 12) == size, "frame references")
            frames.append(raw_fde.hex())
        rejected += reject_changes(bytes.fromhex(frames[0])[:4], bytes.fromhex(frames[1])[:4])
        rejected += reject_changes(bytes.fromhex(frames[0])[12:], bytes.fromhex(frames[1])[12:])
        fields = [(p-pc, predicted-p-4) for p, (_, _, _, dest, predicted) in sorted(final.items())
                  if pc <= p < pc+size and dest != predicted]
        check(len(fields) == int(i < 2), "residual fields")
        rejected += reject_changes(native, result, fields)
        moved = [(p-pc, dest-p-4) for p, (_, _, before, dest, _) in sorted(final.items())
                 if pc <= p < pc+size and before != dest]
        check(linked.accepts(result, control, moved), "unexpected split effect")
        counts = [sum(x == y for x, y in zip(native, b, strict=True)) for b in (control, result)]
        check(counts == [[687,687], [123,123], [805,825], [249,249]][i], "raw scores")
        if i < 3:
            gap = code[i+1][0] - pc - size
            check(gap == [14,2,7][i], "gap")
            rejected += reject_changes(node.body(pc+size, gap), image.body(pc+size, gap))
        records.append(dict(pc=pc, size=size, counts=counts, fields=fields,
                            native=native.hex(), compact=control.hex(), linked=result.hex(),
                            frames=frames,
                            locations=[[y["cie_va"],y["fde"]] for y in (g,f)]))
    cie, = set(r["locations"][0][0] for r in records)
    local_cie, = set(r["locations"][1][0] for r in records)
    rejected += reject_changes(node._record_bytes(cie), image._record_bytes(local_cie))
    # Move just one vector into unused space in the small link.
    first = min(positions)
    negative = link(tmp, layout.replace(hex(first), hex(first-16)), "separate.o")
    changed = negative.get_section_by_name(".text").data()
    text = elf.get_section_by_name(".text").data()
    p, = [p for p, r in final.items() if r[3] == first]
    offset = p-code[0][0]
    check(text != changed and linked.accepts(changed, text, [(offset, first-16-p-4)]),
          "negative placement")
    return dict(target=linked.SHA, cie=node._record_bytes(cie).hex(), hashes=hashes, layout=layout, vectors=vectors,
                records=records, refs=final, cells=cells.hex(), mutations=rejected,
                control=[first, first-16, p])


if __name__ == "__main__":
    node = unwind.load_target()
    check(sha256(node.data).hexdigest() == linked.SHA, "target")
    target = ELFFile(io.BytesIO(node.data))
    args = node, *linked.dynamic(target), target.get_section_by_name(".rodata")
    with TemporaryDirectory(dir="work") as a, TemporaryDirectory(dir="work") as b:
        result = run(Path(a), *args)
        check(result == run(Path(b), *args), "repeat")
    path = HERE / "records.json"
    report = json.dumps(result, indent=2, sort_keys=True) + "\n"
    if sys.argv[1:] == ["--write"]:
        path.write_text(report)
    check(path.read_text() == report, "record drift")
    print("RE-010 #3924 node #115", linked.SHA)
    for r in result["records"]:
        print(hex(r["pc"]), r["size"], "compact / split raw", *r["counts"],
              "residual fields", len(r["fields"]))
    print("4 equal unwind programs, 36 cells, 47 operands")
    print("moved vector, control, field", *map(hex, result["control"]))
    print("two builds,", result["mutations"], "mutations rejected per build")
