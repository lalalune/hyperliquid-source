"""Static RE-010 #3924. Link the class gate, fixed selector, address iterator and range test."""
import io
import json
import struct
import subprocess
import sys
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import unwind_compare_115 as unwind

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
CHECKS = ROOT / "src/action-dispatch/src/checks"
PRIOR = HERE.parent / "RE-010-node115-special-addresses"
FIXED = HERE.parent / "RE-010-node115-fixed-range-42009d0"
RUST = ["rustc", "+1.95.0"]
FLAGS = ["--edition=2021", "-Copt-level=3", "-Coverflow-checks=yes"]
COMPILER = RUST + FLAGS
SYSROOT = Path(subprocess.check_output(RUST + ["--print", "sysroot"], text=True).strip())
LLD = SYSROOT / "lib/rustlib/x86_64-unknown-linux-gnu/bin/rust-lld"
NAMES = ["18is_special_address17", "23is_fixed_system_address17", "7address17", "6within17"]
SIZES = [690, 126, 825, 249]
MD = Cs(CS_ARCH_X86, CS_MODE_64)


def check(condition, message):
    if not condition:
        raise ValueError(message)


def build(directory):
    hashes = {}
    for source in (CHECKS / "keys.rs", CHECKS / "special.rs", FIXED / "lookup.rs",
                   FIXED / "fixed_range.rs", HERE / "main.rs"):
        raw = source.read_bytes()
        hashes[source.name] = sha256(raw).hexdigest()
        (directory / source.name).write_bytes(raw)
    subprocess.run(COMPILER + ["--crate-name=keys", "--crate-type=rlib", "-Ccodegen-units=1",
                   "--emit=obj=known.o,link=libkeys.rlib", "keys.rs"], cwd=directory, check=True)
    subprocess.run(COMPILER + ["--crate-name=classes", "--crate-type=bin", "--emit=obj",
                   "-Ccodegen-units=16", "-Clto=thin", "--extern", "keys=libkeys.rlib",
                   "main.rs"], cwd=directory, check=True)
    prior = {r["name"]: r["source_body_sha256"]
             for r in json.loads((PRIOR / "records.json").read_bytes())["records"]}
    prior["fixed"] = sha256(bytes.fromhex((FIXED / "rebuilt-a.hex").read_text())).hexdigest()
    found, files = {}, []
    for path in [directory / "known.o", *sorted(directory.glob("classes.classes.*.rcgu.o"))]:
        obj = unwind.Object(path.read_bytes())
        for names, index, offset, size in obj.functions():
            for i, needle in enumerate(NAMES):
                if not any(needle in name for name in names):
                    continue
                digest = sha256(obj.body(index, offset, size)[0]).hexdigest()
                key = ["special_address", "fixed", "special_keys", "special_range"][i]
                check(i not in found and digest == prior[key], "prior compiler body")
                found[i] = digest
                if path.name not in files:
                    files.append(path.name)
    check(len(found) == 4, "compiler function count")
    return hashes, files


def link(directory, files, code, tables, lows, slots):
    script = (HERE / "layout.ld").read_text()
    for marker, value in zip(("CODE", "TABLES", "LOWS", "SLOTS"), (code, tables, lows, slots)):
        script = script.replace(marker, hex(value))
    (directory / "place.ld").write_text(script)
    subprocess.run([LLD, "-flavor", "gnu", "-e", "0", "--gc-sections", "--emit-relocs",
                    "--no-relax", "--eh-frame-hdr", "-shared", "-Bsymbolic", "-T", "place.ld",
                    *files, "-o", "image"], cwd=directory, check=True)
    return ELFFile(io.BytesIO((directory / "image").read_bytes()))


def dynamic(elf):
    section = elf.get_section_by_name(".rela.dyn")
    symbols = elf.get_section(section["sh_link"])
    relative, comparisons = {}, []
    for place, info, add in struct.iter_unpack("<QQq", section.data()):
        if info == 8:
            relative[place] = add
        elif info & 0xffffffff == 6 and symbols.get_symbol(info >> 32).name == "memcmp":
            check(add == 0, "memcmp addend")
            comparisons.append(place)
    slot, = comparisons
    return relative, slot


def disp(data, offset):
    return struct.unpack_from("<i", data, offset)[0]


def external_call(node, at):
    op = node.body(at, 6)
    check(op[:2] == b"\xff\x15", "indirect caller")
    return at + 6 + disp(op, 2)


def text_targets(elf):
    symbols = list(elf.get_section_by_name(".symtab").iter_symbols())
    result = []
    for key in NAMES:
        sym, = [s for s in symbols if key in s.name and s["st_info"]["type"] == "STT_FUNC"]
        result.append((sym["st_value"], sym["st_size"]))
    return result


def vector_places(vectors, base, data):
    # Choose the tightest group containing all seven aligned constants.
    # A unique span with a repeated member would still be ambiguous.
    choices = {}
    for i in range(0, len(vectors), 16):
        literal = vectors[i:i+16]
        hits = []
        offset = data.find(literal)
        while offset != -1:
            if (base + offset) % 16 == 0:
                hits.append(base + offset)
            offset = data.find(literal, offset + 1)
        choices[literal.hex()] = hits
    check(len(choices) == 7 and all(choices.values()), "vector set")
    spans = []
    for left in sorted(set().union(*choices.values())):
        first = [next((x for x in hits if x >= left), None) for hits in choices.values()]
        if None not in first:
            spans.append((max(first) - left, left))
    width = min(spans)[0]
    left, = [lo for w, lo in spans if w == width]
    result = {}
    for literal, options in choices.items():
        selected, = [x for x in options if left <= x <= left + width]
        result[literal] = dict(aligned=len(options), selected=selected)
    return result


def locate(probe, ro, relative):
    base, data = ro["sh_addr"], ro.data()
    low_bytes = probe.get_section_by_name(".lows").data()
    check(len(low_bytes) == 440 and data.count(low_bytes) == 1, "ambiguous contiguous keys")
    low = base + data.index(low_bytes)
    table = probe.get_section_by_name(".tables")
    # Search on the first two cells only. The remaining 28 are held out.
    a, b = struct.unpack_from("<ii", table.data())
    a += table["sh_addr"]
    b += table["sh_addr"]
    candidates = [base+i for i in range(-base % 4, len(data)-119, 4)
                  if disp(data, i) + base+i == a and disp(data, i+4) + base+i == b]
    va, = candidates
    enum = text_targets(probe)[2][0]
    got, = [p for p, target in relative.items() if target == enum]
    return va, low, got, vector_places(probe.get_section_by_name(".vectors").data(), base, data)


def relocations(elf, section):
    rel = elf.get_section_by_name(".rela" + section)
    syms = elf.get_section(rel["sh_link"])
    for r in rel.iter_relocations():
        s = syms.get_symbol(r["r_info_sym"])
        yield r["r_offset"], r["r_info_type"], s["st_value"], s.name, r["r_addend"]


def table_check(elf, image, node, ro):
    section = elf.get_section_by_name(".tables")
    base, data = section["sh_addr"], section.data()
    check(len(data) == 144, "two tables")
    cells = list(relocations(elf, ".tables"))
    check(len(cells) == 36, "cell count")
    target = ro.data()[base-ro["sh_addr"]:base-ro["sh_addr"]+144]
    result = []
    for i, (start, size) in enumerate(text_targets(elf)[2:]):
        instructions = list(MD.disasm(image.body(start, size), start))
        boundaries = {ins.address for ins in instructions}
        native = {ins.address for ins in MD.disasm(node.body(start, SIZES[i+2]), start)}
        entries = []
        for j in (range(30) if not i else range(30, 36)):
            pos, kind, symbol, _, add = cells[j]
            word = disp(data, 4*j)
            check((pos, kind, word) == (base+4*j, 2, symbol+add-pos), "cell PC32")
            table = base + 120*i
            linked, observed = table + word, table + disp(target, 4*j)
            check(linked in boundaries and observed in native, "arm outside instruction boundaries")
            entries.append([linked-start, observed-start])
        result.append(entries)
    check(data[:120] == target[:120] and len(set(x for x, y in result[0])) == 30, "key cells")
    check(all(x != y for x, y in result[1]), "range discrepancy changed")
    return dict(linked=data.hex(), native=target.hex(), offsets=result)


def bindings(elf, image, tables, low, got, vectors, memcmp):
    vector = elf.get_section_by_name(".vectors")
    code = text_targets(elf)
    check(dynamic(elf) == ({got: code[2][0]}, got+8), "linked GOT")
    result, vector_uses, low_uses = {}, set(), set()
    for p, kind, symbol, name, add in sorted(relocations(elf, ".text")):
        if kind == 9:
            check(add == -4, "GOTPCREL addend")
            if name == "memcmp":
                check(symbol == 0, "unexpected memcmp definition")
                destination, predicted, label = got+8, memcmp, "memcmp"
            else:
                check(NAMES[2] in name and symbol == code[2][0], "address symbol")
                destination, predicted, label = got, got, "enumerator GOT"
        else:
            destination = predicted = symbol + add + 4
            if kind == 4:
                check(add == -4 and NAMES[3] in name and symbol == code[3][0], "tail destination")
                label = "range tail"
            elif kind == 2 and vector["sh_addr"] <= destination < vector["sh_addr"] + 112:
                offset = destination - vector["sh_addr"]
                check(offset % 16 == 0 and offset not in vector_uses, "vector alignment or duplicate")
                vector_uses.add(offset)
                label = "vector"
                predicted = vectors[vector.data()[offset:offset+16].hex()]["selected"]
            elif kind == 2 and low <= destination < low+440:
                low_uses.add(destination-low)
                label = "low"
            else:
                check(kind == 2 and destination in (tables, tables+120), "unknown reference")
                label = "switch"
        check(disp(image.body(p, 4), 0) == destination-p-4, "LLD displacement")
        check(p not in result, "duplicate operand")
        result[p] = [kind, label, destination, predicted]
    check(len(result) == 47 and len(vector_uses) == 7 and low_uses == set(range(0, 440, 20)),
          "incomplete reference set")
    return result


def accepts(candidate, linked, fields):
    # For each unresolved operand check the independently predicted VA, not
    # just the location of the differing bytes. No target bytes enter linking.
    last = 0
    for off, expected in fields:
        if candidate[last:off] != linked[last:off] or disp(candidate, off) != expected:
            return False
        last = off + 4
    return candidate[last:] == linked[last:]


def reject_changes(actual, linked, fields=()):
    check(accepts(actual, linked, fields), "comparison")
    for i in range(len(actual)):
        changed = bytearray(actual)
        changed[i] ^= 1
        check(not accepts(changed, linked, fields), f"undetected mutation at {i}")
    return len(actual)


def compare(directory, node, ro, relative, memcmp):
    inputs, files = build(directory)
    start = relative[external_call(node, 0x2c2093a)]
    probe = link(directory, files, start, 0x600000, 0x700000, 0x6500000)
    tables, low, got, vectors = locate(probe, ro, relative)
    elf = link(directory, files, start, tables, low, got)
    image = unwind.Image(elf.stream.getvalue())
    code = text_targets(elf)
    check(code == text_targets(probe), "unstable text placement")
    for site in (0x28ce4cd, 0x538da56, 0x5398876):
        check(relative[external_call(node, site)] == code[1][0], "fixed predicate caller")
    cells = table_check(elf, image, node, ro)
    references = bindings(elf, image, tables, low, got, vectors, memcmp)
    literals = elf.get_section_by_name(".lows").data()
    check(literals == probe.get_section_by_name(".lows").data(), "literal drift")
    raw = ro.data()
    rejected = reject_changes(raw[low-ro["sh_addr"]:low-ro["sh_addr"]+440], literals)
    rejected += reject_changes(bytes.fromhex(cells["native"])[:120], bytes.fromhex(cells["linked"])[:120])
    for literal, v in vectors.items():
        off = v["selected"] - ro["sh_addr"]
        rejected += reject_changes(raw[off:off+16], bytes.fromhex(literal))
    rows = []
    for i, (pc, size) in enumerate(code):
        frame, target = image.frame(pc), node.frame(pc)
        cause = unwind.cause(frame, target)
        check((size, SIZES[i]) == (frame["range"], target["range"]), "FDE bounds")
        check(cause == ["equal", "equal", "padding", "range"][i], "frame difference")
        linked, native = image.body(pc, size), node.body(pc, SIZES[i])
        refs = {p-pc: v for p, v in references.items() if pc <= p < pc+size}
        check(len(refs) == [12, 1, 30, 4][i], "function fixup count")
        row = dict(start=pc, linked=linked.hex(), native=native.hex(), references=refs,
                   frame=cause, fde=target["fde"], linked_fde=frame["fde"],
                   cfa=target["cfa"].hex(), linked_cfa=frame["cfa"].hex())
        if i < 3:
            residual = [(off, expected-pc-off-4) for off, (_, _, dest, expected) in refs.items()
                        if expected != dest]
            check(len(residual) == [10, 0, 7][i], "residual operands")
            rejected += reject_changes(native, linked, residual)
            row["raw_equal"] = sum(x == y for x, y in zip(linked, native, strict=True))
            row["outside"] = size - 4*len(residual)
            gap = code[i+1][0] - pc - size
            check(gap == [14, 2, 7][i], "text padding")
            pad = image.body(pc+size, gap)
            rejected += reject_changes(node.body(pc+size, gap), pad)
            row["padding"] = pad.hex()
        else:
            # Unequal extents: inspect each version separately, never align or
            # credit the shorter body. Preserve the node's own reference sites.
            native_refs = []
            for op in MD.disasm(native, pc):
                if "rip" in op.op_str:
                    native_refs.append([op.address-pc, op.address+op.size+disp(op.bytes, op.size-4)])
            check([v for _, v in native_refs] == [tables+120]*2 + [memcmp]*2, "range references")
            row["native_refs"] = native_refs
        rows.append(row)
    # Move the address block one record. Check the exact dependency set.
    control = link(directory, files, start, tables, low+20, got)
    other = unwind.Image(control.stream.getvalue())
    shifted = [(p-start, disp(image.body(p, 4), 0)+20)
               for p, (_, label, _, _) in references.items() if label == "low"]
    length = code[-1][0]+code[-1][1]-start
    check(len(shifted) == 22 and accepts(other.body(start, length), image.body(start, length), shifted),
          "literal movement")
    check(control.get_section_by_name(".tables").data() == bytes.fromhex(cells["linked"]), "table drift")
    return dict(target=SHA, sources=inputs, tables=tables, low=low, got=got, memcmp=memcmp,
                vectors=vectors, cells=cells, literals=literals.hex(), functions=rows, mutations=rejected)


def main():
    node = unwind.load_target()
    check(sha256(node.data).hexdigest() == SHA, "node digest")
    elf = ELFFile(io.BytesIO(node.data))
    relative, memcmp = dynamic(elf)
    with TemporaryDirectory(dir=ROOT / "work") as a, TemporaryDirectory(dir=ROOT / "work") as b:
        args = node, elf.get_section_by_name(".rodata"), relative, memcmp
        record = compare(Path(a), *args)
        check(record == compare(Path(b), *args), "two builds differ")
    saved = HERE / "records.json"
    content = json.dumps(record, indent=2, sort_keys=True) + "\n"
    if sys.argv[1:] == ["--write"]:
        saved.write_text(content)
    check(content == saved.read_text(), "record drift")
    print("RE-010 #3924 Linux x86-64 node #115", SHA)
    for row in record["functions"]:
        print(hex(row["start"]), len(row["linked"])//2, "vs", len(row["native"])//2,
              "raw", row.get("raw_equal"), "outside residual fields", row.get("outside"),
              "frame", row["frame"])
    print("Derived", *(f"{k}={record[k]:#x}" for k in ("tables", "low", "got", "memcmp")))
    print("Two builds, 22 literal loads shifted by 20, all other text unchanged")
    print(record["mutations"], "single-byte mutations rejected per build")


if __name__ == "__main__":
    main()
