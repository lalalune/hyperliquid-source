"""RE-010 #3924. Link the six-family range predicate and compare all bytes."""
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile

ROOT = Path.cwd()
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "tools"))
import unwind_compare_115 as unwind
sys.path.insert(0, str(ROOT / "research/work-items/RE-010-node115-special-addresses"))
import ranges

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
VA, TABLE, SLOT = 0x4200d90, 0x7c75c0, 0x64dfb50
RUST = ["rustc", "+1.95.0"]
MD = Cs(CS_ARCH_X86, CS_MODE_64)


def check(value, reason):
    if not value:
        raise ValueError(reason)


def address(data, start, pos):
    return start + pos + 4 + struct.unpack_from("<i", data, pos)[0]


def compare(native, compiled, cells, table, late):
    if len(native) != 249 or len(cells) != 24 or cells != table:
        return False
    if not late:
        return native == compiled
    # Require the exact observed store pair in each order, including the overlap.
    stores = list(MD.disasm(native[137:154], VA + 137))
    if [(s.mnemonic, s.op_str) for s in stores] != [
        ("mov", "qword ptr [rsp + 0x2d], 0"), ("mov", "dword ptr [rsp + 0x34], 0")
    ]:
        return False
    return (len(compiled) == 249
            and native[:137] == compiled[:137] and native[154:] == compiled[154:]
            and compiled[137:154] == stores[1].bytes + stores[0].bytes)


def build(tmp, node, native, cells, late):
    def run(*args):
        subprocess.run(args, check=True, cwd=tmp)
    run(*RUST, "--edition=2021", "-Copt-level=3", "-Coverflow-checks=yes",
        "--crate-type=lib", "--emit=obj", *(["--cfg", "late_range"] if late else []), HERE / "range.rs")
    lld = Path(subprocess.check_output(RUST + ["--print", "sysroot"], text=True).strip()) / (
        "lib/rustlib/x86_64-unknown-linux-gnu/bin/rust-lld")
    run(lld, "-flavor", "gnu", "-e", "0", "--gc-sections", "--emit-relocs",
        "--no-relax", "--eh-frame-hdr", "-shared", "-Bsymbolic", "-T",
        HERE / "range.ld", "range.o", "-o", "range.so")
    with (tmp / "range.o").open("rb") as stream:
        obj, = [s.data() for s in ELFFile(stream).iter_sections()
                if s.name.startswith(".text.") and "6within17" in s.name]
    with (tmp / "range.so").open("rb") as stream:
        elf = ELFFile(stream)
        text = elf.get_section_by_name(".text")
        data = elf.get_section_by_name(".table")
        check((text["sh_addr"], data["sh_addr"]) == (VA, TABLE), "bases")
        result, table = text.data(), data.data()
        symbols = elf.get_section_by_name(".symtab")
        func, = [s for s in symbols.iter_symbols() if "6within17" in s.name]
        check((func["st_info"]["type"], func["st_value"], func["st_size"]) ==
              ("STT_FUNC", VA, 249), "linked FUNC")

        def relocs(name):
            section = elf.get_section_by_name(".rela." + name)
            syms = elf.get_section(section["sh_link"])
            return [[r["r_offset"], r["r_info_type"], r["r_addend"],
                     syms.get_symbol(r["r_info_sym"]).name] for r in section.iter_relocations()]

        code_refs, words, imports = map(relocs, ("text", "table", "dyn"))
        check(imports == [[SLOT, 6, 0, "memcmp"]], "import")
        positions = {32: TABLE, 65: TABLE, 205: SLOT, 228: SLOT}
        check(len(code_refs) == 4 and {a-VA for a, *_ in code_refs} == positions.keys(), "sites")
        for a, kind, add, sym in code_refs:
            pos = a - VA
            dest = positions[pos]
            check(add == -4 and (kind == 2 if dest == TABLE else (kind, sym) == (9, "memcmp")), "kind")
            check(address(result, VA, pos) == address(native, VA, pos) == dest, "binding")
        targets = [TABLE + x for x in struct.unpack("<6i", table)]
        check(len(words) == 6 and len(set(targets)) == 6, "table size")
        for i, (a, kind, add, _) in enumerate(words):
            check((a, kind, VA+add-i*4) == (TABLE+i*4, 2, targets[i]), "table relocation")
        runs = []
        for code in (result, native):
            instructions = list(MD.disasm(code, VA))
            check(sum(i.size for i in instructions) == 249 and
                  set(targets) <= {i.address for i in instructions}, "arm boundaries")
            runs.append(ranges.run(code, {i.address: i for i in instructions}, targets))
        traces, skipped = runs[0]
        check(runs[0] == runs[1] and len(traces) == 42 and skipped == [0x4200df5, 0x4200df7], "range traces")
    src = unwind.Image((tmp / "range.so").read_bytes()).frame(VA)
    dst = node.frame(VA)
    check(unwind.cause(src, dst) == "padding" and src["cfa"] == dst["cfa"] + bytes(4), "frame")
    check(compare(native, result, cells, table, late), "store order")
    for i in range(273):
        bad = bytearray(result + table)
        bad[i] ^= 1
        check(not compare(native, bad[:249], cells, bad[249:], late), "mutation")
    check(not compare(native, result[:-1], cells, table, late), "short extent")
    check(not compare(native, result + b"\xcc", cells, table, late), "long extent")
    check(len(obj) == len(result) and all(
        (obj[i] == 0 if any(p <= i < p+4 for p in positions) else obj[i] == result[i])
        for i in range(len(obj))), "object bytes")
    return dict(target=SHA, va=VA, end=VA+249, obj=obj.hex(), linked=result.hex(),
                native=native.hex(), raw=sum(x == y for x, y in zip(result, native)),
                different=[i for i in range(249) if result[i] != native[i]],
                cells=cells.hex(), linked_table=table.hex(), targets=targets,
                text_relocations=code_refs, table_relocations=words, imports=imports,
                fdes=[dst["fde"], src["fde"]], cfa=[dst["cfa"].hex(), src["cfa"].hex()],
                cie=src["cie"].hex(), mutations=273, traces=traces, skipped=skipped)


def main():
    node = unwind.load_target()
    check(hashlib.sha256(node.data).hexdigest() == SHA, "digest")
    tail = node.body(0x42009bd, 5)
    check(tail[0] == 0xe9 and address(tail, 0x42009bd, 1) == VA, "caller")
    native = node.body(VA, node.frame(VA)["range"])
    pos = node._offset(".rodata", TABLE)
    cells = node.data[pos:pos+24]
    with (ROOT / "artifacts/node/115/hl-node").open("rb") as stream:
        elf = ELFFile(stream)
        rel = elf.get_section_by_name(".rela.dyn")
        syms = elf.get_section(rel["sh_link"])
        row, = [r for r in rel.iter_relocations() if r["r_offset"] == SLOT]
        check(row["r_info_type"] == 6 and syms.get_symbol(row["r_info_sym"]).name == "memcmp", "node import")
    records = []
    for _ in range(2):
        with tempfile.TemporaryDirectory(dir=ROOT / "work") as folder:
            records.append([build(Path(folder), node, native, cells, late) for late in (False, True)])
    check(records[0] == records[1], "repeat")
    exact, control = records[0]
    check(exact["raw"] == 249 and control["raw"] == 242 and
          exact["traces"] == control["traces"], "declaration order control")
    data = json.dumps({"records": [exact, control]}, indent=2, sort_keys=True) + "\n"
    path = HERE / "census.json"
    body = HERE / "bodies.bin"
    if sys.argv[1:] == ["--write"]:
        path.write_text(data)
        body.write_bytes(bytes.fromhex(exact["linked"]))
    check(body.read_bytes().hex() == exact["linked"], "registered body")
    check(path.read_text() == data, "records")
    print("RE-010 #3924 node #115", SHA)
    for name, row in zip(("early", "late"), records[0]):
        print(hex(VA), name, row["raw"], "/ 249 raw, differing offsets", row["different"])
    print("42 paired traces, 2 unreachable instructions")
    print("24/24 table bytes, 4/4 code fields, CFA +4 padding, 273 mutations and two length controls per build")


if __name__ == "__main__":
    main()
